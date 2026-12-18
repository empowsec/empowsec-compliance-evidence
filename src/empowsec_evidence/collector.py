"""Collect the evidence of one period into a dated run folder.

Layout of a run folder (``<output>/<period>/<run id>/``)::

    manifest.json            what was collected, from which API URL, when, and the SHA-256 of every file
    SHA256SUMS               every file including manifest.json, for ``sha256sum -c``
    summary.md, index.html   human-readable overview: controls -> files
    reports/                 training and phishing reports (JSON as returned by the API, plus CSV tables)
    governance/              governance report, packs, evidence events, SIEM health, export record and file
    controls/<pack>/<control>/evidence.json|csv   the evidence linked to each control, within the period
"""

from __future__ import annotations

import datetime as dt
import logging
import shutil
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast

import empowsec
from empowsec import (
    APIConnectionError,
    APIError,
    AuthenticationError,
    CompanyClient,
    PermissionDeniedError,
    RateLimitError,
)

from . import __version__
from .download import CHECKSUM_HEADER, DOWNLOAD_OPERATION_ID, download_export
from .files import RunWriter, flatten, safe_name, table_rows
from .manifest import MANIFEST_SCHEMA, write_manifest
from .periods import Period, Window, api_datetime
from .recorder import RequestRecorder
from .render import render_html, render_markdown

__all__ = [
    "DEFAULT_REPORTS",
    "EXPORT_TERMINAL_STATUSES",
    "REPORTS",
    "CollectOptions",
    "CollectionError",
    "Collector",
    "RunResult",
    "SectionResult",
]

logger = logging.getLogger("empowsec_evidence")

GovernanceMode = Literal["auto", "require", "skip"]
SectionStatus = Literal["ok", "unavailable", "error", "skipped"]

EXPORT_TERMINAL_STATUSES = frozenset({"ready", "failed", "expired"})
"""Evidence export statuses after which waiting stops (the API also has ``pending``)."""
EXPORT_DOWNLOAD_ERRORS = {
    "NOT_FOUND": "Evidence export {id} was not found when downloading it; it may have been deleted. "
    "Run again to create a new export.",
    "EXPORT_NOT_READY": "Evidence export {id} is not ready for download (pending or failed), although the "
    "export list reported it ready. Run again later.",
    "EXPORT_EXPIRED": "Evidence export {id} has expired, so its file can no longer be downloaded. "
    "Run again to create a new export.",
    "EXPORT_FILE_UNAVAILABLE": "The file of evidence export {id} is no longer available on the server. "
    "Run again to create a new export.",
}
"""Error codes of ``companyDownloadEvidenceExport`` and what they mean for the run."""
CONTROL_EVIDENCE_LIMIT = 250
"""The control evidence endpoint returns at most this many linked events, newest first."""
EVIDENCE_PAGE_LIMIT = 250
"""The largest ``limit`` of the governance evidence endpoint."""
GOVERNANCE_CAPABILITY_MESSAGE = (
    "Governance evidence needs the Email Security (mail_security) capability on your EmpowSec plan "
    "(API answer: {detail}). Training and phishing reports are collected "
    "without it; ask your EmpowSec account manager or partner to add Email Security to include "
    "compliance packs, control evidence and evidence exports."
)


@dataclass(frozen=True)
class ReportSpec:
    operation_id: str
    title: str
    description: str
    periodic: bool = True


REPORTS: dict[str, ReportSpec] = {
    "training": ReportSpec(
        "companyTrainingReport",
        "Security awareness training",
        "Training assignments created in the period: totals, completion rate, by trigger, department, month.",
    ),
    "phishing": ReportSpec(
        "companyPhishingReport",
        "Phishing simulations (e-mail)",
        "E-mail phishing campaigns created in the period: sent, opened, clicked, reported, by campaign and month.",
    ),
    "phishing-sms": ReportSpec(
        "companySmsReport",
        "Phishing simulations (SMS)",
        "SMS simulation campaigns created in the period.",
    ),
    "phishing-voice": ReportSpec(
        "companyVoiceReport",
        "Phishing simulations (voice)",
        "Voice simulation campaigns created in the period.",
    ),
    "risk-scores": ReportSpec(
        "companyRiskScores",
        "Human risk scores (snapshot)",
        "Risk score distribution at collection time. Contains the names and e-mail addresses of the 10 "
        "highest-scoring people; collected only when asked for.",
        periodic=False,
    ),
}
DEFAULT_REPORTS: tuple[str, ...] = ("training", "phishing", "phishing-sms", "phishing-voice")


class CollectionError(Exception):
    """Nothing more can be collected (credentials rejected, API access not in the plan, API unreachable)."""


class _GovernanceUnavailableError(Exception):
    pass


class _SectionError(Exception):
    pass


@dataclass
class SectionResult:
    name: str
    status: SectionStatus
    message: str = ""
    files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "status": self.status, "message": self.message, "files": self.files}


@dataclass(frozen=True)
class CollectOptions:
    period: Period
    output_dir: Path
    reports: Sequence[str] = DEFAULT_REPORTS
    governance: GovernanceMode = "auto"
    create_export: bool = True
    export_timeout: float = 300.0
    all_packs: bool = False
    max_evidence_events: int = 5000

    def to_dict(self) -> dict[str, Any]:
        return {
            "reports": list(self.reports),
            "governance": self.governance,
            "create_export": self.create_export,
            "export_timeout_seconds": self.export_timeout,
            "all_packs": self.all_packs,
            "max_evidence_events": self.max_evidence_events,
        }


@dataclass
class RunResult:
    run_dir: Path
    run_id: str
    sections: list[SectionResult]
    manifest: dict[str, Any]

    @property
    def failed_sections(self) -> list[SectionResult]:
        return [section for section in self.sections if section.status == "error"]


def _parse_time(value: Any) -> dt.datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        moment = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=dt.timezone.utc)


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def describe_api_error(exc: APIError) -> str:
    text = f"HTTP {exc.status_code}"
    if exc.code:
        text += f" {exc.code}"
    text += f": {exc.message}"
    if isinstance(exc, PermissionDeniedError) and exc.required_scopes and "scope" in exc.message.lower():
        text += f" (the credential needs one of these scopes: {', '.join(exc.required_scopes)})"
    if exc.request_id:
        text += f" [request id {exc.request_id}]"
    return text


class Collector:
    """Runs one collection. Use :meth:`run`."""

    def __init__(
        self,
        client: CompanyClient,
        recorder: RequestRecorder,
        options: CollectOptions,
        *,
        clock: Callable[[], dt.datetime] = _utc_now,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        unknown = [name for name in options.reports if name not in REPORTS]
        if unknown:
            raise ValueError(f"Unknown report(s): {', '.join(unknown)}. Known: {', '.join(REPORTS)}")
        self.client = client
        self.recorder = recorder
        self.options = options
        self._clock = clock
        self._sleep = sleep
        self._monotonic = monotonic
        self.sections: list[SectionResult] = []
        self._context: dict[str, Any] = {"reports": [], "packs": [], "governance_report": None, "export": None}

    # Error handling ------------------------------------------------------------------------------------

    @contextmanager
    def _call(self, operation_id: str, *, governance: bool = False) -> Iterator[None]:
        """Run an API call: fatal errors abort the run, the rest fail only the current section."""
        try:
            with self.recorder.operation(operation_id):
                yield
        except AuthenticationError as exc:
            raise CollectionError(
                "The EmpowSec API rejected the credential (401 UNAUTHORIZED). Check EMPOWSEC_API_KEY, or "
                "EMPOWSEC_CLIENT_ID and EMPOWSEC_CLIENT_SECRET: the key may be revoked, expired or for the "
                f"Partner API instead of the Company API. {describe_api_error(exc)}"
            ) from exc
        except PermissionDeniedError as exc:
            if exc.code in ("API_NOT_INCLUDED", "ACCOUNT_SUSPENDED"):
                raise CollectionError(describe_api_error(exc)) from exc
            if governance and "mail security capability" in exc.message.lower():
                raise _GovernanceUnavailableError(describe_api_error(exc)) from exc
            raise _SectionError(describe_api_error(exc)) from exc
        except RateLimitError as exc:
            raise _SectionError(
                f"{describe_api_error(exc)}. The rate limit (60 requests a minute per credential) was still "
                "exceeded after the retries; run again later or stop other integrations that share the key."
            ) from exc
        except APIError as exc:
            raise _SectionError(describe_api_error(exc)) from exc
        except APIConnectionError as exc:
            raise CollectionError(f"Could not reach the EmpowSec API: {exc}") from exc

    @contextmanager
    def _section(self, name: str) -> Iterator[SectionResult]:
        section = SectionResult(name, "ok")
        self.sections.append(section)
        before = {entry.path for entry in self.writer.files}
        try:
            yield section
        except _SectionError as exc:
            section.status = "error"
            section.message = str(exc)
            logger.error("%s: %s", name, exc)
        section.files = sorted({entry.path for entry in self.writer.files} - before)
        if section.status == "ok":
            logger.info("%s: %d file(s)", name, len(section.files))

    # Run -----------------------------------------------------------------------------------------------

    def run(self) -> RunResult:
        """Collect into ``<output>/<period>/<run id>/``. The folder is written as ``.<run id>.partial`` and
        renamed when complete; a run that stops early (:class:`CollectionError`) leaves no folder."""
        started = self._clock().astimezone(dt.timezone.utc).replace(microsecond=0)
        window = self.options.period.window(started)
        parent = self.options.output_dir / self.options.period.slug
        run_id = started.strftime("%Y%m%dT%H%M%SZ")
        suffix = 1
        while (parent / run_id).exists():
            suffix += 1
            run_id = f"{started.strftime('%Y%m%dT%H%M%SZ')}-{suffix}"
        work_dir = parent / f".{run_id}.partial"
        if work_dir.exists():
            shutil.rmtree(work_dir)
        work_dir.mkdir(parents=True)
        self.writer = RunWriter(work_dir)
        logger.info(
            "Collecting %s (%s to %s UTC)%s",
            self.options.period.label,
            api_datetime(window.start_at),
            api_datetime(window.end_at),
            "" if window.complete else ", period not over yet",
        )
        try:
            for name in self.options.reports:
                self._collect_report(name, window)
            self._collect_governance(window)

            finished = self._clock().astimezone(dt.timezone.utc).replace(microsecond=0)
            manifest = self._manifest(run_id, window, started, finished)
            self.writer.write_text(
                "summary.md",
                render_markdown(manifest, self._context),
                source="generated",
                description="Human-readable summary: controls and reports mapped to files",
            )
            self.writer.write_text(
                "index.html",
                render_html(manifest, self._context),
                source="generated",
                description="The summary as a web page (open it in a browser)",
            )
            write_manifest(work_dir, manifest, self.writer.files)
        except BaseException:
            shutil.rmtree(work_dir, ignore_errors=True)
            raise
        run_dir = parent / run_id
        work_dir.rename(run_dir)
        return RunResult(run_dir, run_id, self.sections, manifest)

    # Reports -------------------------------------------------------------------------------------------

    def _report_data(self, name: str, window: Window) -> Any:
        reports = self.client.reports
        start, end = window.start.isoformat(), window.end.isoformat()
        if name == "training":
            return reports.training(start_date=start, end_date=end)
        if name == "phishing":
            return reports.phishing(start_date=start, end_date=end)
        if name == "phishing-sms":
            return reports.sms(start_date=start, end_date=end)
        if name == "phishing-voice":
            return reports.voice(start_date=start, end_date=end)
        return reports.risk_scores()

    def _write_tables(self, prefix: str, data: Mapping[str, Any], *, source: str, title: str) -> None:
        """``<prefix>-summary.csv`` (every scalar and nested object as one row) and one CSV per list."""
        scalars = {key: value for key, value in data.items() if not isinstance(value, list)}
        if scalars:
            self.writer.write_csv(
                f"{prefix}-summary.csv", [flatten(scalars)], source=source, description=f"{title}: summary"
            )
        for key, value in data.items():
            if isinstance(value, list):
                self.writer.write_csv(
                    f"{prefix}-{safe_name(key)}.csv",
                    table_rows(value),
                    source=source,
                    description=f"{title}: {key.replace('_', ' ')}",
                )

    def _collect_report(self, name: str, window: Window) -> None:
        spec = REPORTS[name]
        with self._section(f"report:{name}") as section:
            with self._call(spec.operation_id):
                data = self._report_data(name, window)
            self.writer.write_json(
                f"reports/{name}.json", data, source=spec.operation_id, description=f"{spec.title} (API response)"
            )
            if isinstance(data, Mapping):
                self._write_tables(f"reports/{name}", data, source=spec.operation_id, title=spec.title)
            self._context["reports"].append(
                {"name": name, "title": spec.title, "description": spec.description, "data": data}
            )
            section.message = spec.description

    # Governance ----------------------------------------------------------------------------------------

    def _mark_governance(self, status: SectionStatus, message: str) -> None:
        for name in ("governance", "governance:report", "governance:evidence", "governance:siem-health"):
            self.sections.append(SectionResult(name, status, message))
        self.sections.append(SectionResult("controls", status, message))
        if self.options.create_export:
            self.sections.append(SectionResult("evidence-export", status, message))

    def _collect_governance(self, window: Window) -> None:
        if self.options.governance == "skip":
            self._mark_governance("skipped", "Skipped (--governance skip).")
            return
        try:
            packs = self._collect_packs()
        except _GovernanceUnavailableError as exc:
            message = GOVERNANCE_CAPABILITY_MESSAGE.format(detail=exc)
            if self.options.governance == "require":
                raise CollectionError(message) from exc
            logger.warning("%s", message)
            self.sections = [section for section in self.sections if section.name != "governance"]
            self._mark_governance("unavailable", message)
            self._context["governance_unavailable"] = message
            return

        steps: list[tuple[str, Callable[[], None]]] = [
            ("governance:report", lambda: self._collect_governance_report(window)),
            ("governance:evidence", lambda: self._collect_evidence_events(window)),
            ("governance:siem-health", self._collect_siem_health),
            ("controls", lambda: self._collect_controls(packs, window)),
        ]
        if self.options.create_export:
            steps.append(("evidence-export", lambda: self._collect_export(window)))
        for name, step in steps:
            try:
                with self._section(name):
                    step()
            except _GovernanceUnavailableError as exc:  # capability removed while running
                self.sections[-1].status = "unavailable"
                self.sections[-1].message = GOVERNANCE_CAPABILITY_MESSAGE.format(detail=exc)

    def _collect_packs(self) -> list[dict[str, Any]] | None:
        packs_read: list[dict[str, Any]] | None = None
        with self._section("governance") as section:
            with self._call("companyListCompliancePacks", governance=True):
                packs = self.client.governance.compliance_packs.list()
            data = [cast("dict[str, Any]", pack) for pack in packs]
            self.writer.write_json(
                "governance/compliance-packs.json",
                data,
                source="companyListCompliancePacks",
                description="Compliance packs with control status and evidence mappings (API response)",
            )
            rows = []
            for pack in data:
                for control in pack.get("controls") or []:
                    rows.append(
                        {
                            "pack_id": pack.get("id"),
                            "pack_slug": pack.get("slug"),
                            "pack_name": pack.get("name"),
                            "framework": pack.get("framework"),
                            "pack_version": pack.get("version"),
                            "pack_enabled": pack.get("enabled"),
                            **{f"control_{key}": value for key, value in control.items()},
                        }
                    )
            self.writer.write_csv(
                "governance/compliance-controls.csv",
                rows,
                source="companyListCompliancePacks",
                description="Every control of every pack, with status and evidence count",
            )
            self._context["packs"] = data
            enabled = [pack for pack in data if pack.get("enabled")]
            section.message = f"{len(data)} pack(s), {len(enabled)} enabled for your company"
            packs_read = data
        return packs_read  # noqa: RET504 - None when the section failed (the block swallows that error)

    def _collect_governance_report(self, window: Window) -> None:
        with self._call("companyGovernanceReport", governance=True):
            # Plain dates: the report reads them as whole days (00:00 to 23:59:59 UTC); `to` cannot be in the future.
            report = self.client.reports.governance(
                from_date=window.start.isoformat(), to_date=window.end.isoformat(), mode="all"
            )
        data = cast("dict[str, Any]", report)
        self.writer.write_json(
            "governance/governance-report.json",
            data,
            source="companyGovernanceReport",
            description="Governance report: summary, controls with framework references, audit trail (API response)",
        )
        self._write_tables(
            "governance/governance-report", data, source="companyGovernanceReport", title="Governance report"
        )
        self._context["governance_report"] = data
        self.sections[-1].message = f"{len(data.get('control_evidence') or [])} control(s), mode all"

    def _collect_evidence_events(self, window: Window) -> None:
        """Every evidence event of the window. The endpoint returns up to 250 events, newest first, so the
        window is walked backwards: each request ends at the oldest event of the previous answer."""
        events: dict[str, dict[str, Any]] = {}
        upper = window.end_at
        complete = False
        requests = 0
        while len(events) < self.options.max_evidence_events:
            with self._call("companyListGovernanceEvidence", governance=True):
                batch = self.client.governance.evidence(
                    from_date=window.start.isoformat(), to_date=api_datetime(upper), limit=EVIDENCE_PAGE_LIMIT
                )
            requests += 1
            new = [dict(event) for event in batch if str(event.get("id")) not in events]
            for event in new:
                events[str(event.get("id"))] = event
            if len(batch) < EVIDENCE_PAGE_LIMIT:
                complete = True
                break
            times = [moment for moment in (_parse_time(event.get("occurred_at")) for event in batch) if moment]
            if not new or not times:
                break  # 250 or more events share one second: the API cannot page further back
            upper = min(times)

        ordered = sorted(events.values(), key=lambda event: str(event.get("occurred_at") or ""), reverse=True)
        self.writer.write_json(
            "governance/evidence-events.json",
            {
                "from": window.start.isoformat(),
                "to": api_datetime(window.end_at),
                "complete": complete,
                "requests": requests,
                "count": len(ordered),
                "events": ordered,
            },
            source="companyListGovernanceEvidence",
            description="Governance evidence events of the period, newest first",
        )
        self.writer.write_csv(
            "governance/evidence-events.csv",
            table_rows(ordered),
            source="companyListGovernanceEvidence",
            description="Governance evidence events of the period (one row per event)",
        )
        self._context["evidence_events"] = {"count": len(ordered), "complete": complete}
        self.sections[-1].message = f"{len(ordered)} event(s)" + ("" if complete else ", may be incomplete")
        if not complete:
            logger.warning(
                "Governance evidence: stopped after %d events; the list may be incomplete "
                "(raise --max-events or use a shorter period).",
                len(ordered),
            )

    def _collect_siem_health(self) -> None:
        with self._call("companySiemHealth", governance=True):
            health = [dict(item) for item in self.client.governance.siem_connectors.health()]
        self.writer.write_json(
            "governance/siem-connector-health.json",
            health,
            source="companySiemHealth",
            description="SIEM connector delivery health at collection time (API response)",
        )
        self.writer.write_csv(
            "governance/siem-connector-health.csv",
            table_rows(health),
            source="companySiemHealth",
            description="SIEM connector delivery health at collection time",
        )
        self._context["siem_health"] = health
        self.sections[-1].message = f"{len(health)} connector(s)"

    def _collect_controls(self, packs: list[dict[str, Any]] | None, window: Window) -> None:
        if packs is None:
            raise _SectionError("The compliance packs could not be read (see the governance section).")
        selected = [pack for pack in packs if self.options.all_packs or pack.get("enabled")]
        if not selected:
            self._context["controls_note"] = "No compliance pack is enabled for your company."
            return
        used: set[str] = set()
        failures: list[str] = []
        for pack in selected:
            pack_folder = safe_name(str(pack.get("slug") or pack.get("id")), "pack")
            for control in pack.get("controls") or []:
                folder = f"controls/{pack_folder}/{safe_name(str(control.get('control_key')), 'control')}"
                if folder in used:
                    folder = f"{folder}-{control.get('id')}"
                used.add(folder)
                try:
                    self._collect_control(pack, control, folder, window)
                except _SectionError as exc:
                    failures.append(f"{pack.get('slug')} {control.get('control_key')}: {exc}")
        self.sections[-1].message = f"{len(used)} control(s) of {len(selected)} pack(s)"
        if failures:
            raise _SectionError("; ".join(failures))

    def _collect_control(self, pack: dict[str, Any], control: dict[str, Any], folder: str, window: Window) -> None:
        with self._call("companyGetControlEvidence", governance=True):
            result = self.client.governance.controls.evidence(int(control["id"]))
        links = [dict(link) for link in result.get("evidence") or []]
        in_period = []
        oldest: dt.datetime | None = None
        for link in links:
            event = link.get("event")
            moment = _parse_time(event.get("occurred_at")) if isinstance(event, Mapping) else None
            if moment is None:
                continue
            oldest = moment if oldest is None or moment < oldest else oldest
            if window.start_at <= moment <= window.end_at:
                in_period.append(link)
        possibly_truncated = len(links) >= CONTROL_EVIDENCE_LIMIT and oldest is not None and oldest >= window.start_at
        document = {
            "pack": {key: pack.get(key) for key in ("id", "slug", "name", "framework", "version", "enabled")},
            "control": dict(control),
            "period": {"from": api_datetime(window.start_at), "to": api_datetime(window.end_at)},
            "linked_events_returned": len(links),
            "events_in_period": len(in_period),
            "possibly_truncated": possibly_truncated,
            "evidence": in_period,
        }
        title = f"{pack.get('name')} {control.get('control_key')}"
        self.writer.write_json(
            f"{folder}/evidence.json",
            document,
            source="companyGetControlEvidence",
            description=f"{title}: control status, mappings and evidence in the period",
        )
        self.writer.write_csv(
            f"{folder}/evidence.csv",
            table_rows(in_period),
            source="companyGetControlEvidence",
            description=f"{title}: evidence events in the period",
            columns=None if in_period else ["link_type", "linked_at", "event.id", "event.event_type"],
        )
        self._context.setdefault("controls", []).append(
            {
                "pack": pack,
                "control": control,
                "folder": folder,
                "events_in_period": len(in_period),
                "possibly_truncated": possibly_truncated,
            }
        )

    def _find_export(self, export_id: Any) -> dict[str, Any] | None:
        with self._call("companyListEvidenceExports", governance=True):
            exports = self.client.governance.exports.list()
        return next((dict(item) for item in exports if item.get("id") == export_id), None)

    def _collect_export(self, window: Window) -> None:
        request = {"from": window.start.isoformat(), "to": api_datetime(window.end_at)}
        with self._call("companyCreateEvidenceExport", governance=True):
            created = dict(self.client.governance.exports.create(from_date=request["from"], to_date=request["to"]))
        export_id = created.get("id")
        logger.info("Evidence export %s created (status %s)", export_id, created.get("status"))

        deadline = self._monotonic() + self.options.export_timeout
        delay = 2.0
        record = self._find_export(export_id)
        while record is None or record.get("status") not in EXPORT_TERMINAL_STATUSES:
            remaining = deadline - self._monotonic()
            if remaining <= 0:
                break
            self._sleep(min(delay, remaining))
            delay = min(delay * 2, 30.0)
            record = self._find_export(export_id)

        status = (record or {}).get("status", created.get("status"))
        failure: _SectionError | None = None
        download: dict[str, Any] | None = None
        if record is None:
            failure = _SectionError(f"Evidence export {export_id} was not found in the latest 100 exports.")
        elif status == "ready":
            download, failure = self._download_export(export_id, record)
        elif status in EXPORT_TERMINAL_STATUSES:
            failure = _SectionError(f"Evidence export {export_id} ended with status {status!r}.")
        else:
            failure = _SectionError(
                f"Evidence export {export_id} is still {status!r} after {self.options.export_timeout:.0f} s; "
                "it will finish on the server. Run again later or raise --export-timeout."
            )
        document = {"request": request, "created": created, "export": record, "download": download}
        self.writer.write_json(
            "governance/evidence-export.json",
            document,
            source="companyListEvidenceExports",
            description="Evidence export: request, status, SHA-256 checksum and the result of the download check",
        )
        self._context["export"] = {**document, "status": status}
        self.sections[-1].message = f"export {export_id}: {status}"
        if download is not None and download["status"] == "verified":
            self.sections[-1].message += ", downloaded and checksum verified"
        if failure is not None:
            raise failure

    def _download_export(
        self, export_id: Any, record: Mapping[str, Any]
    ) -> tuple[dict[str, Any], _SectionError | None]:
        """Download a ready export and keep the file only if its SHA-256 matches the header and the list."""
        try:
            with self._call(DOWNLOAD_OPERATION_ID, governance=True):
                try:
                    downloaded = download_export(self.client, self.recorder, export_id)
                except APIError as exc:
                    explanation = EXPORT_DOWNLOAD_ERRORS.get(exc.code or "")
                    if explanation is None:
                        raise
                    raise _SectionError(f"{explanation.format(id=export_id)} ({describe_api_error(exc)})") from exc
        except _SectionError as exc:
            return {"status": "failed", "error": str(exc)}, exc

        listed = record.get("checksum_sha256")
        listed = listed.strip().lower() if isinstance(listed, str) and listed.strip() else None
        result: dict[str, Any] = {
            "sha256": downloaded.sha256,
            "size": len(downloaded.content),
            "header_checksum": downloaded.header_checksum,
            "listed_checksum": listed,
        }
        expected = [value for value in (downloaded.header_checksum, listed) if value is not None]
        if not expected:
            message = (
                f"Evidence export {export_id} was downloaded, but neither the {CHECKSUM_HEADER} header nor the "
                "export list gave a checksum to check it against. The file was not kept."
            )
            return {**result, "status": "unverified", "error": message}, _SectionError(message)
        if any(value != downloaded.sha256 for value in expected):
            message = (
                f"CHECKSUM MISMATCH for evidence export {export_id}: the downloaded file has SHA-256 "
                f"{downloaded.sha256}, but the {CHECKSUM_HEADER} header says {downloaded.header_checksum or '-'} "
                f"and the export list says {listed or '-'}. The file was not kept. Run again; if it happens "
                "again, contact EmpowSec support."
            )
            logger.error("%s", message)
            return {**result, "status": "checksum_mismatch", "error": message}, _SectionError(message)

        name = downloaded.filename or f"empowsec-evidence-export-{safe_name(str(export_id))}.json"
        entry = self.writer.write_bytes(
            f"governance/{name}",
            downloaded.content,
            source=DOWNLOAD_OPERATION_ID,
            description="Evidence export file, exactly as downloaded; SHA-256 checked against the API",
        )
        logger.info("Evidence export %s downloaded (%d bytes), checksum verified", export_id, entry.bytes)
        return {**result, "status": "verified", "file": entry.path}, None

    # Manifest ------------------------------------------------------------------------------------------

    def _manifest(self, run_id: str, window: Window, started: dt.datetime, finished: dt.datetime) -> dict[str, Any]:
        period = self.options.period
        return {
            "schema": MANIFEST_SCHEMA,
            "tool": {
                "name": "empowsec-compliance-evidence",
                "version": __version__,
                "api_client": f"empowsec {empowsec.__version__}",
            },
            "run_id": run_id,
            "period": {
                "label": period.label,
                "start": period.start.isoformat(),
                "end": period.end.isoformat(),
                "start_at": api_datetime(period.start_at),
                "end_at": api_datetime(period.end_at),
            },
            "collected": {
                "started_at": api_datetime(started),
                "finished_at": api_datetime(finished),
                "window_start_at": api_datetime(window.start_at),
                "window_end_at": api_datetime(window.end_at),
                "period_complete": window.complete,
            },
            "api": {
                "base_url": self.client.base_url,
                "description": "https://app.empowsec.com/docs/api/openapi.yaml",
                "documentation": "https://app.empowsec.com/docs",
            },
            "options": self.options.to_dict(),
            "sections": [section.to_dict() for section in self.sections],
            "evidence_export": self._context.get("export"),
            "api_calls": [call.to_dict() for call in self.recorder.calls],
            "notes": [
                "All times are UTC.",
                "Training and phishing reports cover campaigns and assignments created in the period.",
                "Governance evidence and exports are requested up to an explicit moment (for example "
                "2026-12-31T23:59:59+00:00), so the last day of the period is included.",
                "Control status, framework references and evidence mappings are as returned by the EmpowSec "
                "API; they are product reporting mappings, not legal advice.",
            ],
        }

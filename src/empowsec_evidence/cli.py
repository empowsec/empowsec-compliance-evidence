"""The ``empowsec-evidence`` command.

Exit codes: 0 everything collected (and uploaded), 1 failed, 2 wrong usage, 3 collected with some
sections failing or upload conflicts (the folder is still written and verifiable).
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

import empowsec
from empowsec import CompanyClient, ConfigurationError

from . import __version__
from .collector import DEFAULT_REPORTS, REPORTS, CollectionError, CollectOptions, Collector
from .destinations import Destination, DestinationError, UploadReport, open_destination, upload_run
from .manifest import verify_run
from .periods import PeriodError, parse_period
from .recorder import RequestRecorder

__all__ = ["main"]

logger = logging.getLogger("empowsec_evidence")

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_PARTIAL = 3

ClientFactory = Callable[[RequestRecorder, "argparse.Namespace"], CompanyClient]
DestinationFactory = Callable[[str, "argparse.Namespace"], Destination]


def _default_client(recorder: RequestRecorder, args: argparse.Namespace) -> CompanyClient:
    return CompanyClient(
        base_url=args.base_url,
        http_client=recorder.http_client(),
        max_retries=args.max_retries,
        max_retry_wait=120,
    )


def _default_destination(uri: str, args: argparse.Namespace) -> Destination:
    return open_destination(uri, sharepoint_library=args.sharepoint_library)


def _reports(value: str) -> list[str]:
    names = [name.strip() for name in value.split(",") if name.strip()]
    unknown = [name for name in names if name not in REPORTS]
    if unknown:
        raise argparse.ArgumentTypeError(f"unknown report(s) {', '.join(unknown)}; choose from {', '.join(REPORTS)}")
    return names


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="empowsec-evidence",
        description="Collect empowsec audit evidence (training, phishing simulations, governance) for a period.",
        epilog="Credentials: EMPOWSEC_API_KEY (csk_...) or EMPOWSEC_CLIENT_ID + EMPOWSEC_CLIENT_SECRET. "
        "Documentation: https://github.com/empowsec/empowsec-compliance-evidence",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__} (empowsec {empowsec.__version__})"
    )
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-v", "--verbose", action="store_true", help="show every step and HTTP request")
    common.add_argument("-q", "--quiet", action="store_true", help="show only warnings and errors")
    commands = parser.add_subparsers(dest="command", required=True)

    collect = commands.add_parser(
        "collect", parents=[common], help="collect the evidence of a period into a dated folder"
    )
    collect.add_argument(
        "--period",
        required=True,
        help="2026-Q4, 2026-11, 2026, 2026-11-01..2026-11-30, last-month, last-quarter, last-year, "
        "this-month, this-quarter or this-year (UTC)",
    )
    collect.add_argument(
        "--output", type=Path, default=Path("evidence"), help="folder for the run folders (default: ./evidence)"
    )
    collect.add_argument(
        "--dest",
        action="append",
        default=[],
        metavar="URI",
        help="also copy the run to a folder, sharepoint://..., gdrive://... or s3://... (repeatable)",
    )
    collect.add_argument(
        "--reports",
        type=_reports,
        default=list(DEFAULT_REPORTS),
        help=f"comma-separated reports (default: {','.join(DEFAULT_REPORTS)}; also: risk-scores)",
    )
    collect.add_argument(
        "--governance",
        choices=("auto", "require", "skip"),
        default="auto",
        help="governance evidence (needs Email Security): auto = collect when available (default), "
        "require = fail without it, skip = do not collect",
    )
    collect.add_argument(
        "--no-export",
        dest="create_export",
        action="store_false",
        help="do not create and download an evidence export (then governance:write is not needed)",
    )
    collect.add_argument(
        "--export-timeout", type=float, default=300.0, help="seconds to wait for the export (default: 300)"
    )
    collect.add_argument(
        "--all-packs", action="store_true", help="control folders for every compliance pack, not only enabled ones"
    )
    collect.add_argument(
        "--max-events", type=int, default=5000, help="most governance evidence events to collect (default: 5000)"
    )
    collect.add_argument("--base-url", default=None, help="API origin (default: EMPOWSEC_BASE_URL or app.empowsec.com)")
    collect.add_argument("--max-retries", type=int, default=5, help="retries after 429 and 5xx answers (default: 5)")
    collect.add_argument("--sharepoint-library", default=None, help="SharePoint document library (default: the site's)")

    upload = commands.add_parser(
        "upload", parents=[common], help="copy an existing run folder to destinations (skips what is there)"
    )
    upload.add_argument("run_dir", type=Path, help="a run folder, for example evidence/2026-Q4/20270101T060000Z")
    upload.add_argument("--dest", action="append", required=True, metavar="URI", help="destination (repeatable)")
    upload.add_argument("--sharepoint-library", default=None, help="SharePoint document library (default: the site's)")

    verify = commands.add_parser(
        "verify", parents=[common], help="check a run folder against manifest.json and SHA256SUMS"
    )
    verify.add_argument("run_dir", type=Path)
    return parser


def _configure_logging(args: argparse.Namespace) -> None:
    level = logging.DEBUG if args.verbose else logging.WARNING if args.quiet else logging.INFO
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s" if args.verbose else "%(message)s"))
    for name in ("empowsec_evidence", "empowsec"):
        log = logging.getLogger(name)
        log.handlers[:] = [handler]
        log.setLevel(level if name == "empowsec_evidence" else (logging.DEBUG if args.verbose else logging.WARNING))
        log.propagate = False


def _upload(run_dir: Path, uris: Sequence[str], args: argparse.Namespace, factory: DestinationFactory) -> int:
    code = EXIT_OK
    for uri in uris:
        try:
            destination = factory(uri, args)
        except DestinationError as exc:
            logger.error("%s", exc)
            code = EXIT_FAILED
            continue
        try:
            report: UploadReport = upload_run(run_dir, destination)
        except DestinationError as exc:
            logger.error("%s: %s", destination.describe(), exc)
            code = EXIT_FAILED
            continue
        finally:
            destination.close()
        logger.info(
            "%s: %d uploaded, %d already there, %d conflict(s)",
            report.destination,
            len(report.uploaded),
            len(report.skipped),
            len(report.conflicts),
        )
        if not report.ok and code == EXIT_OK:
            code = EXIT_PARTIAL
    return code


def _collect(args: argparse.Namespace, client_factory: ClientFactory, destination_factory: DestinationFactory) -> int:
    try:
        period = parse_period(args.period)
    except PeriodError as exc:
        logger.error("%s", exc)
        return EXIT_USAGE
    recorder = RequestRecorder()
    try:
        client = client_factory(recorder, args)
    except ConfigurationError as exc:
        if str(exc).startswith("No credentials"):
            logger.error(
                "No empowsec credentials. Set EMPOWSEC_API_KEY to a Company API key (csk_...), or "
                "EMPOWSEC_CLIENT_ID and EMPOWSEC_CLIENT_SECRET for an OAuth client. A Company Admin creates them "
                "on the API page of the company settings."
            )
        else:
            logger.error("%s", exc)
        return EXIT_FAILED
    options = CollectOptions(
        period=period,
        output_dir=args.output,
        reports=tuple(args.reports),
        governance=args.governance,
        create_export=args.create_export,
        export_timeout=args.export_timeout,
        all_packs=args.all_packs,
        max_evidence_events=args.max_events,
    )
    try:
        with client:
            result = Collector(client, recorder, options).run()
    except CollectionError as exc:
        logger.error("Collection stopped: %s", exc)
        return EXIT_FAILED

    code = EXIT_OK
    failed = result.failed_sections
    collected = [section for section in result.sections if section.status == "ok"]
    if failed:
        code = EXIT_PARTIAL if collected else EXIT_FAILED
        logger.warning("%d section(s) failed: %s", len(failed), ", ".join(section.name for section in failed))
    logger.info("Evidence written to %s", result.run_dir)
    if args.dest:
        upload_code = _upload(result.run_dir, args.dest, args, destination_factory)
        if upload_code != EXIT_OK and code != EXIT_FAILED:
            code = upload_code
    sys.stdout.write(f"{result.run_dir}\n")
    return code


def _verify(run_dir: Path) -> int:
    try:
        result = verify_run(run_dir)
    except (FileNotFoundError, ValueError) as exc:
        logger.error("%s", exc)
        return EXIT_FAILED
    for problem in result.problems:
        logger.error("%s", problem)
    for name in result.unlisted:
        logger.warning("not part of the evidence (not in manifest.json): %s", name)
    if result.ok:
        logger.info("OK: %d file(s) match manifest.json and SHA256SUMS", result.checked)
        return EXIT_OK
    return EXIT_FAILED


def main(
    argv: Sequence[str] | None = None,
    *,
    client_factory: ClientFactory = _default_client,
    destination_factory: DestinationFactory = _default_destination,
) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0) if not isinstance(exc.code, str) else EXIT_USAGE
    _configure_logging(args)
    if args.command == "collect":
        return _collect(args, client_factory, destination_factory)
    if args.command == "upload":
        if not args.run_dir.is_dir():
            logger.error("%s is not a folder", args.run_dir)
            return EXIT_USAGE
        return _upload(args.run_dir, args.dest, args, destination_factory)
    return _verify(args.run_dir)

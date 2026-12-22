"""``summary.md`` and ``index.html``: which control and which report is backed by which file.

Both are rendered from the same blocks. Every value from the API is escaped (titles, campaign and
department names are typed by people).
"""

from __future__ import annotations

import html
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

__all__ = ["render_html", "render_markdown"]


@dataclass(frozen=True)
class Link:
    text: str
    href: str


Cell = str | Link | list[Link]


@dataclass(frozen=True)
class Heading:
    level: int
    text: str


@dataclass(frozen=True)
class Paragraph:
    parts: list[str | Link]


@dataclass(frozen=True)
class Table:
    headers: list[str]
    rows: list[list[Cell]]


Block = Heading | Paragraph | Table

_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|#])")


def _text(value: Any) -> str:
    if value is None or value == "":
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (list, tuple)):
        return ", ".join(_text(item) for item in value) or "-"
    return str(value)


def _files(files: Sequence[str]) -> list[Link]:
    return [Link(path.rsplit("/", 1)[-1], path) for path in files]


def _file_parts(files: Sequence[str]) -> list[str | Link]:
    """Links separated by commas, for a paragraph."""
    parts: list[str | Link] = []
    for index, link in enumerate(_files(files)):
        if index:
            parts.append(", ")
        parts.append(link)
    return parts or ["-"]


def _section_files(manifest: Mapping[str, Any], name: str) -> list[str]:
    for section in manifest.get("sections", []):
        if section.get("name") == name:
            return list(section.get("files") or [])
    return []


def _blocks(manifest: Mapping[str, Any], context: Mapping[str, Any]) -> list[Block]:
    period = manifest["period"]
    collected = manifest["collected"]
    blocks: list[Block] = [
        Heading(1, f"empowsec evidence: {period['label']}"),
        Paragraph(
            [
                f"Period {period['start']} to {period['end']} (UTC). Collected {collected['finished_at']} from "
                f"{manifest['api']['base_url']} by {manifest['tool']['name']} {manifest['tool']['version']}."
            ]
        ),
    ]
    if not collected["period_complete"]:
        blocks.append(
            Paragraph(
                [
                    f"The period was not over at collection time: data up to {collected['window_end_at']}. "
                    "Collect again after the period ends for a complete record."
                ]
            )
        )
    blocks.append(
        Paragraph(
            [
                "Every API request and the SHA-256 of every file are listed in ",
                Link("manifest.json", "manifest.json"),
                ". To check that nothing changed since collection, run `empowsec-evidence verify` on this folder "
                "or `sha256sum -c SHA256SUMS` inside it.",
            ]
        )
    )

    blocks.append(Heading(2, "Status"))
    blocks.append(
        Table(
            ["Section", "Status", "Details"],
            [
                [section["name"], section["status"], section.get("message") or "-"]
                for section in manifest.get("sections", [])
            ],
        )
    )

    blocks.extend(_control_blocks(manifest, context))
    blocks.extend(_report_blocks(manifest, context))
    blocks.extend(_governance_blocks(manifest, context))

    blocks.append(Heading(2, "Notes"))
    for note in manifest.get("notes", []):
        blocks.append(Paragraph([note]))
    return blocks


def _control_blocks(manifest: Mapping[str, Any], context: Mapping[str, Any]) -> list[Block]:
    blocks: list[Block] = [Heading(2, "Compliance controls")]
    if context.get("governance_unavailable"):
        return [*blocks, Paragraph([context["governance_unavailable"]])]
    controls: list[Mapping[str, Any]] = list(context.get("controls") or [])
    if not controls:
        note = context.get("controls_note") or "No control evidence was collected."
        return [*blocks, Paragraph([note])]
    blocks.append(
        Paragraph(
            [
                "Controls, their status and the evidence types mapped to them come from the compliance packs "
                "enabled for your company in empowsec. Evidence in period counts the linked events that "
                "occurred within the period."
            ]
        )
    )
    packs: dict[Any, list[Mapping[str, Any]]] = {}
    for item in controls:
        packs.setdefault(item["pack"].get("id"), []).append(item)
    for items in packs.values():
        pack = items[0]["pack"]
        name = f"{_text(pack.get('name'))} ({_text(pack.get('framework'))} {_text(pack.get('version'))})"
        blocks.append(Heading(3, name))
        rows: list[list[Cell]] = []
        for item in items:
            control = item["control"]
            mappings = [
                f"{mapping.get('capability')}: {mapping.get('event_type')}" for mapping in control.get("mappings") or []
            ]
            count = str(item["events_in_period"]) + (" (list may be incomplete)" if item["possibly_truncated"] else "")
            rows.append(
                [
                    _text(control.get("control_key")),
                    _text(control.get("title")),
                    _text(control.get("status")),
                    count,
                    _text(control.get("last_evidence_at")),
                    _text(mappings),
                    _files([f"{item['folder']}/evidence.json", f"{item['folder']}/evidence.csv"]),
                ]
            )
        blocks.append(
            Table(
                ["Control", "Title", "Status", "Evidence in period", "Last evidence", "Mapped evidence", "Files"],
                rows,
            )
        )
    return blocks


def _summary_rows(data: Any) -> list[list[Cell]]:
    if not isinstance(data, Mapping):
        return []
    summary = data.get("summary")
    rows: list[list[Cell]] = []
    if isinstance(summary, Mapping):
        for key, value in summary.items():
            rows.append([key.replace("_", " "), _text(value)])
    return rows


def _report_blocks(manifest: Mapping[str, Any], context: Mapping[str, Any]) -> list[Block]:
    reports: list[Mapping[str, Any]] = list(context.get("reports") or [])
    blocks: list[Block] = [Heading(2, "Awareness training and phishing simulations")]
    if not reports:
        return [*blocks, Paragraph(["No report was collected."])]
    for report in reports:
        blocks.append(Heading(3, report["title"]))
        blocks.append(Paragraph([report["description"]]))
        rows = _summary_rows(report["data"])
        if rows:
            blocks.append(Table(["Figure", "Value"], rows))
        blocks.append(Paragraph(["Files: ", *_file_parts(_section_files(manifest, f"report:{report['name']}"))]))
    return blocks


def _governance_blocks(manifest: Mapping[str, Any], context: Mapping[str, Any]) -> list[Block]:
    if context.get("governance_unavailable"):
        return []
    blocks: list[Block] = []
    report = context.get("governance_report")
    if isinstance(report, Mapping):
        blocks.append(Heading(2, "Governance report"))
        blocks.append(
            Paragraph(["Mail security controls with the framework references the empowsec API reports for them."])
        )
        rows: list[list[Cell]] = [
            [
                _text(control.get("title")),
                _text(control.get("status")),
                _text(control.get("score")),
                _text(control.get("frameworks")),
                _text(control.get("evidence")),
            ]
            for control in report.get("control_evidence") or []
            if isinstance(control, Mapping)
        ]
        if rows:
            blocks.append(Table(["Control", "Status", "Score", "Frameworks", "Evidence"], rows))
        blocks.append(Paragraph(["Files: ", *_file_parts(_section_files(manifest, "governance:report"))]))

    events = context.get("evidence_events")
    if isinstance(events, Mapping):
        blocks.append(Heading(2, "Governance evidence events"))
        state = "complete" if events.get("complete") else "may be incomplete"
        blocks.append(
            Paragraph(
                [
                    f"{events.get('count')} event(s) in the period ({state}). Files: ",
                    *_file_parts(_section_files(manifest, "governance:evidence")),
                ]
            )
        )

    health = context.get("siem_health")
    if isinstance(health, list):
        blocks.append(Heading(2, "SIEM connector health"))
        if health:
            blocks.append(
                Table(
                    ["Connector", "Type", "Enabled", "Delivery state", "Last delivery", "Failed deliveries"],
                    [
                        [
                            _text(item.get("name")),
                            _text(item.get("type")),
                            _text(item.get("enabled")),
                            _text(item.get("delivery_state")),
                            _text(item.get("last_delivery_at")),
                            _text(item.get("failed_deliveries_count")),
                        ]
                        for item in health
                    ],
                )
            )
        else:
            blocks.append(Paragraph(["No SIEM connector is configured."]))

    export = context.get("export")
    if isinstance(export, Mapping):
        record = export.get("export") or export.get("created") or {}
        metadata = record.get("metadata")
        if not isinstance(metadata, Mapping):
            metadata = {}
        blocks.append(Heading(2, "Evidence export"))
        blocks.append(
            Table(
                ["Field", "Value"],
                [
                    ["Export ID", _text(record.get("id"))],
                    ["Status", _text(export.get("status"))],
                    ["SHA-256 checksum", _text(record.get("checksum_sha256"))],
                    ["Generated", _text(record.get("generated_at"))],
                    ["Expires", _text(record.get("expires_at"))],
                    ["Events", _text(metadata.get("event_count"))],
                    ["Requested range", f"{export['request']['from']} to {export['request']['to']}"],
                ],
            )
        )
        download = export.get("download")
        if isinstance(download, Mapping) and download.get("status") == "verified":
            blocks.append(
                Paragraph(
                    [
                        "File: ",
                        *_file_parts([str(download.get("file"))]),
                        ". Its SHA-256 matches the X-EmpowSec-Checksum-SHA256 header and the checksum in the "
                        "export list. The export's 'signed' flag refers to a seal only empowsec can check; the "
                        "checksum is what you can verify.",
                    ]
                )
            )
        elif isinstance(download, Mapping):
            blocks.append(Paragraph([f"Not downloaded: {_text(download.get('error'))}"]))
        else:
            blocks.append(Paragraph(["Not downloaded: the export was not ready."]))
    return blocks


# Markdown ------------------------------------------------------------------------------------------------


def _md(text: str) -> str:
    return _MD_SPECIAL.sub(r"\\\1", text).replace("\n", " ")


def _md_link(link: Link) -> str:
    return f"[{_md(link.text)}]({quote(link.href)})"


def _md_cell(cell: Cell) -> str:
    if isinstance(cell, Link):
        return _md_link(cell)
    if isinstance(cell, list):
        return ", ".join(_md_link(link) for link in cell) or "-"
    return _md(cell)


def render_markdown(manifest: Mapping[str, Any], context: Mapping[str, Any]) -> str:
    lines: list[str] = []
    for block in _blocks(manifest, context):
        if isinstance(block, Heading):
            lines += ["#" * block.level + " " + _md(block.text), ""]
        elif isinstance(block, Paragraph):
            text = "".join(_md_link(part) if isinstance(part, Link) else _md_paragraph(part) for part in block.parts)
            lines += [text, ""]
        else:
            lines.append("| " + " | ".join(_md(header) for header in block.headers) + " |")
            lines.append("|" + "---|" * len(block.headers))
            lines += ["| " + " | ".join(_md_cell(cell) for cell in row) + " |" for row in block.rows]
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _md_paragraph(text: str) -> str:
    """Escape a paragraph, keeping `code` spans written by this module."""
    pieces = text.split("`")
    return "".join(f"`{piece}`" if index % 2 else _md(piece) for index, piece in enumerate(pieces))


# HTML ----------------------------------------------------------------------------------------------------

_STYLE = """
body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 2rem auto; max-width: 72rem;
       padding: 0 1rem; color: #1f2933; line-height: 1.45; }
h1 { font-size: 1.6rem; } h2 { margin-top: 2rem; border-bottom: 1px solid #d9dee5; padding-bottom: .25rem; }
table { border-collapse: collapse; width: 100%; margin: .5rem 0 1rem; font-size: .92rem; }
th, td { border: 1px solid #d9dee5; padding: .35rem .5rem; text-align: left; vertical-align: top; }
th { background: #f3f5f8; } code { background: #f3f5f8; padding: 0 .2rem; }
@media print { body { margin: 0; max-width: none; } a { color: inherit; } }
"""


def _html_link(link: Link) -> str:
    return f'<a href="{html.escape(quote(link.href), quote=True)}">{html.escape(link.text)}</a>'


def _html_cell(cell: Cell) -> str:
    if isinstance(cell, Link):
        return _html_link(cell)
    if isinstance(cell, list):
        return "<br>".join(_html_link(link) for link in cell) or "-"
    return html.escape(cell)


def _html_paragraph(text: str) -> str:
    pieces = text.split("`")
    return "".join(
        f"<code>{html.escape(piece)}</code>" if index % 2 else html.escape(piece) for index, piece in enumerate(pieces)
    )


def render_html(manifest: Mapping[str, Any], context: Mapping[str, Any]) -> str:
    title = f"empowsec evidence: {manifest['period']['label']}"
    body: list[str] = []
    for block in _blocks(manifest, context):
        if isinstance(block, Heading):
            body.append(f"<h{block.level}>{html.escape(block.text)}</h{block.level}>")
        elif isinstance(block, Paragraph):
            parts = "".join(
                _html_link(part) if isinstance(part, Link) else _html_paragraph(part) for part in block.parts
            )
            body.append(f"<p>{parts}</p>")
        else:
            head = "".join(f"<th>{html.escape(header)}</th>" for header in block.headers)
            rows = "".join(
                "<tr>" + "".join(f"<td>{_html_cell(cell)}</td>" for cell in row) + "</tr>" for row in block.rows
            )
            body.append(f"<table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>")
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{html.escape(title)}</title>\n<style>{_STYLE}</style>\n</head>\n<body>\n"
        + "\n".join(body)
        + "\n</body>\n</html>\n"
    )

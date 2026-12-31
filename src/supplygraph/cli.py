"""Command line interface."""

from __future__ import annotations

import argparse
import html
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import sources
from .rank import SEVERITY, Finding, rank
from .sbom import load


def render_html(findings: list[Finding], skipped: int) -> str:
    def cell(value: str) -> str:
        return f"<td>{html.escape(value)}</td>"

    rows = "".join(
        "<tr>" + cell(f"{f.package} {f.version}") + cell(", ".join(f.ids)) + cell(" > ".join(f.path))
        + cell("; ".join(f.reasons)) + cell(f.summary) + "</tr>"
        for f in findings
    )
    return (
        "<!doctype html><meta charset='utf-8'><title>SupplyGraph report</title>"
        "<style>body{font:14px system-ui;margin:2rem}td,th{border:1px solid #ccc;padding:.4rem;"
        "vertical-align:top;text-align:left}table{border-collapse:collapse}</style>"
        f"<h1>{len(findings)} findings</h1><p>{skipped} components had no package URL and were not checked."
        "</p><table><tr><th>Package</th><th>Advisories</th><th>Path</th><th>Why this rank</th>"
        f"<th>Summary</th></tr>{rows}</table>"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="supplygraph")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a CycloneDX JSON SBOM")
    scan.add_argument("sbom")
    scan.add_argument("--offline", help="use a saved data snapshot, no network")
    scan.add_argument("--save-data", help="save fetched data for repeatable runs")
    scan.add_argument("--html", help="write an HTML report")
    scan.add_argument("--json", help="write findings as JSON")
    scan.add_argument("--fail-on", choices=["kev", "critical", "high", "any"], default="any")
    args = parser.parse_args(argv)
    try:
        sbom = load(args.sbom)
        queries = {c.purl: c.version for c in sbom.components.values() if c.purl}
        if args.offline:
            data = json.loads(Path(args.offline).read_text(encoding="utf-8"))
            absent = set(queries) - set(data["advisories"])
            if absent:
                raise ValueError(f"snapshot has no data for {len(absent)} packages, e.g. {min(absent)}")
        else:
            data = sources.fetch(queries)
        if args.save_data:
            Path(args.save_data).write_text(json.dumps(data), encoding="utf-8")
        findings = rank(sbom, data)
        skipped = sum(1 for c in sbom.components.values() if not c.purl)
        for f in findings:
            print(f"{f.package} {f.version}  [{f.ids[0]}]  {'; '.join(f.reasons)}")
            print(f"    path: {' > '.join(f.path) or 'unknown'}")
        print(f"{len(findings)} findings, {len(queries)} packages checked, {skipped} skipped")
        if args.html:
            Path(args.html).write_text(render_html(findings, skipped), encoding="utf-8")
        if args.json:
            Path(args.json).write_text(json.dumps([asdict(f) for f in findings], indent=2), encoding="utf-8")
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    floor = {"critical": SEVERITY["CRITICAL"], "high": SEVERITY["HIGH"]}
    failing = [
        f for f in findings
        if args.fail_on == "any" or f.exploited
        or (args.fail_on in floor and SEVERITY.get(f.severity, 0) >= floor[args.fail_on])
    ]
    return 1 if failing else 0

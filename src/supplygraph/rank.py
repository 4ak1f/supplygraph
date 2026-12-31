"""Turn advisories into a ranked, explainable list."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .sbom import Component, Sbom

SEVERITY = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


@dataclass(frozen=True)
class Finding:
    package: str
    version: str
    ids: list[str]
    severity: str
    exploited: bool
    path: list[str]
    fixed: list[str]
    summary: str

    @property
    def reasons(self) -> list[str]:
        depth = len(self.path)
        where = "direct dependency" if depth == 1 else f"{depth} levels deep" if depth else "path unknown"
        return [
            "known to be exploited (CISA KEV)" if self.exploited else "not listed in CISA KEV",
            f"severity {self.severity.lower()}",
            where,
            f"fixed in {', '.join(self.fixed)}" if self.fixed else "no fixed version listed",
        ]


def _merge(records: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Group records that describe the same flaw (for example a GHSA and a PYSEC entry)."""
    groups: list[tuple[set[str], list[dict[str, Any]]]] = []
    for record in records:
        if record.get("withdrawn"):
            continue
        ids = {record["id"], *record.get("aliases", [])}
        members = [record]
        for group in [g for g in groups if g[0] & ids]:
            ids |= group[0]
            members += group[1]
            groups.remove(group)
        groups.append((ids, members))
    return [members for _, members in groups]


def _fixed(records: list[dict[str, Any]], component: Component) -> list[str]:
    versions: set[str] = set()
    for record in records:
        for affected in record.get("affected", []):
            name = affected.get("package", {}).get("name", "")
            if name.lower().split("/")[-1].split(":")[-1] != component.name.lower().split("/")[-1]:
                continue
            for spread in affected.get("ranges", []):
                if spread.get("type") != "GIT":
                    versions.update(e["fixed"] for e in spread.get("events", []) if "fixed" in e)
    return sorted(versions)


def rank(sbom: Sbom, data: dict[str, Any]) -> list[Finding]:
    paths, kev = sbom.paths(), set(data["kev"])
    findings: list[Finding] = []
    for component in sbom.components.values():
        for group in _merge(data["advisories"].get(component.purl, []) if component.purl else []):
            ids = sorted({i for r in group for i in [r["id"], *r.get("aliases", [])]})
            labels = [str((r.get("database_specific") or {}).get("severity", "UNKNOWN")).upper()
                      for r in group]
            findings.append(Finding(
                component.name, component.version, ids,
                max(labels, key=lambda label: SEVERITY.get(label, 0)),
                bool(kev.intersection(ids)),
                paths.get(component.ref, []),
                _fixed(group, component),
                next((r["summary"] for r in group if r.get("summary")), ""),
            ))
    return sorted(findings, key=lambda f: (
        not f.exploited, -SEVERITY.get(f.severity, 0), len(f.path) or 99, f.package, f.ids))

import json
from pathlib import Path

import pytest

from supplygraph import sources
from supplygraph.cli import main, render_html
from supplygraph.rank import Finding, rank
from supplygraph.sbom import load

EX = Path(__file__).parent.parent / "examples"
SBOM, DATA = EX / "demo-sbom.json", EX / "demo-data.json"


def findings():
    return rank(load(SBOM), json.loads(DATA.read_text()))


def test_exploited_outranks_higher_severity_and_aliases_merge():
    first, second = findings()
    assert (first.package, first.exploited, first.severity) == ("demo-parser", True, "HIGH")
    assert {"EXAMPLE-2", "EXAMPLE-3"} <= set(first.ids)
    assert first.path == ["demo-web", "demo-parser"] and first.fixed == ["2.1.0"]
    assert second.severity == "CRITICAL" and not second.exploited


def test_withdrawn_advisories_are_ignored():
    data = json.loads(DATA.read_text())
    for records in data["advisories"].values():
        for record in records:
            record["withdrawn"] = "2026-01-01T00:00:00Z"
    assert rank(load(SBOM), data) == []


@pytest.mark.parametrize("level, code", [("kev", 1), ("critical", 1), ("any", 1)])
def test_cli_offline(level, code, tmp_path):
    out = tmp_path / "o.json"
    args = ["scan", str(SBOM), "--offline", str(DATA), "--fail-on", level, "--json", str(out)]
    assert main(args) == code
    assert len(json.loads(out.read_text())) == 2


def test_incomplete_snapshot_is_an_error_not_a_pass(tmp_path):
    (tmp_path / "d.json").write_text('{"advisories": {}, "kev": []}')
    assert main(["scan", str(SBOM), "--offline", str(tmp_path / "d.json")]) == 2


def test_network_failure_is_an_error_not_a_pass(monkeypatch):
    def down(queries):
        raise OSError("offline")

    monkeypatch.setattr(sources, "fetch", down)
    assert main(["scan", str(SBOM)]) == 2


def test_pagination(monkeypatch):
    pages = iter([{"vulns": [{"id": "A"}], "next_page_token": "t"}, {"vulns": [{"id": "B"}]}])
    monkeypatch.setattr(sources, "_request", lambda url, payload=None: next(pages))
    assert [v["id"] for v in sources.advisories("pkg:pypi/x@1", "1")] == ["A", "B"]


def test_rejects_other_formats(tmp_path):
    (tmp_path / "x.json").write_text("{}")
    with pytest.raises(ValueError):
        load(tmp_path / "x.json")


def test_report_escapes_advisory_text():
    bad = Finding("p", "1", ["X"], "LOW", False, [], [], "<script>")
    assert "<script>" not in render_html([bad], 0)

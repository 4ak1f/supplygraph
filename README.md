# SupplyGraph

**Status:** complete (v0.1.0)

Which vulnerable dependency should you fix first, and what pulled it in?

SupplyGraph reads a CycloneDX JSON SBOM, looks each package up in [OSV](https://osv.dev), marks flaws listed in
[CISA's Known Exploited Vulnerabilities](https://github.com/cisagov/kev-data) catalogue and shows the shortest
dependency path to each one. No runtime dependencies, no API key.

## Install

```bash
git clone https://github.com/4ak1f/supplygraph && cd supplygraph
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Demo (offline, synthetic advisories)

```bash
supplygraph scan examples/demo-sbom.json --offline examples/demo-data.json --html report.html
```

## Live scan

```bash
supplygraph scan examples/live-sbom.json --save-data snapshot.json --fail-on high
```

Exit codes: `0` nothing at or above `--fail-on`, `1` something to fix, `2` the scan could not be completed.
A network failure never counts as a pass.

## Ranking

Sorted in this order, with the reasons printed for every finding:

1. Listed in CISA KEV
2. Advisory severity label
3. Depth in the dependency tree (direct first)

```mermaid
flowchart LR
    S[CycloneDX SBOM] --> P[Paths]
    O[OSV] --> M[Merge aliases] --> R[Rank]
    K[CISA KEV] --> R
    P --> R --> OUT[Terminal / HTML / JSON]
```

## Limitations

- A listed vulnerability is not proof that your code can reach or trigger it.
- Severity is the advisory's own label; CVSS vectors are not scored, so some findings show `unknown`.
- Fixed versions from several release branches are listed together.
- Components without a package URL are skipped and counted.
- CycloneDX JSON only.

## Development

```bash
ruff check . && mypy && pytest
```

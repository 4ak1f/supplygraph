"""Parse CycloneDX JSON and find how each component is reached."""

from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Component:
    ref: str
    name: str
    version: str
    purl: str | None


@dataclass
class Sbom:
    components: dict[str, Component]
    edges: dict[str, list[str]]
    root: str | None

    def paths(self) -> dict[str, list[str]]:
        """Shortest dependency chain from the root to each reachable component (breadth first)."""
        if self.root is None:
            return {}
        found: dict[str, list[str]] = {self.root: []}
        queue = deque([self.root])
        while queue:
            current = queue.popleft()
            for child in self.edges.get(current, []):
                if child not in found:
                    label = self.components[child].name if child in self.components else child
                    found[child] = [*found[current], label]
                    queue.append(child)
        return found


def load(path: str | Path) -> Sbom:
    data: Any = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
        raise ValueError("not a CycloneDX JSON document")
    components: dict[str, Component] = {}
    pending = list(data.get("components", []))
    while pending:
        item = pending.pop()
        pending.extend(item.get("components", []))  # CycloneDX allows nesting
        ref = item.get("bom-ref") or item.get("purl") or f"{item['name']}@{item.get('version', '')}"
        components[ref] = Component(ref, item["name"], item.get("version", ""), item.get("purl"))
    edges = {d["ref"]: list(d.get("dependsOn", [])) for d in data.get("dependencies", [])}
    root = data.get("metadata", {}).get("component", {}).get("bom-ref")
    return Sbom(components, edges, root)

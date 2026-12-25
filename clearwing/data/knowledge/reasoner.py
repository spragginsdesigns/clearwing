"""Attack paths and blast radius over the knowledge graph.

Every hop has a cost, and a lower cost means easier for an attacker:

    cost = 1 + 9 * (1 - ease)

    ease = 1                          known exploited (CISA KEV)
         = max(CVSS / 10, EPSS)       using whichever scores are recorded
         = 0.5                        a weakness without any score
         = 1                          no weakness is involved (host -> port)

So a hop costs between 1 (nothing stands in the way) and 10. A higher CVSS or
EPSS, or a KEV listing, never makes a recorded score more expensive. Scores are
read from the relationship and from the entity it leads to.

The cost ranks paths against each other. It is not a probability.
"""

from __future__ import annotations

import heapq
import itertools
import math
import re
from dataclasses import dataclass
from typing import Any

from .graph import KnowledgeGraph

# Costs are whole hundredths inside this module. Float sums depend on the order
# of addition, which would make equal paths differ in the last digit.
_STEP = 100
_HARDEST = 900
_UNSCORED_EASE = 0.5

_WEAKNESS_ENTITIES = {"cve", "source_finding"}
_WEAKNESS_RELATIONSHIPS = {"AFFECTED_BY", "VULNERABLE_TO", "RELATED_TO_CVE", "HAS_FINDING"}


@dataclass(frozen=True)
class Hop:
    source: str
    target: str
    rel_type: str
    cost: float
    reason: str


@dataclass(frozen=True)
class AttackPath:
    entities: tuple[str, ...]
    hops: tuple[Hop, ...]
    cost: float


def hop_cost(is_weakness: bool, *sources: dict[str, Any]) -> tuple[int, str]:
    """Return the cost of one hop in hundredths, and the reason for it.

    `sources` are the properties of the relationship and of the entity reached.
    The easiest recorded score counts.
    """

    known = []
    for scores in sources:
        if scores.get("known_exploited") is True:
            return _STEP, "known exploited"
        # add_vulnerability() stores 0.0 when it was given no CVSS score.
        cvss = _score(scores.get("cvss"), maximum=10.0)
        if cvss:
            known.append((cvss / 10, f"CVSS {cvss:.1f}"))
        epss = _score(scores.get("epss"), maximum=1.0)
        if epss is not None:
            known.append((epss, f"EPSS {epss:.2f}"))
    if known:
        ease, reason = max(known)
    elif is_weakness:
        ease, reason = _UNSCORED_EASE, "a weakness without a score"
    else:
        ease, reason = 1.0, "no weakness needed"
    return _STEP + round(_HARDEST * (1 - ease)), reason


def _score(value: Any, *, maximum: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if math.isfinite(value) and 0 <= value <= maximum else None


class GraphReasoner:
    """Answer questions about a copy of the graph, taken when it is created."""

    def __init__(self, knowledge_graph: KnowledgeGraph):
        with knowledge_graph._lock:
            graph = knowledge_graph._graph.copy()
        self._hops: dict[str, dict[str, tuple[int, Hop]]] = {node: {} for node in graph}
        for source, target, edge in graph.edges(data=True):
            node = graph.nodes[target]
            rel_type = edge.get("rel_type", "")
            is_weakness = (
                rel_type in _WEAKNESS_RELATIONSHIPS or node.get("entity_type") in _WEAKNESS_ENTITIES
            )
            cost, reason = hop_cost(
                is_weakness, edge.get("properties") or {}, node.get("properties") or {}
            )
            self._hops[source][target] = (cost, Hop(source, target, rel_type, cost / 100, reason))

    def attack_paths(self, source: str, target: str, limit: int = 5) -> list[AttackPath]:
        """Return the cheapest paths without repeated entities, cheapest first.

        Equal costs are ordered by the entity ids along the path. This is Yen's
        algorithm: each further path leaves an earlier one at some entity, so
        it is enough to search again from every entity of the paths found.
        """

        self._require(source, target)
        found: list[tuple[int, tuple[str, ...]]] = []
        options: list[tuple[int, tuple[str, ...]]] = []
        best = self._cheapest(source).get(target)
        if best is not None:
            options.append(best)
        while options and len(found) < limit:
            path = heapq.heappop(options)
            if path in found:
                continue
            found.append(path)
            entities = path[1]
            for index in range(len(entities) - 1):
                start = entities[: index + 1]
                used = {other[index + 1] for _, other in found if other[: index + 1] == start}
                rest = self._cheapest(
                    entities[index], avoid=set(start[:-1]), not_first=used, stop=target
                ).get(target)
                if rest is not None:
                    whole = start[:-1] + rest[1]
                    heapq.heappush(options, (self._total(whole), whole))
        return [self._describe(entities) for _, entities in found]

    def blast_radius(self, source: str, max_cost: float | None = None) -> list[AttackPath]:
        """Return the cheapest path to every entity reachable from `source`."""

        self._require(source)
        reached = self._cheapest(source)
        del reached[source]
        paths = [self._describe(entities) for _, entities in sorted(reached.values())]
        return [path for path in paths if max_cost is None or path.cost <= max_cost]

    def _cheapest(
        self,
        source: str,
        *,
        avoid: set[str] | None = None,
        not_first: set[str] | None = None,
        stop: str | None = None,
    ) -> dict[str, tuple[int, tuple[str, ...]]]:
        """Dijkstra's algorithm. The heap holds whole paths, which settles ties."""

        done: dict[str, tuple[int, tuple[str, ...]]] = {}
        heap: list[tuple[int, tuple[str, ...]]] = [(0, (source,))]
        while heap:
            cost, path = heapq.heappop(heap)
            here = path[-1]
            if here in done:
                continue
            done[here] = (cost, path)
            if here == stop:
                break
            for target, (step, _) in self._hops[here].items():
                if target in done or (avoid and target in avoid):
                    continue
                if here == source and not_first and target in not_first:
                    continue
                heapq.heappush(heap, (cost + step, (*path, target)))
        return done

    def _total(self, entities: tuple[str, ...]) -> int:
        return sum(self._hops[a][b][0] for a, b in itertools.pairwise(entities))

    def _describe(self, entities: tuple[str, ...]) -> AttackPath:
        hops = tuple(self._hops[a][b][1] for a, b in itertools.pairwise(entities))
        return AttackPath(entities, hops, self._total(entities) / 100)

    def _require(self, *entities: str) -> None:
        for entity in entities:
            if entity not in self._hops:
                raise ValueError(f"{entity!r} is not in the knowledge graph")


def answer_path_query(knowledge_graph: KnowledgeGraph, query: str) -> str | None:
    """Answer "attack paths from A to B" and "blast radius of A", else None."""

    text = query.strip()
    if match := re.fullmatch(r"(?:attack )?paths? from (\S+) to (\S+)", text, re.IGNORECASE):
        source, target = match.groups()
        paths = GraphReasoner(knowledge_graph).attack_paths(source, target)
        if not paths:
            return f"No path from {source} to {target}."
        return "\n".join(
            line
            for number, path in enumerate(paths, 1)
            for line in (f"{number}. cost {path.cost:.1f}", *map(_format_hop, path.hops))
        )
    if match := re.fullmatch(r"blast radius (?:of|from) (\S+)", text, re.IGNORECASE):
        source = match.group(1)
        reached = GraphReasoner(knowledge_graph).blast_radius(source)
        lines = [f"{len(reached)} entities reachable from {source}, easiest first:"]
        lines += [
            f"- {path.entities[-1]} (cost {path.cost:.1f}, {len(path.hops)} hops)"
            for path in reached
        ]
        return "\n".join(lines)
    return None


def _format_hop(hop: Hop) -> str:
    return f"   {hop.source} --[{hop.rel_type}]--> {hop.target} ({hop.reason})"

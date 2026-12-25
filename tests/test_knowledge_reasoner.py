"""Attack paths and blast radius over the knowledge graph."""

from __future__ import annotations

import itertools
import json
import random

import pytest

from clearwing.agent.tools.data.knowledge_tools import query_knowledge_graph
from clearwing.data.knowledge import GraphReasoner, KnowledgeGraph
from clearwing.data.knowledge.reasoner import hop_cost


@pytest.fixture
def kg() -> KnowledgeGraph:
    return KnowledgeGraph()


def link(kg: KnowledgeGraph, *entities: str, **scores) -> None:
    """Connect entities in a row; the scores go on every edge."""
    for source, target in itertools.pairwise(entities):
        kg.add_relationship(source, target, "REACHES", **scores)


def routes(kg: KnowledgeGraph, source: str, target: str, limit: int = 5) -> list[tuple[str, ...]]:
    return [path.entities for path in GraphReasoner(kg).attack_paths(source, target, limit)]


def test_longer_path_through_a_known_exploited_cve_wins(kg) -> None:
    kg.add_entity("cve", "CVE-HARD", cvss=2.0)
    kg.add_entity("cve", "CVE-KEV", cvss=5.0, epss=0.1, known_exploited=True)
    link(kg, "internet", "CVE-HARD", "database")
    link(kg, "internet", "web", "CVE-KEV", "shell", "database")

    easy, hard = GraphReasoner(kg).attack_paths("internet", "database")

    assert easy.entities == ("internet", "web", "CVE-KEV", "shell", "database")
    assert easy.cost == 4.0
    assert [hop.reason for hop in easy.hops] == [
        "no weakness needed",
        "known exploited",
        "no weakness needed",
        "no weakness needed",
    ]
    assert hard.entities == ("internet", "CVE-HARD", "database")
    assert hard.cost == 9.2
    assert hard.hops[0].reason == "CVSS 2.0"


def test_scores_on_a_relationship_count_like_scores_on_an_entity(kg) -> None:
    link(kg, "a", "b", cvss=9.0)
    link(kg, "a", "c", epss=0.9)
    link(kg, "a", "d", known_exploited=True)
    radius = GraphReasoner(kg).blast_radius("a")
    assert [(item.entities[-1], item.cost) for item in radius] == [
        ("d", 1.0),
        ("b", 1.9),
        ("c", 1.9),
    ]


def test_cost_never_rises_when_a_score_gets_worse() -> None:
    levels = [0.1, 2.5, 5.0, 7.5, 10.0]
    for epss in (None, 0.05, 0.5, 1.0):
        costs = [hop_cost(True, {"cvss": cvss, "epss": epss})[0] for cvss in levels]
        assert costs == sorted(costs, reverse=True)
        listed = [
            hop_cost(True, {"cvss": cvss, "epss": epss}, {"known_exploited": True})[0]
            for cvss in levels
        ]
        assert set(listed) == {100}


@pytest.mark.parametrize(
    "scores",
    [
        {},
        {"cvss": 0.0},  # the default of add_vulnerability(), which means "not known"
        {"cvss": None, "epss": None, "known_exploited": False},
        {"cvss": "high", "epss": float("nan")},
        {"cvss": 75, "epss": -1},
        {"cvss": True},
    ],
)
def test_missing_or_invalid_scores_count_as_medium_difficulty(scores) -> None:
    assert hop_cost(True, scores) == (550, "a weakness without a score")
    assert hop_cost(False, scores) == (100, "no weakness needed")


def test_weakness_relationship_without_a_score_is_not_free(kg) -> None:
    kg.add_relationship("host", "exploit:downgrade", "VULNERABLE_TO")
    (path,) = GraphReasoner(kg).attack_paths("host", "exploit:downgrade")
    assert path.cost == 5.5


def test_recorded_score_replaces_the_default_for_an_unscored_weakness(kg) -> None:
    # The AFFECTED_BY relationship has no score, but the CVE it leads to does.
    kg.add_vulnerability("service", "CVE-LOW", cvss=2.0)
    kg.add_vulnerability("service", "CVE-UNKNOWN")
    low, unknown = (
        GraphReasoner(kg).attack_paths("service", cve)[0] for cve in ("CVE-LOW", "CVE-UNKNOWN")
    )
    assert (low.cost, low.hops[0].reason) == (8.2, "CVSS 2.0")
    assert unknown.cost == 5.5


def test_unreachable_target_and_direction(kg) -> None:
    link(kg, "a", "b")
    kg.add_target("island")
    assert routes(kg, "a", "island") == []
    assert routes(kg, "b", "a") == []
    assert GraphReasoner(kg).blast_radius("island") == []


def test_unknown_entity_is_an_error_and_not_an_empty_answer(kg) -> None:
    link(kg, "a", "b")
    with pytest.raises(ValueError, match="'typo' is not in the knowledge graph"):
        routes(kg, "a", "typo")
    with pytest.raises(ValueError, match="typo"):
        GraphReasoner(kg).blast_radius("typo")


def test_cycles_end_and_paths_never_repeat_an_entity(kg) -> None:
    link(kg, "a", "b", "c", "a")
    link(kg, "b", "b")
    link(kg, "c", "d")
    link(kg, "d", "b")
    assert routes(kg, "a", "d") == [("a", "b", "c", "d")]
    assert [item.entities[-1] for item in GraphReasoner(kg).blast_radius("a")] == ["b", "c", "d"]


def test_dense_cycle_beside_the_only_path_is_fast(kg) -> None:
    # Listing every simple path into this cluster would take 15! steps.
    cluster = [f"n{number}" for number in range(15)]
    for source, target in itertools.permutations(["entry", *cluster], 2):
        link(kg, source, target)
    link(kg, "start", "entry", "goal")
    assert routes(kg, "start", "goal") == [("start", "entry", "goal")]


def test_ties_do_not_depend_on_insertion_order() -> None:
    edges = [("a", "x"), ("a", "y"), ("a", "z"), ("x", "t"), ("y", "t"), ("z", "t"), ("a", "t")]
    answers = set()
    for seed in range(20):
        shuffled = edges.copy()
        random.Random(seed).shuffle(shuffled)
        kg = KnowledgeGraph()
        for edge in shuffled:
            link(kg, *edge)
        reached = tuple(item.entities for item in GraphReasoner(kg).blast_radius("a"))
        answers.add((tuple(routes(kg, "a", "t", limit=3)), reached))
    ((paths, reached),) = answers
    assert paths == (("a", "t"), ("a", "x", "t"), ("a", "y", "t"))
    assert reached == (("a", "t"), ("a", "x"), ("a", "y"), ("a", "z"))


def test_paths_match_a_brute_force_search() -> None:
    for seed in range(60):
        rng = random.Random(seed)
        kg = KnowledgeGraph()
        nodes = "abcdef"
        costs = {}
        for source, target in itertools.permutations(nodes, 2):
            if rng.random() < 0.45:
                scores = {"cvss": rng.choice([1.0, 5.0, 9.0])} if rng.random() < 0.6 else {}
                kg.add_relationship(source, target, "REACHES", **scores)
                costs[source, target] = hop_cost(False, scores)[0]
        for node in nodes:
            kg.add_target(node)
        expected = []
        for size in range(len(nodes) - 1):
            for middle in itertools.permutations("bcde", size):
                path = ("a", *middle, "f")
                hops = list(itertools.pairwise(path))
                if all(hop in costs for hop in hops):
                    expected.append((sum(costs[hop] for hop in hops), path))
        assert routes(kg, "a", "f", limit=4) == [path for _, path in sorted(expected)[:4]]


def test_blast_radius_can_be_limited_by_cost(kg) -> None:
    link(kg, "a", "b", "c", "d")
    radius = GraphReasoner(kg).blast_radius("a", max_cost=2)
    assert [item.entities for item in radius] == [("a", "b"), ("a", "b", "c")]


def test_reasoner_leaves_the_graph_unchanged(kg) -> None:
    link(kg, "a", "b", "c")
    before = (dict(kg._graph.nodes(data=True)), list(kg._graph.edges(data=True)))
    routes(kg, "a", "c")
    assert (dict(kg._graph.nodes(data=True)), list(kg._graph.edges(data=True))) == before


def test_agent_tool_answers_path_questions(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("CLEARWING_HOME", str(tmp_path))
    kg = KnowledgeGraph(persist_path=str(tmp_path / "knowledge_graph.json"))
    kg.add_target("10.0.0.1")
    kg.add_port("10.0.0.1", 80)
    kg.add_service("10.0.0.1:80/tcp", "apache")
    kg.add_vulnerability("10.0.0.1:80/tcp:apache", "CVE-2021-41773", cvss=7.5, known_exploited=True)
    kg.save()

    def ask(query: str) -> str:
        return query_knowledge_graph.invoke({"query": query})

    answer = ask("attack paths from 10.0.0.1 to CVE-2021-41773")
    assert answer.splitlines()[0] == "1. cost 3.0"
    assert "10.0.0.1:80/tcp:apache --[AFFECTED_BY]--> CVE-2021-41773 (known exploited)" in answer
    assert "3 entities reachable" in ask("blast radius of 10.0.0.1")
    assert ask("attack paths from CVE-2021-41773 to 10.0.0.1").startswith("No path")
    assert "'nowhere' is not in the knowledge graph" in ask("blast radius of nowhere")
    assert "apache" in ask("services on 10.0.0.1:80/tcp")
    json.loads((tmp_path / "knowledge_graph.json").read_text())

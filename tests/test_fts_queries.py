"""Free-text searches must not be parsed as FTS5 query syntax."""

import sqlite3

import pytest

from clearwing.agent.tools.data.cve_tools import _create_schema, cve_search
from clearwing.agent.tools.data.memory_tools import search_knowledge, store_knowledge
from clearwing.data.memory import EpisodicMemory, SemanticMemory

TARGET = "10.0.0.1"
CVE_ID = "CVE-2024-1234"
FINDING = f"Apache on {TARGET} is vulnerable to {CVE_ID}"

HOSTILE_QUERIES = [
    '"',
    '""',
    "*",
    "a:b",
    "(",
    "AND",
    "NOT x",
    "-x",
    "^x",
    "NEAR(a b)",
    "",
    " \t\n",
    "a\0b",
    "x" * 10_000,
    "a " * 5_000,
    "détection 漏洞 🔓",
]


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Use a throwaway CLEARWING_HOME and the FTS5 path, not embeddings."""
    monkeypatch.setenv("CLEARWING_HOME", str(tmp_path))
    monkeypatch.setattr(SemanticMemory, "_model", None)
    monkeypatch.setattr(SemanticMemory, "_model_checked", True)


@pytest.fixture
def episodic(tmp_path):
    memory = EpisodicMemory(db_path=str(tmp_path / "episodic.db"), session_id="s")
    memory.record(TARGET, "vuln_found", FINDING)
    memory.record(TARGET, "vuln_found", "Apache is vulnerable to CVE-2024-9999")
    return memory


@pytest.fixture
def semantic(tmp_path):
    memory = SemanticMemory(db_path=str(tmp_path / "semantic.db"))
    memory.store("target_profiles", FINDING)
    memory.store("target_profiles", "Apache is vulnerable to CVE-2024-9999")
    return memory


@pytest.fixture
def cve_db(tmp_path):
    (tmp_path / "cve").mkdir()
    conn = sqlite3.connect(tmp_path / "cve" / "cve.db")
    _create_schema(conn)
    for cve_id, description in [
        (CVE_ID, "AES-GCM nonce reuse in vendor firmware"),
        ("CVE-2024-9999", "SRP authentication bypass"),
    ]:
        conn.execute("INSERT INTO cve(cve_id, description) VALUES (?, ?)", (cve_id, description))
        conn.execute("INSERT INTO cve_fts VALUES (?, ?, '')", (cve_id, description))
    conn.commit()
    conn.close()


@pytest.mark.parametrize("query", [CVE_ID, CVE_ID.lower(), f"apache {CVE_ID}", TARGET])
def test_memory_search_finds_punctuated_terms(episodic, semantic, query):
    assert [e.content for e in episodic.search(TARGET, query)] == [FINDING]
    assert [k.content for k in semantic.search(query)] == [FINDING]
    assert [k.content for k in semantic.search(query, category="target_profiles")] == [FINDING]


def test_search_knowledge_tool_finds_cve_id():
    store_knowledge.invoke({"category": "target_profiles", "content": FINDING})
    assert search_knowledge.invoke({"query": CVE_ID}) == f"[target_profiles] {FINDING}"


def test_memory_search_requires_every_term_in_any_order(episodic):
    assert len(episodic.search(TARGET, "vulnerable apache")) == 2
    assert episodic.search(TARGET, "apache nginx") == []


@pytest.mark.parametrize("query", HOSTILE_QUERIES)
def test_memory_search_accepts_any_text(episodic, semantic, query):
    assert isinstance(episodic.search(TARGET, query), list)
    assert isinstance(semantic.search(query), list)


@pytest.mark.parametrize(
    "query",
    [
        CVE_ID,
        "AES-GCM nonce reuse",
        "AES-GCM vendor",  # "vendor" contains "OR" but is not an operator
        # Documented FTS5 syntax still works.
        "nonce OR nosuchword",
        "nonce NOT SRP",
        '"nonce reuse"',
        '"AES-GCM" OR nosuchword',
        "non*",
    ],
)
def test_cve_search_accepts_plain_text_and_fts5_syntax(cve_db, query):
    result = cve_search.invoke({"query": query})
    assert [r["cve_id"] for r in result["results"]] == [CVE_ID]

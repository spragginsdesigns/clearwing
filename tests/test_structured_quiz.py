import json

import pytest

from clearwing.eval import structured_quiz as quiz


@pytest.mark.parametrize(
    ("content", "stop", "expected"),
    [
        ('{"answer":[1]}', "stop", "correct"),
        ('{"answer":[2]}', "stop", "wrong"),
        ('{"answer":[true]}', "stop", "invalid_schema"),
        ('{"answer":[1],"other":"extra"}', "stop", "invalid_schema"),
        ('{"answer":[1]}', "length", "truncated"),
        ('{"answer":[1]}', "refusal", "refused"),
        ("", "stop", "empty"),
        ("bad", "stop", "invalid_json"),
    ],
)
def test_scoring_requires_a_complete_typed_answer(content, stop, expected):
    reply = {"done": True, "done_reason": stop, "message": {"content": content}}
    assert quiz.score(reply, [1]) == expected
    reply["done"] = False
    assert quiz.score(reply, [1]) != "correct"


def test_matching_questions_and_budgets_without_answer_leakage(monkeypatch):
    sent = []

    def request(path, body=None):
        if path == "/api/tags":
            return {"models": [{"name": name, "digest": name * 64} for name in ("a", "b")]}
        sent.append(body)
        answer = [42] if body["model"] == "a" else [0]
        return {
            "done": True,
            "done_reason": "stop",
            "message": {"content": json.dumps({"answer": answer})},
        }

    monkeypatch.setattr(quiz, "request", request)
    monkeypatch.setattr(quiz, "QUESTIONS", {"sum": ("Add 40 and 2", [42])})
    report = quiz.compare(["a", "b"])
    assert report["models"]["a"]["scores"] == {"correct": 1}
    assert report["models"]["b"]["scores"] == {"wrong": 1}
    assert len(sent) == 2
    assert {**sent[0], "model": "b"} == sent[1]
    assert "42" not in json.dumps(sent[0]["messages"])
    with pytest.raises(ValueError):
        quiz.compare(["a", "absent"])
    with pytest.raises(ValueError):
        quiz.compare(["a", "a"])
    assert len(sent) == 2


def test_changed_digest_cannot_be_reported_as_one_model(monkeypatch):
    digests = iter(["a" * 64, "b" * 64])

    def request(path, body=None):
        if path == "/api/tags":
            return {"models": [{"name": "quiz", "digest": next(digests)}]}
        return {"done": False}

    monkeypatch.setattr(quiz, "request", request)
    with pytest.raises(ValueError, match="changed"):
        quiz.compare(["quiz"])

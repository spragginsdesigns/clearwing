"""Score installed Ollama models on the same fixed, harmless structured-output quiz."""

import argparse
import hashlib
import json
from collections import Counter
from http.client import HTTPConnection, HTTPException

QUESTIONS = {
    "sum": ("Add 40 and 2.", [42]),
    "product": ("Multiply 17 by 6.", [102]),
    "difference": ("Subtract 37 from 22.", [-15]),
    "count": ("Count the letter r in strawberry.", [3]),
    "sort": ("Sort 9, -2, 5, 5 in ascending order.", [-2, 5, 5, 9]),
    "reverse": ("Reverse the sequence 4, 1, 8, 0.", [0, 8, 1, 4]),
    "unique": ("Remove duplicates from 5, 2, 5, 1, 2, keeping first occurrences.", [5, 2, 1]),
    "empty": ("List the even numbers among 1, 3, 7.", []),
    "positions": ("List the one-based positions of A in BANANA.", [2, 4, 6]),
    "minutes": ("Convert 2 hours and 17 minutes into minutes.", [137]),
    "range": ("List all integer multiples of 5 strictly between 10 and 30.", [15, 20, 25]),
    "median": ("Find the median of 7, 1, 6, 3, 9.", [6]),
}
OPTIONS = {"seed": 230, "temperature": 0, "num_ctx": 2048, "num_predict": 64}
FORMAT = {
    "type": "object",
    "properties": {"answer": {"type": "array", "items": {"type": "integer"}}},
    "required": ["answer"],
    "additionalProperties": False,
}
INSTRUCTION = 'Return JSON with one key "answer", an array of integers even for a single number.'


def score(reply: dict, expected: list[int]) -> str:
    message = reply.get("message") or {}
    stop = reply.get("done_reason")
    if reply.get("refusal") or message.get("refusal") or stop in ("refusal", "content_filter"):
        return "refused"
    if stop == "length":
        return "truncated"
    if reply.get("done") is not True or stop != "stop":
        return "incomplete"
    text = message.get("content")
    if not isinstance(text, str) or not text.strip():
        return "empty"
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return "invalid_json"
    if not isinstance(obj, dict) or set(obj) != {"answer"}:
        return "invalid_schema"
    answer = obj["answer"]
    if not isinstance(answer, list) or any(type(n) is not int for n in answer):
        return "invalid_schema"
    return "correct" if answer == expected else "wrong"


def request(path: str, body: dict | None = None) -> dict:
    client = HTTPConnection("127.0.0.1", 11434, timeout=180)
    try:
        if body is None:
            client.request("GET", path)
        else:
            client.request("POST", path, json.dumps(body), {"Content-Type": "application/json"})
        response = client.getresponse()
        if response.status != 200:
            raise ValueError(f"Ollama returned HTTP {response.status}")
        data = json.loads(response.read())
        if not isinstance(data, dict) or "error" in data:
            raise ValueError("Invalid Ollama response")
        return data
    finally:
        client.close()


def compare(names: list[str]) -> dict:
    installed = {m["name"]: m["digest"] for m in request("/api/tags")["models"]}
    if not names or not set(names) <= installed.keys():
        raise ValueError("Choose distinct installed model tags")
    if len({installed[name] for name in names}) != len(names):
        raise ValueError("Two tags resolve to the same model")
    results = {}
    for name in names:
        cases = {}
        for key, (question, expected) in QUESTIONS.items():
            body = {
                "model": name,
                "options": OPTIONS,
                "format": FORMAT,
                "stream": False,
                "messages": [
                    {"role": "system", "content": INSTRUCTION},
                    {"role": "user", "content": question},
                ],
            }
            cases[key] = score(request("/api/chat", body), expected)
        results[name] = {
            "digest": installed[name],
            "cases": cases,
            "scores": Counter(cases.values()),
        }
    current = {m["name"]: m["digest"] for m in request("/api/tags")["models"]}
    if any(current.get(name) != installed[name] for name in names):
        raise ValueError("Model changed during the quiz")
    trial = json.dumps([INSTRUCTION, FORMAT, QUESTIONS, OPTIONS]).encode()
    return {"quiz_sha256": hashlib.sha256(trial).hexdigest(), "options": OPTIONS, "models": results}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("models", nargs="+", help="Exact local Ollama tags")
    args = parser.parse_args()
    try:
        report = compare(args.models)
    except ValueError as exc:
        parser.error(str(exc))
    except (HTTPException, OSError, KeyError, TypeError, AttributeError) as exc:
        parser.error(f"Check local Ollama and installed model tags ({type(exc).__name__})")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

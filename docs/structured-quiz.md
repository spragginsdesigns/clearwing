# Local structured-output quiz

Run `python -I clearwing/eval/structured_quiz.py llama3.1:8b` from the checkout.
Append another installed tag to compare two models in the same run. The script
uses the standard library and connects only to the local Ollama server on
127.0.0.1 port 11434. It does not install models or read a repository.

Every model gets the same 12 arithmetic and list questions in the same order.
Each question starts a new conversation and gets one attempt with temperature
zero, seed 230, a 2,048-token context and up to 64 output tokens. A model that
cannot be reached, an unavailable tag or a changed digest stops the comparison.

The JSON report includes each model digest, the quiz hash, settings, per-case
outcomes and totals. Compare scores only when the quiz hashes match.

- **correct** and **wrong** both mean the answer had the requested shape and
  completed normally. Only an exact integer list in the requested order earns
  credit. A boolean cannot stand in for an integer.
- **invalid_json**, **invalid_schema** and **empty** distinguish unusable replies.
- **refused**, **truncated** and **incomplete** take precedence over parseable
  text. All twelve questions stay in the denominator.

This measures a small fixed set of structured answers. It is not a measure of
general model quality, and it does not use any project or security prompts.

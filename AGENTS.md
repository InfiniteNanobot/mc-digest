English | [日本語](AGENTS.ja.md)

# Development Policy

Every agent must follow this policy in every change.

| Artifact | Expresses | What to write |
|---|---|---|
| Code | HOW | Show the algorithm and implementation approach through clear names and structure |
| Test code | WHAT | Show specified behavior, reference values and edge cases, readable as a specification |
| Commit log | WHY | State the reason for the change and its mathematical motivation (not a list of changed files) |
| Code comments | WHY NOT | Record alternatives that were rejected and why, plus pitfalls |

## Code
- Split work into functions and types with intention-revealing names, so the structure shows the steps.

## Test code
- Name each test as a sentence describing the expected behavior (e.g. `a_rate_over_nothing_is_zero_not_nan`).
- Include reference values and boundary / abnormal cases (empty input, truncated input, overflow, ...).

## Commit log
- Explain why the change is needed. State the motivation (formula, invariant) when there is one.
- Do not list changed files or restate the diff.

## Code comments
- Write the alternatives that were not adopted and why (e.g. why not floating point or a naive loop).
- Do not write comments that merely restate what the code does.

## Git
- Author / Committer is `InfiniteNanobot <175612125+InfiniteNanobot@users.noreply.github.com>`.

## Documentation
- Write documents (`AGENTS.md`, `README.md`, ...) in English.
- Write the Japanese version in `*.ja.md` (`AGENTS.ja.md`, `README.ja.md`) and link the two versions to each other.
- When the English version changes, update the Japanese version in the same change.
- Exception: `IMPROVEMENTS.md` is a working list and has no Japanese version.

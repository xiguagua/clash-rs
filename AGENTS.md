# AGENTS.md

See [CLAUDE.md](CLAUDE.md) for project structure, build/test commands, and git workflow.

## Comments

Keep comments concise (1–2 lines) and write them **only** when the code alone cannot convey the reason:

- **Write comments for "why"**:
  - Non-obvious invariants, concurrency/fairness constraints, or intentional tradeoffs that someone might accidentally "optimize away".
  - Magic numbers and tuned thresholds (e.g. timeouts, burst sizes, buffer limits) where the rationale isn't self-evident.
  - Workarounds for platform, protocol, or dependency quirks.
- **Do not write comments for "what"**:
  - Skip doc comments on private helpers when the name and body already make the behavior obvious.
  - Do not restate what the next few lines do or enumerate obvious consequences that follow directly from the code.
  - Keep wording general and technical; avoid tying comments to specific third-party apps or temporary debugging scenarios.

# Contributing

1. Fork, then branch from `dev`: `feat/<short-name>`.
2. `pip install -r requirements-dev.txt`
3. `ruff check . && pytest` must pass (CI runs the same).
4. Any change touching scope, policy, egress or the panel needs a test.
5. Open a PR to `dev`. Keep the non-negotiables from [CLAUDE.md](CLAUDE.md): program rules win, doubt means
   passive, reports are never sent automatically, no real client or program data in the repo.

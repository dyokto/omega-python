# Contributing

The [Dyokto contributing guide](https://github.com/dyokto/.github/blob/main/CONTRIBUTING.md) and [AI policy](https://github.com/dyokto/.github/blob/main/AI_POLICY.md) apply. This file adds the commands for this repository.

## Sign-off

Every commit needs a [Developer Certificate of Origin](https://developercertificate.org/) sign-off. `git commit -s` adds it. CI rejects pull requests with unsigned commits.

## Checks

The project uses [uv](https://docs.astral.sh/uv/). CI runs these; run them before opening a pull request:

```bash
uv sync --all-extras
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
npx markdownlint-cli2 "**/*.md"
```

`uv run pytest` skips the e2e tests. To run them, build omega and point `OMEGA_BIN` at it:

```bash
git clone https://github.com/dyokto/omega && go -C omega build -o "$PWD/bin/omega" ./cmd/omega
OMEGA_BIN="$PWD/bin/omega" scripts/e2e.sh
```

The script starts `omega server` and `omega agent` on loopback and a Unix socket, runs `tests/e2e` against them, first over plain HTTP and then over mTLS with `--require-auth`, and stops them. It needs `openssl` and `curl`. CI runs it against the omega release pinned in `.github/workflows/ci.yml`.

## Guidelines

- Every wire field cites the AuthZEN 1.0 section it implements.
- A response the spec does not allow raises `ProtocolError`; it is never coerced into a decision.
- Behaviour changes come with tests, including the case that must be refused.
- New runtime dependencies need a sentence in the pull request saying why the standard library is not enough.

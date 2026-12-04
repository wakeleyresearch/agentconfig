# CLAUDE.md

Guidance for AI coding agents working in this repository.

## What this is

A stdlib-only Python 3.12 engine (`bin/agentcfg` + `lib/*.py`) that renders a canonical catalog
(`canonical/`, `policy/`, `targets/targets.json`) into each AI-agent harness's config files under `~`,
with policy validation, atomic deploy + snapshot/rollback, quarantine, failsafe profiles, drift
monitors and an 8-stage remediation engine. Two bash wrappers (`wrappers/agent-env-run`,
`wrappers/mcp-secret-exec`) sandbox harnesses and inject secrets.

## Hazards (read first)

- `agentcfg apply`, `restore`, `cleanse`, `failsafe`, `remediate` and `onboard` act on the **real `~`**
  by default. Outside the tests, always pass `--home <tmpdir> --state-dir <tmpdir>`.
- `agentcfg cleanse` **quarantines by default**; pass `--dry-run` to only report.
- With `commit.gpgsign=true` (or `--require-signed`), `apply` refuses an unsigned HEAD or a working
  tree that differs from HEAD. `--allow-dirty` overrides and is recorded in the deployed manifest.

## Commands

```bash
python3 -m unittest discover -s tests                         # full suite (hermetic temp HOME/state)
python3 -m unittest tests.test_validate.ValidatePolicyTests -v  # one class
python3 bin/agentcfg validate                                 # policy check; must report 0 errors, 0 warnings
bin/agentcfg-bootstrap                                        # activate .githooks/pre-commit (off in a fresh clone)
python3 bin/agentcfg doctor --home /tmp/h --state-dir /tmp/s  # host/tooling/hook/signing report
```

Run `validate` and the full suite before each commit. Never bypass the hook with `--no-verify`.
Tests that need `bwrap`, `ssh-keygen`, `agy`, `sops` or `age-keygen` skip explicitly when absent.

## Rules for changes

- Stdlib only; target Python 3.12. No new runtime dependencies.
- Refactor only when a fix requires it; `lib/policy.py` and `lib/remediate.py` are large on purpose.
- Fail closed. Every security fix gets a regression test (see `tests/test_security_regressions.py`)
  that fails before the fix. Keep tests hermetic via `IsolatedEnvMixin` in `tests/helpers.py`.
- Keep `README.md`, `docs/CONCEPT.md` and `docs/REMEDIATION_WORKFLOW.md` true to the code.
- Canonical MCP entries stay `enabled: false` until their `policy/manifests.lock.json` entry is
  `status: "pinned"` with real hashes; credentials appear only as `secret_refs`.

## Where things live

| Area | File |
| --- | --- |
| CLI entry points | `bin/agentcfg`, `bin/agentcfg-remediate`, `bin/agentcfg-backup`, `bin/agentcfg-bootstrap` |
| Policy, secret scan, base-URL allowlist, MCP pinning | `lib/policy.py` (`base_url_allowed`, `check_mcp_lock_pinning`, `validate_repo`) |
| Apply / snapshot / restore / signature + clean-tree gate | `lib/deployer.py` |
| Path safety, atomic writes, `RuntimeContext` | `lib/paths.py` |
| Per-harness renderers | `lib/render.py` (driven by `targets/targets.json` + `canonical/harnesses/*.json`) |
| Quarantine | `lib/cleanse.py` |
| Drift monitor, upstream check, doctor | `lib/monitor.py` |
| Remediation stages, `/proc` audit, bundle recovery | `lib/remediate.py` |
| Threat model and trust limits | `docs/CONCEPT.md` §5–§8 |

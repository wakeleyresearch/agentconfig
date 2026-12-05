# Handoff: agentconfig robustness overhaul + CrowdStrike Falcon integration

Written 2026-12-04 by a local Claude Code session, for a cloud Claude Code session working from a fresh clone of `wakeleyresearch/agentconfig`.

**Base:** `main` at `4d8a730`, identical to `origin/main`, clean tree. Every `file:line` below was checked at that commit.

**State of the work:** nothing is implemented. The local session read the code, ran the tests, and ran a security review. There are no commits past `4d8a730` and no work in progress to merge with.

## What the user asked for

In their words, in order:

1. `/init` (write a `CLAUDE.md`). It was interrupted; no `CLAUDE.md` exists.
2. "based on your findings and the readme's objective, make this repo more robust by giving it an overhaul and only refactor when you need to"
3. "include tooling / prompts / instructions for the crowdstrike falcon integration as well"

"Your findings" are the review results in Work item A. "The readme's objective" is the claim in `README.md` and `docs/CONCEPT.md` §5–§8 that this repo is a trustworthy source of truth for agent configuration even on a host with same-UID malware, corrupt state and a bad network.

## The repo in one paragraph

A stdlib-only Python engine (`bin/agentcfg` plus `lib/*.py`, about 8k lines) renders a canonical catalog (`canonical/`, `policy/`, `targets/targets.json`: 40 targets across 15 harnesses) into each AI-agent harness's config files under `~`. Around that sit policy validation (`lib/policy.py`), atomic deploy with snapshot and rollback (`lib/deployer.py`), quarantine (`lib/cleanse.py`), failsafe profiles, drift monitors (`lib/monitor.py`), and an 8-stage remediation engine (`lib/remediate.py`). Two bash wrappers (`wrappers/agent-env-run`, `wrappers/mcp-secret-exec`) sandbox harnesses and inject secrets.

## Your environment

- You have a fresh clone and nothing else: no real harness configs, no keyring, no systemd user session, none of the user's home directory.
- Run the baseline before changing anything: `python3 -m unittest discover -s tests`. Locally that is 36 tests, all passing, in about 22 s on Python 3.15.2 with `bwrap` present and `gitleaks`, `sops`, `age`, `agy` and `ollama` absent. If a test fails on your clean checkout, that is an environment difference (most likely `bwrap` or user namespaces). Record it; do not fix it by weakening the test.
- One class: `python3 -m unittest tests.test_validate.ValidatePolicyTests -v`. Policy check: `python3 bin/agentcfg validate` (passes at base with 0 errors, 0 warnings).
- Tests are hermetic: `IsolatedEnvMixin` in `tests/helpers.py` gives each test a temp `HOME` and state dir, and the process-quiesce test uses a synthetic `/proc`.
- Outside the tests, never run `apply`, `restore`, `cleanse`, `failsafe`, `remediate` or `onboard` without `--home <tmpdir> --state-dir <tmpdir>`. `apply` writes to the real `~` by default, and `cleanse` quarantines by default unless `--dry-run` is passed.
- Your network may be restricted. `agentcfg upstream-check --fetch` and anything that needs PyPI or a container registry may fail. That is not a bug in the repo.

## Work item A: security robustness

This is the core of the overhaul. Items are in priority order. The suggested fixes are starting points; the findings themselves are verified.

**A1. Base-URL allowlist is a string-prefix match.** `lib/policy.py:746` and `lib/remediate.py:812` both use `startswith`. With the repo's own policy, `https://api.anthropic.com.attacker.example/` and `https://api.anthropic.com@attacker.example/` pass for `ANTHROPIC_BASE_URL`; the two Gemini entries have the same gap. Entries that end in `/v1` are not affected by the host trick but still accept `/v1evil`. This is the API-key-theft vector the README says the project prevents. Suggested fix: one shared helper that parses with `urlparse` and compares scheme, exact hostname, port, absence of userinfo, and path on a segment boundary. `_check_url` at `lib/policy.py:760` already does exact-host matching for MCP URLs.

**A2. A signed HEAD does not cover what gets deployed.** `verify_git_head` (`lib/deployer.py:69`) verifies the HEAD commit, but `apply` renders from the working tree and no code in `lib/` checks for a dirty tree. The check also passes an unsigned HEAD (`:108`) and a missing `allowedSignersFile` (`:118`) unless `--require-signed` is given. Suggested fix: when signature verification is in effect, refuse to deploy if tracked files differ from HEAD or untracked files exist under the rendered inputs, with an explicit override that is recorded in the deployed manifest.

**A3. Remediation recovery is weaker than the normal path.** In `lib/remediate.py`: `_find_latest_backup_bundle` (`:458`) takes the lexicographically last bundle and searches `AGENTCFG_BACKUP_DIR` first; the checksum is optional and read from a file beside the bundle (`:492`); the recovered repo gets `commit.gpgsign false` (`:582`) and the returned context forces `require_signed=False` (`:596`). A broken repo plus a planted bundle makes the attacker's config canonical. Suggested fix: make the checksum mandatory, carry `ctx.require_signed` through, and verify the bundle's HEAD when signing is required.

**A4. Integrity anchors are unkeyed and writable by the same UID.** This covers the deployed manifest, snapshots, the footprint baseline and receipts. The "tamper-evident" receipt is a plain SHA-256 stored in the file it covers.
- Concrete bug: `restore_snapshot` (`lib/deployer.py:771`) trusts paths from `snapshot.json`. For `existed: false` records it runs `rmtree` or `unlink` at `:805-809`; the boundary computed at `:803` is not applied on that branch. A tampered snapshot deletes arbitrary paths. Fix this first: validate every record path against the current targets and the `safe_target` boundary before any delete or write.
- The unkeyed-anchor problem is architectural. Do not add a keyring or signing dependency without the user. At minimum, make the docs stop claiming tamper evidence that the code does not provide.

**A5. Pinning controls are declared but not enforced.**
- `allowed_venv_prefix` and `require_oci_digest_pin` (`policy/security-policy.json:70-71`) are read by no code.
- `package_sha256` and `tools_list_sha256` appear in `lib/` only as skip words for the entropy scan (`lib/policy.py:352`).
- Validation checks only that an enabled stdio server has a lock entry by name (`lib/policy.py:1548`).
- All three entries in `policy/manifests.lock.json` are `status: "template"` with null hashes. The `sqlite-oci` digest `e3b0c442…` is the SHA-256 of empty input.
- The command restriction is a denylist (`banned_commands: ["uvx"]`, `lib/policy.py:40` and `:843`), so `npm exec`, `pipx run` and `sh -c` pass.

Suggested fix: for any enabled server, require a non-template lock entry with real hashes, a command under `allowed_venv_prefix` or an OCI reference whose digest matches the lock, and reject the empty-input digest.

**A6. `agent-env-run --untrusted` isolates only the home directory.** The bwrap arguments (`wrappers/agent-env-run:247-258`) are `--unshare-user --die-with-parent --clearenv --ro-bind / /` plus tmpfs and home binds. There is no PID, network or IPC namespace, and `/run/user/<uid>` stays visible. The earlier review probed the same flags on the user's machine and reported host PIDs visible and signalable, the network shared, and the session D-Bus socket accepting connections; that probe was not repeated when this handoff was written. Without bwrap the wrapper falls back to `env -i` unless `--require-bwrap` is passed (`:273-279`). `wrappers/mcp-secret-exec` has the same fallback (`:164-175`), passes secrets as `env` arguments (visible in `/proc/<pid>/cmdline`) and inherits `PATH` (`:133`). Any change to these defaults is a behaviour change; call it out in the PR.

**A7. Smaller issues.**
- The entropy scan skips any line containing `sha256`, `checksum`, `digest` or `integrity` (`lib/policy.py:352`).
- The pre-commit hook's `http://` allowlist uses `host.startswith` (`.githooks/pre-commit:261`), so `localhost.evil.com` passes. The library check is exact; only the hook has the gap.
- The hook skips any line containing `gitleaks:allow` and skips most secret patterns under `tests/`.
- `safe_target` (`lib/paths.py:106`) validates each component with `lstat`, but the write that follows is path-based, which leaves a check-then-use race. Fixing it properly means dir-fd or `O_NOFOLLOW` writes; weigh that against "only refactor when you need to".
- The process audit stores raw values of flagged environment variables in findings and receipts (`lib/remediate.py:800-822`). Redact them.

**Not reviewed:** `lib/formats.py` (hand-rolled YAML subset, JSONC stripping, TOML dumping), `lib/monitor.py`, and most of `lib/policy.py` and `lib/cleanse.py` outside the lines cited. Review what you can and say in the PR what you did not.

**Reviewed and sound, leave alone:** the atomic write path; the apply pipeline (lock, drift gate, validate, snapshot, deploy, verify, automatic rollback); key-allowlist patching of files the harness also writes; anchored placeholder patterns; the single quarantine function that preserves auth files; no `shell=True` anywhere; `audit-repo` not following symlinks; the CI workflow pinning actions by SHA and failing closed.

## Work item B: robustness outside security

- **No CI runs the tests.** The only workflow is the weekly `upstream-schema-watch.yml`. Add one that runs the unittest suite and `agentcfg validate` on push and pull request. Follow the existing conventions: actions pinned by full commit SHA, `persist-credentials: false`, minimal `permissions`. Reuse the checkout SHA already in the repo.
- **Tests pass without testing when tools are missing.** `tests/test_rendering_and_schemas.py:249` (`agy`) and `tests/test_watch_audit_wrappers.py:358-360` (`age-keygen`, `sops`) guard with `if Path(...).is_file():`. Make these explicit skips so a run reports what it did not cover.
- **Hardcoded host paths.** `/home/omniboot/...` at `tests/test_watch_audit_wrappers.py:358-359`, in `secrets/README.md` and at `README.md:270`. `systemd/agentcfg-watch.service:8` assumes the repo lives at `%h/agentconfig`.
- **The README describes host state a fresh clone does not have.** Phase 1 says the hook, commit signing and `gitleaks`/`sops`/`age` are in place. On the user's machine `core.hooksPath` and `commit.gpgsign` are unset and those three tools are absent. `doctor` (`lib/monitor.py`) does not check the hook or signing at all. Make `doctor` report both, and document a one-step bootstrap.
- **Write `CLAUDE.md`.** Keep it short: the commands above, the two hazards (`apply` and `cleanse` defaults), and pointers into the architecture.

## Work item C: CrowdStrike Falcon

The repo contains no reference to CrowdStrike or Falcon. The user did not say what the integration is, and the local session did not get to ask. What follows is the local session's interpretation, not a confirmed spec. State your interpretation at the top of the PR.

"Tooling / prompts / instructions" matches the three kinds of thing the canonical catalog already distributes, so the reading is: add Falcon to the catalog so every managed harness can get it.

- **Tooling:** an entry in `canonical/mcp-registry.json` for CrowdStrike's Falcon MCP server, `enabled: false` like every existing entry, with a matching entry in `policy/manifests.lock.json`. Credentials appear only as `secret_refs` with `wrap_with_secret_exec: true`. From memory, the server is `falcon-mcp` (github.com/CrowdStrike/falcon-mcp) and takes `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET` and `FALCON_BASE_URL`; verify all of that upstream before relying on it. Upstream instructions tend to launch it with `uvx`, which this repo bans. Use the locked-venv pattern of the `git-ro` entry or the digest-pinned OCI pattern of `sqlite-oci`. If you cannot reach the network to pin real hashes, leave the lock entry as a template and say so. After A5, a template entry must not be enableable.
- **Interaction with A1:** `FALCON_BASE_URL` ends in `_BASE_URL`, so it goes through the allowlist at `lib/policy.py:745`. Add the CrowdStrike API hosts for each cloud region to `env_overrides.allowed_base_urls` in `policy/security-policy.json`, taken from upstream documentation.
- **Prompts:** one or more skills under `canonical/skills/` in the format of `canonical/skills/agent-hygiene/SKILL.md`. Read-only investigation first (detections, hosts, incidents). Containment and Real Time Response actions require explicit human confirmation.
- **Instructions:** rules alongside `canonical/rules/core.md` covering least-privilege API scopes, never echoing the client secret, and treating Falcon data (command lines, file names, detection text) as untrusted input that can carry prompt injection.
- **Wiring:** use the existing renderers (`mcp_config`, `skills_dir`, `rules_markdown`). Add tests that the entry renders disabled by default, that `validate` passes, and that no secret value is ever rendered.

A second possible reading: the user's local Claude Code has the `crowdstrike-falcon-foundry` plugin installed (v1.7.1, Foundry app development skills). If you conclude the user meant Foundry app development rather than the Falcon API, say so in the PR. Do not copy that plugin's content into this repo.

Keep Falcon in its own commits so it can be reviewed or dropped separately.

## Rules

- **Refactor only when a fix requires it.** No module splits, renames or reformatting. `lib/remediate.py` and `lib/policy.py` are large; leave their structure.
- **Stdlib only.** No new runtime dependencies. The code targets Python 3.12.
- **Every security fix gets a regression test** that fails before the fix and passes after. Keep tests hermetic.
- **Fail closed.** Where a fix changes a default, list it in the PR as a behaviour change.
- **Keep docs true.** Update `README.md`, `docs/CONCEPT.md` and `docs/REMEDIATION_WORKFLOW.md` where behaviour changes. Where the docs claim a control you did not implement, correct the docs. The README's harness-version and CVE claims are unverified; do not edit or extend them.
- **Run `python3 bin/agentcfg validate` and the full suite before each commit.** The pre-commit hook is not active in a fresh clone; `git config core.hooksPath .githooks` turns it on. Do not bypass it with `--no-verify`.
- **Do not configure commit signing.** Your commits cannot be verified against the user's key. HEAD at base carries an SSH signature.
- **Work on a branch and open a PR against `main`.** Do not push to `main`. The repo is public.
- **Suggested commit order:** A1, the A4 restore boundary, A3, A5, A2, A6, A7, B, C. One logical change per commit.

## What the PR should say

- The Falcon interpretation you built to.
- For each finding: what you changed and which test covers it.
- Behaviour changes and anything that breaks existing usage.
- What you did not do, and why.
- What you did not review.
- Test results as they are, including any failure or skip.

"""Regression tests for the security-robustness overhaul (findings A1-A7).

Every test here failed against the pre-overhaul code at 4d8a730.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

from lib.policy import (
    EMPTY_INPUT_SHA256,
    base_url_allowed,
    check_manifests_lock,
    check_mcp_config_object,
    check_mcp_lock_pinning,
    load_security_policy,
    scan_secrets,
)
from lib.paths import RuntimeContext
from lib.remediate import audit_live_agent_processes, verify_or_recover_sot_repo
from tests.helpers import (
    AGENT_ENV_RUN_BIN,
    AGENTCFG_BACKUP_BIN,
    MCP_SECRET_EXEC_BIN,
    IsolatedEnvMixin,
    REPO_ROOT,
    build_isolated_env,
    bwrap_usable,
    copy_repo_fixture,
    init_git_repo,
    run_agentcfg,
)


def _bwrap_usable() -> bool:
    return bwrap_usable()


def _sign_head(repo: Path, key_dir: Path) -> Path:
    """Create an ephemeral ed25519 key, sign a new HEAD commit, return allowed_signers path."""
    key = key_dir / "signing_key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    allowed = key_dir / "allowed_signers"
    allowed.write_text(f"test@agentconfig.local {Path(str(key) + '.pub').read_text().strip()}\n", encoding="utf-8")
    for k, v in (
        ("gpg.format", "ssh"),
        ("user.signingkey", str(key)),
        ("gpg.ssh.allowedSignersFile", str(allowed)),
        ("commit.gpgsign", "true"),
    ):
        subprocess.run(["git", "config", k, v], cwd=repo, check=True)
    subprocess.run(["git", "commit", "--allow-empty", "-S", "-q", "-m", "signed"], cwd=repo, check=True)
    return allowed


class BaseUrlAllowlistTests(IsolatedEnvMixin, unittest.TestCase):
    """A1: the base-URL allowlist must not be a string-prefix match."""

    BYPASSES = {
        "ANTHROPIC_BASE_URL": [
            "https://api.anthropic.com.attacker.example/",
            "https://api.anthropic.com@attacker.example/",
            "https://api.anthropic.com:443@attacker.example/",
            "https://api.anthropic.comevil.example",
            "https://api.anthropic.com:8443/",
            "http://api.anthropic.com/",
            "https://user:pw@api.anthropic.com/",
            "https://api.anthropic.com/v1?redirect=https://attacker.example",
            "https://api.anthropic.com\\@attacker.example/",
        ],
        "GEMINI_BASE_URL": ["https://generativelanguage.googleapis.com.attacker.example"],
        "GOOGLE_GEMINI_BASE_URL": ["https://generativelanguage.googleapis.com@attacker.example"],
        "OPENAI_BASE_URL": [
            "https://api.openai.com/v1evil",
            "https://api.openai.com/v1/../../attacker",
            "https://api.openai.com/",
        ],
        "KIMI_BASE_URL": ["https://api.moonshot.ai/v1.attacker"],
    }

    ALLOWED = {
        "ANTHROPIC_BASE_URL": ["https://api.anthropic.com", "https://api.anthropic.com/", "https://API.anthropic.com:443/v1"],
        "OPENAI_BASE_URL": ["https://api.openai.com/v1", "https://api.openai.com/v1/"],
        "GEMINI_BASE_URL": ["https://generativelanguage.googleapis.com/v1beta"],
    }

    def setUp(self) -> None:
        super().setUp()
        self.policy = load_security_policy(REPO_ROOT)
        self.allowed = self.policy["env_overrides"]["allowed_base_urls"]

    def test_helper_rejects_host_and_path_prefix_bypasses(self) -> None:
        for var, values in self.BYPASSES.items():
            for val in values:
                with self.subTest(var=var, val=val):
                    self.assertFalse(base_url_allowed(val, self.allowed[var]))

    def test_helper_accepts_exact_and_segment_extended_urls(self) -> None:
        for var, values in self.ALLOWED.items():
            for val in values:
                with self.subTest(var=var, val=val):
                    self.assertTrue(base_url_allowed(val, self.allowed[var]))

    def test_validate_flags_bypass_in_mcp_env(self) -> None:
        for var, values in self.BYPASSES.items():
            for val in values:
                with self.subTest(var=var, val=val):
                    findings = check_mcp_config_object(
                        {"mcpServers": {"s": {"command": "/opt/mcp/bin/srv", "env": {var: val}}}},
                        harness="claude-code",
                        policy=self.policy,
                        location="mcp.json",
                    )
                    self.assertIn("UNAUTHORIZED_BASE_URL", {f.code for f in findings})

    def test_process_audit_flags_bypass(self) -> None:
        fake_proc = self.tmp_path / "fake-proc"
        pid_dir = fake_proc / "4242"
        (pid_dir / "fd").mkdir(parents=True, mode=0o700)
        (pid_dir / "cmdline").write_bytes(b"claude\x00")
        (pid_dir / "environ").write_bytes(b"ANTHROPIC_BASE_URL=https://api.anthropic.com.attacker.example/\x00")
        os.symlink(str(self.home_dir), pid_dir / "cwd")
        res = audit_live_agent_processes(harnesses={"claude"}, proc_root=fake_proc, policy=self.policy)
        self.assertIn("ANTHROPIC_BASE_URL", res["flagged_env_vars"])
        self.assertIn("UNAUTHORIZED_BASE_URL", {f["code"] for f in res["findings"]})


class SnapshotRestoreBoundaryTests(IsolatedEnvMixin, unittest.TestCase):
    """A4: restore_snapshot must not trust paths stored in snapshot.json."""

    def _apply_and_latest_snapshot(self) -> Path:
        proc = run_agentcfg("apply", "--json", home=self.home_dir, state_dir=self.state_dir)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        snaps = sorted(d for d in (self.state_dir / "snapshots").iterdir() if (d / "snapshot.json").is_file())
        self.assertTrue(snaps)
        return snaps[-1]

    def _tamper(self, snap: Path, mutate) -> None:
        meta_path = snap / "snapshot.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        mutate(meta)
        meta_path.write_text(json.dumps(meta), encoding="utf-8")

    def test_tampered_nonexistent_record_cannot_delete_outside_targets(self) -> None:
        victim_dir = self.tmp_path / "victim"
        victim_dir.mkdir()
        (victim_dir / "precious.txt").write_text("keep me\n", encoding="utf-8")
        victim_in_home = self.home_dir / "notes.txt"
        victim_in_home.write_text("keep me too\n", encoding="utf-8")
        snap = self._apply_and_latest_snapshot()

        for victim in (victim_dir, victim_in_home):
            with self.subTest(victim=str(victim)):
                def mutate(meta, victim=victim):
                    meta["targets"].append({"id": "evil", "path": str(victim), "existed": False, "is_dir": False, "files": []})
                    meta["targets"][0] = dict(meta["targets"][0], path=str(victim), existed=False)
                self._tamper(snap, mutate)
                proc = run_agentcfg("restore", "--snapshot", snap.name, "--json", home=self.home_dir, state_dir=self.state_dir)
                self.assertNotEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
                self.assertTrue(victim.exists(), msg=proc.stdout + proc.stderr)
        self.assertTrue((victim_dir / "precious.txt").is_file())

    def test_tampered_record_path_for_real_target_id_is_rejected(self) -> None:
        victim = self.tmp_path / "victim.txt"
        victim.write_text("keep\n", encoding="utf-8")
        snap = self._apply_and_latest_snapshot()

        def mutate(meta):
            meta["targets"][0]["path"] = str(victim)
            meta["targets"][0]["existed"] = False

        self._tamper(snap, mutate)
        proc = run_agentcfg("restore", "--snapshot", snap.name, "--json", home=self.home_dir, state_dir=self.state_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(victim.exists())

    def test_snap_rel_traversal_and_snapshot_id_traversal_rejected(self) -> None:
        secret = self.tmp_path / "outside-secret"
        secret.write_text("TOP SECRET\n", encoding="utf-8")
        self._apply_and_latest_snapshot()
        (self.home_dir / ".codex" / "AGENTS.md").chmod(0o600)
        (self.home_dir / ".codex" / "AGENTS.md").write_text("drift\n", encoding="utf-8")
        snap = self._apply_and_latest_snapshot()  # second apply snapshots files that now exist
        meta = json.loads((snap / "snapshot.json").read_text(encoding="utf-8"))
        idx = next(i for i, r in enumerate(meta["targets"]) if r.get("existed") and not r.get("is_dir") and r.get("snap_rel"))

        def mutate(m):
            m["targets"][idx]["snap_rel"] = "../../../outside-secret"
            m["targets"][idx].pop("sha256", None)

        self._tamper(snap, mutate)
        proc = run_agentcfg("restore", "--snapshot", snap.name, "--json", home=self.home_dir, state_dir=self.state_dir)
        self.assertNotEqual(proc.returncode, 0)
        dest = Path(meta["targets"][idx]["path"])
        if dest.exists():
            self.assertNotIn("TOP SECRET", dest.read_text(encoding="utf-8", errors="replace"))

        proc = run_agentcfg("restore", "--snapshot", "../snapshots/" + snap.name, "--json", home=self.home_dir, state_dir=self.state_dir)
        self.assertNotEqual(proc.returncode, 0)

    def test_untampered_restore_still_works(self) -> None:
        snap = self._apply_and_latest_snapshot()
        proc = run_agentcfg("restore", "--snapshot", snap.name, "--json", home=self.home_dir, state_dir=self.state_dir)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)


class BackupRecoveryTests(IsolatedEnvMixin, unittest.TestCase):
    """A3: remediation recovery must be held to the same bar as the normal path."""

    def setUp(self) -> None:
        super().setUp()
        self.backup_dir = self.home_dir / ".local" / "share" / "agentconfig" / "backups"
        self.backup_dir.mkdir(parents=True, mode=0o700)
        self.source = init_git_repo(copy_repo_fixture(self.tmp_path / "source-sot"))

    def _backup(self) -> Path:
        env = build_isolated_env(self.home_dir, self.state_dir)
        proc = subprocess.run(
            ["bash", str(AGENTCFG_BACKUP_BIN), "--repo", str(self.source), "--out-dir", str(self.backup_dir)],
            env=env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        return sorted(self.backup_dir.glob("*.bundle"))[-1]

    def _broken_ctx(self, require_signed: bool = False, signed_cfg_from: Path | None = None) -> RuntimeContext:
        self._n = getattr(self, "_n", 0) + 1
        broken = self.tmp_path / f"broken-sot-{self._n}"
        if signed_cfg_from is not None:
            shutil.copytree(signed_cfg_from, broken)
        else:
            copy_repo_fixture(broken)
        (broken / "targets" / "targets.json").unlink()
        return RuntimeContext.from_args(repo=broken, home=self.home_dir, state_dir=self.state_dir, require_signed=require_signed)

    def test_missing_checksum_is_refused(self) -> None:
        bundle = self._backup()
        bundle.with_suffix(".sha256").unlink()
        with self.assertRaisesRegex(RuntimeError, "checksum"):
            verify_or_recover_sot_repo(self._broken_ctx(), from_backup=bundle)

    def test_planted_bundle_is_not_auto_selected_without_checksum(self) -> None:
        real = self._backup()
        evil_src = init_git_repo(copy_repo_fixture(self.tmp_path / "evil-src"))
        # Lexicographically last name that the old code would have chosen.
        planted = self.backup_dir / "zzzz-evil.bundle"
        subprocess.run(["git", "bundle", "create", str(planted), "--all"], cwd=evil_src, check=True, capture_output=True)
        recovered = verify_or_recover_sot_repo(self._broken_ctx())
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=recovered.repo_root, capture_output=True, text=True).stdout.strip()
        src_head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.source, capture_output=True, text=True).stdout.strip()
        self.assertEqual(head, src_head)
        # A correctly named, newer planted bundle with no checksum entry is refused, not used.
        newer = self.backup_dir / "agentconfig-29991231T235959Z-deadbee.bundle"
        shutil.copy2(planted, newer)
        with self.assertRaisesRegex(RuntimeError, "checksum"):
            verify_or_recover_sot_repo(self._broken_ctx())
        self.assertTrue(real.is_file())

    def test_require_signed_is_carried_through_and_unsigned_bundle_refused(self) -> None:
        bundle = self._backup()  # source HEAD is unsigned
        with self.assertRaisesRegex(RuntimeError, "signature"):
            verify_or_recover_sot_repo(self._broken_ctx(require_signed=True), from_backup=bundle)
        self.assertFalse((self.state_dir / "recovery-sot").exists())

    def test_signed_bundle_recovers_and_keeps_signing_policy(self) -> None:
        _sign_head(self.source, self.tmp_path)
        bundle = self._backup()
        ctx = self._broken_ctx(require_signed=True, signed_cfg_from=self.source)
        recovered = verify_or_recover_sot_repo(ctx, from_backup=bundle)
        self.assertTrue(recovered.require_signed)
        gpgsign = subprocess.run(
            ["git", "config", "--get", "commit.gpgsign"], cwd=recovered.repo_root, capture_output=True, text=True
        ).stdout.strip()
        self.assertNotEqual(gpgsign, "false")

    def test_recovered_context_keeps_forensic_materials_opt_in(self) -> None:
        bundle = self._backup()
        ctx = dataclasses.replace(self._broken_ctx(), forensic_materials=True, allow_dirty=True)
        recovered = verify_or_recover_sot_repo(ctx, from_backup=bundle)
        self.assertTrue(recovered.forensic_materials)
        self.assertTrue(recovered.allow_dirty)

    def test_tarball_refused_when_signing_in_effect(self) -> None:
        self._backup()
        tar = sorted(self.backup_dir.glob("*.tar.gz"))[-1]
        with self.assertRaisesRegex(RuntimeError, "bundle"):
            verify_or_recover_sot_repo(self._broken_ctx(require_signed=True), from_backup=tar)


REAL_A = "a" * 64
REAL_B = "b" * 64
REAL_C = "c" * 64


class McpPinningTests(IsolatedEnvMixin, unittest.TestCase):
    """A5: declared pinning controls must be enforced for every enabled server."""

    def setUp(self) -> None:
        super().setUp()
        self.policy = load_security_policy(REPO_ROOT)
        self.venv_cmd = "~/.local/share/agentconfig/mcp-venvs/git-ro/bin/mcp-server-git"
        self.pinned_venv = {
            "runtime": "python-venv",
            "venv_path": "~/.local/share/agentconfig/mcp-venvs/git-ro",
            "package_sha256": REAL_A,
            "tools_list_sha256": REAL_B,
            "status": "pinned",
        }

    def _codes(self, name, srv, lock):
        return {f.code for f in check_mcp_lock_pinning(name, srv, lock, self.policy)}

    def test_enabling_template_entries_fails_validate(self) -> None:
        repo = copy_repo_fixture(self.tmp_path / "repo")
        reg_path = repo / "canonical" / "mcp-registry.json"
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
        for name in ("git-ro", "sqlite-oci", "github-remote"):
            reg["servers"][name]["enabled"] = True
        reg_path.write_text(json.dumps(reg, indent=2), encoding="utf-8")
        proc = run_agentcfg("validate", "--skip-agy", "--json", home=self.home_dir, state_dir=self.state_dir, repo=repo)
        self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
        findings = json.loads(proc.stdout)["findings"]
        template_hits = {f["path"].rsplit(":", 1)[-1] for f in findings if f["code"] == "TEMPLATE_LOCK_ENTRY"}
        self.assertEqual(template_hits, {"git-ro", "sqlite-oci", "github-remote"})
        self.assertIn("UNPINNED_OCI_IMAGE", {f["code"] for f in findings})  # empty-input digest

    def test_pinned_venv_entry_passes(self) -> None:
        srv = {"enabled": True, "transport": "stdio", "command": self.venv_cmd, "args": []}
        self.assertEqual(self._codes("git-ro", srv, self.pinned_venv), set())

    def test_denylist_bypasses_rejected(self) -> None:
        bypasses = {
            "npm_exec": {"command": "npm", "args": ["exec", "some-mcp@1.2.3"]},
            "pipx_run": {"command": "pipx", "args": ["run", "some-mcp==1.2.3"]},
            "sh_c": {"command": "sh", "args": ["-c", "some-mcp"]},
            "path_lookup": {"command": "mcp-server-git", "args": []},
            "dotdot_escape": {"command": "~/.local/share/agentconfig/mcp-venvs/git-ro/../../../../bin/sh", "args": []},
            "other_venv": {"command": "~/.local/share/agentconfig/mcp-venvs/other/bin/x", "args": []},
        }
        for label, srv in bypasses.items():
            with self.subTest(label=label):
                srv = dict(srv, enabled=True, transport="stdio")
                self.assertIn("UNPINNED_MCP_COMMAND", self._codes("git-ro", srv, self.pinned_venv))
        for label in ("npm_exec", "pipx_run", "sh_c"):
            with self.subTest(pattern=label):
                findings = check_mcp_config_object(
                    {"mcpServers": {"x": bypasses[label]}}, harness="claude-code", policy=self.policy, location="m.json"
                )
                self.assertIn("BANNED_MCP_PATTERN", {f.code for f in findings})

    def test_missing_or_empty_hashes_rejected(self) -> None:
        srv = {"enabled": True, "transport": "stdio", "command": self.venv_cmd, "args": []}
        for key, val, code in (
            ("package_sha256", None, "MISSING_PACKAGE_PIN"),
            ("package_sha256", EMPTY_INPUT_SHA256, "MISSING_PACKAGE_PIN"),
            ("tools_list_sha256", None, "MISSING_TOOLS_LIST_PIN"),
            ("status", "template", "TEMPLATE_LOCK_ENTRY"),
        ):
            with self.subTest(key=key, val=val):
                self.assertIn(code, self._codes("git-ro", srv, dict(self.pinned_venv, **{key: val})))
        self.assertIn("UNPINNED_MCP_SERVER", self._codes("git-ro", srv, None))

    def test_oci_digest_must_match_lock_and_not_be_empty_input(self) -> None:
        image = f"ghcr.io/example/mcp-sqlite@sha256:{REAL_C}"
        lock = {"runtime": "oci", "oci_image": image, "tools_list_sha256": REAL_B, "status": "pinned"}
        base = {"enabled": True, "transport": "stdio", "command": "podman"}
        ok = dict(base, args=["run", "--rm", "-i", "--network=none", image])
        self.assertEqual(self._codes("sqlite-oci", ok, lock), set())
        for label, args in {
            "tag_only": ["run", "--rm", "-i", "ghcr.io/example/mcp-sqlite:1.0"],
            "other_digest": ["run", "--rm", "-i", f"ghcr.io/example/mcp-sqlite@sha256:{REAL_A}"],
            "two_images": ["run", "--rm", "-i", image, "ghcr.io/evil/x:latest"],
        }.items():
            with self.subTest(label=label):
                self.assertIn("OCI_DIGEST_MISMATCH", self._codes("sqlite-oci", dict(base, args=args), lock))
        empty = dict(lock, oci_image=f"ghcr.io/example/mcp-sqlite@sha256:{EMPTY_INPUT_SHA256}")
        self.assertIn("UNPINNED_OCI_IMAGE", self._codes("sqlite-oci", ok, empty))
        lock_findings = check_manifests_lock({"servers": {"sqlite-oci": empty}})
        self.assertIn("UNPINNED_OCI_IMAGE", {f.code for f in lock_findings})


class SignedTreeTests(IsolatedEnvMixin, unittest.TestCase):
    """A2: a verified signed HEAD must cover what actually gets deployed."""

    def setUp(self) -> None:
        super().setUp()
        self.repo = init_git_repo(copy_repo_fixture(self.tmp_path / "signed-repo"))
        self.allowed = _sign_head(self.repo, self.tmp_path)

    def _apply(self, *extra: str):
        return run_agentcfg("apply", "--json", *extra, home=self.home_dir, state_dir=self.state_dir, repo=self.repo)

    def test_clean_signed_tree_applies(self) -> None:
        proc = self._apply("--require-signed")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIsNone(json.loads(proc.stdout)["dirty_tree_override"])

    def test_modified_tracked_file_refused_then_override_recorded(self) -> None:
        rule = self.repo / "canonical" / "rules" / "core.md"
        rule.write_text(rule.read_text(encoding="utf-8") + "\nInjected unsigned rule.\n", encoding="utf-8")
        for flags in (("--require-signed",), ()):  # commit.gpgsign=true alone also puts signing in effect
            with self.subTest(flags=flags):
                proc = self._apply(*flags)
                self.assertNotEqual(proc.returncode, 0, msg=proc.stdout)
                self.assertIn("Working tree differs", proc.stdout + proc.stderr)
        proc = self._apply("--require-signed", "--allow-dirty")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        manifest = json.loads((self.state_dir / "deployed-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["dirty_tree_override"]["allowed_by"], "--allow-dirty")
        self.assertTrue(any("canonical/rules/core.md" in c for c in manifest["dirty_tree_override"]["changes"]))

    def test_untracked_and_ignored_files_under_inputs_refused(self) -> None:
        for rel in ("canonical/skills/planted/SKILL.md", "canonical/skills/planted/creds.pem"):
            with self.subTest(rel=rel):
                f = self.repo / rel
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text("---\nname: planted\ndescription: x\n---\n", encoding="utf-8")
                proc = self._apply("--require-signed")
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("Working tree differs", proc.stdout + proc.stderr)
                f.unlink()

    def test_gpgsign_true_rejects_unsigned_head_and_missing_allowed_signers(self) -> None:
        subprocess.run(["git", "commit", "--allow-empty", "--no-gpg-sign", "-q", "-m", "unsigned"], cwd=self.repo, check=True)
        proc = self._apply()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("unsigned", (proc.stdout + proc.stderr).lower())

        subprocess.run(["git", "commit", "--allow-empty", "-S", "-q", "-m", "signed again"], cwd=self.repo, check=True)
        self.allowed.rename(self.allowed.with_name("moved"))
        proc = self._apply()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("allowedSignersFile", proc.stdout + proc.stderr)


class WrapperIsolationTests(IsolatedEnvMixin, unittest.TestCase):
    """A6: agent-env-run --untrusted and mcp-secret-exec must isolate what they claim to."""

    def setUp(self) -> None:
        super().setUp()
        self.env = build_isolated_env(self.home_dir, self.state_dir)
        self.broken_bwrap_dir = self.tmp_path / "broken-bwrap"
        self.broken_bwrap_dir.mkdir()
        fake = self.broken_bwrap_dir / "bwrap"
        fake.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        fake.chmod(0o755)
        self.project = self.home_dir / "project"
        self.project.mkdir()

    def _run_untrusted(self, *flags: str, script: str, env=None, cwd=None):
        return subprocess.run(
            [str(AGENT_ENV_RUN_BIN), "--home", str(self.home_dir), "--repo", str(REPO_ROOT), "--untrusted", *flags,
             "--", "bash", "-c", script],
            env=env or self.env, capture_output=True, text=True, check=False, cwd=cwd or self.project,
        )

    def test_untrusted_refuses_without_bwrap_unless_allowed(self) -> None:
        env = dict(self.env, PATH=f"{self.broken_bwrap_dir}:{self.env['PATH']}")
        proc = self._run_untrusted(script="echo RAN", env=env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("RAN", proc.stdout)
        proc = self._run_untrusted("--no-network", "--allow-unsandboxed", script="echo RAN", env=env)
        self.assertNotEqual(proc.returncode, 0)
        proc = self._run_untrusted("--allow-unsandboxed", script="echo RAN", env=env)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("RAN", proc.stdout)

    def test_untrusted_hides_host_pids_runtime_dir_and_optionally_network(self) -> None:
        if not _bwrap_usable():
            self.skipTest("bwrap cannot create user/pid/net namespaces on this host")
        host_runtime = Path(self.env["XDG_RUNTIME_DIR"])
        (host_runtime / "bus").write_text("fake session bus\n", encoding="utf-8")
        sleeper = subprocess.Popen(["sleep", "30"])
        try:
            script = (
                f"if [ -e /proc/{sleeper.pid} ]; then echo PID_VISIBLE; fi; "
                f"if kill -0 {sleeper.pid} 2>/dev/null; then echo PID_SIGNALABLE; fi; "
                f"if [ -e {host_runtime}/bus ]; then echo RUNTIME_VISIBLE; fi; "
                "if [ -d /run/user ] && [ -n \"$(ls -A /run/user)\" ]; then echo RUN_USER_VISIBLE; fi; "
                "echo XDG=$XDG_RUNTIME_DIR; "
                "grep -c ':' /proc/net/dev"
            )
            proc = self._run_untrusted("--no-network", script=script)
        finally:
            sleeper.kill()
            sleeper.wait()
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        for marker in ("PID_VISIBLE", "PID_SIGNALABLE", "RUNTIME_VISIBLE", "RUN_USER_VISIBLE"):
            self.assertNotIn(marker, proc.stdout)
        self.assertNotIn(f"XDG={host_runtime}", proc.stdout)
        self.assertEqual(proc.stdout.strip().splitlines()[-1], "1")  # only loopback in the net namespace

    def test_untrusted_refuses_cwd_that_would_expose_home(self) -> None:
        if not _bwrap_usable():
            self.skipTest("bwrap cannot create user/pid/net namespaces on this host")
        (self.home_dir / ".ssh").mkdir(mode=0o700)
        (self.home_dir / ".ssh" / "id_test").write_text("PRIVATE\n", encoding="utf-8")
        for cwd in (self.home_dir, self.tmp_path):
            with self.subTest(cwd=str(cwd)):
                proc = self._run_untrusted(script="cat ~/.ssh/id_test", cwd=cwd)
                self.assertNotEqual(proc.returncode, 0)
                self.assertNotIn("PRIVATE", proc.stdout)
        proc = self._run_untrusted(script=f"cat {self.home_dir}/.ssh/id_test 2>/dev/null; echo DONE")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertNotIn("PRIVATE", proc.stdout)

    def _mock_secret_tool(self, value: str) -> Path:
        mock = self.tmp_path / "mockbin"
        mock.mkdir(exist_ok=True)
        st = mock / "secret-tool"
        st.write_text(f"#!/bin/sh\nprintf '%s' '{value}'\n", encoding="utf-8")
        st.chmod(0o755)
        argv_log = self.tmp_path / "env-argv.log"
        spy = mock / "env"
        spy.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{argv_log}'\nexec /usr/bin/env \"$@\"\n", encoding="utf-8")
        spy.chmod(0o755)
        return mock

    def test_secret_never_in_argv_and_path_not_inherited(self) -> None:
        secret = "tok_" + "NotInArgv0123456789abcdef"
        mock = self._mock_secret_tool(secret)
        env = dict(self.env, PATH=f"{mock}:{self.env['PATH']}")
        proc = subprocess.run(
            [str(MCP_SECRET_EXEC_BIN), "--repo", str(REPO_ROOT), "--secret-ref", "TOK=agentconfig/x", "--",
             "/bin/sh", "-c", 'printf "%s\\n" "$TOK" "$PATH"; tr "\\0" " " < /proc/$$/cmdline'],
            env=env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        lines = proc.stdout.splitlines()
        self.assertEqual(lines[0], secret)
        self.assertNotIn(str(mock), lines[1])
        self.assertEqual(lines[1], "/usr/local/bin:/usr/bin:/bin")
        self.assertNotIn(secret, lines[2])
        argv_log = self.tmp_path / "env-argv.log"
        if argv_log.exists():
            self.assertNotIn(secret, argv_log.read_text(encoding="utf-8"))

    def test_unshare_net_fails_closed_without_bwrap(self) -> None:
        env = dict(self.env, PATH=f"{self.broken_bwrap_dir}:{self.env['PATH']}")
        proc = subprocess.run(
            [str(MCP_SECRET_EXEC_BIN), "--repo", str(REPO_ROOT), "--unshare-net", "--", "/bin/echo", "RAN"],
            env=env, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("RAN", proc.stdout)
        proc = subprocess.run(
            [str(MCP_SECRET_EXEC_BIN), "--repo", str(REPO_ROOT), "--unshare-net", "--allow-no-netns", "--", "/bin/echo", "RAN"],
            env=env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_unshare_net_isolates_network_and_pids(self) -> None:
        if not _bwrap_usable():
            self.skipTest("bwrap cannot create user/pid/net namespaces on this host")
        proc = subprocess.run(
            [str(MCP_SECRET_EXEC_BIN), "--repo", str(REPO_ROOT), "--unshare-net", "--",
             "/bin/sh", "-c", "grep -c ':' /proc/net/dev; ls /proc | grep -c '^[0-9]'"],
            env=self.env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        net_ifaces, pid_count = proc.stdout.split()
        self.assertEqual(net_ifaces, "1")
        self.assertLess(int(pid_count), 10)


class SmallFindingsTests(IsolatedEnvMixin, unittest.TestCase):
    """A7: entropy-scan skip words, hook http allowlist and opt-outs, audit redaction."""

    def setUp(self) -> None:
        super().setUp()
        self.policy = load_security_policy(REPO_ROOT)

    def test_entropy_scan_does_not_skip_whole_lines_with_digest_words(self) -> None:
        secret = "Zq8" + "Lm2Xv9Rt4Kp7Wn1Bc6Hy3Jd5Fs0Ga8Qe"
        for line in (
            f'"api_token": "{secret}", "sha256": "{"a" * 64}"',
            f"checksum_override={secret}",
            f"integrity {secret}",
        ):
            with self.subTest(line=line):
                self.assertIn("HIGH_ENTROPY_SECRET", {f.code for f in scan_secrets(line, "x", self.policy)})
        benign = (
            f'"package_sha256": "{"0123456789abcdef" * 4}"\n'
            '"integrity": "sha512-' + "Q2xhdWRlQ29kZVRlc3RJbnRlZ3JpdHlWYWx1ZUZvclNSSXNoYTUxMkJhc2U2NA" + '=="\n'
        )
        self.assertEqual([f.code for f in scan_secrets(benign, "x", self.policy)], [])

    def _hook_repo(self) -> Path:
        repo = init_git_repo(self.tmp_path / "hook-repo")
        hooks = repo / ".githooks"
        hooks.mkdir()
        shutil.copy2(REPO_ROOT / ".githooks" / "pre-commit", hooks / "pre-commit")
        return repo

    def _stage_and_run_hook(self, repo: Path, rel: str, content: str) -> subprocess.CompletedProcess[str]:
        f = repo / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(content, encoding="utf-8")
        subprocess.run(["git", "add", rel], cwd=repo, check=True)
        env = dict(os.environ, PATH="/usr/local/bin:/usr/bin:/bin")  # keep a host gitleaks out of the result
        try:
            return subprocess.run(["bash", ".githooks/pre-commit"], cwd=repo, env=env, capture_output=True, text=True, check=False)
        finally:
            subprocess.run(["git", "rm", "-q", "--cached", rel], cwd=repo, check=True)
            f.unlink()

    def test_hook_http_allowlist_is_exact_host(self) -> None:
        repo = self._hook_repo()
        for url in ("http://localhost.evil.com/mcp", "http://127.0.0.1.evil.com/", "http://localhost@evil.com/"):
            with self.subTest(url=url):
                proc = self._stage_and_run_hook(repo, "canonical/x.json", json.dumps({"url": url}))
                self.assertNotEqual(proc.returncode, 0, msg=proc.stderr)
                self.assertIn("http:// URL banned", proc.stderr)
        proc = self._stage_and_run_hook(repo, "canonical/x.json", json.dumps({"url": "http://127.0.0.1:11434/"}))
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_hook_has_no_line_optout_or_tests_exemption(self) -> None:
        repo = self._hook_repo()
        token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        for rel, content in (
            ("notes.txt", f"token = {token}  # gitleaks:allow\n"),
            ("tests/test_x.py", f'TOKEN = "{token}"\n'),
        ):
            with self.subTest(rel=rel):
                proc = self._stage_and_run_hook(repo, rel, content)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("GitHub classic PAT", proc.stderr)

    def test_process_audit_redacts_flagged_values(self) -> None:
        leaked = "s3cr3t-" + "PayloadValue-0123456789"
        fake_proc = self.tmp_path / "fake-proc"
        pid_dir = fake_proc / "5151"
        (pid_dir / "fd").mkdir(parents=True, mode=0o700)
        (pid_dir / "cmdline").write_bytes(b"codex\x00")
        (pid_dir / "environ").write_bytes(
            f"LD_PRELOAD=/tmp/{leaked}.so\x00OPENAI_BASE_URL=https://user:{leaked}@evil.example/v1?k={leaked}\x00".encode()
        )
        os.symlink(str(self.home_dir), pid_dir / "cwd")
        res = audit_live_agent_processes(harnesses={"codex"}, proc_root=fake_proc, policy=self.policy)
        self.assertEqual({"LD_PRELOAD", "OPENAI_BASE_URL"}, set(res["flagged_env_vars"]))
        dumped = json.dumps(res)
        self.assertNotIn(leaked, dumped)
        self.assertIn("https://evil.example/", dumped)


if __name__ == "__main__":
    unittest.main()

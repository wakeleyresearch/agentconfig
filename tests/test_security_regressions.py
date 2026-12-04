"""Regression tests for the security-robustness overhaul (findings A1-A7).

Every test here failed against the pre-overhaul code at 4d8a730.
"""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from lib.policy import base_url_allowed, check_mcp_config_object, load_security_policy
from lib.remediate import audit_live_agent_processes
from tests.helpers import IsolatedEnvMixin, REPO_ROOT, run_agentcfg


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


if __name__ == "__main__":
    unittest.main()

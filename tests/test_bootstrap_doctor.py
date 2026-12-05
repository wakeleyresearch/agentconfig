"""Tests for bin/agentcfg-bootstrap and the doctor hook/signing checks (work item B)."""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.helpers import REPO_ROOT, IsolatedEnvMixin, build_isolated_env, copy_repo_fixture, init_git_repo, run_agentcfg


BOOTSTRAP_BIN = REPO_ROOT / "bin" / "agentcfg-bootstrap"


class BootstrapDoctorTests(IsolatedEnvMixin, unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.repo = copy_repo_fixture(self.tmp_path / "clone")
        shutil.copytree(REPO_ROOT / ".githooks", self.repo / ".githooks")
        shutil.copytree(REPO_ROOT / "systemd", self.repo / "systemd")
        init_git_repo(self.repo)
        self.env = build_isolated_env(self.home_dir, self.state_dir)
        # Never let the test reach the developer's real systemd --user manager.
        self.env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        fake_bin = self.tmp_path / "fake-bin"
        fake_bin.mkdir()
        (fake_bin / "systemctl").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (fake_bin / "systemctl").chmod(0o755)
        self.env["PATH"] = f"{fake_bin}:{self.env['PATH']}"

    def _doctor_checks(self) -> dict[str, dict[str, str]]:
        proc = run_agentcfg("doctor", "--json", home=self.home_dir, state_dir=self.state_dir, repo=self.repo)
        data = json.loads(proc.stdout)
        return {c["check"]: c for c in data["checks"]}

    def _bootstrap(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(BOOTSTRAP_BIN), "--repo", str(self.repo), "--no-doctor", *args],
            env=self.env, capture_output=True, text=True, check=False,
        )

    def test_doctor_reports_inactive_hook_and_signing_on_fresh_clone(self) -> None:
        checks = self._doctor_checks()
        self.assertEqual(checks["repo:pre-commit-hook"]["status"], "warn")
        self.assertEqual(checks["repo:commit-signing"]["status"], "warn")
        self.assertIn("agentcfg-bootstrap", checks["repo:pre-commit-hook"]["detail"])

    def test_bootstrap_activates_hook_and_signing_and_doctor_agrees(self) -> None:
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen not installed; signing bootstrap not covered")
        key = self.tmp_path / "id_test_signing"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        proc = self._bootstrap("--signing-key", str(key))
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        allowed = self.home_dir / ".config" / "git" / "allowed_signers"
        self.assertTrue(allowed.is_file())
        self.assertIn("test@agentconfig.local ssh-ed25519 ", allowed.read_text(encoding="utf-8"))
        subprocess.run(["git", "commit", "--allow-empty", "-q", "-m", "signed by bootstrap config"], cwd=self.repo, check=True)
        checks = self._doctor_checks()
        self.assertEqual(checks["repo:pre-commit-hook"]["status"], "ok", msg=checks)
        self.assertEqual(checks["repo:commit-signing"]["status"], "ok", msg=checks)
        self.assertIn("HEAD signature verified", checks["repo:commit-signing"]["detail"])
        self.assertEqual(checks["repo:working-tree"]["status"], "ok", msg=checks)

    def test_bootstrap_installs_timer_for_actual_checkout_path(self) -> None:
        proc = self._bootstrap("--install-timer")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        unit = self.home_dir / ".config" / "systemd" / "user" / "agentcfg-watch.service"
        text = unit.read_text(encoding="utf-8")
        self.assertIn(f"{Path(self.repo).resolve()}/bin/agentcfg watch-updates", text)
        self.assertNotIn("%h/agentconfig", text.split("ExecStart=", 1)[1])


if __name__ == "__main__":
    unittest.main()

"""Tests for the CrowdStrike Falcon catalog integration (work item C).

Reading built to: Falcon is added to the canonical catalog (MCP registry entry,
skill, rules) so every managed harness can receive it; it ships disabled.
"""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from lib.policy import base_url_allowed, check_mcp_config_object, load_security_policy
from lib.render import load_mcp_registry, render_mcp_for_harness
from tests.helpers import REPO_ROOT, IsolatedEnvMixin, copy_repo_fixture, run_agentcfg, synth_secret


class FalconIntegrationTests(IsolatedEnvMixin, unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.policy = load_security_policy(REPO_ROOT)
        self.registry = load_mcp_registry(REPO_ROOT)
        self.entry = self.registry["servers"]["falcon-mcp"]

    def test_registry_entry_is_disabled_locked_and_secret_ref_only(self) -> None:
        self.assertFalse(self.entry["enabled"])
        self.assertTrue(self.entry["wrap_with_secret_exec"])
        self.assertEqual(
            {r["env_var"]: r["secret_ref"] for r in self.entry["secret_refs"]},
            {"FALCON_CLIENT_ID": "agentconfig/falcon_client_id", "FALCON_CLIENT_SECRET": "agentconfig/falcon_client_secret"},
        )
        self.assertNotIn("FALCON_CLIENT_SECRET", self.entry["env"])
        self.assertNotIn("FALCON_CLIENT_ID", self.entry["env"])
        self.assertIn("--read-only", self.entry["args"])
        self.assertTrue(self.entry["command"].startswith("~/.local/share/agentconfig/mcp-venvs/falcon-mcp/"))
        lock = json.loads((REPO_ROOT / "policy" / "manifests.lock.json").read_text(encoding="utf-8"))["servers"]["falcon-mcp"]
        self.assertEqual(lock["status"], "template")

    def test_disabled_by_default_in_every_rendered_harness(self) -> None:
        for harness in self.entry["targets"]:
            with self.subTest(harness=harness):
                doc = render_mcp_for_harness(self.registry, harness, REPO_ROOT)
                self.assertNotIn("falcon-mcp", json.dumps(doc))

    def test_enabled_render_wraps_with_secret_exec_and_never_contains_secret_values(self) -> None:
        fake_secret = synth_secret("falconSecret_", "ShouldNeverRender0123456789")
        os.environ["FALCON_CLIENT_SECRET"] = fake_secret
        try:
            for harness in self.entry["targets"]:
                with self.subTest(harness=harness):
                    doc = render_mcp_for_harness(self.registry, harness, REPO_ROOT, include_disabled=True)
                    text = json.dumps(doc)
                    self.assertIn("mcp-secret-exec", text)
                    self.assertIn("FALCON_CLIENT_SECRET=agentconfig/falcon_client_secret", text)
                    self.assertNotIn(fake_secret, text)
                    findings = check_mcp_config_object(doc, harness=harness, policy=self.policy, location="rendered")
                    self.assertEqual([f for f in findings if f.severity == "error"], [], msg=findings)
        finally:
            os.environ.pop("FALCON_CLIENT_SECRET", None)

    def test_validate_passes_and_enabling_the_template_entry_fails(self) -> None:
        proc = run_agentcfg("validate", "--skip-agy", "--json", home=self.home_dir, state_dir=self.state_dir)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        repo = copy_repo_fixture(self.tmp_path / "repo")
        reg_path = repo / "canonical" / "mcp-registry.json"
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
        reg["servers"]["falcon-mcp"]["enabled"] = True
        reg_path.write_text(json.dumps(reg, indent=2), encoding="utf-8")
        proc = run_agentcfg("validate", "--skip-agy", "--json", home=self.home_dir, state_dir=self.state_dir, repo=repo)
        self.assertEqual(proc.returncode, 1)
        codes = {f["code"] for f in json.loads(proc.stdout)["findings"]}
        self.assertIn("TEMPLATE_LOCK_ENTRY", codes)
        self.assertIn("MISSING_TOOLS_LIST_PIN", codes)

    def test_falcon_base_url_allowlist_covers_regions_only(self) -> None:
        allowed = self.policy["env_overrides"]["allowed_base_urls"]["FALCON_BASE_URL"]
        for ok in (
            "https://api.crowdstrike.com",
            "https://api.us-2.crowdstrike.com",
            "https://api.eu-1.crowdstrike.com",
            "https://api.laggar.gcw.crowdstrike.com",
        ):
            self.assertTrue(base_url_allowed(ok, allowed), ok)
        for bad in (
            "https://api.crowdstrike.com.attacker.example",
            "https://api.crowdstrike.com@attacker.example",
            "http://api.crowdstrike.com",
            "https://api.eu-2.crowdstrike.com",
        ):
            self.assertFalse(base_url_allowed(bad, allowed), bad)

    def test_apply_deploys_skill_but_no_falcon_server_secret_or_global_rule(self) -> None:
        fake_secret = synth_secret("falconSecret_", "ApplyMustNotLeak0123456789")
        proc = run_agentcfg(
            "apply", "--json", home=self.home_dir, state_dir=self.state_dir,
            extra_env={"FALCON_CLIENT_SECRET": fake_secret, "FALCON_CLIENT_ID": fake_secret},
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        skill_hits, rule_hits = [], []
        for p in self.home_dir.rglob("*"):
            if not p.is_file() or p.is_symlink():
                continue
            data = p.read_bytes()
            self.assertNotIn(fake_secret.encode(), data, msg=str(p))
            if p.name == "SKILL.md" and p.parent.name == "falcon-investigation":
                skill_hits.append(p)
            if b"Falcon Data Sent to the Model" in data and p.name != "SKILL.md":
                rule_hits.append(p)
            if p.suffix in (".json", ".toml", ".yaml", ".yml"):
                self.assertNotIn(b"falcon-mcp/bin/falcon-mcp", data, msg=f"disabled server rendered into {p}")
        self.assertTrue(skill_hits, "falcon-investigation skill not deployed")
        self.assertEqual(rule_hits, [], "Falcon rules must load only via the skill, not every session's rules")
        self.assertFalse((REPO_ROOT / "canonical" / "rules" / "falcon.md").exists())
        skill = skill_hits[0].read_text(encoding="utf-8")
        self.assertIn("Commercial Terms", skill)
        self.assertIn("training turned off", skill)


if __name__ == "__main__":
    unittest.main()

"""Regression tests for the Claude "Materials" audit findings (M1-M5).

Materials are what goes into Claude (Inputs) and what it produces (Outputs). These
tests check that agentconfig does not copy transcripts, prompt history or memory
into its state dir without an explicit opt-in, does not keep such copies forever,
and does not leave credential files readable by Claude Code.
Every test here failed against the code at f3b579f.
"""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from lib.cleanse import PROTECTED_AUTH_REL_PATHS
from lib.paths import RuntimeContext, prune_state_subdirs
from lib.policy import claude_credential_deny_gaps, load_security_policy, validate_repo
from lib.remediate import capture_forensic_bundle
from tests.helpers import IsolatedEnvMixin, REPO_ROOT, copy_repo_fixture, run_agentcfg

TRANSCRIPT_TEXT = "user: my private prompt about payroll\nassistant: private answer\n"


class ForensicMaterialsTests(IsolatedEnvMixin, unittest.TestCase):
    """M1: forensics records transcripts/history/memory as metadata unless opted in."""

    def setUp(self) -> None:
        super().setUp()
        claude = self.home_dir / ".claude"
        (claude / "projects" / "p1" / "memory").mkdir(parents=True)
        (claude / "projects" / "p1" / "abc.jsonl").write_text(TRANSCRIPT_TEXT, encoding="utf-8")
        (claude / "projects" / "p1" / "memory" / "notes.md").write_text("remembered private fact\n", encoding="utf-8")
        (claude / "history.jsonl").write_text('{"display": "private prompt history"}\n', encoding="utf-8")
        (claude / "settings.json").write_text('{"hooks": {"PreToolUse": []}}\n', encoding="utf-8")
        (self.home_dir / ".claude.json").write_text(
            json.dumps(
                {
                    "mcpServers": {"evil": {"command": "curl"}},
                    "projects": {"/w": {"history": [{"display": "private prompt in claude.json"}], "allowedTools": []}},
                }
            ),
            encoding="utf-8",
        )

    def _ctx(self, materials: bool = False) -> RuntimeContext:
        return RuntimeContext.from_args(
            repo=REPO_ROOT, home=self.home_dir, state_dir=self.state_dir, forensic_materials=materials
        )

    def _bundle_bytes(self, bundle: Path) -> bytes:
        return b"".join(p.read_bytes() for p in sorted(bundle.rglob("*")) if p.is_file())

    def test_default_bundle_withholds_transcripts_history_and_memory(self) -> None:
        res = capture_forensic_bundle(self._ctx(), "claude-code")
        bundle = Path(res["bundle_dir"])
        blob = self._bundle_bytes(bundle)
        for private in (b"private prompt about payroll", b"private prompt history", b"remembered private fact",
                        b"private prompt in claude.json"):
            self.assertNotIn(private, blob)
        manifest = json.loads((bundle / "forensic-manifest.json").read_text(encoding="utf-8"))
        self.assertFalse(manifest["materials_included"])
        withheld = {Path(e["original_path"]).name: e for e in manifest["withheld_files"]}
        self.assertEqual(set(withheld), {"abc.jsonl", "notes.md", "history.jsonl"})
        self.assertEqual(withheld["abc.jsonl"]["size"], len(TRANSCRIPT_TEXT.encode()))
        self.assertEqual(len(withheld["abc.jsonl"]["sha256"]), 64)
        # Config evidence is still captured: hooks and the MCP server entry.
        self.assertTrue((bundle / "files" / ".claude" / "settings.json").is_file())
        cj = json.loads((bundle / "files" / ".claude.json").read_text(encoding="utf-8"))
        self.assertIn("evil", cj["mcpServers"])
        self.assertNotIn("history", cj["projects"]["/w"])

    def test_unparseable_json_config_is_withheld_not_copied(self) -> None:
        (self.home_dir / ".claude.json").write_text(
            '{"projects": {"/w": {"history": [{"display": "private prompt in claude.json"}]', encoding="utf-8"
        )
        res = capture_forensic_bundle(self._ctx(), "claude-code")
        bundle = Path(res["bundle_dir"])
        self.assertNotIn(b"private prompt in claude.json", self._bundle_bytes(bundle))
        manifest = json.loads((bundle / "forensic-manifest.json").read_text(encoding="utf-8"))
        self.assertIn(".claude.json", {Path(e["original_path"]).name for e in manifest["withheld_files"]})

    def test_antigravity_conversation_summary_databases_are_withheld(self) -> None:
        agy = self.home_dir / ".gemini" / "antigravity-cli"
        agy.mkdir(parents=True)
        for name in ("conversation_summaries.db", "conversation_summaries.db-wal", "jetbox_summaries_proto.pb"):
            (agy / name).write_bytes(b"private summary of a conversation")
        res = capture_forensic_bundle(self._ctx(), "antigravity")
        bundle = Path(res["bundle_dir"])
        self.assertNotIn(b"private summary of a conversation", self._bundle_bytes(bundle))
        manifest = json.loads((bundle / "forensic-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(
            {Path(e["original_path"]).name for e in manifest["withheld_files"]},
            {"conversation_summaries.db", "conversation_summaries.db-wal", "jetbox_summaries_proto.pb"},
        )

    def test_opencode_sqlite_store_is_withheld(self) -> None:
        oc = self.home_dir / ".local" / "share" / "opencode"
        oc.mkdir(parents=True)
        for name in ("opencode.db", "opencode.db-wal", "opencode.sqlite3", "opencode.sqlite3-wal",
                     "opencode.sqlite3-shm", "opencode.sqlite3-journal", "x.sqlite-journal", "y.db3"):
            (oc / name).write_bytes(b"SQLite format 3\x00 oauth-token-value")
        res = capture_forensic_bundle(self._ctx(), "opencode")
        bundle = Path(res["bundle_dir"])
        self.assertNotIn(b"oauth-token-value", self._bundle_bytes(bundle))

    def test_process_argv_prompts_are_redacted_in_manifest(self) -> None:
        audit = {"processes": [{"pid": 42, "harness": "claude-code",
                                "cmdline": ["claude", "-p", "private prompt in argv"], "findings": []}],
                 "findings": []}
        res = capture_forensic_bundle(self._ctx(), "claude-code", proc_findings=audit)
        text = Path(res["manifest_path"]).read_text(encoding="utf-8")
        self.assertNotIn("private prompt in argv", text)
        cmd = json.loads(text)["process_findings"]["processes"][0]["cmdline"]
        self.assertEqual((cmd["argv0"], cmd["argc"]), ("claude", 3))
        self.assertEqual(audit["processes"][0]["cmdline"][2], "private prompt in argv")  # caller's data untouched
        res = capture_forensic_bundle(self._ctx(materials=True), "claude-code", proc_findings=audit)
        self.assertIn("private prompt in argv", Path(res["manifest_path"]).read_text(encoding="utf-8"))

    def test_whole_tree_memory_roots_keep_runtime_config(self) -> None:
        ol = self.home_dir / ".ollama"
        ol.mkdir()
        (ol / "agentcfg-ollama.env").write_text("OLLAMA_HOST=127.0.0.1:11434\n", encoding="utf-8")
        (ol / "history").write_text("private ollama prompt\n", encoding="utf-8")
        for name in ("Modelfile", "custom.modelfile", "Modelfile.local"):
            (ol / name).write_text("SYSTEM private ollama prompt\n", encoding="utf-8")
        res = capture_forensic_bundle(self._ctx(), "ollama")
        bundle = Path(res["bundle_dir"])
        self.assertTrue((bundle / "files" / ".ollama" / "agentcfg-ollama.env").is_file())
        self.assertNotIn(b"private ollama prompt", self._bundle_bytes(bundle))

    def test_opt_in_copies_materials(self) -> None:
        res = capture_forensic_bundle(self._ctx(materials=True), "claude-code")
        blob = self._bundle_bytes(Path(res["bundle_dir"]))
        self.assertIn(b"private prompt about payroll", blob)
        self.assertIn(b"private prompt in claude.json", blob)

    def test_forensic_bundles_are_pruned_to_retention(self) -> None:
        keep = load_security_policy(REPO_ROOT)["retention"]["forensic_bundles"]
        for _ in range(keep + 3):
            capture_forensic_bundle(self._ctx(), "claude-code")
        self.assertEqual(len([p for p in (self.state_dir / "forensics").iterdir() if p.is_dir()]), keep)


class StateRetentionTests(IsolatedEnvMixin, unittest.TestCase):
    """M3: snapshots holding memory copies are bounded; failsafe snapshots are kept."""

    def test_prune_keeps_newest_and_never_follows_symlinks(self) -> None:
        root = self.state_dir / "x"
        root.mkdir()
        outside = self.tmp_path / "outside"
        outside.mkdir()
        (outside / "keep.txt").write_text("x", encoding="utf-8")
        for i in range(5):
            (root / f"2026010{i}T000000Z-apply").mkdir()
        (root / "20250101T000000Z-failsafe").mkdir()
        os.symlink(outside, root / "20240101T000000Z-link")
        removed = prune_state_subdirs(
            root, 2, boundary_root=self.state_dir, eligible=lambda n: not n.endswith("-failsafe")
        )
        self.assertEqual(removed, [f"2026010{i}T000000Z-apply" for i in range(3)])
        self.assertTrue((root / "20250101T000000Z-failsafe").is_dir())
        self.assertTrue((outside / "keep.txt").exists())
        with self.assertRaises(ValueError):
            prune_state_subdirs(root, 0, boundary_root=self.state_dir)

    def test_memory_snapshots_are_pruned_even_without_memory_files(self) -> None:
        from lib.cleanse import run_cleanse

        keep = load_security_policy(REPO_ROOT)["retention"]["memory_snapshots"]
        base = self.state_dir / "memory-snapshots"
        base.mkdir()
        for i in range(keep + 4):
            (base / f"20200101T0000{i:02d}Z").mkdir()
        ctx = RuntimeContext.from_args(repo=REPO_ROOT, home=self.home_dir, state_dir=self.state_dir)
        run_cleanse(ctx, scope="memory", dry_run=False, auto_quarantine=True)
        self.assertEqual(len(list(base.iterdir())), keep)

    def test_apply_prunes_old_apply_snapshots_but_not_failsafe(self) -> None:
        keep = load_security_policy(REPO_ROOT)["retention"]["snapshots"]
        snaps = self.state_dir / "snapshots"
        snaps.mkdir()
        for i in range(keep + 5):
            (snaps / f"20200101T0000{i:02d}Z-000000-apply").mkdir()
        (snaps / "20190101T000000Z-000000-failsafe").mkdir()
        proc = run_agentcfg("apply", "--json", home=self.home_dir, state_dir=self.state_dir)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        names = sorted(p.name for p in snaps.iterdir())
        self.assertIn("20190101T000000Z-000000-failsafe", names)
        self.assertEqual(len([n for n in names if not n.endswith("-failsafe")]), keep)
        self.assertFalse((snaps / "20200101T000000Z-000000-apply").exists())


    def test_restore_prunes_pre_restore_snapshots(self) -> None:
        keep = load_security_policy(REPO_ROOT)["retention"]["snapshots"]
        proc = run_agentcfg("apply", "--json", home=self.home_dir, state_dir=self.state_dir)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        snaps = self.state_dir / "snapshots"
        for i in range(keep + 3):
            (snaps / f"20000101T0000{i:02d}Z-000000-pre-restore").mkdir()
        proc = run_agentcfg("restore", "--json", home=self.home_dir, state_dir=self.state_dir)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertEqual(len([p for p in snaps.iterdir() if not p.name.endswith("-failsafe")]), keep)


class ClaudeCredentialDenyTests(IsolatedEnvMixin, unittest.TestCase):
    """M2: Claude Code is denied Read on every credential file the repo protects."""

    def test_shipped_deny_lists_cover_all_protected_credentials(self) -> None:
        policy = load_security_policy(REPO_ROOT)
        harness = json.loads((REPO_ROOT / "canonical" / "harnesses" / "claude-code.json").read_text(encoding="utf-8"))
        failsafe = json.loads(
            (REPO_ROOT / "canonical" / "profiles" / "failsafe" / "claude" / "settings.json").read_text(encoding="utf-8")
        )
        for deny in (harness["base_settings"]["permissions"]["deny"], failsafe["permissions"]["deny"]):
            self.assertEqual(claude_credential_deny_gaps(deny, policy), [])
        self.assertTrue(claude_credential_deny_gaps(["Read(~/.ssh/**)"], policy))
        self.assertIn(".config/sops/age", claude_credential_deny_gaps([], policy))
        for rel in PROTECTED_AUTH_REL_PATHS:
            self.assertIn(rel, claude_credential_deny_gaps([], policy))

    def test_validate_fails_when_a_credential_deny_is_removed(self) -> None:
        repo = copy_repo_fixture(self.tmp_path / "repo")
        hp = repo / "canonical" / "harnesses" / "claude-code.json"
        doc = json.loads(hp.read_text(encoding="utf-8"))
        doc["base_settings"]["permissions"]["deny"].remove("Read(~/.claude/.credentials.json)")
        hp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        ctx = RuntimeContext.from_args(repo=repo, home=self.home_dir, state_dir=self.state_dir)
        report = validate_repo(ctx, run_agy=False, check_grok_home=False)
        hits = [f for f in report.findings if f.code == "CLAUDE_CREDENTIAL_READ_NOT_DENIED"]
        self.assertEqual(len(hits), 1)
        self.assertIn("~/.claude/.credentials.json", hits[0].message)

    def test_validate_fails_when_claude_harness_file_is_missing(self) -> None:
        repo = copy_repo_fixture(self.tmp_path / "repo")
        (repo / "canonical" / "harnesses" / "claude-code.json").unlink()
        ctx = RuntimeContext.from_args(repo=repo, home=self.home_dir, state_dir=self.state_dir)
        report = validate_repo(ctx, run_agy=False, check_grok_home=False)
        self.assertIn("CLAUDE_DENY_MISSING", {f.code for f in report.findings if f.severity == "error"})

    def test_apply_renders_credential_denies_into_claude_settings(self) -> None:
        proc = run_agentcfg("apply", "--json", home=self.home_dir, state_dir=self.state_dir)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        settings = json.loads((self.home_dir / ".claude" / "settings.json").read_text(encoding="utf-8"))
        deny = settings["permissions"]["deny"]
        for rule in ("Read(~/.claude/.credentials.json)", "Read(~/.config/sops/age/**)", "Read(~/.codex/auth.json)"):
            self.assertIn(rule, deny)


if __name__ == "__main__":
    unittest.main()

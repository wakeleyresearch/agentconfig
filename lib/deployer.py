"""Atomic deployment, diffing, integrity verification, and snapshot rollback."""

from __future__ import annotations

import contextlib
import difflib
import fcntl
import os
import shutil
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .formats import (
    FormatError,
    apply_managed_patch,
    dump_by_format,
    dump_json,
    extract_managed_subtree,
    get_dotted,
    parse_by_format,
    parse_json,
)
from .paths import (
    RuntimeContext,
    SafetyError,
    atomic_write_bytes,
    atomic_write_text,
    ensure_safe_dir,
    expand_target_path,
    file_mode,
    prune_state_subdirs,
    safe_target,
    sha256_bytes,
    sha256_file,
)
from .policy import detect_grok_state, load_security_policy, retention_limit, validate_repo
from .render import RenderedTarget, load_targets_manifest, normalize_harness, render_target


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-%f")


@contextlib.contextmanager
def acquire_lock(ctx: RuntimeContext) -> Iterator[Path]:
    """Acquire exclusive flock on runtime_dir/agentcfg.lock."""
    ensure_safe_dir(ctx.runtime_dir, mode=0o700)
    lock_path = ctx.runtime_dir / "agentcfg.lock"
    safe_target(lock_path, boundary_root=ctx.runtime_dir)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError(f"Another agentcfg process holds lock {lock_path}") from exc
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
        yield lock_path
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _git_out(repo_root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=repo_root, capture_output=True, text=True, check=False)


def signing_in_effect(ctx: RuntimeContext) -> bool:
    """True when --require-signed was passed or the repo has commit.gpgsign=true."""
    if ctx.require_signed:
        return True
    if not (ctx.repo_root / ".git").exists():
        return False
    return _git_out(ctx.repo_root, "config", "--bool", "--get", "commit.gpgsign").stdout.strip() == "true"


def verify_git_head(ctx: RuntimeContext) -> tuple[bool, str]:
    """Verify the git HEAD signature whenever signing is in effect.

    Signing is in effect when ``require_signed`` is set or the repository has
    ``commit.gpgsign=true``. Once it is, the check fails closed: an unsigned HEAD,
    a configured-but-missing ``gpg.ssh.allowedSignersFile`` or a failing
    ``git verify-commit`` all reject. A repo with signing off passes with a note.
    """
    git_dir = ctx.repo_root / ".git"
    if not git_dir.exists():
        if ctx.require_signed:
            return False, "Missing .git repository for required commit signature check"
        return True, "no .git directory (skipped)"

    has_head = _git_out(ctx.repo_root, "rev-parse", "--verify", "HEAD")
    if has_head.returncode != 0:
        if ctx.require_signed:
            return False, "Repository has no commits to verify"
        return True, "no commits yet"

    if not signing_in_effect(ctx):
        return True, "commit signing not enabled"

    sig_state = _git_out(ctx.repo_root, "show", "-s", "--format=%G?", "HEAD").stdout.strip()
    if sig_state == "N":
        return False, "HEAD is unsigned but commit signing is in effect (commit.gpgsign=true or --require-signed)"

    allowed_file = _git_out(ctx.repo_root, "config", "--get", "gpg.ssh.allowedSignersFile").stdout.strip()
    if allowed_file and not Path(allowed_file).expanduser().exists():
        return False, f"gpg.ssh.allowedSignersFile {allowed_file!r} does not exist; cannot verify HEAD"

    res = _git_out(ctx.repo_root, "verify-commit", "HEAD")
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or f"git verify-commit HEAD failed (status={sig_state or 'unknown'})").strip()
        return False, detail
    return True, "HEAD signature verified"


# Repository paths whose contents are rendered or executed into harness configs.
RENDERED_INPUT_DIRS = ("canonical", "policy", "targets", "wrappers")


def working_tree_changes(ctx: RuntimeContext) -> list[str]:
    """Return paths where the working tree differs from HEAD.

    Covers modified/deleted/renamed tracked files anywhere in the repo, plus
    untracked AND ignored files under the rendered input directories (the
    renderer copies whole directories such as canonical/skills/, so an ignored
    file there would be deployed without ever being signed).
    """
    if not (ctx.repo_root / ".git").exists():
        return []
    changes: list[str] = []
    tracked = _git_out(ctx.repo_root, "status", "--porcelain=v1", "--untracked-files=no")
    if tracked.returncode != 0:
        return [f"<git status failed: {tracked.stderr.strip()}>"]
    changes.extend(ln for ln in tracked.stdout.splitlines() if ln.strip())
    extra = _git_out(
        ctx.repo_root,
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
        "--ignored=matching",
        "--",
        *RENDERED_INPUT_DIRS,
    )
    if extra.returncode != 0:
        return changes + [f"<git status failed: {extra.stderr.strip()}>"]
    for ln in extra.stdout.splitlines():
        if ln.startswith(("??", "!!")) and ln not in changes:
            changes.append(ln)
    return changes


def _git_head_sha(repo_root: Path) -> str:
    if not (repo_root / ".git").exists():
        return "untracked"
    res = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.strip() if res.returncode == 0 else "unborn"


def _target_boundary(target: dict[str, Any], ctx: RuntimeContext) -> Path:
    if target.get("scope") == "project":
        if ctx.project_dir is None:
            raise ValueError("Project target requires --project <dir>")
        return ctx.project_dir
    return ctx.home_dir


def _resolve_target_path(target: dict[str, Any], ctx: RuntimeContext) -> Path:
    return expand_target_path(
        str(target["path"]),
        home_dir=ctx.home_dir,
        project_dir=ctx.project_dir,
    )


def _read_manifest_grok_flavor(ctx: RuntimeContext) -> str | None:
    mp = ctx.state_dir / "deployed-manifest.json"
    if not mp.exists():
        return None
    try:
        doc = parse_json(mp.read_text(encoding="utf-8"))
        val = doc.get("grok_flavor")
        return str(val) if val in ("xai", "vibekit") else None
    except (FormatError, OSError):
        return None


def _resolve_grok_flavor(targets: list[dict[str, Any]], ctx: RuntimeContext) -> str | None:
    grok_targets = [
        t for t in targets
        if t.get("enabled", True) and normalize_harness(str(t.get("harness", ""))) == "grok"
    ]
    if not grok_targets:
        return ctx.grok_flavor
    if ctx.grok_flavor is not None:
        return ctx.grok_flavor

    grok_state = detect_grok_state(ctx.home_dir)
    if grok_state["has_xai"] and grok_state["has_vibekit"]:
        raise RuntimeError(
            "GROK_FLAVOR_AMBIGUOUS: ~/.grok/ contains both xAI and Vibekit markers; specify --grok-flavor xai|vibekit"
        )
    if grok_state["exists"] and grok_state["ambiguous"]:
        saved = _read_manifest_grok_flavor(ctx)
        if saved is not None:
            return saved
        raise RuntimeError(
            "GROK_FLAVOR_AMBIGUOUS: ~/.grok/ collision risk detected; specify --grok-flavor xai|vibekit"
        )
    if grok_state["has_xai"] and not grok_state["has_vibekit"]:
        return "xai"
    if grok_state["has_vibekit"] and not grok_state["has_xai"]:
        return "vibekit"
    saved = _read_manifest_grok_flavor(ctx)
    if saved is not None:
        return saved
    flavors_in_catalog = {t.get("grok_flavor") for t in grok_targets if t.get("grok_flavor")}
    if len(flavors_in_catalog) > 1:
        raise RuntimeError(
            "GROK_FLAVOR_AMBIGUOUS: multiple Grok flavors configured; specify --grok-flavor xai|vibekit"
        )
    return next(iter(flavors_in_catalog), None)


def _normalize_harness_filter(
    all_targets: list[dict[str, Any]],
    harnesses: set[str] | list[str] | tuple[str, ...] | None,
) -> set[str] | None:
    """Normalize and validate an optional harness filter set."""
    if not harnesses:
        return None
    norm = {normalize_harness(str(h)) for h in harnesses if str(h).strip()}
    if not norm:
        return None
    known = {normalize_harness(str(t.get("harness", ""))) for t in all_targets}
    unknown = sorted(norm - known)
    if unknown:
        raise ValueError(f"Unknown harness(es) {unknown}; choose from {sorted(known)}")
    return norm


def _filter_active_targets(
    targets: list[dict[str, Any]],
    ctx: RuntimeContext,
    only_target_paths: set[str] | None = None,
    harnesses: set[str] | list[str] | tuple[str, ...] | None = None,
    only_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    active_list: list[dict[str, Any]] = []
    norm_harnesses = _normalize_harness_filter(targets, harnesses)
    grok_needed = norm_harnesses is None or "grok" in norm_harnesses
    eff_flavor = _resolve_grok_flavor(targets, ctx) if grok_needed else ctx.grok_flavor

    for t in targets:
        if not t.get("enabled", True):
            continue
        scope = t.get("scope", "global")
        if scope == "project" and ctx.project_dir is None:
            continue
        t_harness = normalize_harness(str(t.get("harness", "")))
        if norm_harnesses is not None and t_harness not in norm_harnesses:
            continue
        if only_ids is not None and str(t.get("id", "")) not in only_ids:
            continue
        if t_harness == "grok":
            t_flavor = t.get("grok_flavor")
            if eff_flavor is not None and t_flavor is not None and t_flavor != eff_flavor:
                continue
        if only_target_paths is not None:
            tp = os.path.abspath(_resolve_target_path(t, ctx))
            if tp not in only_target_paths and not any(q.startswith(tp + "/") for q in only_target_paths):
                continue
        active_list.append(t)
    return active_list


def _wire_git_info_exclude(project_dir: Path, rel_path: str) -> None:
    """Append generated .agents/ exclusions to .git/info/exclude (never .gitignore)."""
    git_entry = project_dir / ".git"
    if not git_entry.exists():
        return
    if git_entry.is_file():
        # Handle git worktrees/submodules where .git points to gitdir.
        txt = git_entry.read_text(encoding="utf-8", errors="ignore").strip()
        if txt.startswith("gitdir:"):
            raw_gd = txt.split(":", 1)[1].strip()
            git_dir = Path(raw_gd) if Path(raw_gd).is_absolute() else (project_dir / raw_gd)
        else:
            return
    else:
        git_dir = git_entry

    info_dir = git_dir / "info"
    exclude_file = info_dir / "exclude"
    safe_target(exclude_file, boundary_root=git_dir)
    ensure_safe_dir(info_dir, mode=0o755, boundary_root=git_dir)

    top_dir = Path(rel_path).parts[0] if Path(rel_path).parts else rel_path
    pattern = f"{top_dir}/" if top_dir.startswith(".agents") else rel_path

    existing_lines: list[str] = []
    if exclude_file.exists():
        existing_lines = exclude_file.read_text(encoding="utf-8").splitlines()
    if pattern in existing_lines:
        return

    new_lines = existing_lines + [pattern]
    atomic_write_text(exclude_file, "\n".join(new_lines) + "\n", mode=0o644, boundary_root=git_dir)


def create_snapshot(
    ctx: RuntimeContext,
    targets: list[dict[str, Any]],
    label: str = "apply",
) -> Path:
    """Snapshot live managed targets, deployed-manifest.json, and memory files."""
    snap_dir = ctx.state_dir / "snapshots" / f"{_utc_stamp()}-{label}"
    ensure_safe_dir(snap_dir, mode=0o700, boundary_root=ctx.state_dir)

    records: list[dict[str, Any]] = []
    for t in targets:
        dest = _resolve_target_path(t, ctx)
        tid = str(t["id"])
        rec: dict[str, Any] = {
            "id": tid,
            "path": str(dest),
            "existed": os.path.lexists(dest),
            "is_dir": False,
            "files": [],
        }
        if os.path.lexists(dest) and not os.path.islink(dest):
            st = os.lstat(dest)
            if stat.S_ISDIR(st.st_mode):
                rec["is_dir"] = True
                rec["dir_mode"] = f"{stat.S_IMODE(st.st_mode):04o}"
                for p in sorted(dest.rglob("*")):
                    if p.is_file() and not p.is_symlink():
                        rel = p.relative_to(dest).as_posix()
                        snap_file = snap_dir / "targets" / tid / rel
                        data = p.read_bytes()
                        atomic_write_bytes(snap_file, data, mode=0o600, boundary_root=snap_dir)
                        rec["files"].append(
                            {
                                "rel": rel,
                                "snap_rel": str(snap_file.relative_to(snap_dir)),
                                "mode": f"{file_mode(p):04o}",
                                "sha256": sha256_bytes(data),
                            }
                        )
            elif stat.S_ISREG(st.st_mode):
                snap_file = snap_dir / "targets" / tid / dest.name
                data = dest.read_bytes()
                atomic_write_bytes(snap_file, data, mode=0o600, boundary_root=snap_dir)
                rec["mode"] = f"{stat.S_IMODE(st.st_mode):04o}"
                rec["snap_rel"] = str(snap_file.relative_to(snap_dir))
                rec["sha256"] = sha256_bytes(data)
        records.append(rec)

    manifest_file = ctx.state_dir / "deployed-manifest.json"
    had_manifest = manifest_file.exists()
    if had_manifest:
        atomic_write_bytes(
            snap_dir / "deployed-manifest.json",
            manifest_file.read_bytes(),
            mode=0o600,
            boundary_root=snap_dir,
        )

    # Snapshot key local memory files if present.
    for rel_pat in (
        ".gemini/GEMINI.md",
        ".claude/projects/*/memory/*.md",
        ".codex/memories/**/*.md",
        ".codex/memories_v2/**/*.md",
        ".config/goose/memory/**/*",
    ):
        for mp in sorted(ctx.home_dir.glob(rel_pat)):
            if mp.is_file() and not mp.is_symlink():
                rel = mp.relative_to(ctx.home_dir)
                atomic_write_bytes(
                    snap_dir / "memory" / rel,
                    mp.read_bytes(),
                    mode=0o600,
                    boundary_root=snap_dir,
                )

    meta = {
        "schema_version": "1.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "label": label,
        "home_dir": str(ctx.home_dir),
        "had_deployed_manifest": had_manifest,
        "targets": records,
    }
    atomic_write_text(snap_dir / "snapshot.json", dump_json(meta), mode=0o600, boundary_root=snap_dir)
    return snap_dir


def _prune_snapshots(ctx: RuntimeContext) -> list[str]:
    """Keep the newest retention.snapshots snapshots (they hold copies of memory files).

    Failsafe snapshots are what `failsafe --restore` returns to, so they are never pruned.
    """
    return prune_state_subdirs(
        ctx.state_dir / "snapshots",
        retention_limit(load_security_policy(ctx.repo_root), "snapshots"),
        boundary_root=ctx.state_dir,
        eligible=lambda name: not name.endswith("-failsafe"),
    )


def _deploy_single_target(
    target: dict[str, Any],
    rendered: RenderedTarget,
    ctx: RuntimeContext,
) -> dict[str, Any]:
    dest = _resolve_target_path(target, ctx)
    boundary = _target_boundary(target, ctx)
    mode = rendered.mode

    if rendered.files is not None:
        # Directory / plugin-bundle deployment.
        safe_target(dest, boundary_root=boundary, allow_dir_target=True)
        dir_mode = int(str(target.get("dir_mode", "0700")), 8)
        ensure_safe_dir(dest, mode=dir_mode, boundary_root=boundary)

        # Clean stale files not in rendered bundle.
        expected_rels = set(rendered.files.keys())
        for existing in sorted(dest.rglob("*"), reverse=True):
            if existing.is_symlink():
                raise SafetyError(f"Symlink found inside bundle directory: {existing}")
            rel = existing.relative_to(dest).as_posix()
            if existing.is_file() and rel not in expected_rels:
                existing.unlink()
            elif existing.is_dir() and not any(existing.iterdir()):
                existing.rmdir()

        file_hashes: dict[str, str] = {}
        for rel, data in sorted(rendered.files.items()):
            fdest = dest / rel
            atomic_write_bytes(fdest, data, mode=mode, boundary_root=boundary)
            file_hashes[rel] = sha256_bytes(data)

        return {
            "id": rendered.target_id,
            "harness": rendered.harness,
            "path": str(dest),
            "scope": target.get("scope", "global"),
            "strategy": rendered.strategy,
            "format": "dir",
            "mode": f"{mode:04o}",
            "files": file_hashes,
        }

    if rendered.strategy == "patch-managed-keys":
        safe_target(dest, boundary_root=boundary, allow_dir_target=False)
        existing_obj: dict[str, Any] = {}
        if os.path.lexists(dest):
            raw_txt = dest.read_text(encoding="utf-8")
            if raw_txt.strip():
                parsed = parse_by_format(raw_txt, rendered.format)
                if not isinstance(parsed, dict):
                    raise FormatError(f"Expected mapping in patched target {dest}")
                existing_obj = parsed
        desired_obj = rendered.patch_data or {}
        managed_keys = list(rendered.managed_keys or [])
        removed_keys = list(rendered.removed_keys or [])
        patched_obj = apply_managed_patch(existing_obj, desired_obj, managed_keys, removed_keys)
        new_bytes = dump_by_format(patched_obj, rendered.format).encode("utf-8")
        atomic_write_bytes(dest, new_bytes, mode=mode, boundary_root=boundary)

        subtree = extract_managed_subtree(patched_obj, managed_keys)
        subtree_sha = sha256_bytes(dump_json(subtree, sort_keys=True).encode("utf-8"))
        return {
            "id": rendered.target_id,
            "harness": rendered.harness,
            "path": str(dest),
            "scope": target.get("scope", "global"),
            "strategy": "patch-managed-keys",
            "format": rendered.format,
            "mode": f"{mode:04o}",
            "managed_keys": managed_keys,
            "removed_keys": removed_keys,
            "subtree_sha256": subtree_sha,
            "sha256": sha256_bytes(new_bytes),
        }

    # Declarative ro target.
    data = rendered.content or b""
    atomic_write_bytes(dest, data, mode=mode, boundary_root=boundary)
    return {
        "id": rendered.target_id,
        "harness": rendered.harness,
        "path": str(dest),
        "scope": target.get("scope", "global"),
        "strategy": rendered.strategy,
        "format": rendered.format,
        "mode": f"{mode:04o}",
        "sha256": sha256_bytes(data),
    }


def apply_targets(
    ctx: RuntimeContext,
    safe: bool = True,
    approve_drift: bool = False,
    failsafe: bool = False,
    only_target_paths: set[str] | None = None,
    harnesses: set[str] | list[str] | tuple[str, ...] | None = None,
    only_ids: set[str] | None = None,
    run_pre_cleanse: bool = True,
) -> dict[str, Any]:
    """Safely validate, snapshot, render, deploy, exclude, and verify targets."""
    from .cleanse import run_cleanse
    from .monitor import watch_updates

    with acquire_lock(ctx):
        sig_ok, sig_msg = verify_git_head(ctx)
        if not sig_ok:
            raise RuntimeError(f"Git HEAD signature verification failed: {sig_msg}")
        dirty_override: dict[str, Any] | None = None
        if signing_in_effect(ctx):
            dirty = working_tree_changes(ctx)
            if dirty and not ctx.allow_dirty:
                shown = "; ".join(dirty[:10]) + (" ..." if len(dirty) > 10 else "")
                raise RuntimeError(
                    "Working tree differs from the verified signed HEAD, so the signature does not cover "
                    f"what would be deployed: {shown}. Commit (signed) or clean the changes, or pass "
                    "--allow-dirty to deploy anyway (recorded in deployed-manifest.json)."
                )
            if dirty:
                dirty_override = {"allowed_by": "--allow-dirty", "changes": dirty}

        all_targets = load_targets_manifest(ctx.repo_root)
        active_targets = _filter_active_targets(
            all_targets,
            ctx,
            only_target_paths=only_target_paths,
            harnesses=harnesses,
            only_ids=only_ids,
        )

        if not approve_drift:
            drift = watch_updates(ctx, update_baseline=False, fast=True)
            if not drift["ok"]:
                reasons = "; ".join(e.get("detail", e.get("type", "drift")) for e in drift.get("events", []) if e.get("severity") == "error")
                raise RuntimeError(f"watch-updates drift gate blocked apply: {reasons}")

        need_grok = any(normalize_harness(str(t.get("harness", ""))) == "grok" for t in active_targets)
        eff_flavor = _resolve_grok_flavor(active_targets, ctx) if need_grok else ctx.grok_flavor
        val_report = validate_repo(
            ctx,
            staged=False,
            run_agy=False,
            check_grok_home=(ctx.grok_flavor is None and eff_flavor is None and need_grok),
        )
        if not val_report.ok:
            errs = "; ".join(f"{e.path}: {e.message}" for e in val_report.errors[:5])
            raise RuntimeError(f"Validation failed before apply: {errs}")

        cleanse_summary: dict[str, Any] | None = None
        if run_pre_cleanse:
            cleanse_summary = run_cleanse(
                ctx,
                scope="config",
                dry_run=not safe,
                auto_quarantine=safe,
                restore_targets=False,
            )

        snap_dir = create_snapshot(ctx, active_targets, label="failsafe" if failsafe else "apply")
        _prune_snapshots(ctx)

        manifest_path = ctx.state_dir / "deployed-manifest.json"
        partial = only_target_paths is not None or bool(harnesses) or only_ids is not None
        deployed_map: dict[str, Any] = {}
        old_grok_flavor: str | None = None
        if partial and manifest_path.exists():
            try:
                old_manifest = parse_json(manifest_path.read_text(encoding="utf-8"))
                deployed_map = dict(old_manifest.get("targets") or {})
                old_grok_flavor = old_manifest.get("grok_flavor")
            except (FormatError, OSError):
                deployed_map = {}

        applied_ids: list[str] = []
        try:
            for t in active_targets:
                rendered = render_target(t, ctx, failsafe=failsafe)
                rec = _deploy_single_target(t, rendered, ctx)
                deployed_map[rendered.target_id] = rec
                applied_ids.append(rendered.target_id)
                if rendered.repo_exclude and ctx.project_dir is not None:
                    _wire_git_info_exclude(ctx.project_dir, str(t["path"]))

            manifest_obj = {
                "schema_version": "1.0",
                "deployed_at": datetime.now(timezone.utc).isoformat(),
                "git_head": _git_head_sha(ctx.repo_root),
                "failsafe": failsafe,
                "grok_flavor": eff_flavor or old_grok_flavor,
                "home_dir": str(ctx.home_dir),
                "targets": deployed_map,
            }
            if dirty_override is not None:
                manifest_obj["dirty_tree_override"] = dirty_override
            atomic_write_text(
                manifest_path,
                dump_json(manifest_obj),
                mode=0o600,
                boundary_root=ctx.state_dir,
            )

            v_res = verify_deployed(ctx, only_ids=set(applied_ids) if partial else None)
            if not v_res["ok"]:
                raise RuntimeError(f"Post-apply verification failed: {v_res['issues']}")
        except Exception:
            # Automatic panic-safe rollback from snapshot.
            restore_snapshot(ctx, snapshot_id=snap_dir.name, take_pre_snapshot=False)
            raise

        return {
            "ok": True,
            "applied_ids": applied_ids,
            "snapshot_id": snap_dir.name,
            "manifest_path": str(manifest_path),
            "git_sig": sig_msg,
            "dirty_tree_override": dirty_override,
            "cleanse": cleanse_summary,
        }


def verify_deployed(
    ctx: RuntimeContext,
    only_ids: set[str] | None = None,
    harnesses: set[str] | list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Verify SHA-256 hashes (full or managed subtree) and POSIX permissions against deployed-manifest.json."""
    manifest_path = ctx.state_dir / "deployed-manifest.json"
    if not manifest_path.exists():
        return {"ok": False, "has_manifest": False, "issues": ["deployed-manifest.json missing"]}

    doc = parse_json(manifest_path.read_text(encoding="utf-8"))
    targets = doc.get("targets", {})
    norm_harnesses = {normalize_harness(str(h)) for h in harnesses if str(h).strip()} if harnesses else None
    issues: list[dict[str, str]] = []
    checked = 0

    for tid, rec in sorted(targets.items()):
        if only_ids is not None and tid not in only_ids:
            continue
        if not isinstance(rec, dict):
            continue
        if norm_harnesses is not None and normalize_harness(str(rec.get("harness", ""))) not in norm_harnesses:
            continue
        checked += 1
        dest = Path(rec["path"])
        strategy = rec.get("strategy", "ro")
        expected_mode = int(str(rec.get("mode", "0444")), 8)

        if not os.path.lexists(dest):
            issues.append({"id": tid, "path": str(dest), "issue": "missing target"})
            continue
        if os.path.islink(dest):
            issues.append({"id": tid, "path": str(dest), "issue": "target replaced by symlink"})
            continue

        if strategy == "plugin-bundle" or rec.get("format") == "dir":
            if not dest.is_dir():
                issues.append({"id": tid, "path": str(dest), "issue": "expected directory"})
                continue
            expected_files: dict[str, str] = rec.get("files", {})
            actual_files: dict[str, Path] = {}
            for p in sorted(dest.rglob("*")):
                if os.path.islink(p):
                    issues.append({"id": tid, "path": str(p), "issue": "symlink inside bundle dir"})
                    continue
                if p.is_file():
                    actual_files[p.relative_to(dest).as_posix()] = p
            if set(actual_files.keys()) != set(expected_files.keys()):
                issues.append(
                    {
                        "id": tid,
                        "path": str(dest),
                        "issue": f"bundle file mismatch: expected {sorted(expected_files)}, got {sorted(actual_files)}",
                    }
                )
                continue
            for rel, fp in actual_files.items():
                actual_mode = file_mode(fp)
                if actual_mode != expected_mode:
                    issues.append({"id": tid, "path": str(fp), "issue": f"mode {actual_mode:04o} != {expected_mode:04o}"})
                actual_sha = sha256_file(fp)
                if actual_sha != expected_files[rel]:
                    issues.append({"id": tid, "path": str(fp), "issue": "sha256 drift"})
            continue

        actual_mode = file_mode(dest)
        if actual_mode != expected_mode:
            issues.append(
                {
                    "id": tid,
                    "path": str(dest),
                    "issue": f"mode {actual_mode:04o} != {expected_mode:04o}",
                }
            )

        if strategy == "patch-managed-keys":
            fmt = str(rec.get("format", "json"))
            managed_keys = list(rec.get("managed_keys") or [])
            removed_keys = list(rec.get("removed_keys") or [])
            try:
                parsed = parse_by_format(dest.read_text(encoding="utf-8"), fmt)
            except (FormatError, UnicodeDecodeError, OSError) as exc:
                issues.append({"id": tid, "path": str(dest), "issue": f"parse error: {exc}"})
                continue
            if not isinstance(parsed, dict):
                issues.append({"id": tid, "path": str(dest), "issue": "root is not a mapping"})
                continue
            sentinel = object()
            for rkey in removed_keys:
                if get_dotted(parsed, rkey, sentinel) is not sentinel:
                    issues.append({"id": tid, "path": str(dest), "issue": f"deprecated key {rkey!r} present"})
            subtree = extract_managed_subtree(parsed, managed_keys)
            actual_sub_sha = sha256_bytes(dump_json(subtree, sort_keys=True).encode("utf-8"))
            if actual_sub_sha != rec.get("subtree_sha256"):
                issues.append({"id": tid, "path": str(dest), "issue": "managed subtree sha256 drift"})
        else:
            actual_sha = sha256_file(dest)
            if actual_sha != rec.get("sha256"):
                issues.append({"id": tid, "path": str(dest), "issue": "sha256 drift"})

    return {
        "ok": len(issues) == 0,
        "has_manifest": True,
        "checked": checked,
        "issues": issues,
    }


def diff_targets(
    ctx: RuntimeContext,
    failsafe: bool = False,
    harnesses: set[str] | list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Render targets in memory and return unified diffs against live paths."""
    all_targets = load_targets_manifest(ctx.repo_root)
    active = _filter_active_targets(all_targets, ctx, harnesses=harnesses)
    diffs: list[dict[str, Any]] = []

    for t in active:
        rendered = render_target(t, ctx, failsafe=failsafe)
        dest = _resolve_target_path(t, ctx)

        if rendered.files is not None:
            for rel, new_bytes in sorted(rendered.files.items()):
                fdest = dest / rel
                old_txt = fdest.read_text(encoding="utf-8", errors="replace") if fdest.is_file() else ""
                new_txt = new_bytes.decode("utf-8", errors="replace")
                if old_txt != new_txt:
                    udiff = "".join(
                        difflib.unified_diff(
                            old_txt.splitlines(keepends=True),
                            new_txt.splitlines(keepends=True),
                            fromfile=f"live:{fdest}",
                            tofile=f"rendered:{rendered.target_id}/{rel}",
                        )
                    )
                    diffs.append({"id": rendered.target_id, "path": str(fdest), "changed": True, "diff": udiff})
            continue

        old_txt = dest.read_text(encoding="utf-8", errors="replace") if dest.is_file() else ""
        if rendered.strategy == "patch-managed-keys":
            existing_obj: dict[str, Any] = {}
            if old_txt.strip():
                try:
                    parsed = parse_by_format(old_txt, rendered.format)
                    if isinstance(parsed, dict):
                        existing_obj = parsed
                except FormatError:
                    existing_obj = {}
            patched = apply_managed_patch(
                existing_obj,
                rendered.patch_data or {},
                list(rendered.managed_keys or []),
                list(rendered.removed_keys or []),
            )
            new_txt = dump_by_format(patched, rendered.format)
        else:
            new_txt = (rendered.content or b"").decode("utf-8", errors="replace")

        changed = old_txt != new_txt
        udiff = ""
        if changed:
            udiff = "".join(
                difflib.unified_diff(
                    old_txt.splitlines(keepends=True),
                    new_txt.splitlines(keepends=True),
                    fromfile=f"live:{dest}",
                    tofile=f"rendered:{rendered.target_id}",
                )
            )
        diffs.append({"id": rendered.target_id, "path": str(dest), "changed": changed, "diff": udiff})

    return {
        "ok": True,
        "has_changes": any(d["changed"] for d in diffs),
        "changed_count": sum(1 for d in diffs if d["changed"]),
        "diffs": diffs,
    }


def _snapshot_rel_ok(rel: Any) -> bool:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        return False
    parts = Path(rel).parts
    return bool(parts) and not any(p in ("..", ".", "") for p in parts)


def _parse_mode(raw: Any) -> int:
    mode = int(str(raw), 8)
    if mode & ~0o777:
        raise ValueError(f"mode {raw!r} has bits outside 0777")
    return mode


def _read_snapshot_blob(snap_dir: Path, rec: dict[str, Any]) -> bytes:
    """Read a snapshot blob, refusing anything outside snap_dir or reached via a symlink."""
    blob = snap_dir / str(rec["snap_rel"])
    safe_target(blob, boundary_root=snap_dir)
    data = blob.read_bytes()
    expected = rec.get("sha256")
    if expected and sha256_bytes(data) != expected:
        raise RuntimeError(f"Snapshot blob checksum mismatch: {blob}")
    return data


def _validate_snapshot_records(
    ctx: RuntimeContext,
    snap_dir: Path,
    meta: dict[str, Any],
) -> list[tuple[dict[str, Any], Path, Path]]:
    """Check every snapshot record against the CURRENT targets manifest.

    A record is accepted only when its id names a current target and its path is
    exactly where that target resolves for this context. Each path must also pass
    the ``safe_target`` boundary check, and blob/rel paths must stay inside the
    snapshot. Any failure aborts the restore before a single byte changes.
    """
    expected: dict[str, tuple[Path, Path]] = {}
    for t in load_targets_manifest(ctx.repo_root):
        if t.get("scope", "global") == "project" and ctx.project_dir is None:
            continue
        try:
            expected[str(t["id"])] = (_resolve_target_path(t, ctx), _target_boundary(t, ctx))
        except (KeyError, ValueError):
            continue

    records = meta.get("targets", [])
    if not isinstance(records, list):
        raise RuntimeError("Snapshot metadata 'targets' is not a list")

    plan: list[tuple[dict[str, Any], Path, Path]] = []
    for rec in records:
        if not isinstance(rec, dict):
            raise RuntimeError("Snapshot record is not an object")
        tid = str(rec.get("id", ""))
        raw_path = rec.get("path")
        if tid not in expected:
            raise RuntimeError(f"Snapshot record {tid!r} does not name a current target; refusing restore")
        dest, boundary = expected[tid]
        if not isinstance(raw_path, str) or Path(os.path.abspath(raw_path)) != Path(os.path.abspath(dest)):
            raise RuntimeError(
                f"Snapshot record {tid!r} path {raw_path!r} does not match target path {dest}; refusing restore"
            )
        try:
            safe_target(dest, boundary_root=boundary, allow_dir_target=True)
            if rec.get("existed"):
                if rec.get("is_dir"):
                    _parse_mode(rec.get("dir_mode", "0700"))
                    files = rec.get("files", [])
                    if not isinstance(files, list):
                        raise SafetyError("files is not a list")
                    for f in files:
                        if not isinstance(f, dict) or not _snapshot_rel_ok(f.get("rel")) or not _snapshot_rel_ok(f.get("snap_rel")):
                            raise SafetyError(f"unsafe file entry {f!r}")
                        _parse_mode(f.get("mode"))
                        safe_target(dest / f["rel"], boundary_root=boundary)
                        safe_target(snap_dir / f["snap_rel"], boundary_root=snap_dir)
                else:
                    if not _snapshot_rel_ok(rec.get("snap_rel")):
                        raise SafetyError(f"unsafe snap_rel {rec.get('snap_rel')!r}")
                    _parse_mode(rec.get("mode"))
                    safe_target(snap_dir / rec["snap_rel"], boundary_root=snap_dir)
        except (SafetyError, ValueError, TypeError) as exc:
            raise RuntimeError(f"Snapshot record {tid!r} rejected: {exc}") from exc
        plan.append((rec, dest, boundary))
    return plan


def restore_snapshot(
    ctx: RuntimeContext,
    snapshot_id: str | None = None,
    take_pre_snapshot: bool = True,
) -> dict[str, Any]:
    """Restore live targets from a named or latest snapshot."""
    snaps_root = ctx.state_dir / "snapshots"
    if not snaps_root.exists():
        raise RuntimeError(f"No snapshots directory found at {snaps_root}")

    if snapshot_id:
        if "/" in snapshot_id or "\\" in snapshot_id or snapshot_id in (".", "..") or snapshot_id.startswith("."):
            raise RuntimeError(f"Invalid snapshot id: {snapshot_id!r}")
        snap_dir = snaps_root / snapshot_id
    else:
        candidates = sorted(d for d in snaps_root.iterdir() if d.is_dir() and (d / "snapshot.json").exists())
        if not candidates:
            raise RuntimeError(f"No snapshots found under {snaps_root}")
        snap_dir = candidates[-1]

    meta_file = snap_dir / "snapshot.json"
    if not meta_file.exists():
        raise RuntimeError(f"Snapshot metadata missing: {meta_file}")
    meta = parse_json(meta_file.read_text(encoding="utf-8"))
    if not isinstance(meta, dict):
        raise RuntimeError(f"Snapshot metadata is not an object: {meta_file}")

    # snapshot.json lives in the same-UID-writable state dir, so treat every record
    # as untrusted: validate ALL of them before deleting or writing anything.
    plan = _validate_snapshot_records(ctx, snap_dir, meta)

    if take_pre_snapshot:
        all_targets = load_targets_manifest(ctx.repo_root)
        active = [t for t in all_targets if t.get("enabled", True) and (t.get("scope", "global") != "project" or ctx.project_dir is not None)]
        create_snapshot(ctx, active, label="pre-restore")

    restored: list[str] = []
    removed: list[str] = []
    for rec, dest, boundary in plan:
        if not rec.get("existed"):
            if os.path.lexists(dest) and not os.path.islink(dest):
                if dest.is_dir():
                    shutil.rmtree(dest)
                else:
                    dest.unlink()
                removed.append(str(dest))
            continue

        if rec.get("is_dir"):
            dir_mode = int(str(rec.get("dir_mode", "0700")), 8)
            ensure_safe_dir(dest, mode=dir_mode, boundary_root=boundary)
            snap_rels = {f["rel"] for f in rec.get("files", [])}
            for p in sorted(dest.rglob("*"), reverse=True):
                if p.is_file() and p.relative_to(dest).as_posix() not in snap_rels:
                    p.unlink()
            for f in rec.get("files", []):
                fdest = dest / f["rel"]
                data = _read_snapshot_blob(snap_dir, f)
                atomic_write_bytes(fdest, data, mode=int(str(f["mode"]), 8), boundary_root=boundary)
            restored.append(str(dest))
        else:
            data = _read_snapshot_blob(snap_dir, rec)
            atomic_write_bytes(dest, data, mode=int(str(rec["mode"]), 8), boundary_root=boundary)
            restored.append(str(dest))

    manifest_dest = ctx.state_dir / "deployed-manifest.json"
    snap_manifest = snap_dir / "deployed-manifest.json"
    if meta.get("had_deployed_manifest") and snap_manifest.exists():
        atomic_write_bytes(manifest_dest, snap_manifest.read_bytes(), mode=0o600, boundary_root=ctx.state_dir)
    elif not meta.get("had_deployed_manifest") and manifest_dest.exists():
        manifest_dest.unlink()

    # Pre-restore snapshots count against the same cap; prune only after the restore is done.
    _prune_snapshots(ctx)

    return {
        "ok": True,
        "snapshot_id": snap_dir.name,
        "restored": restored,
        "removed": removed,
    }

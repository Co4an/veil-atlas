from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from .config import AtlasConfig, cache_dir, find_repo_root, is_ignored_rel, load_config, match_any_glob
from .drift import run_drift_check
from .index import AtlasIndex
from .invariants import match_invariants, run_static_invariant_checks


def _session_file(repo_root: Path, conversation_id: str, config: AtlasConfig) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", conversation_id or "default")
    d = cache_dir(repo_root, config) / "sessions"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{safe}.json"


def _to_rel(repo_root: Path, raw_path: str) -> str:
    p = Path(raw_path)
    if p.is_absolute():
        try:
            p = p.resolve().relative_to(repo_root.resolve())
        except ValueError:
            return str(p)
    return str(p).replace("\\", "/").lstrip("./")


def handle_post_edit(payload: dict[str, Any], repo_root: Path) -> dict[str, Any]:
    tool_call = payload.get("toolCall") or {}
    args = tool_call.get("args") or {}
    raw_path = args.get("Path") or args.get("path") or args.get("TargetFile") or ""
    if not raw_path:
        return {}
    cfg = load_config(repo_root)
    rel = _to_rel(repo_root, str(raw_path))
    if is_ignored_rel(rel, cfg):
        return {}

    # Incremental 1-file index refresh (fast, <50ms)
    with AtlasIndex(repo_root) as idx:
        idx.ensure_fresh(single_path=rel)

    conv_id = str(payload.get("conversationId", "default"))
    sfile = _session_file(repo_root, conv_id, cfg)
    pending: list[str] = []
    if sfile.is_file():
        try:
            pending = json.loads(sfile.read_text("utf-8"))
        except Exception:
            pending = []
    if rel not in pending:
        pending.append(rel)
    sfile.write_text(json.dumps(pending, ensure_ascii=False), encoding="utf-8")
    return {}


def _should_run_drift(pending: list[str], cfg: AtlasConfig, idx: AtlasIndex) -> bool:
    if not cfg.drift_checks:
        return False
    triggers = cfg.hooks.drift_trigger_paths
    if triggers:
        return any(match_any_glob(p, triggers) for p in pending)
    # Auto-detect: trigger drift if any edited file holds anchors watched by drift_checks
    watched_kinds = {dc.kind for dc in cfg.drift_checks if dc.kind}
    if not watched_kinds:
        return False
    ph_files = ",".join("?" for _ in pending)
    ph_kinds = ",".join("?" for _ in watched_kinds)
    row = idx.conn.execute(
        f"SELECT 1 FROM anchors WHERE file_path IN ({ph_files}) AND kind IN ({ph_kinds}) LIMIT 1",
        (*pending, *watched_kinds),
    ).fetchone()
    return row is not None


def handle_pre_invoke(payload: dict[str, Any], repo_root: Path) -> dict[str, Any]:
    cfg = load_config(repo_root)
    conv_id = str(payload.get("conversationId", "default"))
    sfile = _session_file(repo_root, conv_id, cfg)
    if not sfile.is_file():
        return {}
    try:
        pending: list[str] = json.loads(sfile.read_text("utf-8"))
    except Exception:
        pending = []
    try:
        sfile.unlink()
    except OSError:
        pass

    if not pending:
        return {}

    notes: list[str] = []
    matched_invs = match_invariants(repo_root, pending, config=cfg)
    for inv in matched_invs[:4]:
        verify_part = f" (Verify: {inv.verify_cmd})" if inv.verify_cmd else ""
        notes.append(f"[{inv.severity.upper()} {inv.id}] {inv.rule}{verify_part}")

    static_findings = run_static_invariant_checks(repo_root, pending, config=cfg)
    for f in static_findings:
        notes.append(f"[STATIC ERROR {f.invariant_id}] {f.file_path}:{f.line}: {f.message}")

    if cfg.drift_checks:
        with AtlasIndex(repo_root) as idx:
            if _should_run_drift(pending, cfg, idx):
                d = run_drift_check(idx, category="all")
                for err in d["errors"][:5]:
                    notes.append(f"[DRIFT ERROR] {err}")

    if not notes:
        return {}

    msg = "[veil-atlas JIT guard for edited files: " + ", ".join(pending) + "]\n" + "\n".join(notes)
    return {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": msg,
                }
            }
        ]
    }


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    mode = args[0] if args else ""
    try:
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
        hint = payload.get("cwd") or ((payload.get("workspacePaths") or [None])[0])
        repo_root = find_repo_root(hint)
        if mode == "post-edit":
            out = handle_post_edit(payload, repo_root)
        elif mode == "pre-invoke":
            out = handle_pre_invoke(payload, repo_root)
        else:
            out = {}
    except Exception as exc:
        print(f"[veil-atlas-hook] fail-open on error ({mode}): {exc}", file=sys.stderr)
        out = {}

    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

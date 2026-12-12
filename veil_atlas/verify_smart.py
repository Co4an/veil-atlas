from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from .config import VerifyRule, load_config, match_any_glob
from .drift import run_drift_check
from .index import AtlasIndex


def detect_changed_files(repo_root: Path) -> list[str]:
    changed: set[str] = set()
    for cmd in (
        ["git", "-C", str(repo_root), "diff", "--name-only", "HEAD"],
        ["git", "-C", str(repo_root), "diff", "--name-only", "--cached"],
        ["git", "-C", str(repo_root), "ls-files", "--others", "--exclude-standard"],
    ):
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                p = line.strip().replace("\\", "/")
                if p:
                    changed.add(p)
    return sorted(changed)


def _drift_cmd_for_repo(repo_root: Path) -> list[str]:
    sub_bin = repo_root / "tools" / "veil-atlas" / "bin" / "veil-atlas"
    if sub_bin.is_file():
        return ["./tools/veil-atlas/bin/veil-atlas", "drift"]
    local_bin = repo_root / "bin" / "veil-atlas"
    if local_bin.is_file():
        return ["./bin/veil-atlas", "drift"]
    return ["veil-atlas", "drift"]


def select_verify_plan(repo_root: Path, files: list[str] | None = None) -> dict[str, Any]:
    cfg = load_config(repo_root)
    touched = files if files is not None else detect_changed_files(repo_root)
    commands: list[list[str]] = []
    reasons: list[str] = []

    def add_cmd(cmd: list[str], reason: str) -> None:
        if cmd and cmd not in commands:
            commands.append(cmd)
            reasons.append(f"{' '.join(cmd)} <- {reason}")

    if cfg.verify_always_drift:
        add_cmd(_drift_cmd_for_repo(repo_root), cfg.verify_drift_reason)

    if not touched or not cfg.verify_rules:
        return {"changed_files": touched, "commands": commands, "reasons": reasons}

    matched: list[tuple[int, VerifyRule]] = []
    for idx, rule in enumerate(cfg.verify_rules):
        if not rule.match or not rule.command:
            continue
        hit = False
        for raw_f in touched:
            p = raw_f.replace("\\", "/").lstrip("./")
            if match_any_glob(p, rule.match) and not (rule.exclude and match_any_glob(p, rule.exclude)):
                hit = True
                break
        if hit:
            matched.append((idx, rule))

    selected_ids = {rule.id for _, rule in matched if rule.id}
    final_rules = [
        (idx, rule)
        for idx, rule in matched
        if not any(sid in selected_ids for sid in rule.skip_if_selected)
    ]
    final_rules.sort(key=lambda pair: (pair[1].priority, pair[0]))

    for _, rule in final_rules:
        add_cmd(rule.command, rule.reason or f"{rule.id} matched")

    return {"changed_files": touched, "commands": commands, "reasons": reasons}


def run_smart_verify(repo_root: Path, run: bool = False, files: list[str] | None = None) -> dict[str, Any]:
    plan = select_verify_plan(repo_root, files=files)
    if not run:
        return {"executed": False, "status": "DRY_RUN", **plan, "results": []}

    results: list[dict[str, Any]] = []
    overall_ok = True
    for cmd in plan["commands"]:
        if len(cmd) >= 2 and cmd[1] == "drift" and cmd[0].endswith("veil-atlas"):
            with AtlasIndex(repo_root) as idx:
                d = run_drift_check(idx)
            ok = d["status"] == "OK"
            results.append({"command": " ".join(cmd), "exit_code": 0 if ok else 1, "output": d})
            if not ok:
                overall_ok = False
                break
            continue

        proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, check=False)
        out = (proc.stdout + ("\n" + proc.stderr if proc.stderr else "")).strip()
        tail = "\n".join(out.splitlines()[-40:])
        results.append({"command": " ".join(cmd), "exit_code": proc.returncode, "output": tail})
        if proc.returncode != 0:
            overall_ok = False
            break

    return {
        "executed": True,
        "status": "OK" if overall_ok else "FAIL",
        **plan,
        "results": results,
    }

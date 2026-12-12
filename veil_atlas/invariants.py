from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .config import AtlasConfig, invariants_path, iter_repo_files, load_config, match_any_glob


@dataclass
class Invariant:
    id: str
    severity: str
    paths: list[str]
    symbols: list[str]
    verify_cmd: str
    rule: str
    why: str


@dataclass
class StaticCheck:
    id: str
    type: str  # forbidden_regex | required_all
    severity: str = "error"  # error | warning
    paths: list[str] = field(default_factory=list)
    pattern: str = ""
    skip_comments: bool = True
    when_contains: str = ""
    must_contain: list[str] = field(default_factory=list)
    case_insensitive: bool = False
    message: str = ""


@dataclass
class StaticFinding:
    invariant_id: str
    severity: str  # error | warning
    file_path: str
    line: int
    message: str


def _load_raw_invariants_toml(repo_root: Path, config: AtlasConfig | None = None) -> dict:
    cfg = config if config is not None else load_config(repo_root)
    p = invariants_path(repo_root, cfg)
    if not p.is_file():
        return {}
    try:
        with p.open("rb") as f:
            return tomllib.load(f)
    except Exception:
        return {}


def load_invariants(repo_root: Path, config: AtlasConfig | None = None) -> list[Invariant]:
    data = _load_raw_invariants_toml(repo_root, config)
    out: list[Invariant] = []
    for item in data.get("invariant", []):
        out.append(
            Invariant(
                id=str(item.get("id", "")),
                severity=str(item.get("severity", "high")),
                paths=[str(x) for x in item.get("paths", [])],
                symbols=[str(x) for x in item.get("symbols", [])],
                verify_cmd=str(item.get("verify_cmd", "")),
                rule=str(item.get("rule", "")),
                why=str(item.get("why", "")),
            )
        )
    return out


def load_static_checks(repo_root: Path, config: AtlasConfig | None = None) -> list[StaticCheck]:
    data = _load_raw_invariants_toml(repo_root, config)
    out: list[StaticCheck] = []
    for item in data.get("static_check", []):
        out.append(
            StaticCheck(
                id=str(item.get("id", "")),
                type=str(item.get("type", "forbidden_regex")),
                severity=str(item.get("severity", "error")),
                paths=[str(x) for x in item.get("paths", [])],
                pattern=str(item.get("pattern", "")),
                skip_comments=bool(item.get("skip_comments", True)),
                when_contains=str(item.get("when_contains", "")),
                must_contain=[str(x) for x in item.get("must_contain", [])],
                case_insensitive=bool(item.get("case_insensitive", False)),
                message=str(item.get("message", "")),
            )
        )
    return out


def match_invariants(
    repo_root: Path,
    rel_paths: Iterable[str],
    symbol_name: str | None = None,
    config: AtlasConfig | None = None,
) -> list[Invariant]:
    invs = load_invariants(repo_root, config)
    paths_list = [p.replace("\\", "/").lstrip("./") for p in rel_paths]
    matched: list[Invariant] = []
    for inv in invs:
        if not any(match_any_glob(p, inv.paths) for p in paths_list):
            continue
        if symbol_name and inv.symbols:
            short = symbol_name.split("::")[-1].split(".")[-1]
            if symbol_name not in inv.symbols and short not in inv.symbols:
                continue
        matched.append(inv)
    return matched


def _resolve_check_files(
    repo_root: Path,
    checks: list[StaticCheck],
    target_paths: Iterable[str] | None,
    config: AtlasConfig,
) -> list[str]:
    if target_paths is not None:
        return sorted({p.replace("\\", "/").lstrip("./") for p in target_paths})

    exact: set[str] = set()
    has_glob = False
    for chk in checks:
        for pat in chk.paths:
            if any(ch in pat for ch in "*?["):
                has_glob = True
            else:
                exact.add(pat.replace("\\", "/").lstrip("./"))

    if not has_glob:
        return sorted(exact)

    all_pats = [pat for chk in checks for pat in chk.paths]
    matched: set[str] = set(exact)
    for _, rel, _ in iter_repo_files(repo_root, config):
        if match_any_glob(rel, all_pats):
            matched.add(rel)
    return sorted(matched)


def run_static_invariant_checks(
    repo_root: Path,
    target_paths: Iterable[str] | None = None,
    config: AtlasConfig | None = None,
) -> list[StaticFinding]:
    cfg = config if config is not None else load_config(repo_root)
    checks = load_static_checks(repo_root, cfg)
    if not checks:
        return []

    candidate_files = _resolve_check_files(repo_root, checks, target_paths, cfg)
    findings: list[StaticFinding] = []

    for rel in candidate_files:
        abs_p = repo_root / rel
        if not abs_p.is_file():
            continue
        applicable = [c for c in checks if c.paths and match_any_glob(rel, c.paths)]
        if not applicable:
            continue

        txt = abs_p.read_text("utf-8", errors="replace")
        lines = txt.splitlines()

        for chk in applicable:
            if chk.type == "forbidden_regex" and chk.pattern:
                flags = re.IGNORECASE if chk.case_insensitive else 0
                pat = re.compile(chk.pattern, flags)
                for idx, line in enumerate(lines, start=1):
                    if chk.skip_comments:
                        stripped = line.strip()
                        if stripped.startswith("//") or stripped.startswith("*") or stripped.startswith("/*") or stripped.startswith("#"):
                            continue
                    m = pat.search(line)
                    if m:
                        msg = chk.message.format(match=m.group(0), file=rel, line=idx) if chk.message else f"Forbidden pattern matched: {m.group(0)}"
                        findings.append(
                            StaticFinding(
                                invariant_id=chk.id,
                                severity=chk.severity,
                                file_path=rel,
                                line=idx,
                                message=msg,
                            )
                        )
            elif chk.type == "required_all":
                haystack = txt.lower() if chk.case_insensitive else txt
                if chk.when_contains:
                    needle = chk.when_contains.lower() if chk.case_insensitive else chk.when_contains
                    if needle not in haystack:
                        continue
                missing = []
                for req in chk.must_contain:
                    req_cmp = req.lower() if chk.case_insensitive else req
                    if req_cmp not in haystack:
                        missing.append(req)
                if missing:
                    msg = chk.message.format(missing=", ".join(missing), file=rel) if chk.message else f"Missing required tokens: {', '.join(missing)}"
                    findings.append(
                        StaticFinding(
                            invariant_id=chk.id,
                            severity=chk.severity,
                            file_path=rel,
                            line=1,
                            message=msg,
                        )
                    )

    return findings

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .config import EXT_TO_LANG, AtlasConfig, invariants_path, iter_repo_files, load_config, match_any_glob
from .parser import parse_file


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
    type: str  # forbidden_regex | required_all | forbidden_unless_contains
    severity: str = "error"  # error | warning
    paths: list[str] = field(default_factory=list)
    exclude_paths: list[str] = field(default_factory=list)
    pattern: str = ""
    skip_comments: bool = True
    skip_test_blocks: bool = False
    in_symbol: str = ""
    context_lines: int = 0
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
                exclude_paths=[str(x) for x in item.get("exclude_paths", [])],
                pattern=str(item.get("pattern", "")),
                skip_comments=bool(item.get("skip_comments", True)),
                skip_test_blocks=bool(item.get("skip_test_blocks", False)),
                in_symbol=str(item.get("in_symbol", "")),
                context_lines=int(item.get("context_lines", 0)),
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


_ATTR_LINE_RE = re.compile(
    r"^\s*(?:@|(?:#\[)|(?:__attribute__)|(?:[A-Z][A-Z0-9_]{2,}(?:\s*\([^)]*\))?\s*$))"
)


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return (
        stripped.startswith("//")
        or stripped.startswith("*")
        or stripped.startswith("/*")
        or (
            stripped.startswith("#")
            and not stripped.startswith(("#[", "#if", "#else", "#elif", "#endif", "#define", "#include", "#pragma", "#undef"))
        )
    )


def _rust_test_line_set(lines: list[str]) -> set[int]:
    masked: set[int] = set()
    i = 0
    n = len(lines)
    while i < n:
        if "#[cfg(test)]" in lines[i]:
            j = i
            depth = 0
            seen_open = False
            while j < n:
                masked.add(j + 1)
                for ch in lines[j]:
                    if ch == "{":
                        depth += 1
                        seen_open = True
                    elif ch == "}":
                        depth -= 1
                if seen_open and depth <= 0:
                    break
                if not seen_open and lines[j].rstrip().endswith(";"):
                    break
                j += 1
            i = j + 1
            continue
        i += 1
    return masked


def _is_if_directive(stripped: str) -> bool:
    return (
        stripped.startswith("#if ")
        or stripped.startswith("#if(")
        or stripped.startswith("#ifdef ")
        or stripped.startswith("#ifndef ")
    )


def expand_leading_attr_start(lines: list[str], start_line: int, max_lookback: int = 8) -> int:
    cur = start_line
    steps = 0
    while cur > 1 and steps < max_lookback:
        prev = lines[cur - 2]
        sp = prev.strip()
        if not sp or sp.startswith("//") or sp.startswith("/*") or sp.startswith("*"):
            break
        if _ATTR_LINE_RE.match(prev):
            cur -= 1
            steps += 1
            continue
        if sp.startswith("#endif"):
            depth = 1
            j = cur - 3
            matched_if: int | None = None
            has_attr = False
            ok = True
            scanned = 0
            while j >= 0 and scanned < 6:
                l_str = lines[j]
                lsp = l_str.strip()
                scanned += 1
                if lsp.startswith("#endif"):
                    depth += 1
                elif _is_if_directive(lsp):
                    depth -= 1
                    if depth == 0:
                        matched_if = j + 1
                        break
                elif (
                    not lsp
                    or lsp.startswith("//")
                    or lsp.startswith("/*")
                    or lsp.startswith("*")
                    or lsp.startswith("#else")
                    or lsp.startswith("#elif")
                ):
                    pass
                elif _ATTR_LINE_RE.match(l_str):
                    has_attr = True
                else:
                    ok = False
                    break
                j -= 1
            if matched_if is not None and ok and has_attr:
                steps += cur - matched_if
                cur = matched_if
                continue
            break
        break
    return cur


def _symbol_line_ranges(
    rel: str, txt: str, lines: list[str], sym_query: str, tag_prefixes: tuple[str, ...]
) -> list[tuple[int, int]]:
    ext = "." + rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
    lang = EXT_TO_LANG.get(ext, "")
    if not lang:
        return []
    parsed = parse_file(lang, txt, tag_prefixes=tag_prefixes)
    ranges: list[tuple[int, int]] = []
    for s in parsed.symbols:
        if s.name == sym_query or s.qualified_name == sym_query:
            st = expand_leading_attr_start(lines, max(1, s.start_line))
            ranges.append((st, min(len(lines), s.end_line)))
    return ranges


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
        applicable = [
            c
            for c in checks
            if c.paths
            and match_any_glob(rel, c.paths)
            and not (c.exclude_paths and match_any_glob(rel, c.exclude_paths))
        ]
        if not applicable:
            continue

        txt = abs_p.read_text("utf-8", errors="replace")
        lines = txt.splitlines()
        rust_test_lines: set[int] | None = None
        sym_cache: dict[str, list[tuple[int, int]]] = {}

        for chk in applicable:
            test_mask: set[int] = set()
            if chk.skip_test_blocks and rel.endswith(".rs"):
                if rust_test_lines is None:
                    rust_test_lines = _rust_test_line_set(lines)
                test_mask = rust_test_lines

            if chk.in_symbol:
                if chk.in_symbol not in sym_cache:
                    sym_cache[chk.in_symbol] = _symbol_line_ranges(
                        rel, txt, lines, chk.in_symbol, cfg.tag_prefixes
                    )
                scopes = sym_cache[chk.in_symbol]
                if not scopes:
                    continue
            else:
                scopes = [(1, len(lines))]

            if chk.type == "forbidden_regex" and chk.pattern:
                flags = re.IGNORECASE if chk.case_insensitive else 0
                pat = re.compile(chk.pattern, flags)
                for s_start, s_end in scopes:
                    for idx in range(s_start, s_end + 1):
                        if idx in test_mask:
                            continue
                        line = lines[idx - 1]
                        if chk.skip_comments and _is_comment_line(line):
                            continue
                        m = pat.search(line)
                        if m:
                            msg = (
                                chk.message.format(match=m.group(0), file=rel, line=idx)
                                if chk.message
                                else f"Forbidden pattern matched: {m.group(0)}"
                            )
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
                for s_start, s_end in scopes:
                    active_lines = [
                        lines[idx - 1]
                        for idx in range(s_start, s_end + 1)
                        if idx not in test_mask
                        and not (chk.skip_comments and _is_comment_line(lines[idx - 1]))
                    ]
                    scope_txt = "\n".join(active_lines)
                    haystack = scope_txt.lower() if chk.case_insensitive else scope_txt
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
                        msg = (
                            chk.message.format(missing=", ".join(missing), file=rel)
                            if chk.message
                            else f"Missing required tokens: {', '.join(missing)}"
                        )
                        findings.append(
                            StaticFinding(
                                invariant_id=chk.id,
                                severity=chk.severity,
                                file_path=rel,
                                line=s_start,
                                message=msg,
                            )
                        )
            elif chk.type == "forbidden_unless_contains" and chk.pattern:
                flags = re.IGNORECASE if chk.case_insensitive else 0
                pat = re.compile(chk.pattern, flags)
                for s_start, s_end in scopes:
                    if chk.in_symbol:
                        first_hit: tuple[int, str] | None = None
                        active_lines = []
                        for idx in range(s_start, s_end + 1):
                            if idx in test_mask:
                                continue
                            line = lines[idx - 1]
                            if chk.skip_comments and _is_comment_line(line):
                                continue
                            active_lines.append(line)
                            if first_hit is None:
                                m = pat.search(line)
                                if m:
                                    first_hit = (idx, m.group(0))
                        if first_hit is not None:
                            scope_txt = "\n".join(active_lines)
                            haystack = scope_txt.lower() if chk.case_insensitive else scope_txt
                            missing = [
                                req
                                for req in chk.must_contain
                                if (req.lower() if chk.case_insensitive else req) not in haystack
                            ]
                            if missing:
                                msg = (
                                    chk.message.format(match=first_hit[1], missing=", ".join(missing), file=rel, line=first_hit[0])
                                    if chk.message
                                    else f"Pattern '{first_hit[1]}' present without required: {', '.join(missing)}"
                                )
                                findings.append(
                                    StaticFinding(
                                        invariant_id=chk.id,
                                        severity=chk.severity,
                                        file_path=rel,
                                        line=first_hit[0],
                                        message=msg,
                                    )
                                )
                    else:
                        for idx in range(s_start, s_end + 1):
                            if idx in test_mask:
                                continue
                            line = lines[idx - 1]
                            if chk.skip_comments and _is_comment_line(line):
                                continue
                            m = pat.search(line)
                            if m:
                                w0 = max(s_start, idx - max(0, chk.context_lines))
                                w1 = min(s_end, idx + max(0, chk.context_lines))
                                win_txt = "\n".join(
                                    lines[k - 1]
                                    for k in range(w0, w1 + 1)
                                    if k not in test_mask
                                    and not (chk.skip_comments and _is_comment_line(lines[k - 1]))
                                )
                                haystack = win_txt.lower() if chk.case_insensitive else win_txt
                                missing = [
                                    req
                                    for req in chk.must_contain
                                    if (req.lower() if chk.case_insensitive else req) not in haystack
                                ]
                                if missing:
                                    msg = (
                                        chk.message.format(match=m.group(0), missing=", ".join(missing), file=rel, line=idx)
                                        if chk.message
                                        else f"Pattern '{m.group(0)}' present without required: {', '.join(missing)}"
                                    )
                                    findings.append(
                                        StaticFinding(
                                            invariant_id=chk.id,
                                            severity=chk.severity,
                                            file_path=rel,
                                            line=idx,
                                            message=msg,
                                        )
                                    )

    return findings

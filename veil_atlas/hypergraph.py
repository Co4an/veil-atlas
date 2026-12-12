from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable

from .config import AnchorRule, AtlasConfig, match_any_glob
from .parser import SymbolDef


@dataclass
class AnchorHit:
    anchor_id: str
    kind: str
    name: str
    value: str
    line: int
    symbol: str


@lru_cache(maxsize=256)
def _compile_re(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


def _contract_tag_re(tag_prefixes: Iterable[str]) -> re.Pattern[str]:
    prefixes = [re.escape(p.strip().lstrip("@")) for p in tag_prefixes if p.strip()]
    if not prefixes:
        prefixes = ["atlas"]
    return _compile_re(rf"(?://|#)\s*@(?:{'|'.join(prefixes)}):contract\s+([A-Za-z0-9_.:-]+)")


def _containing_symbol(line: int, symbols: list[SymbolDef]) -> str:
    best = ""
    best_span = 10**9
    for s in symbols:
        if s.start_line <= line <= s.end_line:
            span = s.end_line - s.start_line
            if span < best_span:
                best = s.qualified_name
                best_span = span
    return best


def _emit_match(
    rule: AnchorRule,
    m: re.Match[str],
    line_num: int,
    sym: str,
    hits: list[AnchorHit],
) -> bool:
    try:
        name = m.group(rule.name_group)
    except IndexError:
        return False
    if not name:
        return False
    if len(name) < rule.min_name_len:
        return False
    if rule.exclude_suffix and name.endswith(rule.exclude_suffix):
        return False
    if rule.allowed_names and name not in rule.allowed_names:
        return False
    if rule.excluded_names and name in rule.excluded_names:
        return False

    canon = rule.canonical_map.get(name, name)
    if rule.static_value:
        val = rule.static_value
    elif rule.value_group > 0:
        try:
            raw_val = m.group(rule.value_group) or ""
        except IndexError:
            raw_val = ""
        if rule.strip_chars:
            for ch in rule.strip_chars:
                raw_val = raw_val.replace(ch, "")
        if rule.lowercase_value:
            raw_val = raw_val.lower()
        val = f"{rule.value_prefix}{raw_val}"
    else:
        val = rule.value_prefix

    hits.append(
        AnchorHit(
            anchor_id=f"{rule.kind}:{canon}",
            kind=rule.kind,
            name=name,
            value=val,
            line=line_num,
            symbol=sym,
        )
    )
    return True


def extract_anchors(
    rel_path: str,
    lang: str,
    text: str,
    symbols: list[SymbolDef],
    config: AtlasConfig | None = None,
) -> list[AnchorHit]:
    hits: list[AnchorHit] = []
    lines = text.splitlines()
    norm = rel_path.replace("\\", "/").lstrip("./")
    tag_prefixes = config.tag_prefixes if config else ("atlas",)
    contract_re = _contract_tag_re(tag_prefixes)

    # 1. Explicit @atlas:contract / @<prefix>:contract tags anywhere
    for idx, line in enumerate(lines, start=1):
        if ":contract" not in line:
            continue
        sym = _containing_symbol(idx, symbols)
        for m in contract_re.finditer(line):
            cid = m.group(1)
            hits.append(AnchorHit(f"contract:{cid}", "contract", cid, "", idx, sym))

    # 2. Config-driven declarative anchor rules
    if config and config.anchor_rules:
        applicable: list[AnchorRule] = []
        for rule in config.anchor_rules:
            if rule.langs and lang not in rule.langs:
                continue
            if rule.paths and not match_any_glob(norm, rule.paths):
                continue
            applicable.append(rule)

        multiline_rules = [r for r in applicable if r.multiline and r.pattern]
        line_rules = [r for r in applicable if not r.multiline]

        for rule in multiline_rules:
            pat = _compile_re(rule.pattern, re.DOTALL)
            for m in pat.finditer(text):
                grp = rule.name_group if rule.name_group <= pat.groups else 0
                ln = text.count("\n", 0, m.start(grp)) + 1
                _emit_match(rule, m, ln, _containing_symbol(ln, symbols), hits)

        if line_rules:
            state: list[dict[str, object]] = []
            for rule in line_rules:
                state.append(
                    {
                        "rule": rule,
                        "in_block": not bool(rule.start_re),
                        "start_re": _compile_re(rule.start_re) if rule.start_re else None,
                        "end_re": _compile_re(rule.end_re) if rule.end_re else None,
                        "pat_re": _compile_re(rule.sub_pattern or rule.pattern) if (rule.sub_pattern or rule.pattern) else None,
                    }
                )

            for idx, line in enumerate(lines, start=1):
                excluded_kinds: set[str] = set()
                sym: str | None = None
                for st in state:
                    rule: AnchorRule = st["rule"]  # type: ignore[assignment]
                    if rule.kind in excluded_kinds:
                        continue

                    start_re = st["start_re"]
                    end_re = st["end_re"]
                    if start_re is not None:
                        if start_re.search(line):  # type: ignore[union-attr]
                            st["in_block"] = True
                        elif st["in_block"] and end_re is not None and end_re.search(line):  # type: ignore[union-attr]
                            st["in_block"] = False
                            continue
                        if not st["in_block"]:
                            continue

                    pat_re = st["pat_re"]
                    if pat_re is None:
                        continue

                    segment = line
                    if rule.line_split_before:
                        if rule.line_split_before not in line:
                            continue
                        segment = line.split(rule.line_split_before, 1)[0]

                    matched_this_line = False
                    for m in pat_re.finditer(segment):  # type: ignore[union-attr]
                        if sym is None:
                            sym = _containing_symbol(idx, symbols)
                        if _emit_match(rule, m, idx, sym, hits):
                            matched_this_line = True

                    if matched_this_line and rule.exclusive:
                        excluded_kinds.add(rule.kind)

    # Deduplicate same anchor_id + name + line + value
    seen: set[tuple[str, str, int, str]] = set()
    unique: list[AnchorHit] = []
    for h in hits:
        k = (h.anchor_id, h.name, h.line, h.value)
        if k not in seen:
            seen.add(k)
            unique.append(h)
    return unique

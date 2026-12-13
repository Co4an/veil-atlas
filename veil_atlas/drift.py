from __future__ import annotations

from typing import Any

from .config import DriftRule, match_glob
from .index import AtlasIndex
from .invariants import load_static_checks, run_static_invariant_checks


def _parse_int(s: str, prefix: str = "") -> int | None:
    s = s.strip().lower()
    if prefix and s.startswith(prefix.lower()):
        s = s[len(prefix) :]
    elif s.startswith("def:"):
        s = s[4:]
    try:
        return int(s, 0)
    except ValueError:
        return None


def _fmt_val(val: Any, parse_int: bool) -> str:
    if parse_int and isinstance(val, int):
        return f"0x{val:02X}" if val <= 0xFF else f"0x{val:X}"
    return str(val)


def _eval_value_equality(
    index: AtlasIndex,
    rule: DriftRule,
    errors: list[str],
    warnings: list[str],
    ok: list[str],
) -> None:
    if rule.value_prefix:
        rows = index.conn.execute(
            "SELECT anchor_id, name, value, file_path, line FROM anchors WHERE kind = ? AND value LIKE ?",
            (rule.kind, f"{rule.value_prefix}%"),
        ).fetchall()
    else:
        rows = index.conn.execute(
            "SELECT anchor_id, name, value, file_path, line FROM anchors WHERE kind = ?",
            (rule.kind,),
        ).fetchall()

    if not rows:
        warnings.append(f"{rule.id}: no '{rule.kind}' anchors indexed")
        return

    if rule.group_by == "anchor_id":
        by_anchor: dict[str, list[tuple[str, str, Any]]] = {}
        for r in rows:
            fp = r["file_path"]
            if rule.sides and not any(match_glob(fp, s.path_glob) for s in rule.sides):
                continue
            val: Any = _parse_int(r["value"], rule.value_prefix) if rule.parse_int else r["value"]
            if rule.parse_int and val is None:
                continue
            by_anchor.setdefault(r["anchor_id"], []).append((fp, r["name"], val))

        if not by_anchor:
            warnings.append(f"{rule.id}: no matching anchors found")
            return

        local_err = 0
        for aid, items in sorted(by_anchor.items()):
            vals = {v for _, _, v in items}
            if len(vals) > 1:
                desc = ", ".join(f"{fp.split('/')[-1]}:{n}={_fmt_val(v, rule.parse_int)}" for fp, n, v in items)
                errors.append(f"{rule.id}: mismatch for {aid}: {desc}")
                local_err += 1
            elif rule.min_sides > 0 and len(items) < rule.min_sides:
                warnings.append(f"{rule.id}: only {len(items)} side(s) found for {aid}")
        if local_err == 0:
            msg = rule.ok_message.format(count=len(by_anchor)) if rule.ok_message else f"{rule.id}: all {len(by_anchor)} anchors match"
            ok.append(msg)
        return

    # group_by == "name" partitioned across configured sides
    if not rule.sides:
        warnings.append(f"{rule.id}: no sides configured for value_equality")
        return

    side_maps: dict[str, dict[str, Any]] = {s.name: {} for s in rule.sides}
    for r in rows:
        fp = r["file_path"]
        val = _parse_int(r["value"], rule.value_prefix) if rule.parse_int else r["value"]
        if rule.parse_int and val is None:
            continue
        for s in rule.sides:
            if match_glob(fp, s.path_glob):
                side_maps[s.name][r["name"]] = val
                break

    missing_sides = [s.name for s in rule.sides if not side_maps[s.name]]
    if missing_sides:
        warnings.append(f"{rule.id}: could not locate definitions for {', '.join(missing_sides)}")
        return

    all_names = sorted({n for m in side_maps.values() for n in m})
    local_err = 0
    for name in all_names:
        present = {s.name: side_maps[s.name][name] for s in rule.sides if name in side_maps[s.name]}
        absent = [s.name for s in rule.sides if name not in side_maps[s.name]]
        if absent:
            sample_val = _fmt_val(next(iter(present.values())), rule.parse_int)
            errors.append(
                f"{rule.id}: {name}={sample_val} present in {', '.join(present)} but missing in {', '.join(absent)}"
            )
            local_err += 1
        elif len(set(present.values())) > 1:
            desc = " vs ".join(f"{sn}={_fmt_val(sv, rule.parse_int)}" for sn, sv in present.items())
            errors.append(f"{rule.id}: value mismatch for {name}: {desc}")
            local_err += 1

    if local_err == 0:
        msg = rule.ok_message.format(count=len(all_names)) if rule.ok_message else f"{rule.id}: all {len(all_names)} definitions match"
        ok.append(msg)


def _eval_set_parity(
    index: AtlasIndex,
    rule: DriftRule,
    errors: list[str],
    warnings: list[str],
    ok: list[str],
) -> None:
    if not rule.sides:
        warnings.append(f"{rule.id}: no sides configured for set_parity")
        return

    if rule.value_filter:
        ph = ",".join("?" for _ in rule.value_filter)
        rows = index.conn.execute(
            f"SELECT anchor_id, name, file_path FROM anchors WHERE kind = ? AND value IN ({ph})",
            (rule.kind, *rule.value_filter),
        ).fetchall()
    else:
        rows = index.conn.execute(
            "SELECT anchor_id, name, file_path FROM anchors WHERE kind = ?",
            (rule.kind,),
        ).fetchall()

    per_side: dict[str, set[str]] = {s.name: set() for s in rule.sides}
    raw_aliases: dict[str, set[str]] = {s.name: set() for s in rule.sides}
    for r in rows:
        fp = r["file_path"]
        aid = r["anchor_id"]
        canon = aid.split(":", 1)[1] if ":" in aid else aid
        for s in rule.sides:
            if match_glob(fp, s.path_glob):
                per_side[s.name].add(canon)
                raw_aliases[s.name].add(r["name"])
                break

    all_canon = set().union(*per_side.values())
    if not all_canon:
        warnings.append(f"{rule.id}: no '{rule.kind}' anchors indexed")
        return

    sink = warnings if rule.severity == "warning" else errors
    local_err = 0
    for param in sorted(all_canon):
        missing = [s.name for s in rule.sides if param not in per_side[s.name]]
        if missing:
            sink.append(f"{rule.id}: canonical '{param}' missing in {', '.join(missing)}")
            if rule.severity != "warning":
                local_err += 1

    for alias in rule.warn_aliases:
        present_in = [s.name for s in rule.sides if alias in raw_aliases[s.name]]
        if 0 < len(present_in) < len(rule.sides):
            absent_in = [s.name for s in rule.sides if s.name not in present_in]
            warnings.append(
                f"{rule.id}: alias '{alias}' handled in {', '.join(present_in)} only (absent in {', '.join(absent_in)})"
            )

    if local_err == 0:
        msg = rule.ok_message.format(count=len(all_canon)) if rule.ok_message else f"{rule.id}: all {len(all_canon)} keys match across {len(rule.sides)} sides"
        ok.append(msg)


def _eval_subset(
    index: AtlasIndex,
    rule: DriftRule,
    errors: list[str],
    warnings: list[str],
    ok: list[str],
) -> None:
    def fetch_names(values: list[str]) -> set[str]:
        if values:
            ph = ",".join("?" for _ in values)
            rows = index.conn.execute(
                f"SELECT DISTINCT name FROM anchors WHERE kind = ? AND value IN ({ph})",
                (rule.kind, *values),
            ).fetchall()
        else:
            rows = index.conn.execute(
                "SELECT DISTINCT name FROM anchors WHERE kind = ?",
                (rule.kind,),
            ).fetchall()
        return {r["name"] for r in rows}

    src = fetch_names(rule.source_values)
    dst = fetch_names(rule.target_values)
    if not src or not dst:
        warnings.append(f"{rule.id}: missing {rule.source_label} or {rule.target_label} anchors")
        return

    diff = sorted(src - dst)
    if diff:
        sink = warnings if rule.severity == "warning" else errors
        sink.append(f"{rule.id}: {rule.source_label} items absent in {rule.target_label}: {', '.join(diff)}")
    else:
        msg = rule.ok_message.format(count=len(src)) if rule.ok_message else f"{rule.id}: all {len(src)} {rule.source_label} items match {rule.target_label}"
        ok.append(msg)


def run_drift_check(index: AtlasIndex, category: str = "all") -> dict[str, Any]:
    index.ensure_fresh()
    cat = (category or "all").strip().lower()
    errors: list[str] = []
    warnings: list[str] = []
    ok: list[str] = []

    checks = index.config.drift_checks
    matched_any = False
    for rule in checks:
        if cat != "all" and cat != rule.id.lower():
            continue
        matched_any = True
        if rule.type == "value_equality":
            _eval_value_equality(index, rule, errors, warnings, ok)
        elif rule.type == "set_parity":
            _eval_set_parity(index, rule, errors, warnings, ok)
        elif rule.type == "subset":
            _eval_subset(index, rule, errors, warnings, ok)
        else:
            warnings.append(f"{rule.id}: unknown drift_check type '{rule.type}'")

    static_checks = load_static_checks(index.repo_root, index.config)
    if cat in ("all", "invariants"):
        matched_any = True
        findings = run_static_invariant_checks(index.repo_root, config=index.config)
        err_count = 0
        warn_count = 0
        for f in findings:
            msg = f"invariants ({f.invariant_id}) {f.file_path}:{f.line}: {f.message}"
            if f.severity == "error":
                errors.append(msg)
                err_count += 1
            else:
                warnings.append(msg)
                warn_count += 1
        if static_checks and err_count == 0:
            suffix = f" ({warn_count} warnings)" if warn_count else ""
            ok.append(f"invariants: all {len(static_checks)} static security checks passed{suffix}")

    if not checks and not static_checks and not errors and not warnings:
        ok.append("no drift rules configured; add [[drift_check]] in .atlas/config.toml to enable cross-language parity checks")
    elif not matched_any:
        warnings.append(f"unknown drift category '{category}'")

    return {
        "category": cat,
        "status": "FAIL" if errors else "OK",
        "errors": errors,
        "warnings": warnings,
        "ok": ok,
    }

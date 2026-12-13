from __future__ import annotations

import argparse
import json
from typing import Any

from .config import find_repo_root, load_config, scaffold_init
from .drift import run_drift_check
from .index import AtlasIndex
from .invariants import load_invariants, match_invariants, run_static_invariant_checks
from .verify_smart import run_smart_verify


def format_map(data: dict[str, Any]) -> str:
    if data.get("mode") == "overview":
        lines = ["=== Subsystems ==="]
        for s in data["subsystems"]:
            lines.append(f"  {s['subsystem']:18s} {s['files']:4d} files | {s['lines']:6d} lines")
        lines.append("=== Cross-Language Anchors ===")
        for a in data["anchors"]:
            lines.append(f"  {a['kind']:10s} {a['anchors']:4d} unique | {a['occurrences']:4d} refs")
        lines.append("=== Largest Files ===")
        for f in data["largest_files"]:
            lines.append(f"  {f['lines']:5d}L  {f['path']} ({f['subsystem']})")
        return "\n".join(lines)

    header = f"=== Map: '{data.get('query', '')}'"
    if data.get("match_mode") == "or_fallback":
        header += " (multi-token OR)"
    header += " ==="
    lines = [header]
    if data.get("anchors"):
        lines.append("Anchors:")
        for a in data["anchors"]:
            lines.append(f"  {a['anchor_id']} ({a['refs']} refs)")
    if data.get("files"):
        lines.append("Files:")
        for f in data["files"]:
            lines.append(f"  {f['path']} [{f['subsystem']}, {f['lines']}L]")
    if data.get("symbols"):
        lines.append("Symbols:")
        for s in data["symbols"]:
            lines.append(f"  {s['file_path']}:{s['start_line']}-{s['end_line']}  {s['kind']} {s['qualified_name']}")
    if data.get("docs"):
        lines.append("Docs:")
        for d in data["docs"]:
            lines.append(f"  {d['file_path']}:{d['start_line']}-{d['end_line']}  {d['name']}")
    if data.get("text_hits"):
        lines.append("Text matches (literal fallback):")
        for h in data["text_hits"]:
            sym_lbl = h.get("symbol") or "-"
            lines.append(f"  {h['file_path']}:{h['line']} ({sym_lbl})  {h['snippet']}")
    if len(lines) == 1:
        lines.append("  (no matches)")
    return "\n".join(lines)


def format_outline(data: dict[str, Any]) -> str:
    if "error" in data:
        return f"ERROR: {data['error']}"
    f = data["file"]
    lines = [f"=== {f['path']} ({f['lang']}, {f['lines']} lines, subsystem={f['subsystem']}) ==="]
    if data["invariants"]:
        lines.append("Invariants:")
        for inv in data["invariants"]:
            lines.append(f"  [{inv['severity']}] {inv['id']}: {inv['rule']}")
    if data["anchors"]:
        lines.append("Anchors: " + ", ".join(a["anchor_id"] for a in data["anchors"][:25]))
    syms = data["symbols"]
    total = data.get("total_symbols", len(syms))
    if len(syms) != total:
        lines.append(f"Symbols ({len(syms)}/{total}):")
    else:
        lines.append(f"Symbols ({len(syms)}):")
    compact = data.get("compact", True)
    for s in syms:
        if compact:
            lines.append(f"  L{s['start_line']}-{s['end_line']:<5d} {s['kind']:8s} {s['qualified_name']}")
        else:
            lines.append(f"  L{s['start_line']}-{s['end_line']:<5d} {s['kind']:9s} {s['qualified_name']} :: {s['signature']}")
    omitted = data.get("omitted_consts", 0)
    if omitted > 0:
        lines.append(f"  (omitted {omitted} const/macro symbols; pass include_consts=true or --consts to show)")
    if data["why_notes"]:
        lines.append("Why notes:")
        for w in data["why_notes"]:
            lines.append(f"  L{w['line']} ({w['symbol']}): {w['text']}")
    return "\n".join(lines)


def format_read(data: dict[str, Any]) -> str:
    if "error" in data:
        return f"ERROR: {data['error']}"
    if data.get("ambiguous"):
        lines = ["Ambiguous symbol; matches:"]
        matches = data["matches"]
        for m in matches:
            sig = m.get("signature", "")
            sig_part = f" :: {sig}" if sig else ""
            start_l = m.get("start_line")
            if start_l is None:
                start_l = str(m["lines"]).split("-", 1)[0]
            lines.append(f"  {m['qualified_name']}@{start_l} ({m['kind']}, L{m['lines']}){sig_part}")
        if matches:
            first = matches[0]
            first_start = first.get("start_line") or str(first["lines"]).split("-", 1)[0]
            lines.append(f"Tip: pass symbol@start_line (e.g. {first['qualified_name']}@{first_start}) to select an overload.")
        return "\n".join(lines)

    lines = [f"=== {data['file']}:{data['start_line']}-{data['end_line']} ({data['kind']} {data['symbol']}) ==="]
    if data.get("invariants"):
        lines.append("JIT Invariants:")
        for inv in data["invariants"]:
            lines.append(f"  [{inv['severity'].upper()}] {inv['id']}: {inv['rule']}")
            verify_part = f" (Verify: {inv['verify']})" if inv.get("verify") else ""
            lines.append(f"    Why: {inv['why']}{verify_part}")
    if data.get("why_notes"):
        lines.append("Why notes:")
        for w in data["why_notes"]:
            lines.append(f"  L{w['line']}: {w['text']}")
    if data.get("anchors"):
        lines.append("Cross-Language Anchors: " + ", ".join(f"{a['anchor_id']}@L{a['line']}" for a in data["anchors"]))
    lines.append("--- code ---")
    lines.append(data["code"])
    if data.get("truncated"):
        remaining = max(0, int(data["end_line"]) - int(data["shown_end_line"]))
        lines.append(
            f"... [truncated: showing L{data['shown_start_line']}-L{data['shown_end_line']} of "
            f"L{data['start_line']}-L{data['end_line']} ({remaining} lines left); "
            f"re-run with offset={data['next_offset']} to continue]"
        )
    return "\n".join(lines)


def format_blast(data: dict[str, Any]) -> str:
    lines = [f"=== Blast Radius: {data['target']} ({data['target_type']}) ==="]
    if data.get("invariants"):
        lines.append("Invariants:")
        for inv in data["invariants"]:
            lines.append(f"  [{inv['severity']}] {inv['id']}: {inv['rule']}")
    if data.get("symbol_definitions"):
        lines.append("Definitions:")
        for d in data["symbol_definitions"]:
            lines.append(f"  [{d['subsystem']}] {d['file_path']}:{d['start_line']}-{d['end_line']} ({d['kind']} {d['qualified_name']})")
    by_sub = data.get("cross_language_by_subsystem", {})
    if by_sub:
        lines.append("Cross-Language Anchor Links:")
        for sub, items in sorted(by_sub.items()):
            lines.append(f"  [{sub}]")
            for it in items[:25]:
                sym = f" in {it['symbol']}" if it.get("symbol") else ""
                lines.append(f"    {it['anchor_id']} @ {it['file_path']}:{it['line']}{sym}")
            if len(items) > 25:
                lines.append(f"    ... +{len(items) - 25} more")
    callers = data.get("same_language_callers") or data.get("callers") or []
    if callers:
        lines.append("Callers:")
        for c in callers[:30]:
            lines.append(f"  [{c['subsystem']}] {c['file_path']}:{c['line']} {c['caller']} -> {c['callee']}")
    return "\n".join(lines)


def format_drift(data: dict[str, Any]) -> str:
    lines = [f"=== Drift Check ({data['category']}): {data['status']} ==="]
    for e in data["errors"]:
        lines.append(f"  [ERROR] {e}")
    for w in data["warnings"]:
        lines.append(f"  [WARN]  {w}")
    for o in data["ok"]:
        lines.append(f"  [OK]    {o}")
    return "\n".join(lines)


def format_refs(data: dict[str, Any]) -> str:
    lines = [f"=== Refs: {data['target']} ==="]
    if data.get("definitions"):
        lines.append("Definitions:")
        for d in data["definitions"]:
            lines.append(
                f"  [{d['subsystem']}] {d['file_path']}:{d['start_line']}-{d['end_line']} ({d['kind']} {d['qualified_name']})"
            )
    if data.get("calls"):
        lines.append("Calls:")
        for c in data["calls"]:
            lines.append(f"  [{c['subsystem']}] {c['file_path']}:{c['line']} {c['caller']} -> {c['callee']}")
    if data.get("anchors"):
        lines.append("Anchors:")
        for a in data["anchors"]:
            sym = f" in {a['symbol']}" if a.get("symbol") else ""
            lines.append(f"  [{a['subsystem']}] {a['anchor_id']} @ {a['file_path']}:{a['line']}{sym}")
    if data.get("literal_refs"):
        lines.append("Literal References:")
        for r in data["literal_refs"]:
            sym = f" ({r['symbol']})" if r.get("symbol") else ""
            lines.append(f"  [{r['subsystem']}] {r['file_path']}:{r['line']}{sym}  {r['snippet']}")
    if len(lines) == 1:
        lines.append("  (no references found)")
    return "\n".join(lines)


def format_verify(data: dict[str, Any]) -> str:
    lines = [f"=== Smart Verify: {data['status']} ==="]
    lines.append(f"Changed files ({len(data['changed_files'])}): " + (", ".join(data["changed_files"][:20]) or "none"))
    lines.append("Selected plan:")
    for r in data["reasons"]:
        lines.append(f"  - {r}")
    if data.get("results"):
        lines.append("Execution results:")
        for res in data["results"]:
            lines.append(f"  [{ 'OK' if res['exit_code'] == 0 else 'FAIL' }] {res['command']}")
            out = res["output"]
            if isinstance(out, dict):
                lines.append(format_drift(out))
            elif out:
                lines.append(out)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="veil-atlas", description="Polyglot codebase hypergraph & AST symbol atlas CLI")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Scaffold starter .atlas/config.toml and .atlas/invariants.toml")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing .atlas config files")

    p_build = sub.add_parser("build", help="Build or refresh the incremental index")
    p_build.add_argument("--force", action="store_true")

    p_map = sub.add_parser("map", help="Search symbols, files, cross-language anchors, or show overview")
    p_map.add_argument("query", nargs="?", default="")
    p_map.add_argument("--limit", type=int, default=15)

    p_out = sub.add_parser("outline", help="Show AST symbol outline for a file")
    p_out.add_argument("path")
    p_out.add_argument("--consts", action="store_true", help="Include const and macro symbols")
    p_out.add_argument("--kind", default=None, help="Filter by comma-separated symbol kinds (e.g. fn,struct)")
    p_out.add_argument("-q", "--query", default=None, help="Filter symbols by substring tokens")
    p_out.add_argument("--full", action="store_true", help="Include full signatures (non-compact)")

    p_read = sub.add_parser("read", help="Read a single symbol body or bounded line range with JIT invariants")
    p_read.add_argument("path")
    p_read.add_argument("symbol", nargs="?", default="", help="Symbol name, qualified name, symbol@line, or start:end")
    p_read.add_argument("--lines", default="", help="Bounded line range (e.g. 10:90, max 200 lines)")
    p_read.add_argument("--grep", default=None, help="Filter lines matching regex/substring (+2 context)")
    p_read.add_argument("--no-invariants", action="store_true")
    p_read.add_argument("--offset", type=int, default=0, help="Line offset within symbol (0-based)")
    p_read.add_argument("--max-lines", type=int, default=250, help="Max lines per page (0 = unlimited)")
    p_read.add_argument("--max-bytes", type=int, default=12000, help="Max UTF-8 bytes per page (0 = unlimited)")

    p_refs = sub.add_parser("refs", help="Find definitions, call sites, anchors, and literal references for a symbol")
    p_refs.add_argument("target")
    p_refs.add_argument("--limit", type=int, default=40)

    p_blast = sub.add_parser("blast", help="Show cross-language blast radius for file/symbol/anchor")
    p_blast.add_argument("target")

    p_drift = sub.add_parser("drift", help="Check cross-language contract & invariant drift")
    p_drift.add_argument("--category", default="all")

    p_inv = sub.add_parser("invariants", help="Show invariants and run static invariant checks")
    p_inv.add_argument("paths", nargs="*")

    p_ver = sub.add_parser("smart-verify", help="Select or run minimal verification commands for git diff")
    p_ver.add_argument("--run", action="store_true", help="Execute selected commands")
    p_ver.add_argument("--dry-run", action="store_true", help="Print plan without executing")
    p_ver.add_argument("--files", nargs="*", help="Explicit file list instead of git diff")

    sub.add_parser("report", help="Generate GRAPH_REPORT.md and interactive graph.html")

    args = parser.parse_args(argv)
    repo_root = find_repo_root()

    if args.cmd == "init":
        res = scaffold_init(repo_root, force=args.force)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            if res["created"]:
                print("Created: " + ", ".join(res["created"]))
            if res["skipped"]:
                print("Skipped (already exists; use --force to overwrite): " + ", ".join(res["skipped"]))
            print("Detected languages: " + (", ".join(res["detected_languages"]) or "none"))
        return 0

    if args.cmd == "smart-verify":
        do_run = bool(args.run and not args.dry_run)
        res = run_smart_verify(repo_root, run=do_run, files=args.files)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(format_verify(res))
        return 1 if res["status"] == "FAIL" else 0

    if args.cmd == "invariants":
        cfg = load_config(repo_root)
        matched = match_invariants(repo_root, args.paths, config=cfg) if args.paths else load_invariants(repo_root, config=cfg)
        findings = run_static_invariant_checks(repo_root, args.paths or None, config=cfg)
        payload = {
            "matched": [{"id": i.id, "severity": i.severity, "rule": i.rule} for i in matched],
            "findings": [f.__dict__ for f in findings],
        }
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            for i in matched:
                print(f"[{i.severity}] {i.id}: {i.rule}")
            if findings:
                for f in findings:
                    print(f"[ERROR] {f.invariant_id} {f.file_path}:{f.line}: {f.message}")
            else:
                print("Static invariant checks: OK")
        return 1 if any(f.severity == "error" for f in findings) else 0

    with AtlasIndex(repo_root) as idx:
        if args.cmd == "build":
            st = idx.ensure_fresh(force=args.force)
            if args.json:
                print(json.dumps(st, ensure_ascii=False))
            else:
                print(f"Indexed repo: total={st['total']} updated={st['updated']} skipped={st['skipped']} deleted={st['deleted']}")
            return 0
        if args.cmd == "map":
            res = idx.search_map(args.query, limit=args.limit)
            print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else format_map(res))
            return 0
        if args.cmd == "outline":
            res = idx.get_outline(
                args.path,
                include_consts=args.consts,
                kind=args.kind,
                query=args.query,
                compact=not args.full,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else format_outline(res))
            return 1 if "error" in res else 0
        if args.cmd == "read":
            sym_arg = (args.lines or args.symbol or "").strip()
            if not sym_arg:
                print("ERROR: provide a symbol name or --lines START:END", file=__import__("sys").stderr)
                return 2
            res = idx.read_symbol(
                args.path,
                sym_arg,
                include_invariants=not args.no_invariants,
                offset=args.offset,
                max_lines=args.max_lines,
                grep=args.grep,
                max_bytes=args.max_bytes,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else format_read(res))
            return 1 if "error" in res else 0
        if args.cmd == "refs":
            res = idx.find_refs(args.target, limit=args.limit)
            print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else format_refs(res))
            return 0
        if args.cmd == "blast":
            res = idx.blast_radius(args.target)
            print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else format_blast(res))
            return 0
        if args.cmd == "drift":
            res = run_drift_check(idx, category=args.category)
            print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else format_drift(res))
            return 1 if res["status"] == "FAIL" else 0
        if args.cmd == "report":
            res = idx.generate_report()
            if args.json:
                print(json.dumps(res, ensure_ascii=False))
            else:
                print(f"Generated:\n  report: {res['report']}\n  html:   {res['html']}")
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

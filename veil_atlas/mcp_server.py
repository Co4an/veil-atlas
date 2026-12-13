from __future__ import annotations

import json
import sqlite3
import sys
import traceback
from pathlib import Path
from typing import Any

from . import __version__
from .cli import format_blast, format_drift, format_map, format_outline, format_read, format_verify
from .config import find_repo_root
from .drift import run_drift_check
from .index import AtlasIndex
from .verify_smart import run_smart_verify

_INDEX: AtlasIndex | None = None
_INDEX_ROOT: Path | None = None


def _get_index(repo_root: Path) -> AtlasIndex:
    global _INDEX, _INDEX_ROOT
    resolved = repo_root.resolve()
    if _INDEX is not None and _INDEX_ROOT == resolved:
        try:
            _INDEX.conn.execute("SELECT 1").fetchone()
            return _INDEX
        except sqlite3.Error:
            try:
                _INDEX.close()
            except Exception:
                pass
            _INDEX = None
    elif _INDEX is not None:
        try:
            _INDEX.close()
        except Exception:
            pass
        _INDEX = None
    _INDEX = AtlasIndex(resolved)
    _INDEX_ROOT = resolved
    return _INDEX


TOOLS: list[dict[str, Any]] = [
    {
        "name": "atlas_map",
        "description": "Search symbols, files, cross-language anchors, and documentation sections, or get subsystem overview when query is empty.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query (single or multi-token AND/OR across symbols, files, anchors, docs, with literal text fallback; or empty for overview)",
                    "default": "",
                },
                "limit": {"type": "integer", "description": "Maximum results per section", "default": 15},
            },
        },
    },
    {
        "name": "atlas_outline",
        "description": "Return compact AST symbol table (functions, methods, types, markdown headings, line ranges) and file-level invariants without reading the whole file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Repo-relative or absolute path to file"},
                "include_consts": {"type": "boolean", "description": "Include const and macro symbols (omitted by default for compactness)", "default": False},
                "kind": {"type": "string", "description": "Optional comma-separated symbol kinds filter (e.g. fn,struct,method)", "default": ""},
                "query": {"type": "string", "description": "Optional substring filter on symbol name/qualified_name (searches all kinds including const/macro)", "default": ""},
                "compact": {"type": "boolean", "description": "Compact output without full signatures (default true)", "default": True},
            },
            "required": ["path"],
        },
    },
    {
        "name": "atlas_read",
        "description": "Read a single symbol body or bounded line range (e.g. '10:90') with line numbers and JIT-injected invariants / @atlas:why notes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Repo-relative or absolute path to file"},
                "symbol": {"type": "string", "description": "Symbol name, qualified name (e.g. Struct::method), symbol@start_line, or line range 'start:end'"},
                "include_invariants": {"type": "boolean", "description": "Include JIT invariants and notes", "default": True},
                "offset": {"type": "integer", "description": "0-based line offset within the symbol body for pagination", "default": 0},
                "max_lines": {"type": "integer", "description": "Maximum lines to return per call (default 250; 0 for unlimited)", "default": 250},
                "grep": {"type": "string", "description": "Optional regex/substring filter within the symbol/range (+2 lines context)", "default": ""},
                "max_bytes": {"type": "integer", "description": "Maximum UTF-8 bytes per page (default 12000; 0 for unlimited)", "default": 12000},
            },
            "required": ["path", "symbol"],
        },
    },
    {
        "name": "atlas_blast_radius",
        "description": "Compute cross-language blast radius across all configured subsystems, tests, and specs for a file, symbol, or anchor.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "File path, symbol name, or cross-language anchor"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "atlas_drift_check",
        "description": "Check cross-language contract parity and declarative static invariants configured in .atlas/config.toml and .atlas/invariants.toml.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "description": "Check category: 'all', 'invariants', or any configured [[drift_check]].id",
                    "default": "all",
                },
            },
        },
    },
    {
        "name": "atlas_verify",
        "description": "Analyze git diff against [[verify_rule]] entries to pick minimal safe test/check commands; optionally execute them when run=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope": {"type": "string", "description": "Currently 'smart' (git diff aware)", "default": "smart"},
                "run": {"type": "boolean", "description": "Set true to execute selected verification commands", "default": False},
            },
        },
    },
]


def _call_tool(name: str, args: dict[str, Any]) -> tuple[str, bool]:
    repo_root = find_repo_root()
    if name == "atlas_map":
        idx = _get_index(repo_root)
        res = idx.search_map(str(args.get("query", "")), limit=int(args.get("limit", 15)), ttl_secs=2.0)
        return format_map(res), False

    if name == "atlas_outline":
        path = str(args.get("path", "")).strip()
        if not path:
            return "ERROR: 'path' is required", True
        idx = _get_index(repo_root)
        res = idx.get_outline(
            path,
            include_consts=bool(args.get("include_consts", False)),
            kind=str(args.get("kind", "") or "") or None,
            query=str(args.get("query", "") or "") or None,
            compact=bool(args.get("compact", True)),
        )
        return format_outline(res), "error" in res

    if name == "atlas_read":
        path = str(args.get("path", "")).strip()
        sym = str(args.get("symbol", "")).strip()
        if not path or not sym:
            return "ERROR: 'path' and 'symbol' are required", True
        inc = bool(args.get("include_invariants", True))
        offset = int(args.get("offset", 0))
        max_lines = int(args.get("max_lines", 250))
        grep = str(args.get("grep", "") or "") or None
        max_bytes = int(args.get("max_bytes", 12000))
        idx = _get_index(repo_root)
        res = idx.read_symbol(
            path,
            sym,
            include_invariants=inc,
            offset=offset,
            max_lines=max_lines,
            grep=grep,
            max_bytes=max_bytes,
        )
        return format_read(res), "error" in res

    if name == "atlas_blast_radius":
        target = str(args.get("target", "")).strip()
        if not target:
            return "ERROR: 'target' is required", True
        idx = _get_index(repo_root)
        res = idx.blast_radius(target)
        return format_blast(res), False

    if name == "atlas_drift_check":
        cat = str(args.get("category", "all"))
        idx = _get_index(repo_root)
        res = run_drift_check(idx, category=cat)
        return format_drift(res), res["status"] == "FAIL"

    if name == "atlas_verify":
        do_run = bool(args.get("run", False))
        res = run_smart_verify(repo_root, run=do_run)
        return format_verify(res), res["status"] == "FAIL"

    return f"Unknown tool: {name}", True


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if msg_id is None:
        return None

    if method == "initialize":
        proto = params.get("protocolVersion") or "2024-11-05"
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "veil-atlas", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tname = str(params.get("name", ""))
        targs = params.get("arguments") or {}
        try:
            text, is_err = _call_tool(tname, targs)
        except Exception as exc:
            print(f"[veil-atlas-mcp] tool error in {tname}: {exc}", file=sys.stderr)
            traceback.print_exc(file=sys.stderr)
            text, is_err = f"Internal tool error: {exc}", True
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [{"type": "text", "text": text}],
                "isError": is_err,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            print(f"[veil-atlas-mcp] invalid JSON: {exc}", file=sys.stderr)
            continue
        try:
            resp = handle_message(msg)
        except Exception as exc:
            print(f"[veil-atlas-mcp] unhandled error: {exc}", file=sys.stderr)
            resp = (
                {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {"code": -32603, "message": str(exc)},
                }
                if msg.get("id") is not None
                else None
            )
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve_stdio())

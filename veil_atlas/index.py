from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

from .config import (
    EXT_TO_LANG,
    MAX_FILE_BYTES,
    cache_dir,
    classify_subsystem,
    find_config_file,
    index_db_path,
    is_ignored_rel,
    iter_repo_files,
    load_config,
)
from .hypergraph import extract_anchors
from .invariants import expand_leading_attr_start, match_invariants
from .parser import parse_file

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    mtime REAL NOT NULL,
    lang TEXT NOT NULL,
    lines INTEGER NOT NULL,
    subsystem TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS symbols (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path TEXT NOT NULL,
    name TEXT NOT NULL,
    qualified_name TEXT NOT NULL,
    kind TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    signature TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_symbols_file ON symbols(file_path);
CREATE INDEX IF NOT EXISTS idx_symbols_name ON symbols(name);
CREATE INDEX IF NOT EXISTS idx_symbols_qname ON symbols(qualified_name);

CREATE TABLE IF NOT EXISTS calls (
    file_path TEXT NOT NULL,
    caller TEXT NOT NULL,
    callee TEXT NOT NULL,
    line INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_calls_callee ON calls(callee);
CREATE INDEX IF NOT EXISTS idx_calls_caller ON calls(caller);

CREATE TABLE IF NOT EXISTS anchors (
    anchor_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line INTEGER NOT NULL,
    symbol TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_anchors_id ON anchors(anchor_id);
CREATE INDEX IF NOT EXISTS idx_anchors_name ON anchors(name);
CREATE INDEX IF NOT EXISTS idx_anchors_file ON anchors(file_path);

CREATE TABLE IF NOT EXISTS why_notes (
    file_path TEXT NOT NULL,
    line INTEGER NOT NULL,
    symbol TEXT NOT NULL,
    text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_why_file ON why_notes(file_path);
"""


class AtlasIndex:
    def __init__(self, repo_root: Path):
        self.repo_root = repo_root.resolve()
        self.config = load_config(self.repo_root)
        self.db_path = index_db_path(self.repo_root, self.config)
        self.readonly = False
        self._last_full_refresh = 0.0
        try:
            self.conn = sqlite3.connect(str(self.db_path), timeout=10.0)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA busy_timeout=10000;")
            has_files = self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='files'"
            ).fetchone()
            if not has_files:
                self.conn.execute("PRAGMA journal_mode=WAL;")
                self.conn.executescript(SCHEMA_SQL)
            else:
                mode_row = self.conn.execute("PRAGMA journal_mode;").fetchone()
                if mode_row and str(mode_row[0]).lower() != "wal":
                    self.conn.execute("PRAGMA journal_mode=WAL;")
        except sqlite3.OperationalError:
            if self.db_path.is_file():
                try:
                    if hasattr(self, "conn") and self.conn is not None:
                        self.conn.close()
                except Exception:
                    pass
                self.conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, timeout=10.0)
                self.conn.row_factory = sqlite3.Row
                self.conn.execute("PRAGMA busy_timeout=10000;")
                self.readonly = True
            else:
                raise

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "AtlasIndex":
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def _maybe_reload_config(self) -> bool:
        cfg_file = find_config_file(self.repo_root)
        cur_path = str(cfg_file) if cfg_file else ""
        cur_mtime = cfg_file.stat().st_mtime if cfg_file else 0.0
        if cur_path != self.config.config_path or abs(cur_mtime - self.config.config_mtime) > 1e-6:
            self.config = load_config(self.repo_root)
            self._last_full_refresh = 0.0
            return True
        return False

    def _norm_rel(self, path: str | Path) -> str:
        p = Path(path)
        if p.is_absolute():
            try:
                p = p.resolve().relative_to(self.repo_root)
            except ValueError:
                return str(p)
        return str(p).replace("\\", "/").lstrip("./")

    def _index_single(self, abs_path: Path, rel_path: str, lang: str, mtime: float, sha256: str) -> None:
        text = abs_path.read_text("utf-8", errors="replace")
        lines_count = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
        subsystem = classify_subsystem(rel_path, self.config)

        parsed = parse_file(lang, text, tag_prefixes=self.config.tag_prefixes)
        anchors = extract_anchors(rel_path, lang, text, parsed.symbols, config=self.config)

        cur = self.conn.cursor()
        cur.execute("DELETE FROM symbols WHERE file_path = ?", (rel_path,))
        cur.execute("DELETE FROM calls WHERE file_path = ?", (rel_path,))
        cur.execute("DELETE FROM anchors WHERE file_path = ?", (rel_path,))
        cur.execute("DELETE FROM why_notes WHERE file_path = ?", (rel_path,))

        cur.execute(
            "INSERT OR REPLACE INTO files(path, sha256, mtime, lang, lines, subsystem) VALUES (?, ?, ?, ?, ?, ?)",
            (rel_path, sha256, mtime, lang, lines_count, subsystem),
        )
        cur.executemany(
            "INSERT INTO symbols(file_path, name, qualified_name, kind, start_line, end_line, signature) VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (rel_path, s.name, s.qualified_name, s.kind, s.start_line, s.end_line, s.signature)
                for s in parsed.symbols
            ],
        )
        cur.executemany(
            "INSERT INTO calls(file_path, caller, callee, line) VALUES (?, ?, ?, ?)",
            [(rel_path, c.caller, c.callee, c.line) for c in parsed.calls],
        )
        cur.executemany(
            "INSERT INTO anchors(anchor_id, kind, name, value, file_path, line, symbol) VALUES (?, ?, ?, ?, ?, ?, ?)",
            [(a.anchor_id, a.kind, a.name, a.value, rel_path, a.line, a.symbol) for a in anchors],
        )
        cur.executemany(
            "INSERT INTO why_notes(file_path, line, symbol, text) VALUES (?, ?, ?, ?)",
            [(rel_path, w.line, w.symbol, w.text) for w in parsed.why_notes],
        )

    def _delete_file(self, rel_path: str) -> None:
        cur = self.conn.cursor()
        for tbl, col in (
            ("files", "path"),
            ("symbols", "file_path"),
            ("calls", "file_path"),
            ("anchors", "file_path"),
            ("why_notes", "file_path"),
        ):
            cur.execute(f"DELETE FROM {tbl} WHERE {col} = ?", (rel_path,))

    def ensure_fresh(
        self, single_path: str | None = None, force: bool = False, ttl_secs: float = 0.0
    ) -> dict[str, int]:
        stats = {"updated": 0, "skipped": 0, "deleted": 0, "total": 0}
        if self.readonly:
            return stats
        cfg_changed = self._maybe_reload_config()
        if cfg_changed and single_path is None:
            force = True

        if (
            single_path is None
            and not force
            and ttl_secs > 0
            and (time.monotonic() - self._last_full_refresh) < ttl_secs
        ):
            return stats
        if single_path is not None:
            rel = self._norm_rel(single_path)
            if is_ignored_rel(rel, self.config):
                return stats
            abs_p = self.repo_root / rel
            if not abs_p.is_file():
                self._delete_file(rel)
                self.conn.commit()
                stats["deleted"] = 1
                return stats
            lang = EXT_TO_LANG.get(abs_p.suffix.lower())
            if not lang or abs_p.stat().st_size > MAX_FILE_BYTES:
                return stats
            st = abs_p.stat()
            row = self.conn.execute("SELECT sha256, mtime FROM files WHERE path = ?", (rel,)).fetchone()
            if not force and not cfg_changed and row and abs(row["mtime"] - st.st_mtime) < 1e-6:
                stats["skipped"] = 1
                return stats
            sha = hashlib.sha256(abs_p.read_bytes()).hexdigest()
            if not force and not cfg_changed and row and row["sha256"] == sha:
                self.conn.execute("UPDATE files SET mtime = ? WHERE path = ?", (st.st_mtime, rel))
                self.conn.commit()
                stats["skipped"] = 1
                return stats
            self._index_single(abs_p, rel, lang, st.st_mtime, sha)
            self.conn.commit()
            stats["updated"] = 1
            stats["total"] = 1
            return stats

        existing = {
            r["path"]: (r["sha256"], r["mtime"])
            for r in self.conn.execute("SELECT path, sha256, mtime FROM files").fetchall()
        }
        seen: set[str] = set()
        for abs_p, rel, lang in iter_repo_files(self.repo_root, self.config):
            seen.add(rel)
            stats["total"] += 1
            try:
                st = abs_p.stat()
            except OSError:
                continue
            prev = existing.get(rel)
            if not force and prev and abs(prev[1] - st.st_mtime) < 1e-6:
                stats["skipped"] += 1
                continue
            try:
                raw = abs_p.read_bytes()
            except OSError:
                continue
            sha = hashlib.sha256(raw).hexdigest()
            if not force and prev and prev[0] == sha:
                self.conn.execute("UPDATE files SET mtime = ? WHERE path = ?", (st.st_mtime, rel))
                stats["skipped"] += 1
                continue
            self._index_single(abs_p, rel, lang, st.st_mtime, sha)
            stats["updated"] += 1

        for stale in set(existing.keys()) - seen:
            self._delete_file(stale)
            stats["deleted"] += 1

        self.conn.commit()
        self._last_full_refresh = time.monotonic()
        return stats

    def _query_map_and(
        self, tokens: list[str], limit: int
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        file_conds = " AND ".join("(path LIKE ? OR subsystem LIKE ?)" for _ in tokens)
        file_params: list[Any] = []
        for t in tokens:
            like = f"%{t}%"
            file_params.extend([like, like])
        files = [
            dict(r)
            for r in self.conn.execute(
                f"SELECT path, subsystem, lang, lines FROM files WHERE {file_conds} ORDER BY lines DESC LIMIT ?",
                (*file_params, limit),
            ).fetchall()
        ]

        sym_conds = " AND ".join("(name LIKE ? OR qualified_name LIKE ?)" for _ in tokens)
        sym_params: list[Any] = []
        for t in tokens:
            like = f"%{t}%"
            sym_params.extend([like, like])
        q_join = " ".join(tokens)
        symbols = [
            dict(r)
            for r in self.conn.execute(
                f"SELECT file_path, name, qualified_name, kind, start_line, end_line "
                f"FROM symbols WHERE {sym_conds} "
                f"ORDER BY CASE WHEN name = ? THEN 0 WHEN qualified_name = ? THEN 1 ELSE 2 END, start_line LIMIT ?",
                (*sym_params, q_join, q_join, limit),
            ).fetchall()
        ]

        anc_conds = " AND ".join("(anchor_id LIKE ? OR name LIKE ?)" for _ in tokens)
        anc_params: list[Any] = []
        for t in tokens:
            like = f"%{t}%"
            anc_params.extend([like, like])
        anchors = [
            dict(r)
            for r in self.conn.execute(
                f"SELECT anchor_id, kind, name, COUNT(*) AS refs "
                f"FROM anchors WHERE {anc_conds} "
                f"GROUP BY anchor_id, kind, name ORDER BY refs DESC LIMIT ?",
                (*anc_params, limit),
            ).fetchall()
        ]

        doc_conds = " AND ".join("name LIKE ?" for _ in tokens)
        doc_params = [f"%{t}%" for t in tokens]
        if self.config.spec_docs:
            ph = ",".join("?" for _ in self.config.spec_docs)
            docs = [
                dict(r)
                for r in self.conn.execute(
                    f"SELECT file_path, name, kind, start_line, end_line "
                    f"FROM symbols WHERE file_path IN ({ph}) AND {doc_conds} LIMIT ?",
                    (*self.config.spec_docs, *doc_params, limit),
                ).fetchall()
            ]
        else:
            docs = [
                dict(r)
                for r in self.conn.execute(
                    f"SELECT file_path, name, kind, start_line, end_line "
                    f"FROM symbols WHERE file_path LIKE '%.md' AND {doc_conds} LIMIT ?",
                    (*doc_params, limit),
                ).fetchall()
            ]
        return files, symbols, anchors, docs

    def _interleave_dedup(self, buckets: list[list[dict[str, Any]]], key_fn, limit: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        seen: set[Any] = set()
        max_len = max((len(b) for b in buckets), default=0)
        for i in range(max_len):
            for b in buckets:
                if i < len(b):
                    item = b[i]
                    k = key_fn(item)
                    if k not in seen:
                        seen.add(k)
                        out.append(item)
                        if len(out) >= limit:
                            return out
        return out

    def _literal_text_fallback(self, tokens: list[str], limit: int) -> list[dict[str, Any]]:
        low_tokens = [t.lower() for t in tokens if t]
        if not low_tokens:
            return []
        hits: list[dict[str, Any]] = []
        rows = self.conn.execute("SELECT path FROM files ORDER BY path").fetchall()
        for r in rows:
            rel = r["path"]
            abs_p = self.repo_root / rel
            try:
                if not abs_p.is_file() or abs_p.stat().st_size > 500_000:
                    continue
                text = abs_p.read_text("utf-8", errors="replace")
            except OSError:
                continue
            per_file = 0
            for ln, line in enumerate(text.splitlines(), start=1):
                low_line = line.lower()
                if all(t in low_line for t in low_tokens):
                    sym_row = self.conn.execute(
                        "SELECT qualified_name FROM symbols WHERE file_path = ? AND start_line <= ? AND end_line >= ? "
                        "ORDER BY (end_line - start_line) ASC LIMIT 1",
                        (rel, ln, ln),
                    ).fetchone()
                    hits.append(
                        {
                            "file_path": rel,
                            "line": ln,
                            "symbol": sym_row["qualified_name"] if sym_row else "",
                            "snippet": line.strip()[:120],
                        }
                    )
                    per_file += 1
                    if len(hits) >= limit:
                        return hits
                    if per_file >= 10:
                        break
        return hits

    def search_map(self, query: str = "", limit: int = 15, ttl_secs: float = 0.0) -> dict[str, Any]:
        self.ensure_fresh(ttl_secs=ttl_secs)
        q = query.strip()
        if not q:
            subsystems = [
                dict(r)
                for r in self.conn.execute(
                    "SELECT subsystem, COUNT(*) AS files, SUM(lines) AS lines "
                    "FROM files GROUP BY subsystem ORDER BY lines DESC"
                ).fetchall()
            ]
            anchors_summary = [
                dict(r)
                for r in self.conn.execute(
                    "SELECT kind, COUNT(DISTINCT anchor_id) AS anchors, COUNT(*) AS occurrences "
                    "FROM anchors GROUP BY kind ORDER BY occurrences DESC"
                ).fetchall()
            ]
            god_files = [
                dict(r)
                for r in self.conn.execute(
                    "SELECT path, subsystem, lang, lines FROM files ORDER BY lines DESC LIMIT ?", (limit,)
                ).fetchall()
            ]
            return {
                "mode": "overview",
                "subsystems": subsystems,
                "anchors": anchors_summary,
                "largest_files": god_files,
            }

        if "|" in q:
            branches = [list(dict.fromkeys(b.strip().split())) for b in q.split("|") if b.strip()]
            branches = [b for b in branches if b]
        else:
            branches = []

        if len(branches) > 1:
            match_mode = "or"
            per_branch = max(3, (limit + len(branches) - 1) // len(branches))
            f_b, s_b, a_b, d_b = [], [], [], []
            for toks in branches:
                f1, s1, a1, d1 = self._query_map_and(toks, per_branch)
                f_b.append(f1)
                s_b.append(s1)
                a_b.append(a1)
                d_b.append(d1)
            files = self._interleave_dedup(f_b, lambda x: x["path"], limit)
            symbols = self._interleave_dedup(
                s_b, lambda x: (x["file_path"], x["qualified_name"], x["start_line"]), limit
            )
            anchors = self._interleave_dedup(a_b, lambda x: (x["anchor_id"], x["name"]), limit)
            docs = self._interleave_dedup(d_b, lambda x: (x["file_path"], x["start_line"]), limit)
            tokens = [t for b in branches for t in b]
        else:
            tokens = list(dict.fromkeys(q.split()))
            if len(tokens) <= 1:
                match_mode = "exact"
                files, symbols, anchors, docs = self._query_map_and(tokens, limit)
            else:
                match_mode = "and"
                files, symbols, anchors, docs = self._query_map_and(tokens, limit)
                if not (files or symbols or anchors or docs):
                    match_mode = "or_fallback"
                    per_tok = max(3, (limit + len(tokens) - 1) // len(tokens))
                    f_b, s_b, a_b, d_b = [], [], [], []
                    for tok in tokens:
                        f1, s1, a1, d1 = self._query_map_and([tok], per_tok)
                        f_b.append(f1)
                        s_b.append(s1)
                        a_b.append(a1)
                        d_b.append(d1)
                    files = self._interleave_dedup(f_b, lambda x: x["path"], limit)
                    symbols = self._interleave_dedup(
                        s_b, lambda x: (x["file_path"], x["qualified_name"], x["start_line"]), limit
                    )
                    anchors = self._interleave_dedup(a_b, lambda x: (x["anchor_id"], x["name"]), limit)
                    docs = self._interleave_dedup(d_b, lambda x: (x["file_path"], x["start_line"]), limit)

        text_hits: list[dict[str, Any]] = []
        if not (files or symbols or anchors or docs):
            if len(branches) > 1:
                per_branch = max(3, (limit + len(branches) - 1) // len(branches))
                t_b = [self._literal_text_fallback(toks, per_branch) for toks in branches]
                text_hits = self._interleave_dedup(t_b, lambda x: (x["file_path"], x["line"]), limit)
            else:
                text_hits = self._literal_text_fallback(tokens, limit)
            if text_hits:
                match_mode = "text_fallback"

        return {
            "mode": "search",
            "match_mode": match_mode,
            "query": q,
            "files": files,
            "symbols": symbols,
            "anchors": anchors,
            "docs": docs,
            "text_hits": text_hits,
        }

    def get_outline(
        self,
        path: str,
        *,
        include_consts: bool = False,
        kind: str | None = None,
        query: str | None = None,
        compact: bool = True,
    ) -> dict[str, Any]:
        rel = self._norm_rel(path)
        self.ensure_fresh(rel)
        f_row = self.conn.execute("SELECT * FROM files WHERE path = ?", (rel,)).fetchone()
        if not f_row:
            return {"error": f"File not indexed or not found: {rel}"}
        all_syms = [
            dict(r)
            for r in self.conn.execute(
                "SELECT name, qualified_name, kind, start_line, end_line, signature "
                "FROM symbols WHERE file_path = ? ORDER BY start_line, id",
                (rel,),
            ).fetchall()
        ]
        total_symbols = len(all_syms)
        omitted_consts = 0
        kind_str = (kind or "").strip()
        query_str = (query or "").strip()

        if kind_str:
            kinds = {k.strip().lower() for k in kind_str.split(",") if k.strip()}
            syms = [s for s in all_syms if s["kind"].lower() in kinds]
        elif query_str:
            or_groups = [
                [t.lower() for t in grp.split() if t.strip()]
                for grp in query_str.split("|")
            ]
            or_groups = [g for g in or_groups if g]
            syms = [
                s
                for s in all_syms
                if any(
                    all(t in s["name"].lower() or t in s["qualified_name"].lower() for t in grp)
                    for grp in or_groups
                )
            ]
        elif not include_consts:
            non_consts = [s for s in all_syms if s["kind"] not in ("const", "macro")]
            if non_consts:
                syms = non_consts
                omitted_consts = total_symbols - len(syms)
            else:
                syms = all_syms
        else:
            syms = all_syms

        anchors = [
            dict(r)
            for r in self.conn.execute(
                "SELECT DISTINCT anchor_id, kind, name FROM anchors WHERE file_path = ? ORDER BY anchor_id",
                (rel,),
            ).fetchall()
        ]
        invs = match_invariants(self.repo_root, [rel], config=self.config)
        notes = [
            dict(r)
            for r in self.conn.execute("SELECT line, symbol, text FROM why_notes WHERE file_path = ?", (rel,)).fetchall()
        ]
        return {
            "file": dict(f_row),
            "symbols": syms,
            "total_symbols": total_symbols,
            "omitted_consts": omitted_consts,
            "compact": compact,
            "anchors": anchors,
            "invariants": [{"id": i.id, "severity": i.severity, "rule": i.rule} for i in invs],
            "why_notes": notes,
        }

    def read_symbol(
        self,
        path: str,
        symbol: str,
        include_invariants: bool = True,
        offset: int = 0,
        max_lines: int = 250,
        grep: str | None = None,
        max_bytes: int = 12000,
    ) -> dict[str, Any]:
        rel = self._norm_rel(path)
        self.ensure_fresh(rel)
        abs_p = self.repo_root / rel
        if not abs_p.is_file():
            return {"error": f"File not found: {rel}"}

        file_lines = abs_p.read_text("utf-8", errors="replace").splitlines()
        raw_sym = symbol.strip()
        grep_active = bool((grep or "").strip())
        m_lines = re.match(r"^(\d+)\s*(?::|\.\.|-)\s*(\d+)$", raw_sym)
        if raw_sym in ("*", "all") and grep_active:
            start = 1
            end = len(file_lines)
            target_qname = rel
            target_name = rel
            target_kind = "file"
        elif m_lines:
            start = max(1, int(m_lines.group(1)))
            req_end = max(start, int(m_lines.group(2)))
            end = min(len(file_lines), req_end) if grep_active else min(len(file_lines), req_end, start + 199)
            target_qname = f"L{start}-L{end}"
            target_name = target_qname
            target_kind = "lines"
        else:
            hint_line: int | None = None
            m_at = re.match(r"^(.+?)@(\d+)$", raw_sym)
            if m_at:
                sym_query = m_at.group(1).strip()
                hint_line = int(m_at.group(2))
            else:
                sym_query = raw_sym

            rows = self.conn.execute(
                "SELECT * FROM symbols WHERE file_path = ? AND (qualified_name = ? OR name = ?) ORDER BY start_line",
                (rel, sym_query, sym_query),
            ).fetchall()
            if not rows:
                rows = self.conn.execute(
                    "SELECT * FROM symbols WHERE file_path = ? AND (qualified_name LIKE ? OR name LIKE ?) ORDER BY start_line",
                    (rel, f"%{sym_query}%", f"%{sym_query}%"),
                ).fetchall()
            if not rows:
                return {"error": f"Symbol '{symbol}' not found in {rel}. Run atlas_outline first."}
            if len(rows) > 1 and hint_line is not None:
                at_start = [r for r in rows if r["start_line"] == hint_line]
                if at_start:
                    rows = at_start
                else:
                    spanning = [r for r in rows if r["start_line"] <= hint_line <= r["end_line"]]
                    if spanning:
                        spanning.sort(key=lambda r: (r["end_line"] - r["start_line"], r["start_line"]))
                        rows = [spanning[0]]
            if len(rows) > 1:
                exact = [r for r in rows if r["qualified_name"] == sym_query] if hint_line is None else []
                if len(exact) == 1:
                    rows = exact
                else:
                    return {
                        "ambiguous": True,
                        "matches": [
                            {
                                "qualified_name": r["qualified_name"],
                                "kind": r["kind"],
                                "start_line": r["start_line"],
                                "lines": f"{r['start_line']}-{r['end_line']}",
                                "signature": (r["signature"] or "")[:80],
                            }
                            for r in rows[:20]
                        ],
                    }

            target = rows[0]
            start = max(1, target["start_line"])
            if target["kind"] in ("fn", "method", "ctor", "init", "struct", "class", "enum"):
                start = expand_leading_attr_start(file_lines, start)
            end = min(len(file_lines), target["end_line"])
            target_qname = target["qualified_name"]
            target_name = target["name"]
            target_kind = target["kind"]

        selected_lines: list[tuple[int | None, str]] = []
        grep_q = (grep or "").strip()
        if grep_q:
            try:
                g_re = re.compile(grep_q, re.IGNORECASE)
                matches_ln = [ln for ln in range(start, end + 1) if g_re.search(file_lines[ln - 1])]
            except re.error:
                low_q = grep_q.lower()
                matches_ln = [ln for ln in range(start, end + 1) if low_q in file_lines[ln - 1].lower()]
            windows: list[tuple[int, int]] = []
            for ln in matches_ln:
                w0 = max(start, ln - 2)
                w1 = min(end, ln + 2)
                if windows and w0 <= windows[-1][1] + 1:
                    windows[-1] = (windows[-1][0], max(windows[-1][1], w1))
                else:
                    windows.append((w0, w1))
            for wi, (w0, w1) in enumerate(windows):
                if wi > 0:
                    selected_lines.append((None, "..."))
                for ln in range(w0, w1 + 1):
                    selected_lines.append((ln, f"{ln}: {file_lines[ln - 1]}"))
        else:
            for ln in range(start, end + 1):
                selected_lines.append((ln, f"{ln}: {file_lines[ln - 1]}"))

        total_lines = len(selected_lines)
        off = max(0, int(offset))
        ml = int(max_lines)
        mb = int(max_bytes)
        slice_end = total_lines if ml <= 0 else min(total_lines, off + ml)
        emitted: list[tuple[int | None, str]] = []
        used_bytes = 0
        for idx_pos in range(off, slice_end):
            item = selected_lines[idx_pos]
            line_bytes = len(item[1].encode("utf-8")) + 1
            if ml > 0 and mb > 0 and emitted and (used_bytes + line_bytes) > mb:
                break
            emitted.append(item)
            used_bytes += line_bytes

        real_lns = [ln for ln, _ in emitted if ln is not None]
        shown_start = real_lns[0] if real_lns else (start + min(off, max(0, total_lines - 1)))
        shown_end = real_lns[-1] if real_lns else (shown_start - 1)
        actual_end_idx = off + len(emitted)
        truncated = actual_end_idx < total_lines
        next_offset = actual_end_idx if truncated else None

        result: dict[str, Any] = {
            "file": rel,
            "symbol": target_qname,
            "kind": target_kind,
            "start_line": start,
            "end_line": end,
            "total_lines": total_lines,
            "offset": off,
            "shown_start_line": shown_start,
            "shown_end_line": shown_end,
            "truncated": truncated,
            "next_offset": next_offset,
            "code": "\n".join(txt for _, txt in emitted),
        }

        if include_invariants and off == 0:
            sym_for_inv = None if target_kind == "lines" else target_qname
            invs = match_invariants(self.repo_root, [rel], symbol_name=sym_for_inv, config=self.config)
            notes = [
                dict(r)
                for r in self.conn.execute(
                    "SELECT line, symbol, text FROM why_notes WHERE file_path = ? AND (symbol = ? OR symbol = ? OR (line BETWEEN ? AND ?))",
                    (rel, target_qname, target_name, max(1, start - 5), end),
                ).fetchall()
            ]
            anchors = [
                dict(r)
                for r in self.conn.execute(
                    "SELECT DISTINCT anchor_id, line FROM anchors WHERE file_path = ? AND line BETWEEN ? AND ?",
                    (rel, start, end),
                ).fetchall()
            ]
            result["invariants"] = [
                {"id": i.id, "severity": i.severity, "rule": i.rule, "why": i.why, "verify": i.verify_cmd}
                for i in invs
            ]
            result["why_notes"] = notes
            result["anchors"] = anchors
        return result

    def find_refs(self, target: str, limit: int = 40) -> dict[str, Any]:
        self.ensure_fresh()
        t = target.strip()
        short = t.split("::")[-1].split(".")[-1]
        defs = [
            dict(r)
            for r in self.conn.execute(
                "SELECT s.file_path, f.subsystem, s.qualified_name, s.kind, s.start_line, s.end_line "
                "FROM symbols s JOIN files f ON f.path = s.file_path "
                "WHERE s.qualified_name = ? OR s.name = ? ORDER BY f.subsystem, s.file_path, s.start_line LIMIT ?",
                (t, short, limit),
            ).fetchall()
        ]
        calls = [
            dict(r)
            for r in self.conn.execute(
                "SELECT c.file_path, f.subsystem, c.caller, c.callee, c.line "
                "FROM calls c JOIN files f ON f.path = c.file_path "
                "WHERE c.callee = ? OR c.callee = ? ORDER BY f.subsystem, c.file_path, c.line LIMIT ?",
                (t, short, limit),
            ).fetchall()
        ]
        anchors = [
            dict(r)
            for r in self.conn.execute(
                "SELECT a.anchor_id, a.file_path, f.subsystem, a.line, a.symbol, a.value "
                "FROM anchors a JOIN files f ON f.path = a.file_path "
                "WHERE a.anchor_id = ? OR a.name = ? ORDER BY f.subsystem, a.file_path, a.line LIMIT ?",
                (t, short, limit),
            ).fetchall()
        ]
        literal_refs: list[dict[str, Any]] = []
        if short and len(calls) < limit:
            word_re = re.compile(rf"\b{re.escape(short)}\b")
            call_seen = {(c["file_path"], c["line"]) for c in calls}
            rows = self.conn.execute("SELECT path, subsystem FROM files ORDER BY path").fetchall()
            for r in rows:
                rel = r["path"]
                abs_p = self.repo_root / rel
                try:
                    if not abs_p.is_file() or abs_p.stat().st_size > 500_000:
                        continue
                    txt = abs_p.read_text("utf-8", errors="replace")
                except OSError:
                    continue
                if short not in txt:
                    continue
                for ln, line in enumerate(txt.splitlines(), start=1):
                    if (rel, ln) in call_seen:
                        continue
                    stripped = line.strip()
                    if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                        continue
                    if word_re.search(line):
                        sym_row = self.conn.execute(
                            "SELECT qualified_name FROM symbols WHERE file_path = ? AND start_line <= ? AND end_line >= ? "
                            "ORDER BY (end_line - start_line) ASC LIMIT 1",
                            (rel, ln, ln),
                        ).fetchone()
                        literal_refs.append(
                            {
                                "file_path": rel,
                                "subsystem": r["subsystem"],
                                "line": ln,
                                "symbol": sym_row["qualified_name"] if sym_row else "",
                                "snippet": stripped[:120],
                            }
                        )
                        if len(literal_refs) >= limit:
                            break
                if len(literal_refs) >= limit:
                    break
        return {
            "target": t,
            "definitions": defs,
            "calls": calls,
            "anchors": anchors,
            "literal_refs": literal_refs,
        }

    def blast_radius(self, target: str) -> dict[str, Any]:
        self.ensure_fresh()
        t = target.strip()
        norm = self._norm_rel(t)

        # Case 1: target is an existing file path
        f_row = self.conn.execute("SELECT * FROM files WHERE path = ?", (norm,)).fetchone()
        if f_row:
            anchor_ids = [
                r["anchor_id"]
                for r in self.conn.execute(
                    "SELECT DISTINCT anchor_id FROM anchors WHERE file_path = ?", (norm,)
                ).fetchall()
            ]
            cross_lang: dict[str, list[dict[str, Any]]] = {}
            if anchor_ids:
                placeholders = ",".join("?" for _ in anchor_ids)
                rows = self.conn.execute(
                    f"SELECT a.anchor_id, a.file_path, f.subsystem, a.line, a.symbol, a.value "
                    f"FROM anchors a JOIN files f ON f.path = a.file_path "
                    f"WHERE a.anchor_id IN ({placeholders}) AND a.file_path != ? "
                    f"ORDER BY a.anchor_id, f.subsystem, a.file_path, a.line",
                    (*anchor_ids, norm),
                ).fetchall()
                for r in rows:
                    cross_lang.setdefault(r["subsystem"], []).append(dict(r))

            sym_names = [
                r["name"]
                for r in self.conn.execute(
                    "SELECT DISTINCT name FROM symbols WHERE file_path = ? AND kind IN ('fn', 'method', 'struct', 'class', 'interface', 'type')",
                    (norm,),
                ).fetchall()
            ]
            local_callers: list[dict[str, Any]] = []
            if sym_names:
                ph = ",".join("?" for _ in sym_names[:80])
                local_callers = [
                    dict(r)
                    for r in self.conn.execute(
                        f"SELECT DISTINCT c.file_path, f.subsystem, c.caller, c.callee, c.line "
                        f"FROM calls c JOIN files f ON f.path = c.file_path "
                        f"WHERE c.callee IN ({ph}) AND c.file_path != ? AND f.lang = ? "
                        f"ORDER BY c.file_path, c.line LIMIT 60",
                        (*sym_names[:80], norm, f_row["lang"]),
                    ).fetchall()
                ]
            invs = match_invariants(self.repo_root, [norm], config=self.config)
            return {
                "target": norm,
                "target_type": "file",
                "subsystem": f_row["subsystem"],
                "anchors_in_file": anchor_ids,
                "cross_language_by_subsystem": cross_lang,
                "same_language_callers": local_callers,
                "invariants": [{"id": i.id, "severity": i.severity, "rule": i.rule} for i in invs],
            }

        # Case 2: target matches protocol anchors or symbol names
        anchor_rows = self.conn.execute(
            "SELECT a.anchor_id, a.kind, a.name, a.value, a.file_path, f.subsystem, f.lang, a.line, a.symbol "
            "FROM anchors a JOIN files f ON f.path = a.file_path "
            "WHERE a.anchor_id = ? OR a.name = ? OR a.anchor_id LIKE ? OR a.name LIKE ? "
            "ORDER BY CASE WHEN a.anchor_id = ? OR a.name = ? THEN 0 ELSE 1 END, f.subsystem, a.file_path, a.line",
            (t, t, f"%{t}%", f"%{t}%", t, t),
        ).fetchall()

        sym_defs = self.conn.execute(
            "SELECT s.file_path, f.subsystem, f.lang, s.qualified_name, s.kind, s.start_line, s.end_line "
            "FROM symbols s JOIN files f ON f.path = s.file_path "
            "WHERE s.qualified_name = ? OR s.name = ? "
            "ORDER BY f.subsystem, s.file_path, s.start_line",
            (t, t),
        ).fetchall()

        short_sym = t.split("::")[-1].split(".")[-1]
        callers = self.conn.execute(
            "SELECT c.file_path, f.subsystem, c.caller, c.callee, c.line "
            "FROM calls c JOIN files f ON f.path = c.file_path "
            "WHERE c.callee = ? ORDER BY f.subsystem, c.file_path, c.line LIMIT 80",
            (short_sym,),
        ).fetchall()

        by_sub: dict[str, list[dict[str, Any]]] = {}
        touched_files: set[str] = set()
        for r in anchor_rows:
            touched_files.add(r["file_path"])
            by_sub.setdefault(r["subsystem"], []).append(dict(r))

        for r in sym_defs:
            touched_files.add(r["file_path"])

        invs = match_invariants(self.repo_root, touched_files, symbol_name=t, config=self.config)
        return {
            "target": t,
            "target_type": "symbol_or_anchor",
            "symbol_definitions": [dict(r) for r in sym_defs],
            "cross_language_by_subsystem": by_sub,
            "callers": [dict(r) for r in callers],
            "invariants": [{"id": i.id, "severity": i.severity, "rule": i.rule} for i in invs],
        }

    def generate_report(self) -> dict[str, str]:
        self.ensure_fresh()
        out_dir = cache_dir(self.repo_root, self.config)
        report_path = out_dir / "GRAPH_REPORT.md"
        html_path = out_dir / "graph.html"
        proj_name = self.config.project_name or self.repo_root.name or "Project"

        total_files, total_lines = self.conn.execute("SELECT COUNT(*), COALESCE(SUM(lines),0) FROM files").fetchone()
        total_syms = self.conn.execute("SELECT COUNT(*) FROM symbols").fetchone()[0]
        total_anchors = self.conn.execute("SELECT COUNT(DISTINCT anchor_id) FROM anchors").fetchone()[0]

        subsystems = self.conn.execute(
            "SELECT subsystem, COUNT(*) AS fc, SUM(lines) AS lc FROM files GROUP BY subsystem ORDER BY lc DESC"
        ).fetchall()
        god_files = self.conn.execute(
            "SELECT path, subsystem, lang, lines FROM files ORDER BY lines DESC LIMIT 20"
        ).fetchall()

        if self.config.spec_docs:
            doc_paths = list(self.config.spec_docs)
        else:
            doc_paths = [
                r["path"]
                for r in self.conn.execute(
                    "SELECT path FROM files WHERE lang = 'markdown' ORDER BY lines DESC LIMIT 5"
                ).fetchall()
            ]
        doc_tocs: dict[str, list[sqlite3.Row]] = {}
        for doc in doc_paths:
            doc_tocs[doc] = self.conn.execute(
                "SELECT name, kind, start_line, end_line FROM symbols WHERE file_path = ? ORDER BY start_line",
                (doc,),
            ).fetchall()

        bridges = self.conn.execute(
            "SELECT a.kind, a.anchor_id, COUNT(DISTINCT f.subsystem) AS subs, COUNT(*) AS refs "
            "FROM anchors a JOIN files f ON f.path = a.file_path "
            "GROUP BY a.kind, a.anchor_id HAVING subs >= 2 ORDER BY subs DESC, refs DESC LIMIT 40"
        ).fetchall()

        md: list[str] = [
            f"# {proj_name} — Veil Atlas Architectural & Hypergraph Report",
            "",
            f"- Indexed files: **{total_files}** ({total_lines:,} lines)",
            f"- Extracted symbols: **{total_syms:,}**",
            f"- Cross-language anchors: **{total_anchors}**",
            "",
            "## Subsystems",
            "",
            "| Subsystem | Files | Lines |",
            "| :--- | ---: | ---: |",
        ]
        for s in subsystems:
            md.append(f"| `{s['subsystem']}` | {s['fc']} | {s['lc']:,} |")

        md.extend(["", "## Largest Files", "", "| File | Subsystem | Lang | Lines |", "| :--- | :--- | :--- | ---: |"])
        for g in god_files:
            md.append(f"| `{g['path']}` | `{g['subsystem']}` | {g['lang']} | {g['lines']:,} |")

        if any(doc_tocs.values()):
            md.extend(["", "## Live Documentation TOC", ""])
            for doc, rows in doc_tocs.items():
                if not rows:
                    continue
                md.append(f"### `{doc}`")
                for r in rows:
                    md.append(f"- L{r['start_line']}–{r['end_line']}: {r['name']}")
                md.append("")

        md.extend(["## Top Cross-Language Anchors", "", "| Kind | Anchor | Subsystems | Refs |", "| :--- | :--- | ---: | ---: |"])
        for b in bridges:
            md.append(f"| `{b['kind']}` | `{b['anchor_id']}` | {b['subs']} | {b['refs']} |")

        report_path.write_text("\n".join(md) + "\n", encoding="utf-8")

        nodes_js: list[dict[str, Any]] = []
        edges_js: list[dict[str, Any]] = []
        for s in subsystems:
            nodes_js.append({"id": s["subsystem"], "group": "subsystem", "files": s["fc"], "lines": s["lc"]})
        edge_rows = self.conn.execute(
            "SELECT DISTINCT a.anchor_id, a.kind, f.subsystem "
            "FROM anchors a JOIN files f ON f.path = a.file_path"
        ).fetchall()
        anchor_subs: dict[str, tuple[str, set[str]]] = {}
        for r in edge_rows:
            k, subs = anchor_subs.get(r["anchor_id"], (r["kind"], set()))
            subs.add(r["subsystem"])
            anchor_subs[r["anchor_id"]] = (k, subs)
        for aid, (kind, subs) in sorted(anchor_subs.items()):
            if len(subs) >= 2:
                nodes_js.append({"id": aid, "group": f"anchor:{kind}", "subs": len(subs)})
                for sub in sorted(subs):
                    edges_js.append({"source": aid, "target": sub})

        graph_payload = json.dumps({"nodes": nodes_js, "edges": edges_js}, ensure_ascii=False)
        html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{proj_name} — Veil Atlas Hypergraph</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }}
  header {{ padding: 14px 20px; border-bottom: 1px solid #1e293b; display: flex; gap: 16px; align-items: center; }}
  h1 {{ font-size: 16px; margin: 0; }}
  input {{ background: #1e293b; color: #f8fafc; border: 1px solid #334155; border-radius: 6px; padding: 6px 10px; width: 300px; }}
  #wrap {{ display: grid; grid-template-columns: 320px 1fr; height: calc(100vh - 54px); }}
  #side {{ border-right: 1px solid #1e293b; overflow: auto; padding: 12px; font-size: 13px; }}
  .card {{ background: #1e293b; border-radius: 8px; padding: 8px 10px; margin-bottom: 8px; cursor: pointer; }}
  .card:hover {{ background: #334155; }}
  .pill {{ display: inline-block; font-size: 11px; padding: 2px 6px; border-radius: 4px; background: #0284c7; margin-right: 6px; }}
  svg {{ width: 100%; height: 100%; }}
</style>
</head>
<body>
<header>
  <h1>{proj_name} — Veil Atlas</h1>
  <input id="q" placeholder="Filter subsystem or anchor (e.g. contract:, opcode:)...">
  <span id="stats">{len(nodes_js)} nodes · {len(edges_js)} cross-language links</span>
</header>
<div id="wrap">
  <div id="side"></div>
  <svg id="canvas" viewBox="0 0 1100 720"></svg>
</div>
<script>
const DATA = {graph_payload};
const side = document.getElementById('side');
const svg = document.getElementById('canvas');
const q = document.getElementById('q');

function render(filter = '') {{
  const f = filter.toLowerCase();
  const anchors = DATA.nodes.filter(n => n.group !== 'subsystem' && (!f || n.id.toLowerCase().includes(f)));
  side.innerHTML = '';
  anchors.slice(0, 80).forEach(a => {{
    const div = document.createElement('div');
    div.className = 'card';
    const linked = DATA.edges.filter(e => e.source === a.id).map(e => e.target);
    div.innerHTML = `<span class="pill">${{a.group.replace('anchor:','')}}</span><b>${{a.id}}</b><div style="color:#94a3b8;margin-top:4px">${{linked.join(' ↔ ')}}</div>`;
    div.onclick = () => draw(a.id);
    side.appendChild(div);
  }});
  draw(anchors[0]?.id || '');
}}

function draw(focusId) {{
  const subs = DATA.nodes.filter(n => n.group === 'subsystem');
  const edges = focusId ? DATA.edges.filter(e => e.source === focusId) : DATA.edges.slice(0, 60);
  const subPos = {{}};
  subs.forEach((s, i) => {{
    const ang = (i / Math.max(1, subs.length)) * Math.PI * 2;
    subPos[s.id] = [550 + 380 * Math.cos(ang), 360 + 260 * Math.sin(ang)];
  }});
  let out = '';
  edges.forEach(e => {{
    const p = subPos[e.target];
    if (p) out += `<line x1="550" y1="360" x2="${{p[0]}}" y2="${{p[1]}}" stroke="#38bdf8" stroke-width="2" stroke-opacity="0.75"/>`;
  }});
  if (focusId) {{
    out += `<circle cx="550" cy="360" r="34" fill="#0ea5e9"/><text x="550" y="364" text-anchor="middle" fill="#fff" font-size="12" font-weight="bold">${{focusId}}</text>`;
  }}
  subs.forEach(s => {{
    const [x, y] = subPos[s.id];
    const active = edges.some(e => e.target === s.id);
    out += `<circle cx="${{x}}" cy="${{y}}" r="${{active ? 22 : 14}}" fill="${{active ? '#22c55e' : '#334155'}}"/>`;
    out += `<text x="${{x}}" y="${{y + 32}}" text-anchor="middle" fill="#cbd5e1" font-size="11">${{s.id}}</text>`;
  }});
  svg.innerHTML = out;
}}

q.addEventListener('input', () => render(q.value));
render();
</script>
</body>
</html>
"""
        html_path.write_text(html_doc, encoding="utf-8")
        return {"report": str(report_path), "html": str(html_path)}

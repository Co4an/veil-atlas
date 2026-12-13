from __future__ import annotations

import ast
import importlib
import re
from dataclasses import dataclass, field
from typing import Iterable, Optional

try:
    from tree_sitter import Language, Parser  # type: ignore

    _TS_CORE_AVAILABLE = True
except Exception:
    _TS_CORE_AVAILABLE = False

_TS_MODULE_NAMES: dict[str, str] = {
    "rust": "tree_sitter_rust",
    "java": "tree_sitter_java",
    "c": "tree_sitter_c",
    "cpp": "tree_sitter_cpp",
    "swift": "tree_sitter_swift",
    "bash": "tree_sitter_bash",
    "go": "tree_sitter_go",
    "javascript": "tree_sitter_javascript",
    "typescript": "tree_sitter_typescript",
}

_PARSERS: dict[str, object] = {}


def _get_ts_parser(lang: str):
    if not _TS_CORE_AVAILABLE:
        return None
    if lang in _PARSERS:
        return _PARSERS[lang]
    mod_name = _TS_MODULE_NAMES.get(lang)
    if not mod_name:
        return None
    try:
        mod = importlib.import_module(mod_name)
        lang_fn = getattr(mod, "language_typescript", None) if lang == "typescript" else getattr(mod, "language", None)
        if lang_fn is None:
            lang_fn = getattr(mod, "language", None)
        if lang_fn is None:
            return None
        parser = Parser(Language(lang_fn()))
        _PARSERS[lang] = parser
        return parser
    except Exception:
        return None


@dataclass
class SymbolDef:
    name: str
    qualified_name: str
    kind: str
    start_line: int
    end_line: int
    signature: str


@dataclass
class CallRef:
    caller: str
    callee: str
    line: int


@dataclass
class WhyNote:
    line: int
    symbol: str
    text: str


@dataclass
class ParsedFile:
    symbols: list[SymbolDef] = field(default_factory=list)
    calls: list[CallRef] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    why_notes: list[WhyNote] = field(default_factory=list)


def _node_text(node, data: bytes) -> str:
    return data[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _first_line_sig(node, data: bytes, max_len: int = 140) -> str:
    txt = _node_text(node, data)
    head = txt.split("{", 1)[0].strip()
    head = " ".join(head.split())
    if len(head) > max_len:
        head = head[: max_len - 3] + "..."
    return head


def _find_child_text(node, types: tuple[str, ...], data: bytes) -> Optional[str]:
    for c in node.children:
        if c.type in types:
            return _node_text(c, data)
    return None


_RUST_MACRO_CALL_KEYWORDS: frozenset[str] = frozenset(
    {
        "if",
        "while",
        "for",
        "match",
        "loop",
        "return",
        "let",
        "fn",
        "async",
        "move",
        "else",
        "Some",
        "Ok",
        "Err",
        "Box",
        "Arc",
        "Vec",
    }
)


def _extract_rust(tree, data: bytes, out: ParsedFile) -> None:
    def extract_calls(node, caller_qname: str) -> None:
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None:
                raw = _node_text(fn, data).strip()
                callee = raw.split("::")[-1].split(".")[-1].strip()
                if callee and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", callee):
                    out.calls.append(CallRef(caller=caller_qname, callee=callee, line=node.start_point[0] + 1))
        elif node.type == "method_call_expression":
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                callee = _node_text(name_node, data).strip()
                if callee:
                    out.calls.append(CallRef(caller=caller_qname, callee=callee, line=node.start_point[0] + 1))
        elif node.type == "macro_invocation":
            tt = node.child_by_field_name("token_tree")
            if tt is None:
                for c in node.children:
                    if c.type == "token_tree":
                        tt = c
                        break
            if tt is not None:
                tt_txt = _node_text(tt, data)
                base_line = tt.start_point[0] + 1
                for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", tt_txt):
                    callee = m.group(1)
                    if callee not in _RUST_MACRO_CALL_KEYWORDS:
                        ln = base_line + tt_txt.count("\n", 0, m.start(1))
                        out.calls.append(CallRef(caller=caller_qname, callee=callee, line=ln))
            return
        for c in node.children:
            extract_calls(c, caller_qname)

    def walk(node, scope: str = "") -> None:
        t = node.type
        if t == "use_declaration":
            out.imports.append(" ".join(_node_text(node, data).split()))
            return
        if t in ("struct_item", "enum_item", "trait_item", "mod_item"):
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, data) if name_node else ""
            if name:
                qname = f"{scope}::{name}" if scope else name
                kind = t.replace("_item", "")
                out.symbols.append(
                    SymbolDef(name, qname, kind, node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
                for c in node.children:
                    walk(c, qname)
                return
        if t == "impl_item":
            type_node = node.child_by_field_name("type")
            impl_target = _node_text(type_node, data).split("<", 1)[0].strip() if type_node else "impl"
            qname = f"{scope}::{impl_target}" if scope else impl_target
            for c in node.children:
                walk(c, qname)
            return
        if t == "function_item":
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, data) if name_node else ""
            if name:
                qname = f"{scope}::{name}" if scope else name
                out.symbols.append(
                    SymbolDef(name, qname, "fn", node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
                body = node.child_by_field_name("body")
                if body is not None:
                    extract_calls(body, qname)
            return
        if t == "const_item" and not scope:
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, data) if name_node else ""
            if name:
                out.symbols.append(
                    SymbolDef(name, name, "const", node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
            return
        for c in node.children:
            walk(c, scope)

    walk(tree.root_node)


def _extract_java(tree, data: bytes, out: ParsedFile) -> None:
    def extract_calls(node, caller_qname: str) -> None:
        if node.type == "method_invocation":
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                callee = _node_text(name_node, data).strip()
                if callee:
                    out.calls.append(CallRef(caller=caller_qname, callee=callee, line=node.start_point[0] + 1))
        for c in node.children:
            extract_calls(c, caller_qname)

    def walk(node, scope: str = "") -> None:
        t = node.type
        if t == "import_declaration":
            out.imports.append(" ".join(_node_text(node, data).split()))
            return
        if t in ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration"):
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, data) if name_node else ""
            if name:
                qname = f"{scope}.{name}" if scope else name
                kind = t.replace("_declaration", "")
                out.symbols.append(
                    SymbolDef(name, qname, kind, node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
                for c in node.children:
                    walk(c, qname)
                return
        if t in ("method_declaration", "constructor_declaration"):
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, data) if name_node else ""
            if name:
                qname = f"{scope}.{name}" if scope else name
                kind = "ctor" if t == "constructor_declaration" else "method"
                out.symbols.append(
                    SymbolDef(name, qname, kind, node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
                body = node.child_by_field_name("body")
                if body is not None:
                    extract_calls(body, qname)
            return
        if t == "field_declaration":
            txt = _node_text(node, data)
            if "static" in txt and "final" in txt:
                for c in node.children:
                    if c.type == "variable_declarator":
                        n = c.child_by_field_name("name")
                        if n is not None:
                            name = _node_text(n, data)
                            qname = f"{scope}.{name}" if scope else name
                            out.symbols.append(
                                SymbolDef(name, qname, "const", node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                            )
            return
        for c in node.children:
            walk(c, scope)

    walk(tree.root_node)


def _extract_c(tree, data: bytes, out: ParsedFile) -> None:
    def extract_calls(node, caller_qname: str) -> None:
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None:
                callee = _node_text(fn, data).strip()
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", callee):
                    out.calls.append(CallRef(caller=caller_qname, callee=callee, line=node.start_point[0] + 1))
        for c in node.children:
            extract_calls(c, caller_qname)

    def find_fn_name(decl) -> str:
        if decl is None:
            return ""
        if decl.type in ("identifier", "field_identifier"):
            return _node_text(decl, data)
        if decl.type == "function_declarator":
            inner = decl.child_by_field_name("declarator")
            return find_fn_name(inner)
        for c in decl.children:
            r = find_fn_name(c)
            if r:
                return r
        return ""

    def find_var_name(decl) -> str:
        if decl is None:
            return ""
        if decl.type == "function_declarator":
            return ""
        if decl.type in ("identifier", "field_identifier"):
            return _node_text(decl, data)
        if decl.type == "init_declarator":
            return find_var_name(decl.child_by_field_name("declarator"))
        if decl.type in ("array_declarator", "pointer_declarator", "parenthesized_declarator"):
            return find_var_name(decl.child_by_field_name("declarator"))
        for c in decl.children:
            if c.type == "function_declarator":
                return ""
            r = find_var_name(c)
            if r:
                return r
        return ""

    def walk(node, scope: str = "") -> None:
        t = node.type
        if t == "preproc_include":
            out.imports.append(" ".join(_node_text(node, data).split()))
            return
        if t == "preproc_def":
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                name = _node_text(name_node, data)
                out.symbols.append(
                    SymbolDef(name, name, "macro", node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
            return
        if t == "declaration" and not scope:
            for c in node.children:
                if c.type in ("init_declarator", "array_declarator", "pointer_declarator", "identifier"):
                    vname = find_var_name(c)
                    if vname:
                        out.symbols.append(
                            SymbolDef(vname, vname, "const", node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                        )
            return
        if t in ("struct_specifier", "class_specifier"):
            name_node = node.child_by_field_name("name")
            body_node = node.child_by_field_name("body")
            if name_node is not None and body_node is not None:
                name = _node_text(name_node, data)
                qname = f"{scope}::{name}" if scope else name
                kind = "class" if t == "class_specifier" else "struct"
                out.symbols.append(
                    SymbolDef(name, qname, kind, node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
                for c in body_node.children:
                    walk(c, qname)
            return
        if t == "function_definition":
            decl = node.child_by_field_name("declarator")
            name = find_fn_name(decl)
            if name:
                qname = f"{scope}::{name}" if scope else name
                out.symbols.append(
                    SymbolDef(name, qname, "fn", node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
                body = node.child_by_field_name("body")
                if body is not None:
                    extract_calls(body, qname)
            return
        for c in node.children:
            walk(c, scope)

    walk(tree.root_node)


def _extract_swift(tree, data: bytes, out: ParsedFile) -> None:
    def extract_calls(node, caller_qname: str) -> None:
        if node.type == "call_expression":
            first = node.children[0] if node.children else None
            if first is not None:
                raw = _node_text(first, data).strip()
                callee = raw.split(".")[-1].strip()
                if callee and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", callee):
                    out.calls.append(CallRef(caller=caller_qname, callee=callee, line=node.start_point[0] + 1))
        for c in node.children:
            extract_calls(c, caller_qname)

    def swift_decl_kind(node) -> str:
        for c in node.children:
            if c.type in ("struct", "class", "enum", "extension", "actor"):
                return c.type
        head = _first_line_sig(node, data, 40).split()
        for kw in ("struct", "class", "enum", "extension", "actor"):
            if kw in head:
                return kw
        return "type"

    def walk(node, scope: str = "", in_fn: bool = False) -> None:
        t = node.type
        if t == "import_declaration":
            out.imports.append(" ".join(_node_text(node, data).split()))
            return
        if t in ("class_declaration", "protocol_declaration") and not in_fn:
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, data) if name_node else ""
            if not name:
                name = _find_child_text(node, ("type_identifier", "user_type"), data) or ""
            if name:
                qname = f"{scope}.{name}" if scope else name
                kind = "protocol" if t == "protocol_declaration" else swift_decl_kind(node)
                out.symbols.append(
                    SymbolDef(name, qname, kind, node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
                for c in node.children:
                    walk(c, qname, False)
                return
        if t in ("function_declaration", "init_declaration"):
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, data) if name_node else ("init" if t == "init_declaration" else "")
            if name:
                qname = f"{scope}.{name}" if scope else name
                kind = "init" if t == "init_declaration" else "fn"
                out.symbols.append(
                    SymbolDef(name, qname, kind, node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
                body = node.child_by_field_name("body")
                if body is not None:
                    extract_calls(body, qname)
            return
        for c in node.children:
            walk(c, scope, in_fn)

    walk(tree.root_node)


def _extract_bash(tree, data: bytes, out: ParsedFile) -> None:
    def walk(node) -> None:
        if node.type == "function_definition":
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, data) if name_node else ""
            if name:
                out.symbols.append(
                    SymbolDef(name, name, "fn", node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
            return
        for c in node.children:
            walk(c)

    walk(tree.root_node)

    # Extract embedded heredoc blocks (e.g. python3 <<'PY') and major section headers
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    total = len(lines)
    i = 0
    while i < total:
        line = lines[i]
        m_hd = re.search(r"<<[-~]?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", line)
        if m_hd:
            tag = m_hd.group(1)
            start_ln = i + 1
            j = i + 1
            while j < total and lines[j].strip() != tag:
                j += 1
            end_ln = (j + 1) if j < total else total
            lbl = f"heredoc:{tag}@{start_ln}"
            out.symbols.append(SymbolDef(lbl, lbl, "block", start_ln, end_ln, line.strip()[:140]))
            i = j + 1
            continue
        i += 1

    if total >= 80:
        sec_starts: list[tuple[int, str, str]] = []
        for idx, line in enumerate(lines, start=1):
            m_echo = re.match(r'^\s*echo\s+"(\[[0-9]+/[0-9]+\][^"]*)"', line)
            m_hdr = re.match(r"^\s*#\s*(?:===+|---+|\[[0-9]+/[0-9]+\])\s*(.+?)\s*(?:===+|---+)?\s*$", line)
            if m_echo:
                title = m_echo.group(1).strip()
                sec_starts.append((idx, title, line.strip()[:140]))
            elif m_hdr and len(m_hdr.group(1).strip()) >= 3:
                title = m_hdr.group(1).strip()
                sec_starts.append((idx, title, line.strip()[:140]))
        for k, (st_ln, title, sig) in enumerate(sec_starts):
            en_ln = (sec_starts[k + 1][0] - 1) if (k + 1 < len(sec_starts)) else total
            slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", title).strip("_")[:48] or f"section_{st_ln}"
            qname = f"section:{slug}@{st_ln}"
            out.symbols.append(SymbolDef(qname, qname, "block", st_ln, max(st_ln, en_ln), sig))


def _extract_go_ts(tree, data: bytes, out: ParsedFile) -> None:
    def extract_calls(node, caller_qname: str) -> None:
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None:
                raw = _node_text(fn, data).strip()
                callee = raw.split(".")[-1].strip()
                if callee and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", callee):
                    out.calls.append(CallRef(caller=caller_qname, callee=callee, line=node.start_point[0] + 1))
        for c in node.children:
            extract_calls(c, caller_qname)

    def walk(node) -> None:
        t = node.type
        if t == "import_declaration":
            out.imports.append(" ".join(_node_text(node, data).split()))
            return
        if t == "type_spec":
            name_node = node.child_by_field_name("name")
            type_node = node.child_by_field_name("type")
            if name_node is not None:
                name = _node_text(name_node, data)
                kind = "interface" if (type_node and type_node.type == "interface_type") else "struct"
                out.symbols.append(
                    SymbolDef(name, name, kind, node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
            return
        if t in ("function_declaration", "method_declaration"):
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, data) if name_node else ""
            if name:
                kind = "method" if t == "method_declaration" else "fn"
                out.symbols.append(
                    SymbolDef(name, name, kind, node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
                body = node.child_by_field_name("body")
                if body is not None:
                    extract_calls(body, name)
            return
        for c in node.children:
            walk(c)

    walk(tree.root_node)


def _extract_js_ts(tree, data: bytes, out: ParsedFile) -> None:
    def extract_calls(node, caller_qname: str) -> None:
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None:
                raw = _node_text(fn, data).strip()
                callee = raw.split(".")[-1].strip()
                if callee and re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", callee):
                    out.calls.append(CallRef(caller=caller_qname, callee=callee, line=node.start_point[0] + 1))
        for c in node.children:
            extract_calls(c, caller_qname)

    def walk(node, scope: str = "") -> None:
        t = node.type
        if t == "import_statement":
            out.imports.append(" ".join(_node_text(node, data).split()))
            return
        if t in ("class_declaration", "interface_declaration", "type_alias_declaration", "enum_declaration"):
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, data) if name_node else ""
            if name:
                qname = f"{scope}.{name}" if scope else name
                kind = t.split("_", 1)[0]
                out.symbols.append(
                    SymbolDef(name, qname, kind, node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
                for c in node.children:
                    walk(c, qname)
                return
        if t in ("function_declaration", "method_definition"):
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, data) if name_node else ""
            if name:
                qname = f"{scope}.{name}" if scope else name
                kind = "method" if t == "method_definition" else "fn"
                out.symbols.append(
                    SymbolDef(name, qname, kind, node.start_point[0] + 1, node.end_point[0] + 1, _first_line_sig(node, data))
                )
                body = node.child_by_field_name("body")
                if body is not None:
                    extract_calls(body, qname)
            return
        for c in node.children:
            walk(c, scope)

    walk(tree.root_node)


def _extract_python(text: str, out: ParsedFile) -> bool:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return False
    lines = text.splitlines()

    def sig_at(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:140]
        return ""

    def extract_calls(node: ast.AST, caller_qname: str) -> None:
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                fn = child.func
                callee = ""
                if isinstance(fn, ast.Name):
                    callee = fn.id
                elif isinstance(fn, ast.Attribute):
                    callee = fn.attr
                if callee:
                    out.calls.append(CallRef(caller=caller_qname, callee=callee, line=getattr(child, "lineno", 1)))

    def walk(stmts: list[ast.stmt], scope: str = "") -> None:
        for node in stmts:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                out.imports.append(sig_at(node.lineno))
            elif isinstance(node, ast.ClassDef):
                qname = f"{scope}.{node.name}" if scope else node.name
                out.symbols.append(
                    SymbolDef(
                        node.name,
                        qname,
                        "class",
                        node.lineno,
                        node.end_lineno or node.lineno,
                        sig_at(node.lineno),
                    )
                )
                walk(node.body, qname)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = f"{scope}.{node.name}" if scope else node.name
                kind = "method" if scope else "fn"
                out.symbols.append(
                    SymbolDef(
                        node.name,
                        qname,
                        kind,
                        node.lineno,
                        node.end_lineno or node.lineno,
                        sig_at(node.lineno),
                    )
                )
                extract_calls(node, qname)

    walk(tree.body)
    return True


def _extract_markdown(text: str, out: ParsedFile) -> None:
    lines = text.splitlines()
    headings: list[tuple[int, int, str]] = []
    in_fence = False
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = re.match(r"^(#{1,3})\s+(.+?)\s*$", line)
        if m:
            level = len(m.group(1))
            title = m.group(2).strip()
            headings.append((idx, level, title))

    total = max(1, len(lines))
    for i, (start_line, level, title) in enumerate(headings):
        end_line = total
        for j in range(i + 1, len(headings)):
            if headings[j][1] <= level:
                end_line = headings[j][0] - 1
                break
        out.symbols.append(
            SymbolDef(
                name=title,
                qualified_name=title,
                kind=f"h{level}",
                start_line=start_line,
                end_line=max(start_line, end_line),
                signature=f"{'#' * level} {title}",
            )
        )


def _extract_toml(text: str, out: ParsedFile) -> None:
    lines = text.splitlines()
    sections: list[tuple[int, str]] = []
    for idx, line in enumerate(lines, start=1):
        m = re.match(r"^\s*(\[\[?[A-Za-z0-9_.-]+\]?\]?)\s*(?:#.*)?$", line)
        if m:
            sections.append((idx, m.group(1)))
    total = max(1, len(lines))
    for i, (start, name) in enumerate(sections):
        end = sections[i + 1][0] - 1 if i + 1 < len(sections) else total
        out.symbols.append(SymbolDef(name, name, "section", start, max(start, end), name))


def _extract_why_notes(
    text: str,
    symbols: list[SymbolDef],
    out: ParsedFile,
    tag_prefixes: Iterable[str] = ("atlas",),
) -> None:
    prefixes = [re.escape(p.strip().lstrip("@")) for p in tag_prefixes if p.strip()]
    if not prefixes:
        prefixes = ["atlas"]
    why_re = re.compile(rf"(?://|#)\s*@(?:{'|'.join(prefixes)}):why\s+(.+)$")

    lines = text.splitlines()
    sorted_syms = sorted(symbols, key=lambda s: s.start_line)
    for idx, line in enumerate(lines, start=1):
        m = why_re.search(line)
        if not m:
            continue
        note_text = m.group(1).strip()
        target_sym = ""
        for s in sorted_syms:
            if s.start_line <= idx <= s.end_line:
                target_sym = s.qualified_name
        if not target_sym:
            for s in sorted_syms:
                if s.start_line >= idx:
                    target_sym = s.qualified_name
                    break
        out.why_notes.append(WhyNote(line=idx, symbol=target_sym, text=note_text))


def _brace_end_line(lines: list[str], start_idx: int) -> int:
    depth = 0
    seen_open = False
    for i in range(start_idx, len(lines)):
        for ch in lines[i]:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
                if seen_open and depth <= 0:
                    return i + 1
    return start_idx + 1


def _regex_fallback(lang: str, text: str, out: ParsedFile) -> None:
    lines = text.splitlines()
    patterns = {
        "rust": re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(fn|struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)"),
        "java": re.compile(r"^\s*(?:public|private|protected|static|final|synchronized|\s)*\s*(class|interface|enum)\s+([A-Za-z_][A-Za-z0-9_]*)"),
        "c": re.compile(r"^\s*(?:static\s+|inline\s+)*[A-Za-z_][A-Za-z0-9_*\s]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*$"),
        "cpp": re.compile(r"^\s*(?:template\s*<[^>]*>\s*)?(class|struct)\s+([A-Za-z_][A-Za-z0-9_]*)|^\s*(?:static\s+|inline\s+|virtual\s+)*[A-Za-z_][A-Za-z0-9_:*&<>\s]+\s+([A-Za-z_][A-Za-z0-9_:]*)\s*\([^;]*$"),
        "swift": re.compile(r"^\s*(?:public|private|internal|fileprivate|open|final|static|\s)*\s*(struct|class|enum|protocol|func)\s+([A-Za-z_][A-Za-z0-9_]*)"),
        "go": re.compile(r"^\s*(?:func(?:\s*\([^)]+\))?\s+([A-Za-z_][A-Za-z0-9_]*)|type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(struct|interface))"),
        "typescript": re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?(?:(function|class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)|(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*(?::\s*[^=]+)?=>)"),
        "javascript": re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?(?:(function|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)|(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)"),
        "python": re.compile(r"^\s*(?:async\s+)?(def|class)\s+([A-Za-z_][A-Za-z0-9_]*)"),
        "bash": re.compile(r"^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{"),
    }
    pat = patterns.get(lang)
    if not pat:
        return
    for idx, line in enumerate(lines, start=1):
        m = pat.match(line)
        if not m:
            continue
        if lang == "c":
            kind, name = "fn", m.group(1)
        elif lang == "cpp":
            if m.group(1) and m.group(2):
                kind, name = m.group(1), m.group(2)
            else:
                kind, name = "fn", m.group(3)
        elif lang == "go":
            if m.group(1):
                kind, name = "fn", m.group(1)
            else:
                kind, name = m.group(3), m.group(2)
        elif lang in ("typescript", "javascript"):
            if m.group(1) and m.group(2):
                kind, name = ("fn" if m.group(1) == "function" else m.group(1)), m.group(2)
            else:
                kind, name = "fn", m.group(3)
        elif lang == "python":
            kind = "fn" if m.group(1) == "def" else "class"
            name = m.group(2)
        elif lang == "bash":
            kind, name = "fn", m.group(1)
        else:
            kind, name = ("fn" if m.group(1) == "func" else m.group(1)), m.group(2)
        end_ln = _brace_end_line(lines, idx - 1) if "{" in line else idx
        out.symbols.append(SymbolDef(name, name, kind, idx, end_ln, line.strip()[:120]))


def parse_file(lang: str, text: str, tag_prefixes: Iterable[str] = ("atlas",)) -> ParsedFile:
    out = ParsedFile()
    if lang == "markdown":
        _extract_markdown(text, out)
        _extract_why_notes(text, out.symbols, out, tag_prefixes)
        return out
    if lang == "toml":
        _extract_toml(text, out)
        _extract_why_notes(text, out.symbols, out, tag_prefixes)
        return out
    if lang == "python":
        if not _extract_python(text, out):
            _regex_fallback(lang, text, out)
        _extract_why_notes(text, out.symbols, out, tag_prefixes)
        return out

    data = text.encode("utf-8", errors="replace")
    parser = _get_ts_parser(lang)
    if parser is not None:
        tree = parser.parse(data)
        if lang == "rust":
            _extract_rust(tree, data, out)
        elif lang == "java":
            _extract_java(tree, data, out)
        elif lang in ("c", "cpp"):
            _extract_c(tree, data, out)
        elif lang == "swift":
            _extract_swift(tree, data, out)
        elif lang == "bash":
            _extract_bash(tree, data, out)
        elif lang == "go":
            _extract_go_ts(tree, data, out)
        elif lang in ("javascript", "typescript"):
            _extract_js_ts(tree, data, out)
    else:
        _regex_fallback(lang, text, out)

    _extract_why_notes(text, out.symbols, out, tag_prefixes)
    return out

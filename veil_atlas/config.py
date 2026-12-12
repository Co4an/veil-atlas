from __future__ import annotations

import fnmatch
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

DEFAULT_IGNORE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "target",
        "build",
        ".gradle",
        ".build",
        "DerivedData",
        "node_modules",
        "dist",
        "dist-bin",
        ".cache",
        ".venv",
        "venv",
        "__pycache__",
        ".idea",
        ".vscode",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        "vendor",
        "coverage",
    }
)

DEFAULT_IGNORE_SUFFIXES: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".ico",
        ".icns",
        ".jar",
        ".class",
        ".apk",
        ".aab",
        ".a",
        ".o",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".bin",
        ".wasm",
        ".zip",
        ".tar",
        ".gz",
        ".xz",
        ".bz2",
        ".7z",
        ".pdf",
        ".pptx",
        ".docx",
        ".xlsx",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".lock",
        ".pyc",
        ".pyo",
        ".pem",
        ".key",
        ".psk",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".idsig",
        ".mobileprovision",
        ".provisionprofile",
        ".db",
        ".sqlite",
        ".sqlite3",
    }
)

DEFAULT_IGNORE_FILES: frozenset[str] = frozenset(
    {
        "cargo.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "poetry.lock",
        "uv.lock",
        ".ds_store",
    }
)

MAX_FILE_BYTES = 1_000_000

EXT_TO_LANG: dict[str, str] = {
    ".rs": "rust",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".swift": "swift",
    ".py": "python",
    ".pyi": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".go": "go",
    ".sh": "bash",
    ".bash": "bash",
    ".zsh": "bash",
    ".md": "markdown",
    ".toml": "toml",
}


@dataclass
class SubsystemRule:
    name: str
    prefix: str = ""
    glob: str = ""


@dataclass
class AnchorRule:
    id: str
    kind: str
    pattern: str
    paths: list[str] = field(default_factory=lambda: ["**"])
    langs: list[str] = field(default_factory=list)
    start_re: str = ""
    end_re: str = ""
    line_split_before: str = ""
    sub_pattern: str = ""
    multiline: bool = False
    name_group: int = 1
    value_group: int = 0
    value_prefix: str = ""
    static_value: str = ""
    lowercase_value: bool = False
    strip_chars: str = ""
    min_name_len: int = 1
    exclude_suffix: str = ""
    allowed_names: frozenset[str] = field(default_factory=frozenset)
    excluded_names: frozenset[str] = field(default_factory=frozenset)
    canonical_map: dict[str, str] = field(default_factory=dict)
    exclusive: bool = False


@dataclass
class DriftSide:
    name: str
    path_glob: str


@dataclass
class DriftRule:
    id: str
    type: str  # value_equality | set_parity | subset
    kind: str
    severity: str = "error"  # error | warning
    value_prefix: str = ""
    parse_int: bool = False
    group_by: str = "name"  # name | anchor_id
    min_sides: int = 0
    value_filter: list[str] = field(default_factory=list)
    warn_aliases: list[str] = field(default_factory=list)
    sides: list[DriftSide] = field(default_factory=list)
    source_values: list[str] = field(default_factory=list)
    target_values: list[str] = field(default_factory=list)
    source_label: str = "source"
    target_label: str = "target"
    ok_message: str = ""


@dataclass
class VerifyRule:
    id: str
    match: list[str]
    command: list[str]
    reason: str = ""
    exclude: list[str] = field(default_factory=list)
    skip_if_selected: list[str] = field(default_factory=list)
    priority: int = 100


@dataclass
class HooksConfig:
    drift_trigger_paths: list[str] = field(default_factory=list)


@dataclass
class AtlasConfig:
    project_name: str = ""
    cache_dir_rel: str = ".cache/veil-atlas"
    invariants_file: str = ""
    tag_prefixes: tuple[str, ...] = ("atlas",)
    spec_docs: list[str] = field(default_factory=list)
    ignore_dirs: frozenset[str] = DEFAULT_IGNORE_DIRS
    ignore_files: frozenset[str] = DEFAULT_IGNORE_FILES
    ignore_suffixes: frozenset[str] = DEFAULT_IGNORE_SUFFIXES
    subsystems: list[SubsystemRule] = field(default_factory=list)
    anchor_rules: list[AnchorRule] = field(default_factory=list)
    drift_checks: list[DriftRule] = field(default_factory=list)
    hooks: HooksConfig = field(default_factory=HooksConfig)
    verify_always_drift: bool = True
    verify_drift_reason: str = "cross-language contract & invariant check"
    verify_rules: list[VerifyRule] = field(default_factory=list)
    config_path: str = ""
    config_mtime: float = 0.0


def match_glob(rel_path: str, pattern: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    pat = pattern.replace("\\", "/").lstrip("./")
    if not pat or pat == "**":
        return True
    if pat.endswith("/**"):
        base = pat[:-3]
        if norm == base or norm.startswith(base + "/"):
            return True
    if fnmatch.fnmatch(norm, pat):
        return True
    if "/**/" in pat and fnmatch.fnmatch(norm, pat.replace("/**/", "/")):
        return True
    return False


def match_any_glob(rel_path: str, patterns: Iterable[str]) -> bool:
    return any(match_glob(rel_path, p) for p in patterns)


def find_config_file(repo_root: Path) -> Path | None:
    for candidate in (repo_root / ".atlas" / "config.toml", repo_root / "atlas.toml"):
        if candidate.is_file():
            return candidate
    return None


def load_config(repo_root: Path) -> AtlasConfig:
    root = repo_root.resolve()
    cfg_file = find_config_file(root)
    if cfg_file is None:
        return AtlasConfig(project_name=root.name or "Project")

    try:
        mtime = cfg_file.stat().st_mtime
        with cfg_file.open("rb") as f:
            raw = tomllib.load(f)
    except Exception:
        return AtlasConfig(project_name=root.name or "Project")

    proj = raw.get("project") or {}
    project_name = str(proj.get("name") or root.name or "Project")
    cache_dir_rel = str(proj.get("cache_dir") or ".cache/veil-atlas")
    invariants_file = str(proj.get("invariants_file") or "")

    raw_prefixes = proj.get("tag_prefixes")
    if isinstance(raw_prefixes, list) and raw_prefixes:
        tag_prefixes = tuple(str(x).strip().lstrip("@") for x in raw_prefixes if str(x).strip())
    else:
        tag_prefixes = ("atlas",)

    spec_docs = [str(x) for x in proj.get("spec_docs", [])]
    extra_ignore_dirs = {str(x) for x in proj.get("ignore_dirs", [])}
    extra_ignore_files = {str(x).lower() for x in proj.get("ignore_files", [])}
    extra_ignore_suffixes = {str(x).lower() for x in proj.get("ignore_suffixes", [])}

    subsystems: list[SubsystemRule] = []
    for item in raw.get("subsystem", []):
        subsystems.append(
            SubsystemRule(
                name=str(item.get("name", "other")),
                prefix=str(item.get("prefix", "")),
                glob=str(item.get("glob", "")),
            )
        )

    anchor_rules: list[AnchorRule] = []
    for item in raw.get("anchor_rule", []):
        anchor_rules.append(
            AnchorRule(
                id=str(item.get("id", "")),
                kind=str(item.get("kind", "contract")),
                pattern=str(item.get("pattern", "")),
                paths=[str(x) for x in item.get("paths", ["**"])],
                langs=[str(x).lower() for x in item.get("langs", [])],
                start_re=str(item.get("start_re", "")),
                end_re=str(item.get("end_re", "")),
                line_split_before=str(item.get("line_split_before", "")),
                sub_pattern=str(item.get("sub_pattern", "")),
                multiline=bool(item.get("multiline", False)),
                name_group=int(item.get("name_group", 1)),
                value_group=int(item.get("value_group", 0)),
                value_prefix=str(item.get("value_prefix", "")),
                static_value=str(item.get("static_value", "")),
                lowercase_value=bool(item.get("lowercase_value", False)),
                strip_chars=str(item.get("strip_chars", "")),
                min_name_len=int(item.get("min_name_len", 1)),
                exclude_suffix=str(item.get("exclude_suffix", "")),
                allowed_names=frozenset(str(x) for x in item.get("allowed_names", [])),
                excluded_names=frozenset(str(x) for x in item.get("excluded_names", [])),
                canonical_map={str(k): str(v) for k, v in (item.get("canonical_map") or {}).items()},
                exclusive=bool(item.get("exclusive", False)),
            )
        )

    drift_checks: list[DriftRule] = []
    for item in raw.get("drift_check", []):
        sides = [
            DriftSide(name=str(s.get("name", "")), path_glob=str(s.get("path_glob", "**")))
            for s in item.get("sides", [])
        ]
        drift_checks.append(
            DriftRule(
                id=str(item.get("id", "")),
                type=str(item.get("type", "set_parity")),
                kind=str(item.get("kind", "")),
                severity=str(item.get("severity", "error")),
                value_prefix=str(item.get("value_prefix", "")),
                parse_int=bool(item.get("parse_int", False)),
                group_by=str(item.get("group_by", "name")),
                min_sides=int(item.get("min_sides", 0)),
                value_filter=[str(x) for x in item.get("value_filter", [])],
                warn_aliases=[str(x) for x in item.get("warn_aliases", [])],
                sides=sides,
                source_values=[str(x) for x in item.get("source_values", [])],
                target_values=[str(x) for x in item.get("target_values", [])],
                source_label=str(item.get("source_label", "source")),
                target_label=str(item.get("target_label", "target")),
                ok_message=str(item.get("ok_message", "")),
            )
        )

    hooks_raw = raw.get("hooks") or {}
    hooks = HooksConfig(
        drift_trigger_paths=[str(x) for x in hooks_raw.get("drift_trigger_paths", [])],
    )

    verify_raw = raw.get("verify") or {}
    verify_rules: list[VerifyRule] = []
    for item in raw.get("verify_rule", []):
        verify_rules.append(
            VerifyRule(
                id=str(item.get("id", "")),
                match=[str(x) for x in item.get("match", [])],
                command=[str(x) for x in item.get("command", [])],
                reason=str(item.get("reason", "")),
                exclude=[str(x) for x in item.get("exclude", [])],
                skip_if_selected=[str(x) for x in item.get("skip_if_selected", [])],
                priority=int(item.get("priority", 100)),
            )
        )

    return AtlasConfig(
        project_name=project_name,
        cache_dir_rel=cache_dir_rel,
        invariants_file=invariants_file,
        tag_prefixes=tag_prefixes,
        spec_docs=spec_docs,
        ignore_dirs=DEFAULT_IGNORE_DIRS | extra_ignore_dirs,
        ignore_files=DEFAULT_IGNORE_FILES | extra_ignore_files,
        ignore_suffixes=DEFAULT_IGNORE_SUFFIXES | extra_ignore_suffixes,
        subsystems=subsystems,
        anchor_rules=anchor_rules,
        drift_checks=drift_checks,
        hooks=hooks,
        verify_always_drift=bool(verify_raw.get("always_drift", True)),
        verify_drift_reason=str(verify_raw.get("drift_reason", "cross-language contract & invariant check")),
        verify_rules=verify_rules,
        config_path=str(cfg_file),
        config_mtime=mtime,
    )


def find_repo_root(start: str | Path | None = None) -> Path:
    for env_key in ("ATLAS_ROOT", "VEIL_ATLAS_ROOT"):
        env_root = os.environ.get(env_key)
        if env_root:
            p = Path(env_root).resolve()
            if p.exists():
                return p
    seeds = [start, Path.cwd(), __file__] if start is not None else [Path.cwd(), __file__]
    for seed in seeds:
        cur = Path(seed).resolve()
        if cur.is_file():
            cur = cur.parent
        for candidate in (cur, *cur.parents):
            if (
                (candidate / ".atlas" / "config.toml").is_file()
                or (candidate / ".atlas" / "invariants.toml").is_file()
                or (candidate / "atlas.toml").is_file()
            ):
                return candidate
        for candidate in (cur, *cur.parents):
            if (candidate / ".git").exists():
                return candidate
    return Path.cwd().resolve()


def cache_dir(repo_root: Path, config: AtlasConfig | None = None) -> Path:
    rel = config.cache_dir_rel if config else ".cache/veil-atlas"
    d = repo_root / rel
    d.mkdir(parents=True, exist_ok=True)
    return d


def index_db_path(repo_root: Path, config: AtlasConfig | None = None) -> Path:
    return cache_dir(repo_root, config) / "index.db"


def invariants_path(repo_root: Path, config: AtlasConfig | None = None) -> Path:
    if config and config.invariants_file:
        p = Path(config.invariants_file)
        if not p.is_absolute():
            p = repo_root / p
        if p.is_file():
            return p
    for rel in (".atlas/invariants.toml", "invariants.toml"):
        p = repo_root / rel
        if p.is_file():
            return p
    return repo_root / ".atlas" / "invariants.toml"


def classify_subsystem(rel_path: str, config: AtlasConfig | None = None) -> str:
    p = rel_path.replace("\\", "/").lstrip("./")
    if config and config.subsystems:
        for rule in config.subsystems:
            if rule.prefix and p.startswith(rule.prefix):
                return rule.name
            if rule.glob and match_glob(p, rule.glob):
                return rule.name
    if "/" not in p:
        return "docs" if p.lower().endswith(".md") else "root"
    top = p.split("/", 1)[0]
    if top in ("docs", "doc"):
        return "docs"
    return top


def is_ignored_rel(rel_path: str, config: AtlasConfig | None = None) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    if not norm:
        return True
    ignore_dirs = config.ignore_dirs if config else DEFAULT_IGNORE_DIRS
    ignore_files = config.ignore_files if config else DEFAULT_IGNORE_FILES
    ignore_suffixes = config.ignore_suffixes if config else DEFAULT_IGNORE_SUFFIXES

    parts = norm.split("/")
    for part in parts[:-1]:
        if part in ignore_dirs:
            return True
    if parts[-1] in ignore_dirs:
        return True
    lower = norm.lower()
    if parts[-1].lower() in ignore_files or lower in ignore_files:
        return True
    for suf in ignore_suffixes:
        if lower.endswith(suf):
            return True
    return False


def iter_repo_files(repo_root: Path, config: AtlasConfig | None = None) -> Iterable[tuple[Path, str, str]]:
    """Yield (abs_path, rel_path, lang) for indexable source and doc files."""
    ignore_dirs = config.ignore_dirs if config else DEFAULT_IGNORE_DIRS
    for dirpath, dirnames, filenames in os.walk(repo_root):
        rel_dir = os.path.relpath(dirpath, repo_root)
        if rel_dir == ".":
            rel_dir = ""
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in ignore_dirs:
                continue
            sub_rel = f"{rel_dir}/{d}".lstrip("/") if rel_dir else d
            if sub_rel.endswith("/.venv") or sub_rel == ".venv":
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in sorted(filenames):
            rel_path = f"{rel_dir}/{fn}".lstrip("/") if rel_dir else fn
            if is_ignored_rel(rel_path, config):
                continue
            ext = Path(fn).suffix.lower()
            lang = EXT_TO_LANG.get(ext)
            if not lang:
                continue
            abs_path = Path(dirpath) / fn
            try:
                st = abs_path.stat()
            except OSError:
                continue
            if st.st_size == 0 or st.st_size > MAX_FILE_BYTES:
                continue
            yield abs_path, rel_path, lang


def scaffold_init(repo_root: Path, force: bool = False) -> dict[str, Any]:
    """Generate starter .atlas/config.toml and .atlas/invariants.toml for a repository."""
    root = repo_root.resolve()
    atlas_dir = root / ".atlas"
    atlas_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = atlas_dir / "config.toml"
    inv_path = atlas_dir / "invariants.toml"

    # Discover top-level source directories and markdown docs
    top_dirs: list[str] = []
    docs: list[str] = []
    langs: set[str] = set()
    for _, rel, lang in iter_repo_files(root):
        langs.add(lang)
        if "/" in rel:
            top = rel.split("/", 1)[0]
            if top not in top_dirs and not top.startswith("."):
                top_dirs.append(top)
        elif lang == "markdown":
            docs.append(rel)

    if not docs:
        docs = ["README.md"]

    sub_lines = []
    for d in top_dirs[:20]:
        sub_lines.append(f'[[subsystem]]\nname = "{d}"\nprefix = "{d}/"\n')
    sub_lines.append('[[subsystem]]\nname = "docs"\nglob = "*.md"\n')

    cfg_content = f"""# Veil Atlas configuration for {root.name}
# Docs: https://github.com/Co4an/veil-atlas

[project]
name = "{root.name}"
cache_dir = ".cache/veil-atlas"
invariants_file = ".atlas/invariants.toml"
tag_prefixes = ["atlas"]
spec_docs = [{", ".join(f'"{d}"' for d in docs[:6])}]
ignore_dirs = []
ignore_files = []

# Detected languages: {", ".join(sorted(langs)) or "none"}

{"".join(sub_lines)}
# Example cross-language anchor rule (uncomment & adapt to your protocol):
# [[anchor_rule]]
# id = "wire_opcode_def"
# kind = "opcode"
# paths = ["rust/src/wire.rs", "java/**/WireProto.java"]
# pattern = '(?:OP_[A-Z0-9_]+)\\s*=\\s*(0x[0-9A-Fa-f]+|\\d+)'
# name_group = 1
# value_group = 2
# value_prefix = "def:"
#
# [[drift_check]]
# id = "opcodes"
# type = "value_equality"
# kind = "opcode"
# value_prefix = "def:"
# parse_int = true
# sides = [
#   {{ name = "rust", path_glob = "rust/**" }},
#   {{ name = "java", path_glob = "java/**" }},
# ]

[verify]
always_drift = true
drift_reason = "cross-language contract & invariant check"

# Example diff-aware verify rule:
# [[verify_rule]]
# id = "tests"
# match = ["**"]
# command = ["pytest", "-q"]
# reason = "repository modified"
"""

    inv_content = """# JIT security & architectural invariants for Veil Atlas
# Injected automatically into `atlas_read` and lifecycle hooks when matching paths/symbols.

# [[invariant]]
# id = "example_invariant"
# severity = "high"
# paths = ["src/**"]
# symbols = []
# verify_cmd = "pytest -q"
# rule = "Describe the non-obvious constraint that must hold when editing this module."
# why = "Explain why violating this constraint causes bugs, regressions, or security issues."

# [[static_check]]
# id = "no_raw_sql"
# type = "forbidden_regex"
# severity = "error"
# skip_comments = true
# paths = ["src/**"]
# pattern = '\\bexecute_raw\\b'
# message = "Avoid raw SQL helper {match}; use parameterized queries."
"""

    created: list[str] = []
    skipped: list[str] = []
    for path, content in ((cfg_path, cfg_content), (inv_path, inv_content)):
        if path.exists() and not force:
            skipped.append(str(path.relative_to(root)))
        else:
            path.write_text(content, encoding="utf-8")
            created.append(str(path.relative_to(root)))

    return {"created": created, "skipped": skipped, "detected_languages": sorted(langs)}

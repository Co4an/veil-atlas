# Veil Atlas

**English** | [Русский](README.ru.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776ab.svg)](pyproject.toml)
[![MCP Compatible](https://img.shields.io/badge/MCP-stdio%20JSON--RPC-10b981.svg)](mcp_config.json)

Veil Atlas is a local-first, polyglot codebase hypergraph, AST symbol reader, cross-language contract drift guard, and Just-In-Time (JIT) invariant injector designed for both human engineers and autonomous AI coding agents. It parses multi-language repositories into an incremental SQLite WAL graph, links shared wire, FFI, telemetry, and configuration contracts across languages that no single-language compiler or LSP can bridge, and exposes surgical reading and verification primitives over CLI, stdio MCP (`atlas_*`), and lifecycle hooks.

## Why Veil Atlas Exists

Modern polyglot systems rarely break inside a single file. They break across language seams: a Rust protocol enum drifts from a Java client constant, a C11 FFI slot header disagrees with a JNI wrapper, a backend telemetry event is emitted without a matching TypeScript consumer, or an engineer modifies a sensitive cryptographic routine without recalling a critical zeroization constraint buried in documentation.

Traditional AI agent workflows struggle with these codebases for three structural reasons. First, reading whole multi-thousand-line files burns context window tokens on boilerplate and constants while burying the single target function. Second, single-language LSP servers and grep searches stop at language boundaries and miss semantic parity across Rust, Java, C/C++, Swift, Python, TypeScript, and configuration schemas. Third, stuffing every architectural rule into monolithic `AGENTS.md` or `CLAUDE.md` files causes prompt bloat and attention dilution long before the agent ever touches the relevant file.

Veil Atlas solves all three problems in one lightweight, offline tool that works out of the box with zero configuration and scales declaratively via `.atlas/config.toml` and `.atlas/invariants.toml`.

## How It Works Internally

Veil Atlas separates indexing, surgical retrieval, cross-language contract extraction, invariant enforcement, and diff-aware verification into seven composable layers backed by a single SQLite database in `.cache/veil-atlas/index.db`.

```mermaid
flowchart LR
    Src["Source Tree (Rust, Java, C/C++, Swift, Python, TS/JS, Go, Bash, MD, TOML)"] --> Scan["Incremental Scanner (mtime + SHA-256)"]
    Scan --> AST["AST & Call Extractor (Tree-sitter + Python stdlib ast)"]
    Scan --> Anchor["Declarative Hypergraph Engine (.atlas/config.toml + @atlas:contract)"]
    Scan --> Why["Inline Rationale Extractor (@atlas:why)"]
    AST --> DB["SQLite WAL Index (.cache/veil-atlas/index.db)"]
    Anchor --> DB
    Why --> DB
    Inv["JIT Invariants & Static Checks (.atlas/invariants.toml)"] --> CLI["CLI (veil-atlas)"]
    Inv --> MCP["MCP Server (veil-atlas-mcp)"]
    Inv --> Hooks["Lifecycle Hooks (PostToolUse / PreInvocation)"]
    DB --> CLI
    DB --> MCP
    DB --> Hooks
    DB --> Report["GRAPH_REPORT.md + graph.html"]
```

### 1. Incremental Polyglot AST Index

When any command or MCP call runs, `AtlasIndex.ensure_fresh` performs a two-stage freshness check over indexable source and documentation files. It compares file `mtime` first; only if `mtime` changed does it compute a SHA-256 digest of the raw bytes. If the content hash matches, only the cached `mtime` is updated and re-parsing is skipped. When a file genuinely changes, only that single file's rows are replaced inside a transaction across five normalized SQLite tables:

- `files` (`path`, `sha256`, `mtime`, `lang`, `lines`, `subsystem`)
- `symbols` (`file_path`, `name`, `qualified_name`, `kind`, `start_line`, `end_line`, `signature`)
- `calls` (`file_path`, `caller`, `callee`, `line`)
- `anchors` (`anchor_id`, `kind`, `name`, `value`, `file_path`, `line`, `symbol`)
- `why_notes` (`file_path`, `line`, `symbol`, `text`)

Language parsing uses native Tree-sitter grammars for Rust, Java, C, Swift, and Bash (plus optional Tree-sitter grammars for Go, JavaScript, TypeScript, and C++), Python's built-in `ast` module for exact zero-dependency Python symbol and call extraction, heading/section trackers for Markdown and TOML, and brace-aware fallbacks when optional grammars are absent. The SQLite database runs in `WAL` mode with a 10-second busy timeout and automatically falls back to read-only URI mode (`?mode=ro`) when invoked inside read-only agent sandboxes.

### 2. Surgical Context Reading (`map`, `outline`, `read`)

Instead of dumping entire files into context, agents follow a three-step narrowing funnel:

- `atlas_map` with an empty query returns an instant architectural overview (subsystems grouped by file count and line count, anchor categories, and largest files). With a query, multi-token queries execute an `AND` search across paths, subsystems, qualified symbol names, anchors, and documentation headings. If the intersection is empty, Veil Atlas falls back to a balanced round-robin `OR` interleaving across tokens, and if still empty, performs a case-insensitive literal text scan returning matching line numbers and enclosing symbols.
- `atlas_outline` emits a compact symbol table with exact line spans (`L120-214 fn validate_slot`) plus active file-level invariants and anchors. By default, constants, macros, and full type signatures are omitted to keep large files compact; callers can pass `--consts` (`include_consts=true`), `--kind`, `-q/--query`, or `--full` (`compact=false`) on demand.
- `atlas_read` slices only the requested symbol's line range from disk. Overloaded methods (common in Java, C++, and Swift) are handled deterministically: an ambiguous name returns a short disambiguation list with `symbol@start_line` selectors. Long functions paginate cleanly using `offset` and `max_lines` (250 lines by default), avoiding context spikes.

### 3. Cross-Language Protocol Hypergraph (`blast_radius`)

Single-language call graphs cannot tell you that changing `OP_DATA = 0x02` in Rust breaks a Java encoder and invalidates a Markdown specification table. Veil Atlas solves this through cross-language anchors stored in the `anchors` table.

Anchors originate from two sources. First, any file can embed inline `@atlas:contract <id>` comments (or custom prefixes configured in `tag_prefixes`), which create immediate bidirectional links across any languages. Second, `.atlas/config.toml` lets you define declarative `[[anchor_rule]]` extractors supporting path globs, language filters, multiline `DOTALL` patterns, block state machines (`start_re` / `end_re` for matching only inside specific `match` arms or `struct` definitions), LHS line splitting, canonical alias mapping (`canonical_map`), and `exclusive` matching so definitions do not double-count as references.

When `atlas_blast_radius` queries either a file path, symbol name, or anchor ID, it joins same-language AST call edges (`calls`) with cross-language anchor edges (`anchors`) grouped by subsystem, returning every impacted module, test, script, and spec section in one deterministic payload.

### 4. Just-In-Time (JIT) Invariants and Lifecycle Hooks

Rather than front-loading every security rule into static system prompts, rules live in `.atlas/invariants.toml` alongside optional inline `@atlas:why` comments in code. When `atlas_read` opens a symbol at `offset=0`, Veil Atlas matches path globs and optional symbol lists against `.atlas/invariants.toml` and attaches matching `[CRITICAL]` / `[HIGH]` rules, their architectural `why` rationale, and the exact verification command right above the source snippet.

When integrated via `hooks.json` (`veil-atlas-hook`), this guard also operates proactively during editing:

1. `PostToolUse` (`edit_file|write_file`) triggers `veil-atlas-hook post-edit`, which refreshes only the edited file in SQLite (typically under 50 ms) and records the file path in a per-conversation pending queue under `.cache/veil-atlas/sessions/`.
2. `PreInvocation` triggers `veil-atlas-hook pre-invoke`, which consumes the pending queue, evaluates matching `[[invariant]]` rules, runs scoped `[[static_check]]` rules, and runs `drift` whenever a contract-trigger file was touched. Any matched rules or errors are injected as a single concise `systemMessage` and the queue is cleared so subsequent turns incur zero repeat noise. Hooks fail open on errors so broken environments never deadlock an agent session.

### 5. Declarative Drift and Static Parity Guard (`drift`)

Veil Atlas enforces cross-language parity without writing custom Python plugins via three built-in `[[drift_check]]` evaluators in `.atlas/config.toml` and two `[[static_check]]` evaluators in `.atlas/invariants.toml`:

- `value_equality` verifies that named constants (wire opcodes, FFI slot dimensions, error codes) have identical parsed integer or string values across all configured sides (`Rust` vs `Java` vs `C`), reporting missing definitions or value mismatches.
- `set_parity` verifies that every canonical anchor handled in one implementation (for example, URI query parameters or feature flags) is handled symmetrically across all configured sides, with optional warnings for partially supported legacy aliases (`warn_aliases`).
- `subset` verifies that every item emitted on a producer side (`source_values`) is handled on a consumer side (`target_values`), or that every rendered configuration key exists in the authoritative server struct.
- `forbidden_regex` and `required_all` static checks scan scoped files (optionally skipping comments) to flag banned APIs, missing zeroization helpers, or prohibited cross-module imports before tests even compile.

### 6. Diff-Aware Smart Verification (`smart-verify`)

Running a full polyglot test matrix (`cargo test` + Gradle + Swift + integration suites) after a two-line documentation or single-crate change wastes minutes per turn. `veil-atlas smart-verify` inspects `git diff --name-only HEAD`, staged changes, and untracked files, evaluates prioritized `[[verify_rule]]` match/exclude globs, suppresses redundant coarse targets via `skip_if_selected`, and always prepends an in-process `drift` check when `always_drift = true`.

### 7. Zero-Dependency Architecture Report (`report`)

Running `veil-atlas report` generates two self-contained artifacts inside `.cache/veil-atlas/`: a Markdown summary (`GRAPH_REPORT.md`) with subsystem line counts, largest-file candidates, live documentation TOC line ranges, and top cross-language bridges; and an offline interactive `graph.html` canvas visualizing subsystems and cross-language anchor links with live filtering.

## Key Advantages

**Token efficiency of 80 to 95 percent on large files.** Reading a 1,500-line file directly consumes roughly 12,000 to 18,000 tokens. Inspecting its compact `atlas_outline` (~400 to 900 tokens) followed by a single `atlas_read` of the target 60-line function (~500 tokens) delivers exact source lines, line numbers, and relevant security invariants in roughly 1,000 to 1,400 tokens—over 90 percent fewer tokens with zero lost precision.

**Deterministic cross-language completeness.** Unlike vector similarity search, AST indexing and regex/contract hypergraphs never guess or return probabilistic top-k neighbors. If an opcode or `@atlas:contract` exists in 14 files across four languages, `atlas_blast_radius` returns all 14 sites.

**Sub-50ms incremental updates and full offline privacy.** Everything executes locally against SQLite WAL with zero network calls, zero telemetry, and zero source code leaving the machine—making Veil Atlas suitable for proprietary, security-sensitive, or air-gapped repositories.

**Zero static prompt bloat.** Architectural rules and security invariants stay dormant in `.atlas/invariants.toml` until an agent or developer actually reads or edits the constrained file or symbol.

**Safe for parallel subagents.** SQLite WAL enables concurrent readers alongside a writer, and read-only URI fallback allows sandboxed read-only subagents to query an already built index without write permissions.

**Zero-config out of the box, declaratively extensible.** Any repository can run `veil-atlas build` and `veil-atlas map` immediately without writing a line of configuration, then layer `.atlas/config.toml` and `.atlas/invariants.toml` as cross-language contracts grow.

## Comparison with Existing Methods

| Capability | Raw `ripgrep` + `read_file` | Vector RAG / Code Embeddings | Single-Language LSP (`rust-analyzer`, `jdtls`, `pyright`) | Tree-sitter Repo Maps (Aider, Repomix) | Linters & SAST (Semgrep, CodeQL) | Static Rules (`AGENTS.md`, `CLAUDE.md`) | **Veil Atlas** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Token cost on large files | High (full reads or blind slices) | Medium (chunk retrieval) | Low (definitions), no compact outline | Medium (repo-wide prompt packing) | N/A (not a reader) | High (always in prompt) | **Very low** (`outline` + paginated `read`) |
| Cross-language hypergraph | Manual string search | Approximate semantic similarity | Single language only | No cross-language parity links | Single/few-language AST rules | Prose only | **Native** (declarative `anchor_rule` + `@atlas:contract`) |
| Cross-language drift parity checks | None | None | None | None | Limited (single-file/language) | None | **Built-in** (`value_equality`, `set_parity`, `subset`) |
| JIT symbol-scoped invariants | None | None | Diagnostics only | None | Batch CI scans | Always-on static bloat | **JIT injected** on `read` and `PreInvocation` |
| Cold startup & infrastructure | Instant, zero index | Slow embedding + vector DB / cloud API | Heavy per-language daemons & builds | Fast | Slow (CodeQL DB) or medium (Semgrep) | None | **Sub-second SQLite WAL**, 100% local |
| Diff-aware verification routing | None | None | None | None | None | Manual prose checklists | **Built-in** (`smart-verify`) |
| Exact overload & line slicing | Manual line guessing | Chunk boundaries only | Definition lookup | Signatures only | Match spans | None | **Exact** (`symbol@start_line`, `offset`/`max_lines`) |

**Versus raw `ripgrep` and `read_file`:** Text search locates literal substrings, not structural symbol boundaries, call scopes, or multi-token intent, and reading files via line offsets invites guesswork. Veil Atlas returns exact AST boundaries, enclosing symbol context, and paginated bodies in fewer tool round-trips.

**Versus semantic Vector RAG:** Embeddings excel at fuzzy conceptual questions ("where is authentication handled?") when exact identifiers are unknown, but they routinely miss exact cross-language references, return stale chunks, and cannot enforce strict numerical parity across languages. Veil Atlas provides 100 percent deterministic symbol and contract recall without vector databases or external APIs.

**Versus Language Server Protocols (LSPs):** Compilers and LSPs provide unmatched type-level precision and rename refactoring *inside* a single language after full build setup. Veil Atlas does not replace your compiler or LSP for type checking; instead, it bridges *across* Rust, Java, C, Swift, Python, and TypeScript instantaneously without requiring Cargo, Gradle, or Xcode toolchains to spin up.

**Versus Tree-sitter repo maps and prompt packers:** Tools like Aider's RepoMap or Repomix summarize repository skeletons into a single context dump. Veil Atlas treats the AST index as an on-demand queryable database over MCP and CLI, adding cross-language contract parity, JIT security rules, and edit-time hooks.

**Versus Semgrep, CodeQL, and Clippy:** Deep SAST engines perform intra-procedural dataflow and taint analysis that regex/AST rules cannot replicate. Veil Atlas complements them by validating cross-file, cross-language structural symmetry and feeding concise warnings directly into the agent loop in milliseconds.

**Versus static `AGENTS.md` / `CLAUDE.md`:** Putting dozens of module-specific invariants into top-level instruction files wastes context on every turn and gets ignored as context grows. Veil Atlas stores those invariants outside the system prompt and injects them only when the exact guarded file or symbol enters active focus.

## Quick Start

### 1. Install

Using the included setup script (prefers `uv` with Python 3.13, falls back to `python3 -m venv`):

```sh
git clone https://github.com/Co4an/veil-atlas.git
cd veil-atlas
./setup.sh
```

Or install globally/editable with `pip` (add `[all-langs]` to include optional Tree-sitter grammars for Go, JavaScript, TypeScript, and C++):

```sh
pip install -e ".[all-langs]"
```

### 2. Initialize and Index Any Repository

In your target repository root:

```sh
# Optional: generate starter .atlas/config.toml and .atlas/invariants.toml
veil-atlas init

# Build the incremental SQLite index (works even with zero config)
veil-atlas build
veil-atlas map
```

### 3. Try the Included Polyglot Example

The repository includes `examples/polyglot-protocol` ("EchoRPC"), a complete multi-language example spanning Rust, Java, C, Python, TypeScript, and Markdown specifications:

```sh
ATLAS_ROOT=examples/polyglot-protocol ./bin/veil-atlas build --force
ATLAS_ROOT=examples/polyglot-protocol ./bin/veil-atlas drift
ATLAS_ROOT=examples/polyglot-protocol ./bin/veil-atlas blast OP_DATA
ATLAS_ROOT=examples/polyglot-protocol ./bin/veil-atlas read rust/src/wire.rs process_frame
ATLAS_ROOT=examples/polyglot-protocol ./bin/veil-atlas report
```

## CLI Reference

Every subcommand supports `--json` for structured machine output.

| Command | Purpose |
| :--- | :--- |
| `veil-atlas init [--force]` | Scaffold `.atlas/config.toml` and `.atlas/invariants.toml` from detected directories and languages |
| `veil-atlas build [--force]` | Build or incrementally refresh `.cache/veil-atlas/index.db` |
| `veil-atlas map [query] [--limit N]` | Overview when empty; AND -> balanced OR -> literal text fallback search otherwise |
| `veil-atlas outline <path> [--consts] [--kind K] [-q Q] [--full]` | Compact AST symbol table with line ranges, invariants, and anchors |
| `veil-atlas read <path> <symbol> [--offset N] [--max-lines N] [--no-invariants]` | Read target symbol body with JIT invariants, `@atlas:why` notes, and pagination |
| `veil-atlas blast <target>` | Cross-language blast radius for a file path, symbol name, or anchor ID |
| `veil-atlas drift [--category C]` | Run declarative cross-language parity checks and static invariant checks |
| `veil-atlas invariants [paths...]` | List matched invariants and run static checks for given paths |
| `veil-atlas smart-verify [--dry-run \| --run] [--files ...]` | Select and optionally execute minimal verification commands from `git diff` |
| `veil-atlas report` | Generate `.cache/veil-atlas/GRAPH_REPORT.md` and interactive `.cache/veil-atlas/graph.html` |

## MCP Server and Lifecycle Hooks Integration

Point any MCP-compatible client at `bin/veil-atlas-mcp` (or `veil-atlas-mcp` if installed on `PATH`), using `mcp_config.json`:

```json
{
  "mcpServers": {
    "veil-atlas": {
      "command": "/path/to/veil-atlas/bin/veil-atlas-mcp"
    }
  }
}
```

Exposed MCP tools: `atlas_map`, `atlas_outline`, `atlas_read`, `atlas_blast_radius`, `atlas_drift_check`, and `atlas_verify`.

To enable automatic 1-file re-indexing on edits and JIT invariant injection before the next model turn, wire `hooks.json` to `bin/veil-atlas-hook post-edit` (on `PostToolUse` for `edit_file|write_file`) and `bin/veil-atlas-hook pre-invoke` (on `PreInvocation`).

## Configuration Reference (`.atlas/config.toml` & `.atlas/invariants.toml`)

Veil Atlas locates the repository root via `ATLAS_ROOT` (or `VEIL_ATLAS_ROOT`), `.atlas/config.toml`, `.atlas/invariants.toml`, `atlas.toml`, or `.git`.

### `.atlas/config.toml`

- `[project]`: `name`, `cache_dir` (default `.cache/veil-atlas`), `invariants_file`, `tag_prefixes` (default `["atlas"]`), `spec_docs`, `ignore_dirs`, `ignore_files`, `ignore_suffixes`.
- `[[subsystem]]`: `name` plus `prefix` or `glob` (first match wins; falls back to top-level directory name).
- `[[anchor_rule]]`: `id`, `kind`, `pattern`, `paths`, `langs`, optional `start_re`/`end_re` block boundaries, `line_split_before` + `sub_pattern`, `multiline`, `name_group`, `value_group`, `value_prefix`, `static_value`, `lowercase_value`, `strip_chars`, `min_name_len`, `exclude_suffix`, `allowed_names`, `excluded_names`, `canonical_map`, and `exclusive`.
- `[[drift_check]]`: `id`, `type` (`value_equality`, `set_parity`, or `subset`), `kind`, `severity`, `sides` (`name` + `path_glob`), `value_prefix`, `parse_int`, `group_by` (`name` or `anchor_id`), `min_sides`, `value_filter`, `warn_aliases`, `source_values`, `target_values`, and `ok_message`.
- `[hooks]`: `drift_trigger_paths` list (when omitted, automatically triggers drift if an edited file contains anchors referenced by any `[[drift_check]]`).
- `[verify]` & `[[verify_rule]]`: `always_drift`, `id`, `match`, `exclude`, `command`, `reason`, `skip_if_selected`, `priority`.

### `.atlas/invariants.toml`

- `[[invariant]]`: `id`, `severity`, `paths`, `symbols`, `verify_cmd`, `rule`, `why`.
- `[[static_check]]`: `id`, `type` (`forbidden_regex` or `required_all`), `severity` (`error` or `warning`), `paths`, `pattern`, `skip_comments`, `when_contains`, `must_contain`, `case_insensitive`, `message`.

## Supported Languages

| Language | Extensions | Extractor Backend |
| :--- | :--- | :--- |
| Rust | `.rs` | Tree-sitter (`tree-sitter-rust`) + regex fallback |
| Java | `.java` | Tree-sitter (`tree-sitter-java`) + regex fallback |
| C / Header | `.c`, `.h` | Tree-sitter (`tree-sitter-c`) + regex fallback |
| C++ | `.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh` | Optional `tree-sitter-cpp` + regex/brace fallback |
| Swift | `.swift` | Tree-sitter (`tree-sitter-swift`) + regex fallback |
| Python | `.py`, `.pyi` | Built-in `ast` (zero external dependencies) |
| TypeScript / TSX | `.ts`, `.tsx` | Optional `tree-sitter-typescript` + regex/brace fallback |
| JavaScript / JSX | `.js`, `.jsx`, `.mjs`, `.cjs` | Optional `tree-sitter-javascript` + regex/brace fallback |
| Go | `.go` | Optional `tree-sitter-go` + regex/brace fallback |
| Bash / Shell | `.sh`, `.bash`, `.zsh` | Tree-sitter (`tree-sitter-bash`) + regex fallback |
| Markdown / TOML | `.md`, `.toml` | Built-in section/heading range parser |

## License

Released under the [MIT License](LICENSE).

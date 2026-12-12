---
name: veil-atlas
description: >-
  Use when orienting in polyglot codebases, reading large files economically via AST symbols,
  analyzing cross-language blast radius, checking contract parity drift, or running diff-aware
  smart verification.
---

# Veil Atlas Workflow

Veil Atlas combines incremental AST navigation (Tree-sitter + Python AST), a declarative cross-language anchor hypergraph, Just-In-Time (JIT) invariant injection, parity drift detection, and diff-aware test selection.

Use the `atlas_*` MCP tools (when the `veil-atlas` MCP server is connected) or the equivalent `veil-atlas` CLI — both operate on the same incremental `.cache/veil-atlas/index.db` SQLite WAL database.

## Autonomous Execution Cycle

1. **Orient (`map` + `blast_radius`)**:
   - Call `atlas_map(query)` (`veil-atlas map <query>`) to locate relevant modules, cross-language anchors, and documentation sections. Multi-token queries run AND first, then balanced round-robin OR fallback, then literal text fallback.
   - When modifying shared contracts (`@atlas:contract`, wire opcodes, URI parameters, FFI constants, telemetry events, or shared config schemas), call `atlas_blast_radius(target)` (`veil-atlas blast <target>`) to reveal every affected subsystem.
2. **Surgical Reading (`outline` -> `read`)**:
   - For files over 300 lines, call `atlas_outline(path)` (`veil-atlas outline <path>`) first. Constants and full signatures are omitted by default; pass `include_consts=true` (`--consts`), `kind="fn,struct"` (`--kind`), `query="..."` (`-q`), or `compact=false` (`--full`) when needed.
   - Read specific functions, classes, or markdown sections via `atlas_read(path, symbol)` (`veil-atlas read <path> <symbol>`). Matching JIT invariants from `.atlas/invariants.toml` and inline `@atlas:why` comments are injected automatically.
   - Use `offset` / `max_lines` pagination for long functions and `symbol@start_line` to disambiguate overloaded methods.
3. **Subagent Delegation**:
   - Subagents without MCP access can run `veil-atlas outline <file>` and `veil-atlas read <file> <symbol>` strictly one file or symbol per invocation.
4. **Cross-Language Parity Check (`drift_check`)**:
   - After editing files, run `atlas_drift_check()` (`veil-atlas drift`) to verify all declarative `[[drift_check]]` and `[[static_check]]` rules.
5. **Diff-Aware Verification (`verify`)**:
   - Preview selected commands with `atlas_verify(scope="smart", run=false)` (`veil-atlas smart-verify --dry-run`) and execute them with `atlas_verify(scope="smart", run=true)` (`veil-atlas smart-verify --run`).
6. **Architecture Snapshot (`report`)**:
   - Run `veil-atlas report` to generate `.cache/veil-atlas/GRAPH_REPORT.md` and interactive `.cache/veil-atlas/graph.html`.

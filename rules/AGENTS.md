# Veil Atlas (Workspace Rule)

For files longer than 300 lines, inspect the compact symbol structure first via `atlas_outline` and read only target symbols via `atlas_read` (or `veil-atlas outline|read`), using `offset`/`max_lines` for long functions, `symbol@start_line` for overloads, and `kind`/`query` for filtering. When delegating to `research` subagents without MCP access, instruct them to run `veil-atlas outline|read` strictly one file or symbol per command.

Before editing cross-language contracts, wire opcodes, shared config schemas, or tagged `@atlas:contract` boundaries, run `atlas_blast_radius` to locate every mirror across languages, scripts, and docs. After edits, run `atlas_drift_check` and targeted verification via `atlas_verify`.

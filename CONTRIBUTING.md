# Contributing to Veil Atlas

Thank you for your interest in Veil Atlas! This repository is an open-source, zero-dependency-friendly polyglot codebase hypergraph, Tree-sitter AST symbol reader, cross-language drift guard, and JIT invariant MCP server.

## Development Setup

```sh
git clone https://github.com/Co4an/veil-atlas.git
cd veil-atlas
./setup.sh
```

Or with editable pip install:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[all-langs]"
```

## Running Tests

```sh
.venv/bin/python -m unittest discover -s tests -v
```

You can also smoke-test the CLI directly against the included multi-language demo repository:

```sh
ATLAS_ROOT=examples/polyglot-protocol ./bin/veil-atlas build --force
ATLAS_ROOT=examples/polyglot-protocol ./bin/veil-atlas drift
ATLAS_ROOT=examples/polyglot-protocol ./bin/veil-atlas blast OP_DATA
ATLAS_ROOT=examples/polyglot-protocol ./bin/veil-atlas report
```

## Adding a Language Extractor

1. Add the file extension mapping in `veil_atlas/config.py` (`EXT_TO_LANG`).
2. Add an optional Tree-sitter module entry in `veil_atlas/parser.py` (`_TS_MODULE_NAMES`) plus an AST extractor function and a clean regex/brace fallback in `_regex_fallback`.
3. Add unit tests in `tests/test_veil_atlas.py` verifying symbol names, qualified names, line ranges, and call references.

## Pull Request Guidelines

- Keep the core engine strictly project-agnostic: project-specific paths, contract rules, and invariants belong in `.atlas/config.toml` and `.atlas/invariants.toml`, never hardcoded in `veil_atlas/`.
- Ensure all `unittest` tests pass on Python 3.11+.
- Keep runtime dependencies minimal and offline-first (no external network calls or cloud APIs).

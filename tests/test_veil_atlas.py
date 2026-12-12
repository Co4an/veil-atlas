from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ATLAS_DIR = Path(__file__).resolve().parents[1]
EXAMPLE_DIR = ATLAS_DIR / "examples" / "polyglot-protocol"
if str(ATLAS_DIR) not in sys.path:
    sys.path.insert(0, str(ATLAS_DIR))

from veil_atlas.cli import format_map, format_outline, format_read
from veil_atlas.config import scaffold_init
from veil_atlas.drift import run_drift_check
from veil_atlas.hooks import handle_post_edit, handle_pre_invoke
from veil_atlas.index import AtlasIndex
from veil_atlas.mcp_server import handle_message
from veil_atlas.parser import parse_file
from veil_atlas.verify_smart import select_verify_plan


class UniversalAtlasTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.repo_root = Path(cls._tmp.name) / "echorpc"
        shutil.copytree(EXAMPLE_DIR, cls.repo_root)
        cls.index = AtlasIndex(cls.repo_root)
        cls.index.ensure_fresh()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.index.close()
        cls._tmp.cleanup()

    def test_polyglot_parsing_across_ten_languages(self) -> None:
        rust_out = self.index.get_outline("rust/src/wire.rs", include_consts=True)
        self.assertGreaterEqual(len(rust_out["symbols"]), 6)

        java_out = self.index.get_outline("java/WireProto.java", include_consts=True)
        self.assertTrue(any(s["name"] == "encodeFrame" for s in java_out["symbols"]))

        c_out = self.index.get_outline("c/slot_table.h", include_consts=True)
        self.assertTrue(any(s["name"] == "MAX_SLOTS" for s in c_out["symbols"]))

        py_out = self.index.get_outline("python/sdk.py")
        py_names = {s["qualified_name"] for s in py_out["symbols"]}
        self.assertIn("EchoClient", py_names)
        self.assertIn("EchoClient.connect", py_names)
        self.assertIn("parse_uri_param", py_names)

        ts_out = self.index.get_outline("ts/telemetry.ts")
        self.assertTrue(any(s["name"] == "parseTelemetryEvent" for s in ts_out["symbols"]))

        md_out = self.index.get_outline("docs/SPEC.md")
        self.assertTrue(any(s["name"] == "Wire Framing" for s in md_out["symbols"]))

        # Direct parser verification for Swift, Go, Bash, TOML
        swift_p = parse_file("swift", "struct Codec {\n  func decode() -> Int {\n    return 1\n  }\n}\n")
        self.assertTrue(any(s.qualified_name == "Codec.decode" for s in swift_p.symbols))

        go_p = parse_file("go", "type Frame struct {\n  Op uint8\n}\nfunc Decode() error {\n  return nil\n}\n")
        self.assertTrue(any(s.name == "Decode" for s in go_p.symbols))

        bash_p = parse_file("bash", "run_checks() {\n  echo ok\n}\n")
        self.assertTrue(any(s.name == "run_checks" for s in bash_p.symbols))

        toml_p = parse_file("toml", "[project]\nname = 'demo'\n[[rule]]\nid = 'a'\n")
        self.assertEqual([s.name for s in toml_p.symbols], ["[project]", "[[rule]]"])

    def test_compact_outline_and_filters(self) -> None:
        rel = "rust/src/wire.rs"
        compact = self.index.get_outline(rel)
        self.assertGreater(compact.get("omitted_consts", 0), 0)

        full = self.index.get_outline(rel, include_consts=True, compact=False)
        self.assertEqual(full["omitted_consts"], 0)
        self.assertGreater(len(full["symbols"]), len(compact["symbols"]))
        self.assertIn("::", format_outline(full))

        only_structs = self.index.get_outline(rel, kind="struct")
        self.assertTrue(only_structs["symbols"])
        self.assertTrue(all(s["kind"] == "struct" for s in only_structs["symbols"]))

        q_res = self.index.get_outline(rel, query="OP_DATA")
        self.assertTrue(any(s["name"] == "OP_DATA" for s in q_res["symbols"]))

    def test_read_symbol_overload_pagination_and_jit_invariants(self) -> None:
        # Overloaded Java method disambiguation
        amb = self.index.read_symbol("java/WireProto.java", "WireProto.encodeFrame")
        self.assertTrue(amb.get("ambiguous"))
        self.assertEqual(len(amb["matches"]), 2)
        first_line = amb["matches"][0]["start_line"]
        resolved = self.index.read_symbol("java/WireProto.java", f"WireProto.encodeFrame@{first_line}")
        self.assertNotIn("error", resolved)
        self.assertFalse(resolved.get("ambiguous", False))
        self.assertEqual(resolved["start_line"], first_line)

        # JIT invariant + @atlas:why + pagination
        p1 = self.index.read_symbol("rust/src/wire.rs", "process_frame", max_lines=6)
        self.assertTrue(p1["truncated"])
        self.assertEqual(p1["offset"], 0)
        self.assertIn("empty_data_frame_guard", {i["id"] for i in p1["invariants"]})
        self.assertTrue(any("OP_DATA" in w["text"] for w in p1["why_notes"]))
        self.assertIn("re-run with offset=", format_read(p1))

        p2 = self.index.read_symbol("rust/src/wire.rs", "process_frame", offset=p1["next_offset"], max_lines=6)
        self.assertEqual(p2["shown_start_line"], p1["shown_end_line"] + 1)
        self.assertNotIn("invariants", p2)

    def test_map_overview_multitoken_and_literal_fallback(self) -> None:
        overview = self.index.search_map("")
        self.assertEqual(overview["mode"], "overview")
        sub_names = {s["subsystem"] for s in overview["subsystems"]}
        self.assertIn("rust-core", sub_names)
        self.assertIn("python-sdk", sub_names)

        and_res = self.index.search_map("WireProto encodeFrame")
        self.assertEqual(and_res["match_mode"], "and")
        self.assertTrue(any(s["name"] == "encodeFrame" for s in and_res["symbols"]))

        or_res = self.index.search_map("EchoClient parseTelemetryEvent")
        self.assertEqual(or_res["match_mode"], "or_fallback")
        self.assertIn("multi-token OR", format_map(or_res))

        lit_res = self.index.search_map("stream_id")
        self.assertEqual(lit_res["match_mode"], "text_fallback")
        self.assertTrue(lit_res["text_hits"])

    def test_cross_language_blast_radius(self) -> None:
        res_op = self.index.blast_radius("OP_DATA")
        subs = set(res_op["cross_language_by_subsystem"].keys())
        self.assertIn("rust-core", subs)
        self.assertIn("java-client", subs)
        self.assertIn("docs", subs)

        res_contract = self.index.blast_radius("echorpc.slot_geometry")
        c_subs = set(res_contract["cross_language_by_subsystem"].keys())
        self.assertEqual(c_subs, {"c-ffi", "rust-core"})

        res_file = self.index.blast_radius("rust/src/wire.rs")
        self.assertEqual(res_file["target_type"], "file")
        self.assertIn("java-client", res_file["cross_language_by_subsystem"])

    def test_drift_pass_and_injected_failures(self) -> None:
        ok_res = run_drift_check(self.index, category="all")
        self.assertEqual(ok_res["status"], "OK", msg=f"errors={ok_res['errors']} warnings={ok_res['warnings']}")
        self.assertEqual(ok_res["errors"], [])
        self.assertEqual(ok_res["warnings"], [])
        self.assertEqual(len(ok_res["ok"]), 5)

        with tempfile.TemporaryDirectory() as td:
            broken = Path(td) / "broken"
            shutil.copytree(EXAMPLE_DIR, broken)
            # Break opcode value, static forbidden regex, and missing required token
            wire_p = broken / "rust" / "src" / "wire.rs"
            wire_p.write_text(
                wire_p.read_text("utf-8").replace("OP_DATA: u8 = 0x02", "OP_DATA: u8 = 0x99")
                + "\nfn bad() { unsafe { } }\n",
                encoding="utf-8",
            )
            c_hdr = broken / "c" / "slot_table.h"
            c_hdr.write_text("#define OTHER_CONST 1\n", encoding="utf-8")

            with AtlasIndex(broken) as bidx:
                fail_res = run_drift_check(bidx, category="all")
                self.assertEqual(fail_res["status"], "FAIL")
                joined = "\n".join(fail_res["errors"])
                self.assertIn("opcodes: value mismatch for OP_DATA", joined)
                self.assertIn("no_unsafe_in_wire", joined)
                self.assertIn("slot_constant_present", joined)

    def test_smart_verify_plan_and_skip_if_selected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".atlas").mkdir()
            (root / ".atlas" / "config.toml").write_text(
                """
[verify]
always_drift = true

[[verify_rule]]
id = "fast"
match = ["core/**"]
command = ["echo", "fast"]
skip_if_selected = ["full"]
priority = 10

[[verify_rule]]
id = "full"
match = ["core/proto.rs"]
command = ["echo", "full"]
priority = 20
""",
                encoding="utf-8",
            )
            plan1 = select_verify_plan(root, files=["core/util.rs"])
            cmds1 = [c for c in plan1["commands"]]
            self.assertIn(["echo", "fast"], cmds1)
            self.assertNotIn(["echo", "full"], cmds1)

            plan2 = select_verify_plan(root, files=["core/proto.rs"])
            cmds2 = [c for c in plan2["commands"]]
            self.assertIn(["echo", "full"], cmds2)
            self.assertNotIn(["echo", "fast"], cmds2)

    def test_hooks_post_edit_and_pre_invoke_cycle(self) -> None:
        conv = "test-hook-cycle"
        out1 = handle_post_edit(
            {
                "conversationId": conv,
                "toolCall": {
                    "name": "edit_file",
                    "args": {"Path": str(self.repo_root / "rust/src/wire.rs")},
                },
            },
            self.repo_root,
        )
        self.assertEqual(out1, {})

        inj = handle_pre_invoke({"conversationId": conv}, self.repo_root)
        self.assertIn("injectSteps", inj)
        msg = inj["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertIn("empty_data_frame_guard", msg)

        inj2 = handle_pre_invoke({"conversationId": conv}, self.repo_root)
        self.assertEqual(inj2, {})

    def test_mcp_protocol_flow(self) -> None:
        with patch.dict(os.environ, {"ATLAS_ROOT": str(self.repo_root)}):
            init_resp = handle_message(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}
            )
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "veil-atlas")

            list_resp = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            tool_names = [t["name"] for t in list_resp["result"]["tools"]]
            self.assertEqual(
                tool_names,
                [
                    "atlas_map",
                    "atlas_outline",
                    "atlas_read",
                    "atlas_blast_radius",
                    "atlas_drift_check",
                    "atlas_verify",
                ],
            )

            drift_resp = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "atlas_drift_check", "arguments": {"category": "opcodes"}},
                }
            )
            self.assertFalse(drift_resp["result"]["isError"])
            self.assertIn("OP_*", drift_resp["result"]["content"][0]["text"])

            read_resp = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "atlas_read",
                        "arguments": {"path": "rust/src/wire.rs", "symbol": "process_frame", "max_lines": 5},
                    },
                }
            )
            self.assertFalse(read_resp["result"]["isError"])
            self.assertIn("empty_data_frame_guard", read_resp["result"]["content"][0]["text"])

    def test_zero_config_init_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            (proj / "app").mkdir()
            (proj / "app" / "main.py").write_text("def hello():\n    return 42\n", encoding="utf-8")
            (proj / "README.md").write_text("# Demo\n\n## Overview\n\nText.\n", encoding="utf-8")

            # Zero-config index + drift works out of the box
            with AtlasIndex(proj) as zidx:
                zidx.ensure_fresh()
                zmap = zidx.search_map("")
                self.assertEqual(zmap["mode"], "overview")
                zdrift = run_drift_check(zidx)
                self.assertEqual(zdrift["status"], "OK")
                rep = zidx.generate_report()
                self.assertTrue(Path(rep["report"]).is_file())
                self.assertTrue(Path(rep["html"]).is_file())

            # `init` scaffolds .atlas/config.toml & .atlas/invariants.toml
            sc = scaffold_init(proj)
            self.assertEqual(set(sc["created"]), {".atlas/config.toml", ".atlas/invariants.toml"})
            self.assertIn("python", sc["detected_languages"])


if __name__ == "__main__":
    unittest.main()

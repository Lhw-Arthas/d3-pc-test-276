"""Unit and workspace regression tests for d3_version_static_check."""
import json
import re
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

from d3_version_static_check import (  # noqa: E402
    BUILD_ID_BYTES,
    CheckError,
    NSO_BUILD_ID_FIELD_BYTES,
    NSO_HEADER_BYTES,
    EXPECTED_IDS,
    check_main_nso,
    check_sources,
    parse_build_id_hex,
    read_nso_build_id,
)

ROOT = TOOLS.parent


def nso_header(build_id: bytes, magic: bytes = b"NSO0") -> bytes:
    return magic + bytes(0x3C) + build_id + bytes(NSO_BUILD_ID_FIELD_BYTES - len(build_id))


class NsoHeaderTests(unittest.TestCase):
    def test_reads_twenty_byte_id_from_thirty_two_byte_field(self):
        expected = bytes.fromhex(EXPECTED_IDS["d3_2_7_6"])
        header = nso_header(expected)
        self.assertEqual(len(header), NSO_HEADER_BYTES)
        self.assertEqual(read_nso_build_id(header), expected)
        self.assertEqual(len(read_nso_build_id(header)), BUILD_ID_BYTES)

    def test_rejects_truncated_header(self):
        with self.assertRaisesRegex(CheckError, "truncated NSO header"):
            read_nso_build_id(nso_header(bytes(20))[:-1])

    def test_rejects_wrong_magic(self):
        with self.assertRaisesRegex(CheckError, "invalid NSO magic"):
            read_nso_build_id(nso_header(bytes(20), magic=b"NOPE"))

    def test_rejects_build_ids_with_wrong_hex_length(self):
        valid = EXPECTED_IDS["d3_2_7_7"]
        for invalid in (valid[:-1], valid + "0", "G" + valid[1:], ""):
            with self.subTest(value=invalid):
                with self.assertRaisesRegex(CheckError, "exactly 40"):
                    parse_build_id_hex(invalid)

    def test_nso_loader_preserves_a_valid_trailing_zero_build_id_byte(self):
        from nso import read_build_id
        build_id = bytes(range(19)) + b"\0"
        self.assertEqual(read_build_id(nso_header(build_id)), build_id.hex())
        self.assertEqual(len(read_build_id(nso_header(build_id))), BUILD_ID_BYTES * 2)

    def test_nso_loader_imports_without_optional_lz4_dependency(self):
        import subprocess
        source = (
            f"import sys; sys.path.insert(0, {str(TOOLS)!r}); import nso; "
            "assert nso.read_build_id(bytes(0x54)) == '00' * 20"
        )
        result = subprocess.run(
            [sys.executable, "-S", "-c", source],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_nso_loader_rejects_a_truncated_build_id_field(self):
        from nso import read_build_id
        with self.assertRaisesRegex(ValueError, "truncated NSO build ID"):
            read_build_id(bytes(0x53))

    def test_local_nso_must_match_expected_id(self):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            main = Path(directory) / "main"
            main.write_bytes(nso_header(bytes.fromhex(EXPECTED_IDS["d3_2_7_6"])))
            self.assertIn("matched", check_main_nso(main, EXPECTED_IDS["d3_2_7_6"]))
            with self.assertRaisesRegex(CheckError, "does not match"):
                check_main_nso(main, EXPECTED_IDS["d3_2_7_7"])


class NsoSegmentTests(unittest.TestCase):
    @staticmethod
    def fixture(compressed=False, stored_size=0):
        import struct
        raw = bytearray(0x120)
        raw[:4] = b"NSO0"
        struct.pack_into("<I", raw, 0xC, int(compressed))
        for i, (file_off, mem_off, size) in enumerate(
                ((0x100, 0, 16), (0x110, 0x1000, 8), (0x118, 0x2000, 8))):
            struct.pack_into("<III", raw, 0x10 + i * 0x10, file_off, mem_off, size)
            struct.pack_into("<I", raw, 0x60 + i * 4, stored_size)
        struct.pack_into("<I", raw, 0x3C, 0x30)
        raw[0x100:] = bytes(range(32))
        return raw

    def load(self, raw):
        import tempfile
        from unittest.mock import patch
        from nso import Nso
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic.nso"
            path.write_bytes(raw)
            # Isolate segment loading from MOD0/dynamic-table parsing.
            with patch.object(Nso, "_parse_mod0") as parse:
                result = Nso(path)
                parse.assert_called_once_with()
                return result

    def test_loader_rejects_short_or_non_nso_headers_explicitly(self):
        short = b"NSO0" + bytes(0x100 - 5)
        wrong_magic = b"NOPE" + bytes(0x100 - 4)
        for raw, message in ((short, "truncated NSO header"), (wrong_magic, "invalid NSO magic")):
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, message):
                    self.load(raw)

    def test_uncompressed_segments_use_declared_memory_size(self):
        for stored_size in (0, 1, 0x100):
            with self.subTest(stored_size=stored_size):
                image = self.load(self.fixture(stored_size=stored_size))
                self.assertEqual(image.text, (0, 16))
                self.assertEqual(image.rodata, (0x1000, 8))
                self.assertEqual(image.data, (0x2000, 8))
                self.assertEqual(image.image[:16], bytes(range(16)))
                self.assertEqual(image.image[0x1000:0x1008], bytes(range(16, 24)))
                self.assertEqual(image.image[0x2000:0x2008], bytes(range(24, 32)))
                self.assertEqual(image.image[0x2008:0x2038], bytes(0x30))
                self.assertEqual(len(image.image), image.size)

    def test_uncompressed_segment_spans_must_be_in_file_bounds(self):
        import struct
        for index in range(3):
            for file_off in (0x11F, 0x121):
                with self.subTest(segment=index, file_off=file_off):
                    raw = self.fixture(stored_size=1)
                    struct.pack_into("<I", raw, 0x10 + index * 0x10, file_off)
                    with self.assertRaisesRegex(ValueError, "segment .*out of file bounds"):
                        self.load(raw)

    def test_compressed_segment_span_is_checked_before_lz4_import(self):
        from unittest.mock import patch
        with patch.dict(sys.modules, {"lz4": None, "lz4.block": None}):
            with self.assertRaisesRegex(ValueError, "segment .*out of file bounds"):
                self.load(self.fixture(compressed=True, stored_size=0x100))

    def test_zbic_compressed_segment_is_rejected_before_lz4_import(self):
        import struct
        from unittest.mock import patch
        raw = self.fixture(compressed=True, stored_size=4)
        struct.pack_into("<I", raw, 0xC, 0x81)  # text compressed + ZBIC mode
        with patch.dict(sys.modules, {"lz4": None, "lz4.block": None}):
            with self.assertRaisesRegex(ValueError, "ZBIC/Zstandard compression"):
                self.load(raw)

    def test_compressed_segments_use_stored_size_and_exact_decoded_size(self):
        from types import ModuleType
        from unittest.mock import Mock, patch
        lz4 = ModuleType("lz4")
        block = ModuleType("lz4.block")
        lz4.block = block
        for decoded_size in (15, 16, 17):
            with self.subTest(decoded_size=decoded_size):
                decoded = bytes([0xAB]) * decoded_size
                block.decompress = Mock(return_value=decoded)
                with patch.dict(sys.modules, {"lz4": lz4, "lz4.block": block}):
                    if decoded_size == 16:
                        image = self.load(self.fixture(compressed=True, stored_size=4))
                        self.assertEqual(image.image[:16], decoded)
                        self.assertEqual(image.text, (0, 16))
                    else:
                        with self.assertRaisesRegex(ValueError, "decompressed .*segment size mismatch"):
                            self.load(self.fixture(compressed=True, stored_size=4))
                block.decompress.assert_called_once_with(bytes(range(4)), uncompressed_size=16)


class AddressMapSummaryTests(unittest.TestCase):
    def test_summary_matches_entry_statuses_and_all_multiple_rows_are_resolved(self):
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        entries = mapping["entries"]
        actual = {status: sum(row.get("confidence_status") == status for row in entries)
                  for status in ("unique", "multiple", "unmatched")}
        self.assertEqual(mapping["summary"], actual)
        self.assertEqual(len(entries), sum(actual.values()))
        self.assertEqual(actual["multiple"], 0)


class InflateMessageVerifierTests(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace
        self.evidence = json.loads((ROOT / "verified_inflate_messages_276.json").read_text(encoding="utf-8"))
        blob = b"\0"
        for item in self.evidence["strings"].values():
            for version in ("277", "276"):
                item[f"offset_{version}"] = hex(0x1000 + len(blob))
            blob += item["text"].encode("ascii") + b"\0"
        self.main277 = SimpleNamespace(module_id=bytes.fromhex(EXPECTED_IDS["d3_2_7_7"]),
                                       rodata=blob, rodata_mem_off=0x1000)
        self.main276 = SimpleNamespace(module_id=bytes.fromhex(EXPECTED_IDS["d3_2_7_6"]),
                                       rodata=blob, rodata_mem_off=0x1000)

    def verify(self):
        from verify_d3_inflate_messages import verify_messages
        return verify_messages(self.evidence, self.main277, self.main276)

    def test_accepts_unique_strings_at_module_offsets(self):
        self.assertEqual(len(self.verify()), 6)

    def test_rejects_duplicate_string(self):
        self.main276.rodata += b"invalid distance code\0"
        with self.assertRaisesRegex(CheckError, "not unique"):
            self.verify()

    def test_rejects_missing_string(self):
        self.main276.rodata = b"\0"
        with self.assertRaisesRegex(CheckError, "not unique"):
            self.verify()

    def test_rejects_wrong_offset(self):
        self.main276.rodata_mem_off += 0x100
        with self.assertRaisesRegex(CheckError, "offset differs"):
            self.verify()

    def test_rejects_wrong_build(self):
        self.main276.module_id = bytes(32)
        with self.assertRaisesRegex(CheckError, "build ID does not match"):
            self.verify()

    def test_rejects_empty_evidence(self):
        self.evidence["strings"] = {}
        with self.assertRaisesRegex(CheckError, "must contain strings"):
            self.verify()


class WorkspaceChecks(unittest.TestCase):
    def test_checked_in_sources_pass_static_regressions(self):
        results = check_sources(ROOT)
        self.assertEqual(len(results), 3)

    def test_d3_mods_function_ids_are_declared(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        declared = set(re.findall(r"\b(F_[A-Z0-9_]+)\s*=", source))
        referenced = set(re.findall(r"\bF_[A-Z0-9_]+\b", source))
        self.assertTrue(declared, "function-ID definitions must be discovered")
        self.assertTrue(referenced, "function-ID references must be discovered")
        self.assertEqual(referenced - declared, set())
        mutated = source + "\nstatic void test_missing_id(void) { (void)F_TEST_UNDECLARED; }\n"
        mutated_refs = set(re.findall(r"\bF_[A-Z0-9_]+\b", mutated))
        self.assertIn("F_TEST_UNDECLARED", mutated_refs - declared)

    def test_checker_rejects_undeclared_function_id(self):
        from unittest.mock import patch
        mods = ROOT / "runtime/hle/d3_mods.c"

        def mutated_read(path):
            source = path.read_text(encoding="utf-8")
            return source + "\n(void)F_TEST_UNDECLARED;\n" if path == mods else source

        with patch("d3_version_static_check._read", side_effect=mutated_read):
            with self.assertRaisesRegex(CheckError, "undeclared F_.*F_TEST_UNDECLARED"):
                check_sources(ROOT)

    def test_checker_rejects_stale_address_map_summary(self):
        from unittest.mock import patch
        mapping_path = ROOT / "addr_map_277_to_276.json"
        mapping = json.loads(mapping_path.read_text(encoding="utf-8"))
        mapping["summary"]["unique"] += 1
        mutated_text = json.dumps(mapping)

        def mutated_read(path):
            return mutated_text if path == mapping_path else path.read_text(encoding="utf-8")

        with patch("d3_version_static_check._read", side_effect=mutated_read):
            with self.assertRaisesRegex(CheckError, "address-map summary"):
                check_sources(ROOT)

    def test_checker_does_not_require_untracked_project_claude_md(self):
        from unittest.mock import patch
        from d3_version_static_check import _read

        def no_claude_read(path):
            if path.name == "CLAUDE.md":
                raise AssertionError("checker must not depend on an untracked project instruction file")
            return _read(path)

        with patch("d3_version_static_check._read", side_effect=no_claude_read):
            results = check_sources(ROOT)
        self.assertEqual(len(results), 3)

    def test_checker_rejects_stale_migration_progress_snapshot(self):
        from unittest.mock import patch
        progress_path = ROOT / "MIGRATION_PROGRESS.md"
        original = progress_path.read_text(encoding="utf-8")
        mutated = original.replace(
            "2.7.6 direct startup is allowed for migration diagnostics",
            "2.7.6 startup is fully supported",
            1,
        )

        def mutated_read(path):
            return mutated if path == progress_path else path.read_text(encoding="utf-8")

        with patch("d3_version_static_check._read", side_effect=mutated_read):
            with self.assertRaisesRegex(CheckError, "MIGRATION_PROGRESS.md current snapshot"):
                check_sources(ROOT)

    def test_checker_rejects_unbounded_generated_function_region_contract(self):
        from unittest.mock import patch
        patcher_path = ROOT / "tools/d3_gen_patch_276.py"
        original = patcher_path.read_text(encoding="utf-8")
        mutated = original.replace(
            'if closing is None or position >= closing.start():',
            'if closing is None:',
            1,
        )

        def mutated_read(path):
            return mutated if path == patcher_path else path.read_text(encoding="utf-8")

        with patch("d3_version_static_check._read", side_effect=mutated_read):
            with self.assertRaisesRegex(CheckError, "generated-function region checks must stop"):
                check_sources(ROOT)

    def test_local_exefs_mains_match_registered_ids_when_available(self):
        parent = ROOT.parent
        candidates = (
            (parent / "2.7.6-exefs" / "main", EXPECTED_IDS["d3_2_7_6"]),
            (parent / "2.7.7-exefs" / "main", EXPECTED_IDS["d3_2_7_7"]),
        )
        present = [(path, bid) for path, bid in candidates if path.is_file()]
        if not present:
            self.skipTest("local ExeFS main files are not available")
        for path, bid in present:
            with self.subTest(path=path):
                check_main_nso(path, bid)

    def test_276_runtime_is_directly_allowed_with_visible_warning(self):
        source = (ROOT / "runtime/game_addresses.c").read_text(encoding="utf-8")
        block = source[source.index('if (!strcmp(v->key, "d3_2_7_6"))'):source.index('g_version = v;')]
        self.assertIn('runtime/HLE address mappings are not fully validated', block)
        self.assertNotIn('return false;', block)
        self.assertNotIn('D3_ALLOW_276_UNVALIDATED', source)

    def test_music_volume_routes_channelcontrol_for_both_d3_builds(self):
        evidence = json.loads((ROOT / "ida_verified_music_volume_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id_277"], EXPECTED_IDS["d3_2_7_7"])
        self.assertEqual(evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        setup = evidence["sites"]["music_group_setup"]
        self.assertEqual(setup["offset_277"], "0x31c1a0")
        self.assertEqual(setup["offset_276"], "0x31c1a0")
        wrapper = evidence["sites"]["channelcontrol_setvolume_wrapper"]
        self.assertEqual((wrapper["offset_277"], wrapper["offset_276"]), ("0xa4d720", "0xa4d620"))
        implementation = evidence["sites"]["channelcontrol_setvolume_impl"]
        self.assertEqual((implementation["offset_277"], implementation["offset_276"]), ("0xa4e050", "0xa4df50"))
        self.assertIn("same main+0x31C1A0", evidence["cross_checks"]["ida_276_277"])
        source = (ROOT / "runtime/hle/d3_volume.c").read_text(encoding="utf-8")
        self.assertIn("extern bool game_is_d3_276(void);", source)
        self.assertIn("D3_CHANNELCONTROL_SETVOLUME_277 0x7000a4e050ull", source)
        self.assertIn("D3_CHANNELCONTROL_SETVOLUME_276 0x7000a4df50ull", source)
        self.assertIn("return game_is_d3_276() ? D3_CHANNELCONTROL_SETVOLUME_276 : D3_CHANNELCONTROL_SETVOLUME_277;", source)
        self.assertIn("if (on < 0) on = game_is_d3() && !game_is_d3_276() && getenv(\"D3_MUSIC_GROUP_OFF\") == NULL;", source)
        self.assertIn("guest_call(c, d3_channelcontrol_setvolume())", source)
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        for global_offset in ("0x185dce0", "0x185dce8"):
            self.assertEqual(rows[global_offset]["confidence_status"], "unmatched")
        for source_offset, target_offset in (("0x31c1a0", "0x31c1a0"), ("0xa4d720", "0xa4d620"), ("0xa4e050", "0xa4df50")):
            self.assertEqual(rows[source_offset]["address_276"].lower(), target_offset)
            self.assertEqual(rows[source_offset]["match_method"], "ida_semantic_context")
            self.assertIn("ida_verified_music_volume_276.json", rows[source_offset]["cross_checks"]["ida_276_277"])

    def test_276_clock_diagnostics_skip_unmatched_277_globals(self):
        source = (ROOT / "runtime/hle/d3_clock.c").read_text(encoding="utf-8")
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        offsets = ("0x1767b34", "0x11509e8", "0x1154df8", "0x181b838", "0x181b83c", "0x114a840")
        for offset in offsets:
            with self.subTest(offset=offset):
                self.assertEqual(rows[offset]["confidence_status"], "unmatched")
        self.assertIn("extern bool game_is_d3_276(void);", source)
        frame = source.split("void d3_clock_frame(uint64_t now, uint64_t period_ns, uint64_t lost_ns) {", 1)[1].split("if (off < 0)", 1)[0]
        self.assertIn("if (game_is_d3_276()) return;", frame)
        self.assertLess(frame.index("if (game_is_d3_276()) return;"), frame.index("static int off = -1;"))
        for log_guard in (
            'on = !game_is_d3_276() && getenv("D3_CLOCK_LOG") != NULL;',
            'log = !game_is_d3_276() && getenv("D3_CLOCK_LOG")',
            'every = !game_is_d3_276() && getenv("D3_CLOCK_LOG")',
            'log4 = !game_is_d3_276() && getenv("D3_CLOCK_LOG")',
            'log3 = !game_is_d3_276() && getenv("D3_CLOCK_LOG")',
        ):
            with self.subTest(guard=log_guard):
                self.assertIn(log_guard, source)

    def test_276_font_sdk_hooks_are_skipped_before_unverified_addresses(self):
        source = (ROOT / "runtime/hle/d3_fonts.c").read_text(encoding="utf-8")
        init = source.split("void d3_fonts_init(void) {", 1)[1].split("\n}", 1)[0]
        self.assertIn("if (!game_is_d3() || game_is_d3_276()) return;", init)
        self.assertLess(init.index("game_is_d3_276()"), init.index("hle_override("))
        self.assertIn("SDK_DECODE 0x700419da40ull", source)
        self.assertIn("SDK_LOADFONT 0x700419d0f0ull", source)

    def test_ui_sound_play_routes_276_guest_target(self):
        source = (ROOT / "runtime/hle/d3_menu.c").read_text(encoding="utf-8")
        self.assertIn("extern bool game_is_d3_276(void);", source)
        self.assertIn("D3_UI_PLAY_277 0x7000315e20ull", source)
        self.assertIn("D3_UI_PLAY_276 0x7000315e10ull", source)
        self.assertIn("return game_is_d3_276() ? D3_UI_PLAY_276 : D3_UI_PLAY_277;", source)
        self.assertIn("guest_call(c, d3_ui_play_target());", source)
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        row = next(row for row in mapping["entries"] if row.get("address_277", "").lower() == "0x315e20")
        self.assertEqual(row["address_276"].lower(), "0x315e10")
        run = source.split("void d3_ui_sound_run(Cpu *c)", 1)[1].split("// The map's button hints", 1)[0]
        self.assertIn("if (game_is_d3_276())", run)
        self.assertLess(run.index("if (game_is_d3_276())"), run.index("0x700114b760ull"))
        self.assertIn("the 2.7.6 sound-context pointer is not validated", run)

    def test_276_ring_mouse_callback_fails_closed_before_ring_layout_reads(self):
        source = (ROOT / "runtime/hle/d3_mouse.c").read_text(encoding="utf-8")
        body = source.split("int d3_mouse_ring(Cpu *c) {", 1)[1].split("\n}", 1)[0]
        guard = "if (game_is_d3_276()) return 0;"
        self.assertTrue(body.lstrip().startswith(guard))
        self.assertLess(body.index(guard), body.index("c->x[1]"))
        import d3_gen_patch_276
        self.assertNotIn(0x389cd0, d3_gen_patch_276.MOD_ENTRIES)

    def test_276_identify_progress_test_call_stays_disabled(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        ring = source.split("case MAIN + 0x389d40:", 1)[1].split("// Mods > Darkening of Tristram Look", 1)[0]
        guard = "if (!game_is_d3_276() && idtest == 1 && M64(GOT_APPGLOBALS) == MAIN + O_APPGLOBALS)"
        self.assertIn(guard, ring)
        self.assertLess(ring.index(guard), ring.index("guest_call(c, MAIN + F_IDPROGRESS);"))

    def test_276_lua_throw_test_stays_disabled(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        lua_test = source.split("static void lua_error_test(Cpu *c) {", 1)[1].split("static int rift_close", 1)[0]
        guard = "if (!d3_lua_error_test || game_is_d3_276()) return;"
        self.assertIn(guard, lua_test)
        self.assertLess(lua_test.index("game_is_d3_276()"), lua_test.index("guest_call(c, MAIN + F_LUA_THROW);"))

    def test_276_lua_catch_test_does_not_rewrite_wait_target(self):
        source = (ROOT / "runtime/dispatch.c").read_text(encoding="utf-8")
        test = source.split("static void sj_error_test(Cpu *c) {", 1)[1].split("\n}", 1)[0]
        self.assertIn('#include "game_addresses.h"', source)
        self.assertIn("if (game_is_d3_276()) return;", test)
        self.assertLess(test.index("game_is_d3_276()"), test.index("static long at = -1;"))
        self.assertIn("*fp = 0x70008a4740ull;", test)

    def test_checker_rejects_unsafe_lua_catch_test_guards(self):
        from unittest.mock import patch
        dispatch = ROOT / "runtime/dispatch.c"
        source = dispatch.read_text(encoding="utf-8")
        guard = "    if (game_is_d3_276()) return;"
        self.assertEqual(source.count(guard), 1)
        mutations = {
            "missing": source.replace(guard, "", 1),
            "inverted": source.replace(guard, "    if (!game_is_d3_276()) return;", 1),
            "comment_only": source.replace(guard, "    // if (game_is_d3_276()) return;", 1),
            "late": source.replace(guard, "", 1).replace(
                "    *fp = 0x70008a4740ull;", "    *fp = 0x70008a4740ull;\n" + guard, 1),
        }
        for label, mutated in mutations.items():
            with self.subTest(label=label):
                def mutated_read(path):
                    return mutated if path == dispatch else path.read_text(encoding="utf-8")
                with patch("d3_version_static_check._read", side_effect=mutated_read):
                    with self.assertRaisesRegex(CheckError, "Lua catch test must not rewrite"):
                        check_sources(ROOT)

    def test_276_unmapped_no_outline_and_permanent_glory_cases_fail_closed(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        patcher = (ROOT / "tools/d3_gen_patch_276.py").read_text(encoding="utf-8")
        entries = re.search(r"MOD_ENTRIES\s*=\s*\{([^}]*)\}", patcher)
        self.assertIsNotNone(entries)
        offsets = {int(value, 16) for value in re.findall(r"0x[0-9a-fA-F]+", entries.group(1))}
        self.assertNotIn(0x487070, offsets)  # ACDCanBeHighlighted; helpers are not mapped.
        self.assertNotIn(0x7EE280, offsets)  # SPlayersUpdate; buff helpers are not mapped.
        outline = source.split("case 0x7000487070ull:", 1)[1].split("case 0x70007ee280ull:", 1)[0]
        glory = source.split("case 0x70007ee280ull:", 1)[1].split("case 0x7000181060ull:", 1)[0]
        self.assertIn("if (game_is_d3_276()) return 0;", outline)
        self.assertLess(outline.index("game_is_d3_276()"), outline.index("call_orig(c, addr);"))
        self.assertLess(outline.index("game_is_d3_276()"), outline.index("gcall3(c, 0xb88b0"))
        self.assertIn("if (game_is_d3_276()) return 0;", glory)
        self.assertLess(glory.index("game_is_d3_276()"), glory.index("call_orig(c, addr);"))
        for helper in ("0x4e5f50", "0x98ff60", "0x98e290", "0x9a44a0", "0x9a4500"):
            self.assertIn(helper, glory)
        init = source.split("static void init(void) {", 1)[1].split("int d3_mods_season(void)", 1)[0]
        self.assertIn('" (unvalidated sites skipped; pet-glory entry is mapped)"', init)
        self.assertIn("D3X_PET_GLORY ?", init)

    def test_276_challenge_rift_publisher_callback_routes_same_verified_offset(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        evidence = json.loads((ROOT / "ida_verified_pubfile_done_276.json").read_text(encoding="utf-8"))
        site = evidence["site"]
        self.assertEqual(site["offset_277"], "0x70850")
        self.assertEqual(site["offset_276"], "0x70850")
        self.assertIn("same main+0x66B90 setup site", evidence["cross_checks"]["ida_276_277"])
        router = source.split("static uint32_t gcall_fn(uint32_t fn)", 1)[1].split("\n}", 1)[0]
        self.assertIn("case 0x70850: return 0x70850;", router)
        cr = source.split("case MAIN + F_PUBFILE: {", 1)[1].split("case MAIN + F_CR_DATA:", 1)[0]
        self.assertIn("gcall3(c, F_PUBFILE_DONE, cb", cr)
        self.assertIn("F_PUBFILE_DONE = 0x070850", source)

    def test_276_xvar_setter_rejects_unknown_function_before_guest_call(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        call_set = source.split("static void call_set(Cpu *c", 1)[1].split("static void set_bool", 1)[0]
        self.assertIn("if (fn == F_BOOL_SET_277) fn = F_BOOL_SET_276;", call_set)
        self.assertIn("else if (fn == F_U32_SET_277) fn = F_U32_SET_276;", call_set)
        self.assertIn("else { *c = save; return; }", call_set)
        self.assertLess(call_set.index("else { *c = save; return; }"), call_set.index("guest_call(c, MAIN + fn);"))

    def test_276_unverified_retro_and_identify_cases_fail_closed(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn('if (on < 0) on = !game_is_d3_276() && (getenv("D3_RETRO_LOOK") != NULL || (g_settings.d3_extras & D3X_RETRO_LOOK));', source)
        identify = source.split("case MAIN + F_IDPROGRESS:", 1)[1].split("case MAIN + F_PAYBONUS:", 1)[0]
        self.assertIn("if (game_is_d3_276()) return 0;", identify)
        self.assertLess(identify.index("game_is_d3_276()"), identify.index("M64(GOT_APPGLOBALS)"))

    def test_276_amiibo_portal_creation_fails_closed_at_helper_entry(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        give = source.split("static void amiibo_portal_give(Cpu *c, uint32_t acd_id) {", 1)[1].split("static void unlock_cosmetics", 1)[0]
        self.assertIn("if (game_is_d3_276()) return;", give)
        self.assertLess(give.index("game_is_d3_276()"), give.index("gcall3(c, F_SNO_OF"))
        self.assertIn("SNO/inventory/item-creation helper set is not validated for 2.7.6", give)

    def test_276_diagnostic_helpers_fail_closed_at_their_own_entries(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        for marker, later in (
            ("static void test_look(Cpu *c) {", "gcall3(c, F_PLFIRST"),
            ("static void tmog_scan(Cpu *c, uint64_t player) {", "gcall3(c, F_GBPOOL"),
            ("static void rift_close_test(Cpu *c) {", 'getenv("D3_TEST_RIFT_CLOSE")'),
            ("static void tour_step(Cpu *c, uint64_t addr) {", 'getenv("D3_TEST_TOUR")'),
        ):
            with self.subTest(marker=marker):
                body = source.split(marker, 1)[1].split("\n}", 1)[0]
                self.assertTrue(body.lstrip().startswith("if (game_is_d3_276()) return;"))
                self.assertLess(body.index("game_is_d3_276()"), body.index(later))

    def test_276_uninstalled_damage_callback_fails_closed_before_guest_state_reads(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        marker, later = "void d3_mods_damage(Cpu *c) {", "c->sp + DP_DAMAGE"
        body = source.split(marker, 1)[1].split("\n}", 1)[0]
        patcher = (ROOT / "tools/d3_gen_patch_276.py").read_text(encoding="utf-8")
        self.assertNotIn("d3_mods_damage", patcher)
        self.assertRegex(body, r"^\s*if\s*\(\s*game_is_d3_276\(\)\s*\)\s*return\s*(?:0\s*)?;")
        self.assertLess(body.index("game_is_d3_276()"), body.index(later))

    def test_276_uninstalled_xp_callback_fails_closed_before_argument_reads(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        xp = source.split("case MAIN + F_XP_ADD:", 1)[1].split("case MAIN + F_CURRENCY:", 1)[0]
        patcher = (ROOT / "tools/d3_gen_patch_276.py").read_text(encoding="utf-8")
        self.assertNotIn("F_XP_ADD", patcher)
        guard = "if (game_is_d3_276()) return 0;"
        self.assertIn(guard, xp)
        self.assertLess(xp.index(guard), xp.index("c->x[3]"))

    def test_276_amiibo_cooldown_and_heap_diagnostics_skip_unmapped_globals(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        for offset in ("0x1150b40", "0x1150b48"):
            self.assertEqual(rows[offset]["confidence_status"], "unmatched")
        cooldown = source.split("static void amiibo_cooldown(void) {", 1)[1].split("// Save before quitting", 1)[0]
        guard = "if (game_is_d3_276())"
        self.assertLess(cooldown.index(guard), cooldown.index("M64(0x1150b40 + 8 * i)"))
        self.assertIn("2.7.6 XVar pointers are not validated", cooldown)

        heap = source.split("static void d3_mem_watch(void) {", 1)[1].split("// No amiibo Cooldown", 1)[0]
        self.assertLess(heap.index("if (game_is_d3_276() && heap_every > 0)"), heap.index("M64(0x1a50690)"))
        error = source.split("case MAIN + F_GAME_ERROR:", 1)[1].split("case MAIN + F_HUD_BUFF:", 1)[0]
        self.assertIn("if (code == 0x82 && !game_is_d3_276())", error)
        self.assertIn("if (code == 0x82 && !game_is_d3_276() && (c->x[30] - MAIN) == 0xa36f54)", error)

    def test_276_zoom_and_tristram_pumps_skip_unmatched_globals(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        self.assertEqual(rows["0x1a1c9f0"]["confidence_status"], "unmatched")
        self.assertEqual(rows["0x1159058"]["confidence_status"], "unmatched")
        zoom = source.split("static void zoom_pump(void) {", 1)[1].split("// Gameplay > Darkening of Tristram Event", 1)[0]
        self.assertLess(zoom.index("if (game_is_d3_276())"), zoom.index("memcmp("))
        self.assertIn("observer/SNO globals are not validated for 2.7.6", zoom)
        tristram = source.split("static void tristram_pump(void) {", 1)[1].split("void d3_mods_pump", 1)[0]
        self.assertLess(tristram.index("if (game_is_d3_276())"), tristram.index("M32(V_ANNIV_STATUS + 0xb0)"))
        self.assertIn("2.7.6 XVar is not validated", tristram)

    def test_276_mod_diagnostics_stay_disabled(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        initworld = source.split("case MAIN + F_INITWORLD:", 1)[1].split("case MAIN + F_PUBFILE:", 1)[0]
        for guard in (
            'if (!game_is_d3_276() && getenv("D3_TEST_RIFT_CLOSE")) g_test_thread = kernel_current_thread_id();',
            'if (!game_is_d3_276() && getenv("D3_TEST_TOUR")) g_tour_thread = kernel_current_thread_id();',
            'if (!game_is_d3_276() && getenv("D3_TMOG_SCAN")) {',
            'if (!game_is_d3_276() && getenv("D3_TEST_LOOK")) test_look(c);',
        ):
            with self.subTest(guard=guard):
                self.assertIn(guard, initworld)
        self.assertIn('scan_env = !game_is_d3_276() && getenv("D3_TMOG_SCAN") != NULL;', source)
        quit_save = source.split("static void quit_save_pump(Cpu *c)", 1)[1]
        self.assertIn('if (!game_is_d3_276() && getenv("D3_TEST_LOOK")', quit_save)

    def test_276_offline_challenge_rift_hook_is_explicit_and_covered(self):
        import d3_gen_patch_276
        self.assertEqual(d3_gen_patch_276.MOD_ENTRIES, {0x66b10, 0x4edc0, 0x185aa0, 0x185f70, 0x4b8430, 0x4f9720, 0x489210, 0x503cf0, 0x5281b0, 0x775bd0, 0x7763e0, 0x8db430, 0x8127a0, 0x96b3c0, 0x6a4a20, 0x6a5480, 0x4acd00, 0x4acc30, 0x4ace80, 0x4aca90, 0x8a4640, 0x7346a0, 0x88dde0, 0xc8000, 0x6cc600, 0x47ff40})
        gen = (ROOT / "tools/gen.py").read_text(encoding="utf-8")
        self.assertIn("set(d3_gen_patch_276.MOD_ENTRIES)", gen)
        self.assertIn("missing_entries = sorted(off for off in D3_ENTRY if m.base + off not in starts)", gen)
        self.assertIn("2.7.6 D3 entry-hook targets were not found", gen)
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("int d3_mods_offline_online(void) { init(); return g_season > 0 || g_cr; }", source)
        patcher = (ROOT / "tools/d3_gen_patch_276.py").read_text(encoding="utf-8")
        self.assertIn("d3_mods_offline_online()", patcher)
        self.assertIn("d3_gen_patch_276.py: offline season / Challenge Rift", patcher)
        offsets = (ROOT.parent / "d3hack/source/program/offsets.hpp").read_text(encoding="utf-8")
        self.assertIn('0x066B10, "sym_StorageGetPublisherFile"', offsets)
        self.assertIn("challengerift_config.dat", source)
        self.assertIn("challengerift_%02d.dat", source)

    def test_276_season_xvars_use_verified_pointer_slots_and_setters(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        reference = (ROOT.parent / "d3-pc-test/runtime/hle/d3_season.c").read_text(encoding="utf-8")
        offsets = (ROOT.parent / "d3hack/source/program/offsets_patch_only.inl").read_text(encoding="utf-8")
        pointer_pairs = (
            ("P_SEASON_NUM_276 = 0x114ac60", "season_num_ptr    = 0x114ac60"),
            ("P_SEASON_STATE_276 = 0x114ac68", "season_state_ptr  = 0x114ac68"),
            ("P_SEASON_OVR_276 = 0x11590d8", "season_ovr_ptr    = 0x11590d8"),
            ("P_EV_ENABLED_276 = 0x114acd8", "ev_enabled_ptr    = 0x114acd8"),
            ("P_EV_SEASONONLY_276 = 0x114ace8", "ev_seasononly_ptr = 0x114ace8"),
            ("P_EV_ANNIV_276 = 0x1154c00", "0x1154C00, \"event_ann\""),
            ("P_EV_EGG_276 = 0x1152cc8", "0x1152CC8, \"event_egg_xvar\""),
            ("P_BUFF_START_276 = 0x114acb8", "buff_start_ptr    = 0x114acb8"),
            ("P_BUFF_END_276 = 0x114acc0", "buff_end_ptr      = 0x114acc0"),
            ("P_CR_ENABLED_276 = 0x1158fd8", "xvar_challengerift_enabled_ptr"),
        )
        for local, reference_text in pointer_pairs:
            with self.subTest(offset=local):
                self.assertIn(local, source)
                if "event_ann" in reference_text or "event_egg_xvar" in reference_text:
                    self.assertIn(reference_text, offsets)
                elif "challengerift" not in reference_text:
                    self.assertIn(reference_text, reference)
        self.assertIn("F_BOOL_SET_276 = 0xa26ec0", source)
        self.assertIn("F_U32_SET_276 = 0xa272c0", source)
        self.assertIn("if (fn == F_BOOL_SET_277) fn = F_BOOL_SET_276;", source)
        self.assertIn("else if (fn == F_U32_SET_277) fn = F_U32_SET_276;", source)
        self.assertIn("else { *c = save; return; }  // Never turn an unrecognized setter into the u32 setter on 2.7.6.", source)
        self.assertIn("if (slot) addr = M64(slot);", source)
        self.assertIn("if (!game_is_d3_276()) {", source)
        self.assertIn("xvar_address_ok(addr, 0xb8)", source)
        self.assertIn("xvar_time_address(V_BUFF_START, P_BUFF_START_276)", source)
        self.assertIn("xvar_time_address(V_BUFF_END, P_BUFF_END_276)", source)
        self.assertIn("case 0x18ffa70: return P_EV_ANNIV_276", source)
        self.assertIn("case V_EGG_FLAG: return P_EV_EGG_276", source)
        self.assertIn("V_EGG_FLAG_276 = 0x114ae38", source)
        self.assertIn("game_is_d3_276() ? V_EGG_FLAG_276 : V_EGG_FLAG", source)
        for marker in ("0x114AC60, \"xvar_season_num_ptr\"", "0x114AC68, \"xvar_season_state_ptr\"",
                       "0x11590D8, \"xvar_seasons_override_enabled_ptr\"", "0x1158FD8, \"xvar_challengerift_enabled_ptr\"",
                       "0x1154C00, \"event_ann\"", "0x1152CC8, \"event_egg_xvar\"", "0x114AE38, \"event_egg_flag\""):
            self.assertIn(marker, offsets)
        patches = (ROOT.parent / "d3hack/source/program/d3/patches.cpp").read_text(encoding="utf-8")
        self.assertIn("XVarBool_Set(ann, global_config.events.AnniversaryEnabled", patches)
        self.assertIn("XVarBool_Set(egg_xvar, global_config.events.EasterEggWorldEnabled", patches)

    def test_276_cheat_word_sites_are_fail_closed_and_route_verified_craft(self):
        portal_evidence = json.loads((ROOT / "ida_verified_portal_cast_276.json").read_text(encoding="utf-8"))
        self.assertEqual(portal_evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual(portal_evidence["site"]["offset_276"], "0x9e3250")
        self.assertEqual(portal_evidence["site"]["original_word_276"], "0x1e380018")
        self.assertEqual(portal_evidence["site"]["replacement_word"], "0x52800018")
        self.assertIn("FCVTZS W24, S0", portal_evidence["cross_checks"]["ida_276"])
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("case 0x9e3350: return 0x9e3250;", source)
        evidence = json.loads((ROOT / "ida_verified_blacksmith_craft_276.json").read_text(encoding="utf-8"))
        site = evidence["site"]
        self.assertEqual(site["offset_277"], "0x40fa20")
        self.assertEqual(site["offset_276"], "0x40f9b0")
        self.assertEqual(site["original_word_276"], "0x11025908")
        self.assertEqual(site["replacement_word"], "0x11001508")
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("case 0x40fa20: return 0x40f9b0;", source)
        self.assertIn("case 0x1dcfa4: return 0x1dcfa4;", source)
        self.assertIn("case 0x7397d0: return 0x7396d0;", source)
        self.assertIn("case 0x8875d0: return 0x8874d0;", source)
        self.assertIn("case 0x358a88: return 0x358a78;", source)
        self.assertIn("default: return 0;  // never look up an unregistered 2.7.7-only site", source)
        self.assertIn("game_is_d3_276() ? site_offset_276(k_sites[i].off) : k_sites[i].off", source)
        patcher = (ROOT / "tools/d3_gen_patch_276.py").read_text(encoding="utf-8")
        self.assertIn("0x40F9B0: (0x11025908, (0x11001508,))", patcher)
        self.assertIn("0x1DCFA4: (0x1101E108, (0x11000508,))", patcher)

    def test_276_unverified_mod_word_sites_are_skipped(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("if (!game_is_d3_276())\n            for (int i = 0; i < NXSITES; i++)", source)
        self.assertIn('" (unvalidated sites skipped; pet-glory entry is mapped)"', source)
        self.assertIn("D3X_PET_GLORY ?", source)
        self.assertIn('2.7.6 graphics/item-level/damage word sites are not validated; configured changes were skipped', source)
        for guard in (
            "if (!game_is_d3_276() && g_settings.d3_wide)",
            "if (!game_is_d3_276() && d3_mods_item_level())",
            "if (!game_is_d3_276() && g_settings.d3_shadows)",
            "if (!game_is_d3_276() && (g_settings.d3_shadows || g_settings.d3_wide))",
            "if (!game_is_d3_276() && g_settings.d3_coopfx)",
            "if (!game_is_d3_276() && g_dmg != 1)",
            "if (!game_is_d3_276() && g_settings.d3_dmg > 1 && g_settings.d3_dmg <= 10000) g_dmg = g_settings.d3_dmg;",
        ):
            with self.subTest(guard=guard):
                self.assertIn(guard, source)

    def test_276_move_speed_entry_uses_named_exact_mapping(self):
        evidence = json.loads((ROOT / "verified_move_speed_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id_277"], EXPECTED_IDS["d3_2_7_7"])
        self.assertEqual(evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        function = evidence["function"]
        self.assertEqual((function["offset_277"], function["offset_276"]), ("0xc8000", "0xc8000"))
        self.assertIn("No 2.7.6 IDA boundary/decompilation is claimed", function["d3hack_276_semantics"])
        address_map = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        row = next(item for item in address_map["entries"] if item.get("address_277", "").lower() == "0xc8000")
        self.assertEqual((row["address_276"].lower(), row["confidence_status"], row["match_method"]), ("0xc8000", "unique", "exact"))
        self.assertIn("sym_move_speed", str(row.get("cross_checks", {}).get("d3hack", [])))
        patcher = (ROOT / "tools/d3_gen_patch_276.py").read_text(encoding="utf-8")
        self.assertIn("0x0c8000", patcher)
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("case MAIN + F_MOVESPEED:", runtime)

    def test_276_currency_multiplier_routes_only_validated_function(self):
        evidence = json.loads((ROOT / "verified_currency_276.json").read_text(encoding="utf-8"))
        self.assertEqual((evidence["function"]["offset_277"], evidence["function"]["offset_276"]), ("0x47ffb0", "0x47ff40"))
        address_map = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        row = next(item for item in address_map["entries"] if item.get("address_277", "").lower() == "0x47ffb0")
        self.assertEqual((row["address_276"].lower(), row["confidence_status"], row["match_method"]), ("0x47ff40", "unique", "exact"))
        self.assertIn("sym_ACD_ModifyCurrencyAmount", str(row.get("cross_checks", {}).get("d3hack", [])))
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("addr == MAIN + 0x47ff40) addr = MAIN + 0x47ffb0", runtime)
        self.assertIn("call_orig(c, original_addr);", runtime.split("case MAIN + F_CURRENCY:", 1)[1].split("case MAIN + F_CR_HANDLE:", 1)[0])
        self.assertIn("2.7.6 balance query skipped", runtime)
        self.assertIn(0x47ff40, __import__("d3_gen_patch_276").MOD_ENTRIES)

    def test_276_runtime_logs_only_observed_word_overrides_and_xvar_setter_calls(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        word = source.split("uint32_t d3_mods_word(uint64_t addr) {", 1)[1].split("// ---- hooks:", 1)[0]
        self.assertIn("atomic_fetch_or_explicit(&g_word_seen_276", word)
        self.assertIn("atomic_fetch_or_explicit(&g_word_applied_276", word)
        self.assertIn("2.7.6 word site hit main+%06llx: original instruction kept (conditional roll)", word)
        self.assertIn("2.7.6 word site applied main+%06llx -> %08x", word)
        self.assertIn("return applied ? g_words[i].word : 0;", word)
        pump = source.split("void d3_mods_pump(Cpu *c) {", 1)[1]
        self.assertLess(pump.index("set_u32(c, V_SEASON_NUM"), pump.index("2.7.6 XVar readback:"))
        self.assertIn("2.7.6 XVar readback: season=%d/%u state=%u override=%u buffs=%#x/%#x ChallengeRift=%u community=%u", pump)
        self.assertIn("2.7.6 XVar readback mismatch: season_ok=%u buff_missing=%#x challenge_ok=%u community_ok=%u; will retry", pump)
        self.assertIn("buff_verified |= 1u << i;", pump)
        self.assertIn("static bool logged_276_xvar_writes;", pump)

    def test_276_unverified_multiplier_hooks_are_disabled(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("if (g_settings.d3_atk >= 10 && g_settings.d3_atk <= 1000) g_atk = g_settings.d3_atk / 100.0f;", source)
        self.assertIn("if (g_settings.d3_xp > 1 && g_settings.d3_xp <= 10000) {\n            if (game_is_d3_276())", source)
        self.assertIn("2.7.6 XP multiplier hook is not validated; configured change was skipped", source)
        self.assertIn("if (g_settings.d3_gold > 1 && g_settings.d3_gold <= 10000) g_gold = g_settings.d3_gold;", source)
        self.assertIn("if (g_settings.d3_mats > 1 && g_settings.d3_mats <= 10000) g_mats = g_settings.d3_mats;", source)
        self.assertIn("if (!game_is_d3_276() && g_settings.d3_dmg > 1", source)

    def test_276_attack_speed_entry_routes_original_and_attribute_helper(self):
        evidence = json.loads((ROOT / "verified_attack_speed_276.json").read_text(encoding="utf-8"))
        self.assertEqual((evidence["entry"]["offset_277"], evidence["entry"]["offset_276"]), ("0x6cc700", "0x6cc600"))
        self.assertEqual((evidence["helper"]["offset_277"], evidence["helper"]["offset_276"]), ("0x46fb80", "0x46fb10"))
        address_map = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        for source, target, symbol in (("0x6cc700", "0x6cc600", "sym_attack_speed"),
                                       ("0x46fb80", "0x46fb10", "sym_ACD_AttributesSetFloat")):
            row = next(item for item in address_map["entries"] if item.get("address_277", "").lower() == source)
            self.assertEqual((row["address_276"].lower(), row["confidence_status"], row["match_method"]), (target, "unique", "exact"))
            self.assertIn(symbol, str(row.get("cross_checks", {}).get("d3hack", [])))
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("case 0x46fb80: return 0x46fb10;", runtime)
        self.assertIn("addr == MAIN + 0x6cc600) addr = MAIN + 0x6cc700", runtime)
        self.assertIn("case MAIN + F_ATKSPEED:", runtime)
        self.assertIn("call_orig(c, original_addr);\n        float r = s_get(c, 0);", runtime)
        self.assertIn(0x6cc600, __import__("d3_gen_patch_276").MOD_ENTRIES)

    def test_276_relocated_hooks_call_original_target_build(self):
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        pet_glory = source.split("case MAIN + F_PAYBONUS:", 1)[1].split("case MAIN + F_MOVESPEED:", 1)[0]
        self.assertIn("call_orig(c, original_addr);", pet_glory)
        self.assertNotIn("guest_call(c, MAIN + F_FASTGETF)", pet_glory)
        self.assertNotIn("guest_call(c, MAIN + F_ACDGETF)", pet_glory)
        self.assertIn("gcallf(c, F_FASTGETF", pet_glory)
        self.assertIn("gcallf(c, F_ACDGETF", pet_glory)
        self.assertIn("static float gcallf(Cpu *c, uint32_t fn", source)
        self.assertIn("uint32_t target = gcall_fn(fn);", source)
        ancient = source.split("case MAIN + F_ANCIENT:", 1)[1].split("case MAIN + F_INITWORLD:", 1)[0]
        self.assertEqual(ancient.count("call_orig(c, original_addr);"), 2)
        self.assertNotIn("call_orig(c, addr);", ancient)
        normalizations = set(re.findall(r"addr\s*==\s*MAIN\s*\+\s*(0x[0-9a-fA-F]+)\)\s*addr\s*=\s*MAIN\s*\+\s*(0x[0-9a-fA-F]+)", source))
        reverse_block = source.split("k_276_entry_call_pairs[] = {", 1)[1].split("\n};", 1)[0]
        reverse_pairs = set(re.findall(r"\{\s*(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)\s*\}", reverse_block))
        self.assertEqual({(target.lower(), original.lower()) for original, target in normalizations},
                         {(source.lower(), target.lower()) for source, target in reverse_pairs})

    def test_all_simple_and_inline_cheat_variants_match_276_main_words(self):
        import d3_gen_patch_276

        pairs = (
            (0x9E3350, 0x9E3250), (0x7397D0, 0x7396D0), (0x7F8A60, 0x7F8960),
            (0x9BC63C, 0x9BC53C), (0x9BC928, 0x9BC828), (0x20636C, 0x20636C),
            (0x40FA20, 0x40F9B0), (0x1DCFA4, 0x1DCFA4), (0x236D20, 0x236D20),
            (0x236D24, 0x236D24), (0x236D28, 0x236D28), (0x236D30, 0x236D30),
            (0x8819D4, 0x8818D4), (0x235840, 0x235840), (0x2350C0, 0x2350C0),
            (0x6A2B9C, 0x6A2A9C), (0x882D0C, 0x882C0C), (0x8875D0, 0x8874D0),
            (0x8717A8, 0x8716A8), (0x6A4B38, 0x6A4A38), (0x6A5620, 0x6A5520),
            (0x6A265C, 0x6A255C), (0x349BA8, 0x349B98), (0x7DFA58, 0x7DF958),
            (0x47AD7C, 0x47AD0C), (0x844CE4, 0x844BE4), (0x4FBAE4, 0x4FB9E4),
            (0x97F65C, 0x97F55C), (0x97F660, 0x97F560), (0x0BB550, 0x0BB550), (0x504D78, 0x504C78),
            (0x88F92C, 0x88F82C), (0x88F934, 0x88F834), (0x88F93C, 0x88F83C),
            (0x88FAC4, 0x88F9C4), (0x88FAE0, 0x88F9E0), (0x4FA01C, 0x4F9F1C),
            (0x4FA024, 0x4F9F24), (0x4F99DC, 0x4F98DC), (0x4F99EC, 0x4F98EC),
            (0x04EE18, 0x04EE18), (0x04EF28, 0x04EF28), (0x1BD07C, 0x1BD07C),
            (0x358A88, 0x358A78),
        )
        self.assertEqual(len(pairs), 44)
        self.assertEqual(set(d3_gen_patch_276.D3_VARIANT_SITES), {target for _, target in pairs})
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        for source, target in pairs:
            with self.subTest(source=hex(source)):
                self.assertIn(f"case 0x{source:06x}: return 0x{target:06x};", runtime)
        main_path = ROOT.parent / "2.7.6-exefs/main"
        if main_path.is_file():
            from nso import Nso
            nso = Nso(str(main_path))
            self.assertEqual(nso.build_id.upper(), EXPECTED_IDS["d3_2_7_6"])
            for site, (original, _) in d3_gen_patch_276.D3_VARIANT_SITES.items():
                with self.subTest(site=hex(site)):
                    self.assertEqual(nso.u32(site), original)

    def test_276_direct_return_cheat_entries_have_two_build_context(self):
        evidence = json.loads((ROOT / "ida_verified_cheat_entries_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id_277"], EXPECTED_IDS["d3_2_7_7"])
        self.assertEqual(evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual(evidence["analysis_base"], "0x7100000000")
        entries = {row["name"]: row for row in evidence["entries"]}
        self.assertEqual((entries["PlayerCanPlayHandicap"]["offset_277"], entries["PlayerCanPlayHandicap"]["offset_276"]), ("0x5282b0", "0x5281b0"))
        self.assertEqual((entries["GroundItemAutoPickup"]["offset_277"], entries["GroundItemAutoPickup"]["offset_276"]), ("0x4f9820", "0x4f9720"))
        self.assertEqual((entries["ItemDurabilityChange"]["offset_277"], entries["ItemDurabilityChange"]["offset_276"]), ("0x503df0", "0x503cf0"))
        self.assertEqual(entries["ItemDurabilityChange"]["function_size_both"], "0x3dc")
        self.assertEqual(entries["GroundItemAutoPickup"]["function_size_both"], "0x208")
        cr = json.loads((ROOT / "ida_verified_cr_reward_entry_276.json").read_text(encoding="utf-8"))
        self.assertEqual(cr["entry"]["offset_277"], "0x775cd0")
        self.assertEqual(cr["entry"]["offset_276"], "0x775bd0")
        self.assertIn("sym_ChallengeRiftHandleChallengeRewards", cr["entry"]["cross_check"])
        layout = cr["entry"]["player_member_layout_cross_check"]
        self.assertEqual((layout["field"], layout["runtime_offset"]), ("Player::nLastRewardChallengeNumber", "0x98"))
        common = (ROOT.parent / "d3hack/source/program/d3/types/common.hpp").read_text(encoding="utf-8")
        enums = " ".join((ROOT.parent / "d3hack/source/program/d3/types/enums.hpp").read_text(encoding="utf-8").split())
        banner = " ".join(common.split("struct BannerRenderData {", 1)[1].split("\n};", 1)[0].split())
        logout = " ".join(common.split("struct LogoutTimerData {", 1)[1].split("\n};", 1)[0].split())
        player = " ".join(common.split("struct ALIGNED(8) Player {", 1)[1].split("\n};", 1)[0].split())
        for declaration in ("SNO snoTexBanners[4]", "float flTintU[3]", "int32 nLook", "SNO snoActorAttachments[4]"):
            self.assertIn(declaration, banner)
        for declaration in ("uint32 uLogoutTimeTicks", "BOOL bAbortable", "uint32 uGracePeriodTimeTicks"):
            self.assertIn(declaration, logout)
        for declaration in ("using SNO = int32", "using ACDID = int32", "using RActorID = int32",
                            "using GameConnectionID = int32", "using Team = int32"):
            self.assertIn(declaration, enums)
        player_fields = ("int32 nPlayerIndex", "ACDID idPlayerACD", "RActorID idPlayerRActor", "BannerRenderData tBannerRenderData",
                         "Team eTeam", "Team eJoinTeam", "GameConnectionID idGameConnection", "LogoutTimerData auLogoutTimerData[2]",
                         "int32 nPlayerKills", "int32 nDeaths", "int32 nAssists", "int32 nTeamWins", "uint32 nValidationErrors[3]",
                         "ActorID idActorTownPortalInUse", "uint64 nTeamId", "float teamRating", "float teamVariance",
                         "float individualRating", "float individualVariance", "uint32 nLastRewardChallengeNumber")
        positions = [player.index(field) for field in player_fields]
        self.assertEqual(positions, sorted(positions))
        calculated = 3 * 4 + 0x30 + 3 * 4 + 2 * 0x0c + 4 * 4 + 3 * 4 + 4
        calculated = (calculated + 7) & ~7
        calculated += 8 + 4 * 4
        self.assertEqual(calculated, int(layout["runtime_offset"], 16))
        self.assertIn("Source-layout arithmetic", layout["method"])
        reward_layout = cr["entry"]["reward_member_layout_cross_check"]
        self.assertEqual(reward_layout["offsets"], {"_has_bits_[0]": "0x10", "challenge_rift_": "0x30", "season_earned_": "0x38"})
        proto = " ".join((ROOT.parent / "d3hack/source/program/d3/types/protobuf.hpp").read_text(encoding="utf-8").split())
        account = " ".join((ROOT.parent / "d3hack/source/program/d3/types/d3_account.hpp").read_text(encoding="utf-8").split())
        self.assertIn("int (**_vptr$MessageLite)(void)", proto)
        self.assertIn("struct Message : MessageLite {}", proto)
        self.assertIn("struct UnknownFieldSet { blz::vector<UnknownField, blz::allocator<UnknownField>> *fields_; };", proto)
        self.assertIn("struct ALIGNED(8) RepeatedPtrFieldBase { void **elements_; int current_size_; int allocated_size_; int total_size_; };", proto)
        reward_type = account.split("struct ALIGNED(8) ConsoleChallengeRiftReward : google::protobuf::Message {", 1)[1].split("};", 1)[0]
        reward_fields = ("google::protobuf::UnknownFieldSet _unknown_fields_;", "google::protobuf::uint32 _has_bits_[1];",
                         "google::protobuf::int32 _cached_size_;", "google::protobuf::RepeatedPtrField<D3::Items::SavedItem> items_;",
                         "google::protobuf::uint32 challenge_rift_;", "google::protobuf::uint32 create_time_;",
                         "google::protobuf::uint32 season_earned_;")
        reward_positions = [reward_type.index(field) for field in reward_fields]
        self.assertEqual(reward_positions, sorted(reward_positions))
        repeat_base_bytes = (8 + 3 * 4 + 7) & ~7
        self.assertEqual((8 + 8, 8 + 8 + 4 + 4, 8 + 8 + 4 + 4 + repeat_base_bytes), (0x10, 0x18, 0x30))
        self.assertIn("Source-layout arithmetic", reward_layout["method"])
        list_layout = cr["entry"]["reward_list_layout_cross_check"]
        self.assertEqual(list_layout["offsets"], {"Player reward sentinel": "0xDD88", "Player reward head": "0xDD90",
                                                   "node next": "0x8", "node season_earned": "0x48"})
        debug = " ".join((ROOT.parent / "d3hack/source/program/d3/hooks/debug.hpp").read_text(encoding="utf-8").split())
        for d3hack_constant in ("kRewardsListSentinelOff = 0xDD88", "kRewardsListHeadOff = 0xDD90",
                                "kNodeNextOff = 0x8", "kNodeSeasonEarnedOff = 0x48"):
            self.assertIn(d3hack_constant, debug)
        runtime_cr = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        for runtime_constant in ("PL_REWARDS_END = 0xdd88", "PL_REWARDS_HEAD = 0xdd90", "NODE_NEXT = 0x8", "NODE_SEASON = 0x48"):
            self.assertIn(runtime_constant, runtime_cr)
        address_map = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        cr_map = next(row for row in address_map["entries"] if row.get("address_277", "").lower() == "0x775cd0")
        self.assertEqual((cr_map["address_276"].lower(), cr_map["confidence_status"]), ("0x775bd0", "unique"))
        self.assertIn("sym_ChallengeRiftHandleChallengeRewards", str(cr_map["cross_checks"]))
        for source, target, symbol in (
            ("0x4edc0", "0x4edc0", "sym_ChallengeRiftRewardEarned_SaveToProfile"),
            ("0x185f70", "0x185f70", "sym_sOnGetChallengeRiftData"),
            ("0x185aa0", "0x185aa0", "sym_print_challenge_rift_failed"),
            ("0x7764e0", "0x7763e0", "sym_ChallengeRiftGrantRewardToPlayerIfEligible"),
        ):
            row = next(entry for entry in address_map["entries"] if entry.get("address_277", "").lower() == source)
            self.assertEqual((row["address_276"].lower(), row["confidence_status"]), (target, "unique"))
            self.assertIn(symbol, str(row["cross_checks"]))
        cr_evidence = cr["related_hook_entries"]
        self.assertEqual(len(cr_evidence), 4)
        self.assertEqual((cr["season_num_helper"]["offset_277"], cr["season_num_helper"]["offset_276"]), ("0x72e090", "0x72df90"))
        self.assertIn("sym_OnlineServiceGetSeasonNum", str(cr["season_num_helper"]["cross_checks"]))
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("case 0x72e090: return 0x72df90;", runtime)
        self.assertIn("gcall3(c, F_SEASON_NUM, 0, 0, 0)", runtime)
        self.assertIn("case 0x4afb0: return 0x4afb0;", runtime)
        self.assertIn("case 0x520360: return 0x520260;", runtime)
        self.assertIn("if (addr == MAIN + 0x4f9720) addr = MAIN + 0x4f9820;", runtime)
        self.assertIn("else if (addr == MAIN + 0x489210) addr = MAIN + 0x489280;", runtime)
        self.assertIn("else if (addr == MAIN + 0x503cf0) addr = MAIN + 0x503df0;", runtime)
        self.assertIn("addr == MAIN + 0x5281b0) addr = MAIN + 0x5282b0", runtime)
        self.assertIn("addr == MAIN + 0x775bd0) addr = MAIN + 0x775cd0", runtime)
        self.assertIn("addr == MAIN + 0x7763e0) addr = MAIN + 0x7764e0", runtime)
        self.assertIn("addr == MAIN + 0x8db430) addr = MAIN + 0x8db530", runtime)
        self.assertIn("addr == MAIN + 0x8127a0) addr = MAIN + 0x8128a0", runtime)
        self.assertIn("addr == MAIN + 0x4b8430) addr = MAIN + 0x4b8530", runtime)
        self.assertIn("addr == MAIN + 0x96b3c0) addr = MAIN + 0x96b4c0", runtime)
        self.assertIn("addr == MAIN + 0x6a4a20) addr = MAIN + 0x6a4b20", runtime)
        self.assertIn("addr == MAIN + 0x6a5480) addr = MAIN + 0x6a5580", runtime)
        patcher = (ROOT / "tools/d3_gen_patch_276.py").read_text(encoding="utf-8")
        self.assertIn("MOD_ENTRIES = {0x066b10, 0x4edc0, 0x185aa0, 0x185f70, 0x4b8430, 0x4f9720, 0x489210, 0x503cf0, 0x5281b0, 0x775bd0, 0x7763e0, 0x8db430, 0x8127a0, 0x96b3c0, 0x6a4a20, 0x6a5480, 0x4acd00, 0x4acc30, 0x4ace80, 0x4aca90, 0x8a4640, 0x7346a0, 0x88dde0, 0x0c8000, 0x6cc600, 0x47ff40}", patcher)
        self.assertIn("if (game_is_d3_276()) {", runtime)
        self.assertIn("case 0x70004f9820ull", runtime)
        self.assertIn("case 0x70005282b0ull", runtime)

    def test_276_altar_hooks_have_two_build_ida_boundary_evidence(self):
        evidence = json.loads((ROOT / "ida_verified_altar_hooks_276.json").read_text(encoding="utf-8"))
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        for hook in evidence["hooks"]:
            row = rows[hook["offset_277"].lower()]
            self.assertEqual((row["address_276"].lower(), row["confidence_status"]),
                             (hook["offset_276"].lower(), "unique"))
            self.assertEqual(row["match_method"], "exact")
            self.assertEqual(hook["function_size_both"], "0x1a8" if hook["name"] == "DarkAlchemyCanUnlockNode" else "0x934")
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("addr == MAIN + 0x4b8430) addr = MAIN + 0x4b8530", runtime)
        self.assertIn("addr == MAIN + 0x96b3c0) addr = MAIN + 0x96b4c0", runtime)
        can_unlock = runtime.split("case 0x70004b8530ull", 1)[1].split("case 0x700096b4c0ull", 1)[0]
        self.assertIn("call_orig(c, original_addr);", can_unlock)
        self.assertIn("c->x[0] = 0xffffffffu;", can_unlock)
        altar_cost = runtime.split("case 0x700096b4c0ull", 1)[1].split("case MAIN + F_CLOSING", 1)[0]
        self.assertIn("c->x[0] = 1;", altar_cost)
        import d3_gen_patch_276
        self.assertIn(0x4b8430, d3_gen_patch_276.MOD_ENTRIES)
        self.assertIn(0x96b3c0, d3_gen_patch_276.MOD_ENTRIES)

    def test_276_transmog_any_hand_hooks_and_helpers_are_routed(self):
        evidence = json.loads((ROOT / "ida_verified_transmog_hands_276.json").read_text(encoding="utf-8"))
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        all_sites = [*evidence["entry_hooks"], *evidence["helpers"]]
        for site in all_sites:
            row = rows[site["offset_277"].lower()]
            self.assertEqual((row["address_276"].lower(), row["confidence_status"], row["match_method"]),
                             (site["offset_276"].lower(), "unique", "exact"))
            self.assertEqual(site["function_size_both"], {
                "0x6a4b20":"0x118", "0x6a5580":"0x328", "0x4f3cf0":"0x34",
                "0x6a51e0":"0x2f0", "0x6a2180":"0x17c"}[site["offset_277"]])
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        for source, target in (("0x6a4b20", "0x6a4a20"), ("0x6a5580", "0x6a5480"),
                               ("0x4f3cf0", "0x4f3bf0"), ("0x6a51e0", "0x6a50e0"),
                               ("0x6a2180", "0x6a2080")):
            if source in ("0x6a4b20", "0x6a5580"):
                self.assertIn(f"addr == MAIN + {target}) addr = MAIN + {source}", runtime)
                self.assertIn(f"case 0x{source[2:]}: return {target};", runtime) if source != "0x6a5580" else None
            else:
                self.assertIn(f"case {source}: return {target};", runtime)
        self.assertIn("call_orig(c, original_addr);", runtime)
        self.assertIn("MOD_ENTRIES = {", (ROOT / "tools/d3_gen_patch_276.py").read_text(encoding="utf-8"))
        import d3_gen_patch_276
        self.assertIn(0x6a4a20, d3_gen_patch_276.MOD_ENTRIES)
        self.assertIn(0x6a5480, d3_gen_patch_276.MOD_ENTRIES)

    def test_276_god_mode_routes_only_verified_world_init_helpers(self):
        evidence = json.loads((ROOT / "ida_verified_god_helpers_276.json").read_text(encoding="utf-8"))
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        world = evidence["world_init"]
        helper_rows = [world, *evidence["helpers"]]
        for item in helper_rows:
            source, target = item["offset_277"].lower(), item["offset_276"].lower()
            row = rows[source]
            self.assertEqual((row["address_276"].lower(), row["confidence_status"]), (target, "unique"))
            self.assertIn(item["d3hack_symbol"], str(row["cross_checks"]))
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("static uint32_t gcall_fn(uint32_t fn)", runtime)
        self.assertIn("if (!game_is_d3_276()) return fn;", runtime)
        self.assertIn("default: return 0;  // 2.7.6 must not call an unverified 2.7.7 helper address.", runtime)
        self.assertIn("if (!target) { c->x[0] = 0; return 0; }  // unmapped 2.7.6 helper: fail closed instead of calling the 2.7.7 address.", runtime)
        gcall = runtime.split("static uint64_t gcall3(Cpu *c, uint32_t fn", 1)[1].split("\n}", 1)[0]
        self.assertLess(gcall.index("uint32_t target = gcall_fn(fn);"), gcall.index("if (!target) { c->x[0] = 0; return 0; }"))
        self.assertLess(gcall.index("if (!target) { c->x[0] = 0; return 0; }"), gcall.index("guest_call(c, MAIN + target);"))
        self.assertIn("addr == MAIN + 0x8127a0) addr = MAIN + 0x8128a0", runtime)
        self.assertIn("call_orig(c, original_addr);", runtime)
        self.assertIn("if (!(g_cheats & (D3C_GOD | D3C_DBGFLAGS | D3C_COSMETICS)) && !g_stash) return 0;", runtime)
        self.assertIn("enable_god(c);", runtime)
        self.assertIn("if (g_cheats & D3C_DBGFLAGS) flags_are_fun();", runtime)
        self.assertIn("unlock_cosmetics_276(c);", runtime)
        self.assertIn("if (g_stash) stash_grow(c);", runtime)
        import d3_gen_patch_276
        self.assertIn(0x8127a0, d3_gen_patch_276.MOD_ENTRIES)

    def test_276_stash_growth_routes_only_named_helpers_and_world_init_gate(self):
        evidence = json.loads((ROOT / "ida_verified_stash_helpers_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        for helper in evidence["helpers"]:
            source, target = helper["offset_277"].lower(), helper["offset_276"].lower()
            row = rows[source]
            self.assertEqual((row["address_276"].lower(), row["confidence_status"]), (target, "unique"))
            self.assertIn(helper["d3hack_symbol"], str(row["cross_checks"]["d3hack"]))
            self.assertIn(f"case {source}: return {target};", runtime)
        self.assertIn("if (!(g_cheats & (D3C_GOD | D3C_DBGFLAGS | D3C_COSMETICS)) && !g_stash) return 0;", runtime)
        self.assertIn("if (g_stash) stash_grow(c);", runtime)
        self.assertIn("if (M64(GOT_APPGLOBALS) != MAIN + O_APPGLOBALS) return;", runtime)
        self.assertIn("separately unverified amiibo item-generation helpers", evidence["cross_checks"]["scope"])

    def test_276_ancient_loot_entry_and_predicates_match_two_build_ida_evidence(self):
        evidence = json.loads((ROOT / "ida_verified_ancient_loot_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id_277"], EXPECTED_IDS["d3_2_7_7"])
        self.assertEqual(evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual((evidence["entry"]["offset_277"], evidence["entry"]["offset_276"]), ("0x88dee0", "0x88dde0"))
        self.assertEqual((evidence["entry"]["function_size_277"], evidence["entry"]["function_size_276"]), ("0x3b0", "0x3b0"))
        self.assertEqual({item["name"]: item["function_size_both"] for item in evidence["helpers"]},
                         {"ItemIsLegendary": "0x84", "ItemCanBeAlwaysAncient": "0x74", "ItemCanBeAncient": "0x48"})
        for item in evidence["helpers"]:
            self.assertTrue(item["ida_semantics"])
        self.assertEqual((evidence["analysis_base"], evidence["offset_basis"]),
                         ("0x7100000000", "main-module runtime-relative offsets; no NSO file-header adjustment"))
        self.assertIn("Only the existing Ancient/Primal roll hook", evidence["scope_limit"])
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        sites = [evidence["entry"], *evidence["helpers"]]
        for item in sites:
            source, target = item["offset_277"].lower(), item["offset_276"].lower()
            self.assertEqual(rows[source]["address_276"].lower(), target)
            self.assertEqual(rows[source]["confidence_status"], "unique")
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        for source, target in (("0x4f48e0", "0x4f47e0"), ("0x50e910", "0x50e810"), ("0x504f90", "0x504e90")):
            self.assertIn(f"case {source}: return {target};", runtime)
        self.assertIn("addr == MAIN + 0x88dde0) addr = MAIN + 0x88dee0", runtime)
        import d3_gen_patch_276
        self.assertIn(0x88dde0, d3_gen_patch_276.MOD_ENTRIES)

    def test_276_season_diagnostic_route_matches_d3hack_semantic_evidence(self):
        evidence = json.loads((ROOT / "verified_seasonal_helper_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id_277"], EXPECTED_IDS["d3_2_7_7"])
        self.assertEqual(evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual((evidence["function"]["offset_277"], evidence["function"]["offset_276"]),
                         ("0x4c8df0", "0x4c8cf0"))
        self.assertEqual(evidence["function"]["return_contract"], "bool/no-argument")
        self.assertIn("bool (*)()", evidence["function"]["d3hack_276_semantics"])
        self.assertIn("No 2.7.6 IDA boundary/decompilation is claimed", evidence["function"]["d3hack_276_semantics"])
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        row = next(item for item in mapping["entries"] if item.get("address_277", "").lower() == "0x4c8df0")
        self.assertEqual((row["address_276"].lower(), row["confidence_status"], row["match_method"]),
                         ("0x4c8cf0", "unique", "exact"))
        self.assertEqual(row["candidates_276"], ["0x4c8cf0"])
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        router = runtime.split("static uint32_t gcall_fn(uint32_t fn)", 1)[1].split("\n}", 1)[0]
        self.assertIn("case 0x4c8df0: return 0x4c8cf0;", router)
        self.assertEqual(runtime.count("F_IS_SEASONAL"), 2)
        diagnostic = runtime.split('LOG("[d3mods] world set up:', 1)[1].split(";", 1)[0]
        self.assertIn('gcall3(c, F_IS_SEASONAL, 0, 0, 0) & 1 ? "seasonal" : "non-seasonal"', diagnostic)

    def test_276_pet_glory_helper_routes_match_two_build_ida_evidence(self):
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("case 0x7347a0: return 0x7346a0;", runtime)
        self.assertIn("case 0x9a3270: return 0x9a3170;", runtime)
        self.assertIn("case 0x69f610: return 0x69f510;", runtime)
        self.assertIn("case 0x46fb30: return 0x46fac0;", runtime)
        self.assertIn("addr == MAIN + 0x7346a0) addr = MAIN + 0x7347a0", runtime)
        evidence = json.loads((ROOT / "ida_verified_pet_glory_helpers_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["entry"]["offset_277"], "0x7347a0")
        self.assertEqual(evidence["entry"]["offset_276"], "0x7346a0")
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        sites = [evidence["entry"], *evidence["helpers"]]
        for item in sites:
            source, target = item["offset_277"].lower(), item["offset_276"].lower()
            self.assertEqual(rows[source]["address_276"].lower(), target)
            self.assertEqual(rows[source]["confidence_status"], "unique")
        self.assertIn(0x7346a0, __import__("d3_gen_patch_276").MOD_ENTRIES)

    def test_276_debug_flags_use_relocated_appglobals_object(self):
        evidence = json.loads((ROOT / "ida_verified_debug_flags_276.json").read_text(encoding="utf-8"))
        obj = evidence["data_object"]
        self.assertEqual((obj["object_offset_277"], obj["object_offset_276"]), ("0x1905610", "0x1905610"))
        self.assertEqual((obj["got_slot_277"], obj["got_slot_276"]), ("0x114a840", "0x114a840"))
        self.assertIn("R_AARCH64_RELATIVE at main+0x114a840 with addend 0x1905610", obj["nso_relocation_276"])
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("O_APPGLOBALS = 0x1905610, GOT_APPGLOBALS = 0x114a840", source)
        self.assertIn("if (M64(GOT_APPGLOBALS) != MAIN + O_APPGLOBALS) return;", source)
        self.assertIn("volatile uint32_t *f = (volatile uint32_t *)(uintptr_t)(MAIN + O_APPGLOBALS + 0x40);", source)
        self.assertIn("if (g_cheats & D3C_DBGFLAGS) flags_are_fun();", source)
        self.assertIn("if (g_stash) stash_grow(c);", source)
        self.assertIn("This enables only the existing debug-flag bit set", evidence["scope_note"])
        self.assertIn("if (g_stash) stash_grow(c);", source)
    def test_276_cosmetics_license_revoke_entries_have_unique_target_mappings(self):
        evidence = json.loads((ROOT / "ida_verified_cosmetics_revoke_entries_276.json").read_text(encoding="utf-8"))
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        patcher = (ROOT / "tools/d3_gen_patch_276.py").read_text(encoding="utf-8")
        for entry in evidence["entries"]:
            row = rows[entry["offset_277"].lower()]
            self.assertEqual((row["address_276"].lower(), row["confidence_status"], row["match_method"],
                              row["signature_instructions"]),
                             (entry["offset_276"].lower(), "unique", "exact", entry["signature_instructions"]))
            self.assertEqual(entry["function_size_both"], {
                "sModifyItemIfUnlicensed":"0x178", "sDeleteUnlicensedItemsCB":"0xcc",
                "sRemoveUnlicensedTransmogCB":"0xd8", "sDeleteUnlicensedCosmetic":"0x114"}[entry["name"]])
            self.assertIn("both builds", entry["ida_semantics"])
            self.assertIn(f"addr == MAIN + {entry['offset_276']}) addr = MAIN + {entry['offset_277']}", runtime)
            self.assertIn(int(entry["offset_276"], 16), __import__("d3_gen_patch_276").MOD_ENTRIES)
        self.assertIn("direct two-build IDA boundary/decompilation comparisons", evidence["evidence_limit"])
        self.assertIn("no independent d3hack/d3-pc-test symbol anchor", evidence["evidence_limit"].lower())
        self.assertIn("case 0x70004ace00ull", runtime)

    def test_276_cosmetic_helpers_have_named_2_7_6_mappings(self):
        evidence = json.loads((ROOT / "ida_verified_cosmetics_helpers_276.json").read_text(encoding="utf-8"))
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        self.assertEqual(len(evidence["helpers"]), 6)
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        for helper in evidence["helpers"]:
            row = rows[helper["offset_277"].lower()]
            self.assertEqual((row["address_276"].lower(), row["confidence_status"]),
                             (helper["offset_276"].lower(), "unique"))
            self.assertEqual(row["signature_instructions"], helper["signature_instructions"])
            self.assertIn(helper["d3hack_symbol"], str(row["cross_checks"]))
            self.assertIn(f"case {helper['offset_277']}: return {helper['offset_276']};", runtime)
        self.assertIn("static void unlock_cosmetics_276(Cpu *c)", runtime)
        self.assertIn("unlock_cosmetics(c, id, pl);", runtime)
        entry276 = runtime.split("if (game_is_d3_276()) {", 1)[1].split("if (!game_is_d3_276() && getenv(\"D3_TEST_RIFT_CLOSE\"))", 1)[0]
        self.assertNotIn("amiibo_portal_give(c, id);", entry276)
        self.assertIn("if (g_cheats & D3C_DBGFLAGS) flags_are_fun();", entry276)
        import d3_gen_patch_276
        self.assertIn(0x8127a0, d3_gen_patch_276.MOD_ENTRIES)

    def test_276_pet_helpers_match_both_build_ida_semantics(self):
        evidence = json.loads((ROOT / "ida_verified_pet_helpers_276.json").read_text(encoding="utf-8"))
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        self.assertEqual(len(evidence["helpers"]), 2)
        for helper in evidence["helpers"]:
            row = rows[helper["offset_277"].lower()]
            self.assertEqual((row["address_276"].lower(), row["confidence_status"]),
                             (helper["offset_276"].lower(), "unique"))
            self.assertEqual(row["signature_instructions"], 48 if helper["name"] == "ACDGetSummoner" else 24)
            self.assertEqual(helper["function_size_both"], "0xa0" if helper["name"] == "ACDGetSummoner" else "0xc4")
        self.assertIn("W1=0xfffff213", evidence["helpers"][0]["276_ida"])
        self.assertIn("same four server player-list slots", evidence["helpers"][1]["277_ida"])
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("case 0x478150: return 0x4780e0;", runtime)
        self.assertIn("case 0x51fc70: return 0x51fb70;", runtime)
        pet_function = runtime.split("int d3_mods_pet_keep(Cpu *c) {", 1)[1].split("// game functions", 1)[0]
        self.assertNotIn("game_is_d3_276()", pet_function)
        patcher = (ROOT / "tools/d3_gen_patch_276.py").read_text(encoding="utf-8")
        pet_variant = patcher.split("0x8716A8:", 1)[1].split("\n", 1)[0]
        self.assertIn("d3_mods_pet_keep(c)", pet_variant)

    def test_quit_save_routes_player_lookup_to_verified_276_function(self):
        evidence = json.loads((ROOT / "ida_verified_mouse_276.json").read_text(encoding="utf-8"))
        player_lookup = next(row for row in evidence["entries"] if row["name"] == "F_PLAYER_BY_PAD")
        self.assertEqual((player_lookup["address_277"], player_lookup["address_276"]), ("0x520360", "0x520260"))
        self.assertIn("Both are function starts; identical PlayerGetByControllerIndex", player_lookup["evidence"])
        quit_evidence = json.loads((ROOT / "ida_verified_quit_save_helpers_276.json").read_text(encoding="utf-8"))
        helpers = {item["name"]: item for item in quit_evidence["helpers"]}
        self.assertEqual((helpers["SavePlayer"]["offset_277"], helpers["SavePlayer"]["offset_276"]), ("0x4afb0", "0x4afb0"))
        self.assertEqual((helpers["SavePlayer"]["function_size_277"], helpers["SavePlayer"]["function_size_276"]), ("0x1f8", "0x1f8"))
        self.assertIn("SAVE_ON_QUIT (0x40000)", helpers["SavePlayer"]["ida_semantics"])
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        for source, target in (("0x4afb0", "0x4afb0"), ("0x520360", "0x520260"), ("0x72e090", "0x72df90")):
            self.assertEqual(rows[source]["address_276"].lower(), target)
            self.assertEqual(rows[source]["confidence_status"], "unique")
        source = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("F_PLAYER_BY_INDEX_277 = 0x520360", source)
        self.assertNotIn("F_PLAYER_BY_INDEX_276", source)
        self.assertIn("return F_PLAYER_BY_INDEX_277;", source)
        self.assertIn("gcall3(c, player_by_index_fn(), i, 0, 0)", source)
        self.assertIn("gcall3(c, F_SAVE_PLAYER, i, SAVE_ON_QUIT, 0)", source)
        autosave = source.split("static void autosave_pump(Cpu *c)", 1)[1].split("// Camera zoom-out", 1)[0]
        self.assertIn("gcall3(c, player_by_index_fn(), i, 0, 0)", autosave)
        self.assertNotIn("F_PLAYER_BY_INDEX,", autosave)

    def test_windows_only_workflow_is_manual_and_does_not_require_a_tag(self):
        workflow = (ROOT / ".github/workflows/windows-only.yml").read_text(encoding="utf-8")
        jobs = workflow.split("jobs:", 1)[1]
        self.assertIn("workflow_dispatch:", workflow)
        self.assertNotIn("inputs:", workflow)
        self.assertEqual(re.findall(r"(?m)^  ([a-zA-Z0-9_-]+):$", jobs), ["windows"])
        self.assertIn("runs-on: windows-2022", workflow)
        self.assertIn('run: make -j"$(nproc)" dist', workflow)
        self.assertIn("actions/upload-artifact@v4", workflow)
        self.assertIn("path: build/dist/*.zip", workflow)
        self.assertNotIn("gh release", workflow.lower())


class ShaderNsoIndexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = (ROOT / "runtime/nvn/shader_prep.c").read_text(encoding="utf-8")
        cls.idx_nso = source.split("static void idx_nso(const char *path) {", 1)[1].split("static void idx_dir(", 1)[0]

    def test_segment_file_span_uses_stored_size_only_when_compressed(self):
        self.assertIn("bool compressed = (flags & (1u << sg)) != 0;", self.idx_nso)
        self.assertIn("uint64_t file_size = compressed ? csize : size;", self.idx_nso)
        bounds = self.idx_nso.index("foff <= (uint64_t)n && file_size <= (uint64_t)n - foff")
        decode = self.idx_nso.index("if (ok && compressed) ok = rt_lz4_decompress(raw + foff, csize, seg, size) == size;")
        copy = self.idx_nso.index("else if (ok) memcpy(seg, raw + foff, size);")
        self.assertLess(bounds, decode)
        self.assertLess(decode, copy)
        self.assertNotIn("csize >= size", self.idx_nso)

    def test_shader_file_readers_fail_closed_on_seek_and_short_read(self):
        source = (ROOT / "runtime/nvn/shader_prep.c").read_text(encoding="utf-8")
        for name, marker in (("idx_file", "static void idx_file(const char *path) {"),
                             ("idx_nso", "static void idx_nso(const char *path) {")):
            with self.subTest(reader=name):
                body = source.split(marker, 1)[1].split("\n}", 1)[0]
                end_seek = body.index("if (fseek(f, 0, SEEK_END) != 0)")
                tell = body.index("long n = ftell(f);")
                reset_seek = body.index("fseek(f, 0, SEEK_SET) != 0")
                alloc = body.index("uint8_t *" + ("raw" if name == "idx_nso" else "d") + " = malloc(len);")
                read = body.index("fread(" )
                self.assertLess(end_seek, tell)
                self.assertLess(tell, reset_seek)
                self.assertLess(reset_seek, alloc)
                self.assertLess(alloc, read)
                self.assertIn("== len && !ferror(f)", body)
    def test_bnsh_offsets_use_subtraction_bounds_before_dereference(self):
        source = (ROOT / "runtime/nvn/shader_prep.c").read_text(encoding="utf-8")
        parser = source.split("static void idx_bnsh(", 1)[1].split("static void idx_file(", 1)[0]
        checks = (
            "pbin > fsz || fsz - pbin < 0x38",
            "pc > fsz || fsz - pc < 0x20",
            "pctl > fsz || fsz - pctl < 0x750",
        )
        for check in checks:
            with self.subTest(check=check):
                self.assertIn(check, parser)
        self.assertNotIn("pbin + 0x38 > fsz", parser)
        self.assertNotIn("pc + 0x20 > fsz", parser)
        self.assertNotIn("pctl + 0x750 > fsz", parser)
        self.assertLess(parser.index("pbin > fsz"), parser.index("rd64(d, b + pbin + 8"))
        self.assertLess(parser.index("pc > fsz"), parser.index("rd64(d, b + pc + 8"))
        self.assertLess(parser.index("pctl > fsz"), parser.index("rd32(d, b + pctl + 0x700"))

    def test_shader_blob_and_list_readers_validate_allocations_and_io(self):
        source = (ROOT / "runtime/nvn/shader_prep.c").read_text(encoding="utf-8")
        blob = source.split("static uint8_t *blob_read(", 1)[1].split("// ------------------------------------------------------------------ the player's own shader copies", 1)[0]
        self.assertIn("if (!e || !b || !files || e->file >= (uint32_t)idx_nfiles) return NULL;", blob)
        self.assertLess(blob.index("if (!d) return NULL;"), blob.index("memcpy(d, idx_files"))
        self.assertIn("!idx_files[e->file].path", blob)
        self.assertIn("fread(d, 1, e->size, *f) != e->size || ferror(*f)", blob)
        reader = source.split("char *shader_prep_list_text(void) {", 1)[1].split("static pthread_mutex_t prep_one", 1)[0]
        self.assertLess(reader.index("if (fseek(f, 0, SEEK_END) != 0)"), reader.index("long n = ftell(f);"))
        self.assertLess(reader.index("long n = ftell(f);"), reader.index("if (n < 0 || fseek(f, 0, SEEK_SET) != 0)"))
        self.assertIn("if (len == SIZE_MAX)", reader)
        self.assertIn("fread(list, 1, len, f) != len || ferror(f)", reader)

    def test_shader_seen_io_and_queue_fail_closed_on_allocation_errors(self):
        source = (ROOT / "runtime/nvn/shader_seen.c").read_text(encoding="utf-8")
        hset = source.split("static bool hs_add(HSet *s, uint64_t h)", 1)[1].split("static bool hs_has", 1)[0]
        self.assertIn("if (!t) return false;", hset)
        self.assertLess(hset.index("if (!t) return false;"), hset.index("free(s->t);"))
        reader = source.split("static char *read_all(const char *path) {", 1)[1].split("// ------------------------------------------------------------------ the queue and the writer", 1)[0]
        self.assertLess(reader.index("if (fseek(f, 0, SEEK_END) != 0)"), reader.index("long n = ftell(f);"))
        self.assertIn("if (n < 0 || fseek(f, 0, SEEK_SET) != 0)", reader)
        self.assertIn("fread(d, 1, len, f) != len || ferror(f)", reader)
        note = source.split("void shader_seen_note(const ShaderRec *r) {", 1)[1].split("// ------------------------------------------------------------------ preparation", 1)[0]
        self.assertLess(note.index("char *copy = strdup(line);"), note.index("realloc(q_tab"))
        self.assertLess(note.index("if (!tab)"), note.index("hs_add(&q_seen"))
        self.assertLess(note.index("hs_add(&q_seen"), note.index("q_tab[q_n++] = copy;"))
        prep_done = source.split("void shader_seen_prep_done(uint64_t game, const char *keep) {", 1)[1].split("\n}", 1)[0]
        self.assertLess(prep_done.index("if (d) {"), prep_done.index("snprintf(d, 64"))
        self.assertIn("if (written && known_loaded)", prep_done)
        write_lines = source.split("static bool write_lines(char **tab, size_t n)", 1)[1].split("static void write_batch", 1)[0]
        self.assertIn("fflush(f) != 0", write_lines)
        self.assertLess(write_lines.index("memmove(tab, tab + i"), write_lines.index("q_retry = tab;"))
        self.assertIn("q_retry_n = n - i;", write_lines)
        self.assertIn("if (fresh) remove(SEEN_FILE);", write_lines)
        self.assertIn("pthread_cond_signal(&q_cond);", write_lines)
        self.assertLess(write_lines.index("q_retry = tab;"), write_lines.index("pthread_cond_signal(&q_cond);"))
        self.assertIn("while (!q_n && !q_retry) pthread_cond_wait(&q_cond, &q_lock);", source)
        write_batch = source.split("static void write_batch(void)", 1)[1].split("static void *writer", 1)[0]
        self.assertLess(write_batch.index("char **retry = q_retry;"), write_batch.index("char **tab = q_tab;"))
        self.assertLess(write_batch.index("q_retry = NULL, q_retry_n = 0;"), write_batch.index("if (retry && !write_lines(retry, retry_n)) return;"))
        self.assertIn("if (retry && !write_lines(retry, retry_n)) return;", write_batch)

    def test_shader_seen_retry_state_is_published_and_taken_under_queue_lock(self):
        source = (ROOT / "runtime/nvn/shader_seen.c").read_text(encoding="utf-8")
        publish = source.split("memmove(tab, tab + i", 1)[1].split("return false;", 1)[0]
        self.assertLess(publish.index("pthread_mutex_lock(&q_lock);"), publish.index("q_retry = tab;"))
        self.assertLess(publish.index("q_retry_n = n - i;"), publish.index("pthread_cond_signal(&q_cond);"))
        self.assertLess(publish.index("pthread_cond_signal(&q_cond);"), publish.index("pthread_mutex_unlock(&q_lock);"))
        batch = source.split("static void write_batch(void)", 1)[1].split("static void *writer", 1)[0]
        self.assertLess(batch.index("pthread_mutex_lock(&q_lock);"), batch.index("char **retry = q_retry;"))
        self.assertLess(batch.index("q_retry = NULL, q_retry_n = 0;"), batch.index("pthread_mutex_unlock(&q_lock);"))
        self.assertLess(batch.index("pthread_mutex_unlock(&q_lock);"), batch.index("write_lines(retry, retry_n)"))
        self.assertIn("while (!q_n && !q_retry) pthread_cond_wait(&q_cond, &q_lock);", source)

    def test_shader_stage_lengths_reject_u32_sum_overflow(self):
        source = (ROOT / "runtime/nvn/shader_prep.c").read_text(encoding="utf-8")
        stage_hash = source.split("uint64_t shader_stage_hash(", 1)[1].split("// ------------------------------------------------------------------ stale-program detector", 1)[0]
        self.assertIn("s->const_size > UINT32_MAX - s->const_offset", stage_hash)
        self.assertLess(stage_hash.index("UINT32_MAX - s->const_offset"), stage_hash.index("shader_code_hash("))
        fp_len = source.split("static uint32_t fp_len(", 1)[1].split("static void fp_sample", 1)[0]
        self.assertIn("s->const_size <= UINT32_MAX - s->const_offset", fp_len)
        keep = source.split("void shader_code_keep(", 1)[1].split("// A record's shader from cache", 1)[0]
        self.assertLess(keep.index("uint64_t h = shader_stage_hash(s);"), keep.index("uint32_t len = s->const_offset + s->const_size"))
        self.assertIn("if (!h) return;", keep)
        self.assertIn("static bool code_has(uint64_t h)", source)
        self.assertLess(keep.index("bool exists = code_has(h);"), keep.index("uint8_t *buf = malloc("))
        self.assertLess(keep.index("if (!buf) return;"), keep.index("bool fresh = code_add(h);"))
        self.assertIn("if (!fresh) { free(buf); return; }", keep)
        remove = source.split("static void code_remove(uint64_t h)", 1)[1].split("static void code_load_dir", 1)[0]
        self.assertIn("code_set[j] = 0;", remove)
        self.assertIn("code_n--;", remove)
        self.assertIn("while (code_set[slot]) slot = (slot + 1) & (code_cap - 1);", remove)
        self.assertLess(keep.index("if (!shader_cache_write(path, buf, 8 + (size_t)len))"), keep.index("code_remove(h);"))
        failed_write = keep.split("if (!shader_cache_write(path, buf, 8 + (size_t)len))", 1)[1]
        self.assertLess(failed_write.index("code_remove(h);"), failed_write.index("free(buf);"))

    def test_shader_recorder_and_seen_tables_handle_growth_failure(self):
        source = (ROOT / "runtime/nvn/shader_prep.c").read_text(encoding="utf-8")
        seen_add = source.split("static bool seen_add(uint64_t h)", 1)[1].split("static const char *rec_path", 1)[0]
        self.assertIn("if (!t) return false;", seen_add)
        self.assertLess(seen_add.index("if (!t) return false;"), seen_add.index("free(rec_seen);"))
        first = source.split("void shader_first_visit(", 1)[1].split("// ------------------------------------------------------------------ index of the game files' shaders", 1)[0]
        self.assertIn("if (!t) { pthread_mutex_unlock(&lock); return; }", first)
        self.assertLess(first.index("if (!t) { pthread_mutex_unlock(&lock); return; }"), first.index("free(seen);"))
        code_add = source.split("static bool code_add(uint64_t h)", 1)[1].split("static void code_load_dir", 1)[0]
        self.assertIn("if (!t) return false;", code_add)
        self.assertLess(code_add.index("if (!t) return false;"), code_add.index("free(code_set);"))
        version_filter = source.split("if (seen && seen_game != game) {", 1)[1].split("shader_seen_prep_done(game, keep);", 1)[0]
        self.assertLess(version_filter.index("if (keep) {"), version_filter.index("memcpy(keep + n, line, l)"))

    def test_shader_index_allocations_fail_closed_without_losing_old_tables(self):
        source = (ROOT / "runtime/nvn/shader_prep.c").read_text(encoding="utf-8")
        reserve = source.split("static bool idx_src_reserve(void) {", 1)[1].split("static void idx_add(", 1)[0]
        self.assertIn("IdxSrc *files = realloc(idx_files", reserve)
        self.assertIn("if (!files) return false;", reserve)
        self.assertLess(reserve.index("if (!files) return false;"), reserve.index("idx_files = files;"))
        idx_add = source.split("static void idx_add(", 1)[1].split("static const IdxEnt *idx_find", 1)[0]
        self.assertIn("if (!t) return;", idx_add)
        self.assertLess(idx_add.index("if (!t) return;"), idx_add.index("free(idx_tab);"))
        off_add = source.split("static bool off_add(", 1)[1].split("// One BNSH container", 1)[0]
        self.assertIn("if (!t) return false;", off_add)
        self.assertLess(off_add.index("if (!t) return false;"), off_add.index("free(off_tab);"))
        self.assertNotIn("idx_files = realloc(idx_files", source)
        file_reader = source.split("static void idx_file(const char *path) {", 1)[1].split("static void idx_nso(", 1)[0]
        nso_reader = source.split("static void idx_nso(const char *path) {", 1)[1].split("static void idx_dir(", 1)[0]
        self.assertIn("char *stored_path = strdup(path);", file_reader)
        self.assertIn("if (stored_path && idx_src_reserve())", file_reader)
        self.assertIn("if (ok && !idx_src_reserve()) ok = false;", nso_reader)
        self.assertIn("free(seg);", nso_reader)


class RuntimeNsoLoaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "runtime/loader.c").read_text(encoding="utf-8")
        cls.load_nso = cls.source.split("static void load_nso(", 1)[1].split("static Elf64Sym *sym", 1)[0]

    def test_loader_checks_file_read_failures_before_returning_buffer(self):
        reader = self.source.split("static uint8_t *read_file(", 1)[1].split("static void load_nso(", 1)[0]
        self.assertLess(reader.index("if (fseek(f, 0, SEEK_END) != 0)"), reader.index("long end = ftell(f);"))
        self.assertIn("if (end < 0 || fseek(f, 0, SEEK_SET) != 0)", reader)
        alloc = reader.index("uint8_t *p = malloc(n ? n : 1);")
        fread = reader.index("if (fread(p, 1, n, f) != n || ferror(f))")
        self.assertLess(alloc, fread)
        self.assertLess(reader.index("if (!p)"), fread)
        self.assertLess(fread, reader.index("*len = n;"))

    def test_loader_checks_header_length_before_reading_magic_and_flags(self):
        guard = self.load_nso.index('if (!raw || len < 0x100 || memcmp(raw, "NSO0", 4))')
        self.assertLess(guard, self.load_nso.index("uint32_t flags = *(uint32_t *)(raw + 0xC);"))

    def test_loader_checks_segment_source_span_before_access(self):
        bounds = self.load_nso.index("if (seg[i][0] > len || file_size > len - seg[i][0])")
        self.assertLess(bounds, self.load_nso.index("uint8_t *dst = (uint8_t *)base + seg[i][1];"))
        self.assertIn("flags & (1 << i) ? csize : seg[i][2]", self.load_nso)

    def test_loader_bounds_symbol_and_string_metadata(self):
        self.assertIn("case DT_STRSZ:", self.load_nso)
        self.assertIn("case DT_HASH:", self.load_nso)
        self.assertIn("size - d[1] < 8", self.load_nso)
        self.assertIn("m->nsyms > (size - sym_off) / sizeof(Elf64Sym)", self.load_nso)
        self.assertIn("m->strsz > size - str_off", self.load_nso)
        self.assertIn("if (s->name >= m->strsz) return NULL;", self.source)
        self.assertIn("memchr(name, 0, (size_t)(m->strsz - s->name))", self.source)
        self.assertIn("if (symidx >= m->nsyms) FATAL", self.source)
        self.assertIn("if (s->value >= m->size) FATAL", self.source)
        self.assertIn("if (d[1] && (d[1] >= size || (d[1] & 3))) FATAL", self.load_nso)
        self.assertIn("d[1] & (sizeof(uint64_t) - 1)", self.load_nso)
        self.assertIn("m->init_array_sz % sizeof(uint64_t)", self.load_nso)
        self.assertIn("m->init_array <= base", self.load_nso)
        self.assertIn("m->fini_array <= base", self.load_nso)

    def test_loader_bounds_relocation_tables_and_targets(self):
        relocate = self.source.split("static void relocate(", 1)[1].split("void loader_load(", 1)[0]
        self.assertIn("relasz > m->size - rela_off", relocate)
        self.assertIn("pltsz > m->size - jmprel_off", relocate)
        self.assertIn("relasz % sizeof(Elf64Rela)", relocate)
        self.assertIn("pltsz % sizeof(Elf64Rela)", relocate)
        self.assertIn("rela_off % sizeof(uint64_t)", relocate)
        self.assertIn("(r[i].off & (sizeof(uint64_t) - 1))", relocate)
        self.assertIn("m->size - r[i].off < sizeof(uint64_t)", relocate)
        self.assertIn("if (r[i].addend < 0 || (uint64_t)r[i].addend > m->size)", relocate)
        self.assertIn("*where = m->base + (uint64_t)r[i].addend;", relocate)

    def test_loader_uses_wide_module_arithmetic_and_bounds_destination_spans(self):
        self.assertIn("uint64_t data_end = (uint64_t)seg[2][1] + seg[2][2] + bss;", self.load_nso)
        self.assertIn("uint64_t module_limit = base == MAIN_BASE ? SDK_BASE : base == SDK_BASE ? HLE_BASE : GUEST_LO;", self.load_nso)
        self.assertIn("module_limit <= base || size > module_limit - base", self.load_nso)
        segment_bound = self.load_nso.index("(uint64_t)seg[i][1] + seg[i][2] > size")
        self.assertLess(segment_bound, self.load_nso.index("plat_commit(base, size);"))
        self.assertIn("m->data_size = (uint64_t)seg[2][2] + bss;", self.source)

    def test_loader_bounds_mod0_and_dynamic_table_scan(self):
        self.assertIn("if (size < 0x1c) FATAL", self.load_nso)
        self.assertIn("if (mod0 > size - 0x1c || (mod0 & 3) || memcmp((const void *)(base + mod0), \"MOD0\", 4))", self.load_nso)
        self.assertIn("if ((int64_t)dynamic_off < -(int64_t)mod0", self.load_nso)
        self.assertIn("if (dynamic_off_u & 7)", self.load_nso)
        self.assertIn("m->dynamic_end = base + size;", self.load_nso)
        self.assertIn("for (uint64_t da = m->dynamic; da <= m->dynamic_end - 16; da += 16)", self.load_nso)
        self.assertIn("if (!dynamic_terminated) FATAL", self.load_nso)
        relocate = self.source.split("static void relocate(", 1)[1].split("void loader_load(", 1)[0]
        self.assertIn("for (uint64_t da = m->dynamic; da <= m->dynamic_end - 16; da += 16)", relocate)

    def test_loader_rejects_zbic_before_any_lz4_segment_decode(self):
        zbic = self.load_nso.index("if ((flags & 0x80u) && (flags & 0x7u))")
        self.assertLess(zbic, self.load_nso.index("rt_lz4_decompress("))


    def test_lz4_decoder_checks_extension_bytes_before_reading(self):
        decoder = self.source.split("size_t rt_lz4_decompress(", 1)[1].split("static uint8_t *read_file(", 1)[0]
        for marker in ("if (s >= se || lit > SIZE_MAX - 255)", "if (s >= se || ml > SIZE_MAX - 255)"):
            self.assertIn(marker, decoder)
        self.assertIn("if ((size_t)(se - s) < 2) return SIZE_MAX;", decoder)

    def test_lz4_decoder_validates_distance_before_pointer_subtraction(self):
        decoder = self.source.split("size_t rt_lz4_decompress(", 1)[1].split("static uint8_t *read_file(", 1)[0]
        distance_guard = decoder.index("if (!off || off > (size_t)(d - dst)")
        pointer_subtraction = decoder.index("uint8_t *m = d - off;")
        self.assertLess(distance_guard, pointer_subtraction)
        self.assertIn("ml > (size_t)(de - d)", decoder[distance_guard:pointer_subtraction])

    def test_lz4_decoder_returns_failure_sentinel_for_malformed_sequences(self):
        decoder = self.source.split("size_t rt_lz4_decompress(", 1)[1].split("static uint8_t *read_file(", 1)[0]
        self.assertIn("return SIZE_MAX;", decoder)
        self.assertEqual(decoder.count("break;"), 1)  # only the valid final literal-only sequence
        self.assertIn("return (size_t)(d - dst);", decoder)  # reached only after consuming the full block
        self.assertIn("if (got != seg[i][2]) FATAL", self.load_nso)


class D3SetupSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "runtime/d3_setup.c").read_text(encoding="utf-8")

    def test_setup_matches_only_the_exact_276_and_277_build_ids(self):
        self.assertIn('D3_BUILD_ID_276[] = "9b9e182991f3f5b5f21746646854fa803b6d39a5"', self.source)
        self.assertIn('D3_BUILD_ID_277[] = "2607a74f5df7754cc0357b5df7e496931355d8ca"', self.source)
        self.assertIn('if (!strcmp(hex, D3_BUILD_ID_276)) return D3_MAIN_276;', self.source)
        self.assertIn('if (!strcmp(hex, D3_BUILD_ID_277)) return D3_MAIN_277;', self.source)
        self.assertIn('return D3_MAIN_UNSUPPORTED;', self.source)
        self.assertIn('uint8_t hdr[0x60], id[20];', self.source)
        self.assertIn('!memcmp(hdr, "NSO0", 4)', self.source)
        self.assertIn('memcpy(id, hdr + 0x40, 20)', self.source)
        self.assertIn('rc == 0 && main_version("extracted/exefs/main") == wanted', self.source)

    def test_276_romfs_receipt_binds_exact_build_and_observed_size(self):
        self.assertIn('!strcmp(build_id, D3_BUILD_ID_276) && recorded == bytes', self.source)
        self.assertIn('if (unpacked && update_version == D3_MAIN_276) unpacked = write_276_romfs_receipt();', self.source)
        self.assertIn('romfs_complete(update_version)', self.source)
        self.assertIn('non-empty extraction after hactool exits successfully', self.source)

    def test_277_keeps_its_size_floor_and_276_does_not_reuse_it(self):
        self.assertIn('if (version == D3_MAIN_277) return bytes >= D3_ROMFS_BYTES_277;', self.source)
        self.assertIn('if (version == D3_MAIN_276) return romfs_276_receipt_matches(bytes);', self.source)
        self.assertIn('D3_ROMFS_BYTES_277 + (4ull << 30)', self.source)

    def test_each_update_candidate_clears_stale_exefs_before_hactool(self):
        loop = self.source.split("for (int pass = 0; pass < 2 && !u; pass++)", 1)[1].split("if (!u) {", 1)[0]
        self.assertLess(loop.index('rt_remove_game_file("extracted", "exefs")'),
                        loop.index("run_wait(cmd, log, NULL)"))
        self.assertIn("if (!rt_remove_game_file(\"extracted\", \"exefs\"))", loop)
        self.assertIn('main_version("extracted/exefs/main") == wanted', loop)

    def test_addon_extraction_discards_stale_temp_and_requires_successful_hactool(self):
        source = self.source
        start = source.index("static void unpack_aoc_data(")
        end = source.index("static void try_pc_fonts(", start)
        function = source[start:end]
        self.assertLess(function.index("DeleteFileW(tmp);"), function.index("run_wait(cmd, log, NULL)"))
        self.assertIn("bool ok = rc == 0 && GetFileAttributesExW(tmp, GetFileExInfoStandard, &a)", function)
        self.assertLess(function.index("rc == 0 && GetFileAttributesExW"),
                        function.index("MoveFileExW(tmp, img, MOVEFILE_REPLACE_EXISTING)"))

    def test_setup_prefers_277_when_both_updates_are_available(self):
        self.assertIn('D3MainVersion wanted = pass == 0 ? D3_MAIN_277 : D3_MAIN_276;', self.source)


class D3MapHintEvidenceTests(unittest.TestCase):
    def test_exact_276_semantic_sites_match_checked_in_ida_evidence(self):
        evidence = json.loads((ROOT / "ida_verified_map_hints_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual(evidence["function"]["module_offset"].lower(), "0x3e7250")
        targets = evidence["target_sites"]
        self.assertEqual([site["label"] for site in targets], ["ZoomIn", "ZoomOut", "RecenterMap", "ResetZoom"])
        self.assertEqual([site["registration_id_w1"] for site in targets], [12, 13, 14, 15])
        for site in targets + evidence["non_target_sites"]:
            self.assertEqual(int(site["return_va"], 16), int(site["call_va"], 16) + 4)
            self.assertEqual(int(site["generator_lr"], 16), 0x7000000000 + int(site["return_va"], 16) - int(evidence["analysis_base"], 16))
        import d3_gen_patch_276
        self.assertEqual(
            tuple(int(site["generator_lr"], 16) for site in targets),
            d3_gen_patch_276.MAP_HINT_TARGET_LRS_276,
        )
        self.assertEqual(
            tuple(int(site["generator_lr"], 16) for site in evidence["non_target_sites"]),
            d3_gen_patch_276.MAP_HINT_OTHER_LRS_276,
        )


class D3MenuButtonEvidenceTests(unittest.TestCase):
    def test_ida_selector_evidence_matches_the_exact_276_patch_anchor(self):
        evidence = json.loads((ROOT / "ida_verified_menu_button_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual(evidence["analysis_base"], "0x7100000000")
        self.assertEqual(evidence["function"]["module_offset"].lower(), "0x361780")
        self.assertEqual(evidence["selector"]["module_offset"].lower(), "0x361818")
        self.assertEqual(
            int(evidence["selector"]["generator_guest_address"], 16),
            0x7000000000 + int(evidence["selector"]["module_offset"], 16),
        )
        self.assertEqual(evidence["selector"]["instruction"], "LDR W8, [X9, X8, LSL#2]")
        self.assertEqual(evidence["selector"]["instruction_word"], "0xB8687928")
        from lifter import Lifter
        lifted = Lifter(0x7000000000, "c").lift(
            int(evidence["selector"]["instruction_word"], 16),
            int(evidence["selector"]["generator_guest_address"], 16),
        )
        self.assertEqual(lifted.kind, "op")
        self.assertEqual(lifted.code, (
            "{ uint64_t ea = c->x[9] + (c->x[8] << 2); uint64_t v = LD32(ea); c->x[8] = (uint64_t)(v); }"
        ))
        self.assertIn("CMP W8, #0x1D", evidence["selector"]["following_instructions"])
        self.assertEqual(evidence["cross_checks"]["d3_pc_test"], [])
        self.assertEqual(evidence["cross_checks"]["d3hack"], [])
        self.assertIn("does not independently prove numeric meanings", evidence["selector"]["semantic_scope"])

        import d3_gen_patch_276
        self.assertEqual(d3_gen_patch_276.MENU_BUTTON_ENTRY, "void f_7000361780(Cpu *c) {")
        self.assertEqual(
            d3_gen_patch_276.MENU_BUTTON_ID_LOAD,
            "    { uint64_t ea = c->x[9] + (c->x[8] << 2); uint64_t v = LD32(ea); c->x[8] = (uint64_t)(v); }\n",
        )
        self.assertEqual(
            d3_gen_patch_276.MENU_BUTTON_DISPATCH,
            "    (void)(subs32(c, (uint32_t)c->x[8], 0x1dull));\n"
            "    if (COND_HI(c)) { goto L_7000361970; }\n",
        )


class D3SeasonInitEvidenceTests(unittest.TestCase):
    def test_ida_and_reference_evidence_matches_the_generated_season_gate(self):
        evidence = json.loads((ROOT / "ida_verified_season_init_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual(evidence["analysis_base"], "0x7100000000")
        self.assertEqual(evidence["function"]["module_offset"].lower(), "0x5ff00")
        site = evidence["patch_site"]
        self.assertEqual(site["module_offset"].lower(), "0x5ff0c")
        self.assertEqual(site["instruction"], "AND W0, W8, #1")
        self.assertEqual(
            int(site["generator_guest_address"], 16),
            0x7000000000 + int(site["module_offset"], 16),
        )
        self.assertIn("[OK/exact]", evidence["cross_checks"]["d3_pc_test"]["mapping"])
        self.assertEqual(evidence["cross_checks"]["d3hack"]["module_offset"].lower(), "0x5ff0c")
        self.assertIn("IsSeasonsInitialized", evidence["cross_checks"]["d3hack"]["semantic_note"])

        import d3_gen_patch_276
        self.assertEqual(d3_gen_patch_276.SEASON_INIT_ENTRY, "void f_700005ff00(Cpu *c) {")
        self.assertEqual(d3_gen_patch_276.SEASON_INIT_ANCHOR.count(d3_gen_patch_276.SEASON_INIT_ORIGINAL), 1)
        self.assertEqual(d3_gen_patch_276.SEASON_INIT_ANCHOR.count(d3_gen_patch_276.SEASON_INIT_RETURN), 1)
        self.assertIn("d3_mods_season() > 0", d3_gen_patch_276.SEASON_INIT_PATCHED_ANCHOR)
        self.assertIn(d3_gen_patch_276.SEASON_INIT_ORIGINAL, d3_gen_patch_276.SEASON_INIT_PATCHED_ANCHOR)


class D3MouseRoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "runtime/hle/d3_mouse.c").read_text(encoding="utf-8")
        cls.verified = json.loads((ROOT / "ida_verified_mouse_276.json").read_text(encoding="utf-8"))
        cls.mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))

    def test_all_mouse_enum_entries_match_both_mapping_reports(self):
        enum = re.search(r"enum\s*\{(?P<body>.*?)\n\};", self.source, re.S)
        self.assertIsNotNone(enum, "d3_mouse guest function enum not found")
        functions = dict(re.findall(r"\b(F_\w+)\s*=\s*(0x[0-9a-fA-F]+)", enum.group("body")))
        verified = {entry["name"]: entry for entry in self.verified["entries"]}
        self.assertEqual(set(functions), set(verified), "enum and IDA supplemental mapping names differ")

        original = {}
        for entry in self.mapping["entries"]:
            address = entry.get("address_277")
            if address in {value.lower() for value in functions.values()}:
                original.setdefault(address.lower(), []).append(entry)
        self.assertEqual(len(functions), 10, "expected ten routed d3_mouse guest functions")
        for name, fn277_text in functions.items():
            with self.subTest(function=name):
                fn277 = int(fn277_text, 16)
                verified_entry = verified[name]
                self.assertEqual(int(verified_entry["address_277"], 16), fn277)
                self.assertLess(fn277, 0x7000000000, "277 value must be a main-module offset, not an absolute VA")
                fn276 = int(verified_entry["address_276"], 16)
                self.assertLess(fn276, 0x7000000000, "276 value must be a main-module offset, not an absolute VA")
                matches = original.get(fn277_text.lower(), [])
                self.assertEqual(len(matches), 1, "original addr map must contain one row for each guest function")
                self.assertEqual(matches[0].get("confidence_status"), "unique")
                self.assertEqual(int(matches[0]["address_276"], 16), fn276)

    def test_native_inflate_fast_mapping_has_exact_reference_crosscheck(self):
        rows = [entry for entry in self.mapping["entries"] if entry.get("address_277", "").lower() == "0x12590"]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["address_276"].lower(), "0x12590")
        self.assertEqual(row["confidence_status"], "unique")
        self.assertEqual(row["match_method"], "exact")
        self.assertTrue(any(
            "[OK/exact] inflate_fast" in check.get("name", "") and int(check["offset_276"]) == 0x12590
            for check in row["cross_checks"]["d3_pc_test"]
        ))

    def test_native_inflate_error_messages_select_unique_strings_per_build(self):
        evidence = json.loads((ROOT / "verified_inflate_messages_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id_277"], EXPECTED_IDS["d3_2_7_7"])
        self.assertEqual(evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        self.assertIn("find_276_addrs.py", evidence["method"])
        source = (ROOT / "runtime/hle/d3_inflate.c").read_text(encoding="utf-8")
        self.assertIn("extern bool game_is_d3_276(void);", source)
        expected = {
            "invalid_distance_too_far_back": ("0xe18b6e", "0xe18bb2", "MSG_BAD_DIST"),
            "invalid_distance_code": ("0xe32ee1", "0xe32fee", "MSG_BAD_DCODE"),
            "invalid_literal_length_code": ("0xe73cba", "0xe73dbf", "MSG_BAD_LCODE"),
        }
        mapping = {row["address_277"].lower(): row for row in self.mapping["entries"]}
        for name, (source_offset, target_offset, symbol) in expected.items():
            with self.subTest(name=name):
                item = evidence["strings"][name]
                self.assertEqual((item["offset_277"], item["offset_276"]), (source_offset, target_offset))
                self.assertEqual((item["occurrences_277"], item["occurrences_276"]), (1, 1))
                row = mapping[source_offset]
                self.assertEqual((row["address_276"].lower(), row["confidence_status"]), (target_offset, "unique"))
                self.assertEqual(row["match_method"], "unique_exact_rodata_string")
                self.assertIn(symbol + "_277", source)
                self.assertIn(symbol + "_276", source)
        self.assertIn("game_is_d3_276() ? MSG_BAD_DIST_276 : MSG_BAD_DIST_277", source)
        self.assertIn("game_is_d3_276() ? MSG_BAD_DCODE_276 : MSG_BAD_DCODE_277", source)
        self.assertIn("game_is_d3_276() ? MSG_BAD_LCODE_276 : MSG_BAD_LCODE_277", source)
        self.assertIn("msg = msg_bad_dist", source)
        self.assertIn("msg = msg_bad_dcode", source)
        self.assertIn("msg = msg_bad_lcode", source)

    def test_ui_sound_hook_mappings_are_exact_and_cross_checked(self):
        expected = {
            "0x4e5f50": ("0x4e5e50", "ui_sound_seen"),
            "0x315e20": ("0x315e10", "ui_play_seen"),
        }
        for source, (target, name) in expected.items():
            rows = [entry for entry in self.mapping["entries"] if entry.get("address_277", "").lower() == source]
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row["address_276"].lower(), target)
            self.assertEqual(row["confidence_status"], "unique")
            self.assertEqual(row["match_method"], "exact")
            self.assertTrue(any(f"[OK/exact] {name}" in check.get("name", "") for check in row["cross_checks"]["d3_pc_test"]))

    def test_offline_season_entry_hooks_are_mapped_and_cross_checked(self):
        expected = {
            "0x56b10": ("0x56b10", "IsSignedInOnline"),
            "0x1bf5f0": ("0x1bf5f0", "ValidateHeroParty"),
            "0x1bd140": ("0x1bd140", "SetGameParamsHero"),
            "0x351ccc": ("0x351cbc", "SeasonConfirmCb"),
        }
        for address, (target, reference_name) in expected.items():
            rows = [entry for entry in self.mapping["entries"] if entry.get("address_277", "").lower() == address]
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row["address_276"].lower(), target)
            self.assertEqual(row["confidence_status"], "unique")
            self.assertEqual(row["match_method"], "exact")
            self.assertTrue(any(
                f"[OK/exact] {reference_name}" in check.get("name", "")
                for check in row["cross_checks"]["d3_pc_test"]
            ))
            if address == "0x1bd140":
                self.assertTrue(any(
                    check.get("name") == "patch_dynamic_seasonal_05_movz" and
                    check.get("source") == "offsets_patch_only.inl" and
                    int(check.get("line", -1)) == 113
                    for check in row["cross_checks"]["d3hack"]
                ))
            if address == "0x351ccc":
                self.assertTrue(any(
                    check.get("name") == "patch_dynamic_seasonal_03_movz" and
                    check.get("source") == "offsets_patch_only.inl" and
                    int(check.get("line", -1)) == 111
                    for check in row["cross_checks"]["d3hack"]
                ))

    def test_world_step_mapping_has_exact_reference_crosscheck(self):
        rows = [entry for entry in self.mapping["entries"] if entry.get("address_277", "").lower() == "0x7b7620"]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["address_276"].lower(), "0x7b7520")
        self.assertEqual(row["confidence_status"], "unique")
        self.assertEqual(row["match_method"], "exact")
        self.assertTrue(any(
            "[OK/exact] world_step" in check.get("name", "") and int(check["offset_276"]) == 0x7b7520
            for check in row["cross_checks"]["d3_pc_test"]
        ))

    def test_276_mouse_hero_projection_skips_unverified_player_fields(self):
        body = self.source.split("static bool hero_screen(Cpu *c, float out[2]) {", 1)[1].split("\n}", 1)[0]
        guard = "if (game_is_d3_276()) {"
        self.assertTrue(body.lstrip().startswith(guard))
        self.assertIn("pointer steering skipped: 2.7.6 Player/ACD position offsets are not validated", body)
        for field_access in ("gcall(c, F_PLAYER_BY_PAD", "LD32(pl + PLAYER_ACD)", "acd + ACD_POS"):
            self.assertLess(body.index(guard), body.index(field_access))
            self.assertLess(body.index("s_p1 = 0;"), body.index(field_access))
        self.assertIn("Data structure member offsets and all other HLE/global/SDK addresses remain unverified.",
                      self.verified["limitations"])

    def test_router_covers_all_functions_and_preserves_277_fallback(self):
        router = re.search(r"static\s+uint32_t\s+mouse_game_fn\s*\(.*?\n\}", self.source, re.S)
        self.assertIsNotNone(router, "mouse_game_fn router not found")
        body = router.group(0)
        self.assertRegex(body, r"if\s*\(\s*!game_is_d3_276\(\)\s*\)\s*return\s+fn277\s*;")
        self.assertRegex(body, r"default\s*:\s*return\s+0\s*;")
        cases = dict(re.findall(r"case\s+(F_\w+)\s*:\s*return\s+(0x[0-9a-fA-F]+)\s*;", body))
        verified = {entry["name"]: entry for entry in self.verified["entries"]}
        self.assertEqual(set(cases), set(verified), "router must cover each verified guest function exactly once")
        for name, value in cases.items():
            with self.subTest(function=name):
                self.assertEqual(int(value, 16), int(verified[name]["address_276"], 16))
                self.assertLess(int(value, 16), 0x7000000000, "router returns must be offsets, not based VAs")

    def test_every_guest_call_goes_through_mouse_router(self):
        calls = re.findall(r"\bguest_call\s*\(\s*c\s*,([^;]*?)\)\s*;", self.source, re.S)
        self.assertEqual(len(calls), 2, "expected gcall helper plus the ring direct call")
        self.assertTrue(all("MAIN + target" in call for call in calls), calls)
        self.assertRegex(self.source, r"uint32_t\s+target\s*=\s*mouse_game_fn\(fn\);")
        self.assertRegex(self.source, r"uint32_t\s+target\s*=\s*mouse_game_fn\(F_RING_SELECT\);")
        self.assertIn("if (!target) return 0;", self.source)

    def test_mapping_reports_declare_offsets_not_file_addresses(self):
        self.assertIn("main-module runtime offsets", self.mapping["address_basis"])
        self.assertEqual(self.verified["analysis_base"], "0x7100000000")
        self.assertEqual(self.mapping["source"]["text_mem_offset"], "0x0")
        self.assertEqual(self.mapping["target"]["text_mem_offset"], "0x0")
        self.assertNotEqual(self.mapping["source"]["text_file_offset"], self.mapping["source"]["text_mem_offset"])


class D3SeasonPatch276Tests(unittest.TestCase):
    def setUp(self):
        import d3_gen_patch_276
        d3_gen_patch_276._applied = False
        d3_gen_patch_276._season_entries_applied = set()
        d3_gen_patch_276._season_entries_counts = {}
        d3_gen_patch_276._season_init_applied = 0
        d3_gen_patch_276._season_created_applied = 0
        d3_gen_patch_276._season_confirm_applied = False
        d3_gen_patch_276._season_drop2_applied = False
        d3_gen_patch_276._game_common_gate_applied = 0
        d3_gen_patch_276._season_service_applied = set()
        d3_gen_patch_276._season_service_counts = {}
        d3_gen_patch_276._variant_sites_applied = set()
        d3_gen_patch_276._variant_tracking_started = False
        d3_gen_patch_276._portal_cast_applied = True
        d3_gen_patch_276._instant_enchant_applied = False
        d3_gen_patch_276._instant_craft_applied = False
        d3_gen_patch_276._pause_menu_applied = {i: 1 for i in range(1, 6)}
        d3_gen_patch_276._menu_applied = False
        d3_gen_patch_276._menu_label_applied = False
        d3_gen_patch_276._menu_button_applied = 0
        d3_gen_patch_276._options_tabs_applied = set()
        d3_gen_patch_276._options_tabs_counts = {}
        d3_gen_patch_276._online_status_applied = set()
        d3_gen_patch_276._online_status_counts = {}
        d3_gen_patch_276._map_hints_applied = 0
        d3_gen_patch_276._inflate_applied = False
        d3_gen_patch_276._inflate_check_applied = False
        d3_gen_patch_276._tick_applied = False
        d3_gen_patch_276._ui_sound_applied = False
        d3_gen_patch_276._ui_play_applied = False
        self.patcher = d3_gen_patch_276

    def test_function_region_stops_at_generated_closing_brace(self):
        first = 'void f_7000001000(Cpu *c) {\n    if (c->x[0]) {\n        return;\n    }\n}\n'
        gap = '/* between generated functions */\n'
        second = 'void f_7000002000(Cpu *c) {\n    return;\n}\n'
        source = '#include "cpu.h"\n' + first + gap + second
        start = source.index(first)
        region = self.patcher._function_region(source, source.index('        return;'))
        self.assertIsNotNone(region)
        self.assertEqual(source[region[0]:region[1]].rstrip(), first.rstrip())
        self.assertEqual(region[0], start)
        for position in (-1, 0, source.index(gap), len(source), len(source) + 1):
            with self.subTest(position=position):
                self.assertIsNone(self.patcher._function_region(source, position))
        second_region = self.patcher._function_region(source, source.index(second))
        self.assertEqual(source[second_region[0]:second_region[1]].rstrip(), second.rstrip())

    def test_function_region_rejects_unterminated_generated_function(self):
        first = 'void f_7000001000(Cpu *c) {\n    return;\n'
        second = 'void f_7000002000(Cpu *c) {\n    return;\n}\n'
        for suffix in ('', second):
            with self.subTest(suffix=suffix):
                source = first + suffix
                self.assertIsNone(self.patcher._function_region(source, source.index('return;')))

    def test_options_call_outside_function_is_rejected_on_fresh_and_replay(self):
        anchor, replacement = self.patcher.OPTIONS_TAB_PATCHES[0]
        prefix = '#include "cpu.h"\n' + self.patcher.OPTIONS_DECL
        closed_function = 'void f_700020e200(Cpu *c) {\n    return;\n}\n'
        for kind, fragment in (("fresh", anchor), ("replay", replacement)):
            with self.subTest(kind=kind):
                with self.assertRaises(SystemExit):
                    self.patcher.apply_text('main_options_after_brace.c', prefix + closed_function + fragment)
                self.assertEqual(self.patcher._options_tabs_counts, {})

    def test_season_confirm_target_after_closing_brace_is_rejected(self):
        source = ('#include "cpu.h"\n' + self.patcher.SEASON_CONFIRM_ENTRY + '\n'
                  + self.patcher.SEASON_CONFIRM_ANCHOR + '    return;\n}\n'
                  + self.patcher.SEASON_CONFIRM_TARGET + '\n')
        with self.assertRaisesRegex(SystemExit, "target must occur exactly once in the verified function"):
            self.patcher.apply_text('main_confirm_target_after_brace.c', source)
        self.assertFalse(self.patcher._season_confirm_applied)

    def _mark_all_required_coverage(self):
        self.patcher._applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = 1
        self.patcher._season_created_applied = 1
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = 1
        self.patcher._season_service_applied = {1, 2}
        self.patcher._portal_cast_applied = True
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher._pause_menu_applied = {i: 1 for i in range(1, 6)}
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = 1
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True

    def test_multisite_coverage_counters_reject_duplicate_sites(self):
        duplicate_counters = (
            ("offline-season entry", "_season_entries_counts", {1: 2, 2: 1}),
            ("season service", "_season_service_counts", {1: 1, 2: 2}),
            ("options tab", "_options_tabs_counts", {1: 2, 2: 1}),
            ("online status", "_online_status_counts", {i: (2 if i == 3 else 1) for i in range(1, 7)}),
        )
        for label, attribute, counts in duplicate_counters:
            with self.subTest(label=label):
                self._mark_all_required_coverage()
                self.patcher._season_entries_counts = {}
                self.patcher._season_service_counts = {}
                self.patcher._options_tabs_counts = {}
                self.patcher._online_status_counts = {}
                setattr(self.patcher, attribute, counts)
                with self.assertRaisesRegex(SystemExit, rf"{label} exact-once coverage .*non_single="):
                    self.patcher.check_applied()

    def test_helper_declaration_hooks_reject_duplicate_declarations_before_counting(self):
        cases = (
            ("inflate_fast", self.patcher.INFLATE_ENTRY, self.patcher.INFLATE_DECL),
            ("world-step", self.patcher.TICK_ENTRY, self.patcher.TICK_DECL),
            ("UI sound-ID", self.patcher.UI_SOUND_ENTRY, self.patcher.UI_SOUND_DECL),
            ("UI sound-play", self.patcher.UI_PLAY_ENTRY, self.patcher.UI_PLAY_DECL),
        )
        for label, entry, declaration in cases:
            newline = "" if entry.endswith("\n") else "\n"
            source = '#include "cpu.h"\n' + declaration * 2 + entry + newline + "    return;\n}\n"
            with self.subTest(label=label):
                with self.assertRaisesRegex(SystemExit, "declaration is missing or duplicated"):
                    self.patcher.apply_text("main_duplicate_helper_decl.c", source)

    def test_multisite_replay_chunks_count_duplicate_sites(self):
        season_entry = self.patcher.SEASON_ENTRY_PATCHES[0][1]
        season_service = self.patcher.SEASON_SERVICE_PATCHES[0][1]
        option_anchor = self.patcher.OPTIONS_TAB_PATCHES[0][0]
        online_anchor = self.patcher.ONLINE_STATUS_PATCHES[0][0]
        scenarios = (
            ("offline-season entry", "_season_entries_counts", 1,
             '#include "cpu.h"\n' + season_entry + "    return;\n}\n"),
            ("season service", "_season_service_counts", 1,
             '#include "cpu.h"\n' + season_service + "    return;\n}\n"),
            ("options tab", "_options_tabs_counts", 1,
             '#include "cpu.h"\nvoid f_700020e200(Cpu *c) {\n' + option_anchor + "}\n"),
            ("online status", "_online_status_counts", 1,
             '#include "cpu.h"\nvoid f_700020e200(Cpu *c) {\n' + online_anchor + "}\n"),
        )
        for label, counts_attr, site_id, source in scenarios:
            with self.subTest(label=label):
                self._mark_all_required_coverage()
                self.patcher._season_entries_counts = {}
                self.patcher._season_service_counts = {}
                self.patcher._options_tabs_counts = {}
                self.patcher._online_status_counts = {}
                patched = self.patcher.apply_text("main_site.c", source)
                self.patcher.apply_text("main_site_replay.c", patched)
                counts = getattr(self.patcher, counts_attr)
                self.assertEqual(counts[site_id], 2)
                with self.assertRaisesRegex(SystemExit, rf"{label} exact-once coverage .*non_single=\[{site_id}\]"):
                    self.patcher.check_applied()

    def test_season_entry_and_service_fresh_patches_reject_duplicate_declarations(self):
        cases = (
            ("season entry", self.patcher.SEASON_ENTRY_PATCHES[0][1]),
            ("season service", self.patcher.SEASON_SERVICE_PATCHES[0][1]),
        )
        for label, entry in cases:
            source = (
                '#include "cpu.h"\n'
                + self.patcher.SEASON_DECL * 2
                + entry
                + "    return;\n}\n"
            )
            with self.subTest(label=label):
                with self.assertRaisesRegex(SystemExit, "declaration is missing or duplicated"):
                    self.patcher.apply_text("main_duplicate_season_decl.c", source)

    def test_declaration_checker_rejects_duplicate_prototype_inside_multideclaration(self):
        duplicate = " void d3_inflate_check(Cpu *c); /* duplicate */\n"
        source = (
            '#include "cpu.h"\n'
            + self.patcher.INFLATE_DECL + duplicate
            + 'void f_7000012d00(Cpu *c) {\n'
            + self.patcher.INFLATE_CHECK_ANCHOR
            + '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "declaration is missing or duplicated"):
            self.patcher.apply_text("main_duplicate_prototype.c", source)

    def test_declaration_checker_accepts_split_season_declarations_without_duplicates(self):
        entry = self.patcher.SEASON_ENTRY_PATCHES[0][1]
        partial = self.patcher.SEASON_DECL.splitlines(keepends=True)[0]
        partial = partial[:partial.index(";") + 1] + "\n"
        source = '#include "cpu.h"\n' + partial + entry + '    return;\n}\n'
        patched = self.patcher.apply_text("main_split_season_decl.c", source)
        for statement in self.patcher.SEASON_DECL.splitlines(keepends=True):
            prototype = statement[:statement.index(";") + 1]
            self.assertEqual(patched.count(prototype), 1)

    def test_season_init_and_created_patches_require_one_declaration_on_fresh_and_replay(self):
        init_source = (
            '#include "cpu.h"\n'
            + self.patcher.SEASON_INIT_ENTRY + "\n"
            + self.patcher.SEASON_INIT_ANCHOR
            + "}\n"
        )
        created_source = (
            '#include "cpu.h"\n'
            + self.patcher.SEASON_CREATED_ENTRY + "\n"
            + self.patcher.SEASON_CREATED_ANCHOR
            + "}\n"
        )
        cases = (
            ("season init", init_source, self.patcher.SEASON_INIT_TAG),
            ("season created", created_source, self.patcher.SEASON_CREATED_TAG),
        )
        for label, source, tag in cases:
            with self.subTest(label=label, mode="fresh duplicate"):
                with self.assertRaisesRegex(SystemExit, "declaration is missing or duplicated"):
                    self.patcher.apply_text("main_bad_decl.c", source.replace(
                        '#include "cpu.h"\n', '#include "cpu.h"\n' + self.patcher.SEASON_DECL * 2
                    ))
            valid = self.patcher.apply_text("main_valid_decl.c", source)
            for mutated in (
                valid.replace(self.patcher.SEASON_DECL, "", 1),
                valid.replace(self.patcher.SEASON_DECL, self.patcher.SEASON_DECL * 2, 1),
            ):
                with self.subTest(label=label, mode="replay mutation", tag=tag):
                    with self.assertRaisesRegex(SystemExit, "declaration is missing or duplicated"):
                        self.patcher.apply_text("main_bad_replay_decl.c", mutated)

    def test_season_created_and_game_common_anchors_have_cross_checked_276_evidence(self):


        evidence = json.loads((ROOT / "ida_verified_season_layout_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual(evidence["analysis_base"], "0x7100000000")
        self.assertEqual(evidence["generator_guest_base"], "0x7000000000")
        created = evidence["sites"]["season_created"]
        self.assertEqual(created["function"]["module_offset"], "0x1bd030")
        self.assertEqual(created["patch_site"]["module_offset"], "0x1bd140")
        self.assertEqual(created["patch_site"]["instruction"], "LDR W21, [X8,#0x90]")
        self.assertEqual(
            int(created["patch_site"]["generator_guest_address"], 16),
            0x7000000000 + int(created["patch_site"]["module_offset"], 16),
        )
        self.assertIn("[OK/exact] SetGameParamsHero", created["cross_checks"]["d3_pc_test"]["mapping"])
        self.assertIn("offsets_patch_only.inl:113", created["cross_checks"]["d3hack"]["source"])
        gate = evidence["sites"]["game_common_gate"]
        self.assertEqual(gate["function"]["module_offset"], "0x4caba0")
        self.assertEqual(gate["patch_site"]["module_offset"], "0x4cacb8")
        self.assertEqual(gate["patch_site"]["instruction"], "TBZ W8, #0x12, loc_71004CACCC")
        self.assertIn("d3-pc-test", gate["cross_checks"]["d3_pc_test"]["source"])
        self.assertIn("offsets_patch_only.inl:118", gate["cross_checks"]["d3hack"]["source"])

    def test_pause_menu_callpoints_have_two_build_semantic_evidence(self):
        evidence = json.loads((ROOT / "ida_verified_pause_menu_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["build_ids"]["2.7.6"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual(evidence["build_ids"]["2.7.7"], EXPECTED_IDS["d3_2_7_7"])
        self.assertEqual(evidence["function"]["module_offset"], "0x21f480")
        expected = {
            0x21F55C: (2, "Console:NetworkOptions"),
            0x21F610: (4, "Console:Challenges"),
            0x21F65C: (5, "Console:Leaderboards"),
            0x21F6A4: (6, "ConsoleSeasonJourney:Title"),
            0x21F704: (9, "Console:ConnectToDemonwareSwitch"),
        }
        self.assertEqual(len(evidence["sites"]), 5)
        for site in evidence["sites"]:
            offset = int(site["offset_276"], 16)
            self.assertEqual(site["offset_276"], site["offset_277"])
            self.assertEqual((site["menu_id"], site["label"]), expected[offset])
            self.assertEqual(int(site["ida_va_276"], 16), 0x7100000000 + offset)
        self.assertIn("not claimed", evidence["cross_checks"]["d3_pc_test"])
        self.assertIn("not claimed", evidence["cross_checks"]["d3hack"])

    def test_f_closing_mapping_is_disambiguated_by_two_build_table_slot(self):
        evidence = json.loads((ROOT / "ida_verified_f_closing_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id_277"], EXPECTED_IDS["d3_2_7_7"])
        self.assertEqual(evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual(evidence["site"]["offset_277"], "0x8db530")
        self.assertEqual(evidence["site"]["offset_276"], "0x8db430")
        self.assertEqual(evidence["site"]["function_size_277"], "0xd8")
        self.assertEqual(evidence["site"]["function_size_276"], "0xd8")
        self.assertEqual(evidence["site"]["referencing_table_slot_offset"], "0x10ffa40")
        self.assertIn("same table slot", evidence["cross_checks"]["ida_276_277"])
        self.assertIn("none is claimed", evidence["cross_checks"]["d3_pc_test"])
        self.assertIn("none is claimed", evidence["cross_checks"]["d3hack"])
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = [row for row in mapping["entries"] if row.get("address_277", "").lower() == "0x8db530"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["address_276"].lower(), "0x8db430")
        self.assertEqual(rows[0]["confidence_status"], "unique")
        self.assertEqual(rows[0]["match_method"], "ida_semantic_context")
        self.assertIn("ida_verified_f_closing_276.json", rows[0]["cross_checks"]["ida_276_277"])
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("addr == MAIN + 0x8db430) addr = MAIN + 0x8db530", runtime)
        self.assertIn("case MAIN + F_CLOSING: case MAIN + F_WAIT:", runtime)
        import d3_gen_patch_276
        self.assertIn(0x8db430, d3_gen_patch_276.MOD_ENTRIES)

    def test_f_wait_mapping_is_disambiguated_by_two_build_table_slot(self):
        evidence = json.loads((ROOT / "ida_verified_f_wait_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id_277"], EXPECTED_IDS["d3_2_7_7"])
        self.assertEqual(evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual(evidence["analysis_base"], "0x7100000000")
        site = evidence["site"]
        self.assertEqual((site["offset_277"], site["offset_276"]), ("0x8a4740", "0x8a4640"))
        self.assertEqual((site["function_size_277"], site["function_size_276"]), ("0xb0", "0xb0"))
        self.assertEqual(site["referencing_table_slot_offset"], "0x10fd448")
        self.assertIn("LuaWait(lua_State *)", evidence["cross_checks"]["ida_276_277"])
        self.assertIn("same main+0x10FD448", evidence["cross_checks"]["ida_276_277"])
        self.assertIn("none is claimed", evidence["cross_checks"]["d3_pc_test"])
        self.assertIn("none is claimed", evidence["cross_checks"]["d3hack"])
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = [row for row in mapping["entries"] if row.get("address_277", "").lower() == "0x8a4740"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["address_276"].lower(), "0x8a4640")
        self.assertEqual(rows[0]["confidence_status"], "unique")
        self.assertEqual(rows[0]["match_method"], "ida_semantic_context")
        self.assertIn("ida_verified_f_wait_276.json", rows[0]["cross_checks"]["ida_276_277"][0])
        runtime = (ROOT / "runtime/hle/d3_mods.c").read_text(encoding="utf-8")
        self.assertIn("addr == MAIN + 0x8a4640) addr = MAIN + 0x8a4740", runtime)
        lua_test = runtime.split("static void lua_error_test(Cpu *c) {", 1)[1].split("static int rift_close", 1)[0]
        self.assertIn("if (!d3_lua_error_test || game_is_d3_276()) return;", lua_test)
        import d3_gen_patch_276
        self.assertIn(0x8a4640, d3_gen_patch_276.MOD_ENTRIES)

    def test_player_warp_mapping_is_disambiguated_by_two_build_table_slot(self):
        evidence = json.loads((ROOT / "ida_verified_player_warp_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id_277"], EXPECTED_IDS["d3_2_7_7"])
        self.assertEqual(evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual(evidence["site"]["offset_277"], "0x8c18d0")
        self.assertEqual(evidence["site"]["offset_276"], "0x8c17d0")
        self.assertEqual(evidence["site"]["function_size_277"], "0xec")
        self.assertEqual(evidence["site"]["function_size_276"], "0xec")
        self.assertEqual(evidence["site"]["referencing_table_slot_offset"], "0x10fe770")
        self.assertIn("same main+0x10FE770", evidence["cross_checks"]["ida_276_277"])
        self.assertIn("none is claimed", evidence["cross_checks"]["d3_pc_test"])
        self.assertIn("none is claimed", evidence["cross_checks"]["d3hack"])
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = [row for row in mapping["entries"] if row.get("address_277", "").lower() == "0x8c18d0"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["address_276"].lower(), "0x8c17d0")
        self.assertEqual(rows[0]["confidence_status"], "unique")
        self.assertEqual(rows[0]["match_method"], "ida_semantic_context")
        self.assertIn("ida_verified_player_warp_276.json", rows[0]["cross_checks"]["ida_276_277"])

    def test_pubfile_done_mapping_is_disambiguated_by_callback_setup(self):
        evidence = json.loads((ROOT / "ida_verified_pubfile_done_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["source_build_id_277"], EXPECTED_IDS["d3_2_7_7"])
        self.assertEqual(evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual(evidence["site"]["offset_277"], "0x70850")
        self.assertEqual(evidence["site"]["offset_276"], "0x70850")
        self.assertEqual(evidence["site"]["function_size_277"], "0x204")
        self.assertEqual(evidence["site"]["function_size_276"], "0x204")
        self.assertEqual(evidence["site"]["caller_callback_setup_offset"], "0x66b90")
        self.assertEqual(evidence["site"]["alternate_candidate_offset_276"], "0x70ec0")
        self.assertIn("same main+0x66B90", evidence["cross_checks"]["ida_276_277"])
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = [row for row in mapping["entries"] if row.get("address_277", "").lower() == "0x70850"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["address_276"].lower(), "0x70850")
        self.assertEqual(rows[0]["confidence_status"], "unique")
        self.assertEqual(rows[0]["match_method"], "ida_semantic_context")
        self.assertIn("ida_verified_pubfile_done_276.json", rows[0]["cross_checks"]["ida_276_277"])

    def test_pause_menu_gates_all_five_verified_callpoints_once(self):
        self.patcher._pause_menu_applied = {}
        source = (
            '#include "cpu.h"\n'
            f'{self.patcher.PAUSE_MENU_ENTRY}\n'
            + "".join(anchor for _, anchor, _, _ in self.patcher.PAUSE_MENU_PATCHES_276)
            + '}\n'
        )
        patched = self.patcher.apply_text("main_068.c", source)
        self.assertIn(self.patcher.PAUSE_MENU_DECL, patched)
        expected_ids = {1: 2, 2: 4, 3: 5, 4: 6, 5: 9}
        for hook_id, _, insertion, tag in self.patcher.PAUSE_MENU_PATCHES_276:
            with self.subTest(site=hook_id):
                self.assertIn(f"d3_pause_entry_shown({expected_ids[hook_id]})", patched)
                self.assertIn(insertion, patched)
                self.assertEqual(patched.count(tag), 1)
        self.assertEqual(self.patcher._pause_menu_applied, {i: 1 for i in range(1, 6)})
        self._mark_all_required_coverage()
        self.patcher.check_applied()

    def test_pause_menu_replay_rejects_retained_original_call_anchor(self):
        source = (
            '#include "cpu.h"\n'
            f'{self.patcher.PAUSE_MENU_ENTRY}\n'
            + "".join(anchor for _, anchor, _, _ in self.patcher.PAUSE_MENU_PATCHES_276)
            + '}\n'
        )
        patched = self.patcher.apply_text("main_pause_anchor.c", source)
        anchor = self.patcher.PAUSE_MENU_PATCHES_276[0][1]
        mutated = patched.replace('}\n', anchor + '}\n', 1)
        with self.assertRaisesRegex(SystemExit, "already-patched pause-menu site 1 retains its original call anchor"):
            self.patcher.apply_text("main_pause_anchor_bad.c", mutated)

    def test_pause_menu_replay_rejects_insertions_moved_to_another_call_site(self):
        source = (
            '#include "cpu.h"\n'
            + self.patcher.PAUSE_MENU_ENTRY + "\n"
            + "".join(anchor for _hook_id, anchor, _insertion, _tag in self.patcher.PAUSE_MENU_PATCHES_276)
            + "}\n"
        )
        patched = self.patcher.apply_text("main_pause_order.c", source)
        first = self.patcher.PAUSE_MENU_PATCHES_276[0][2]
        second = self.patcher.PAUSE_MENU_PATCHES_276[1][2]
        placeholder = "/* temporary pause insertion */\n"
        swapped = patched.replace(first, placeholder, 1).replace(second, first, 1).replace(placeholder, second, 1)
        with self.assertRaisesRegex(SystemExit, "pause-menu patch insertions moved from their verified call-site order"):
            self.patcher.apply_text("main_pause_order_bad.c", swapped)

    def test_pause_menu_gates_reject_missing_duplicate_and_unexpected_call_layouts(self):
        self.patcher._pause_menu_applied = {}
        anchors = [anchor for _, anchor, _, _ in self.patcher.PAUSE_MENU_PATCHES_276]
        missing = '#include "cpu.h"\n' + self.patcher.PAUSE_MENU_ENTRY + "\n" + "".join(anchors[:-1]) + '}\n'
        with self.assertRaisesRegex(SystemExit, "pause-menu site 5 call anchor is missing or ambiguous"):
            self.patcher.apply_text("main_068.c", missing)
        duplicated = '#include "cpu.h"\n' + self.patcher.PAUSE_MENU_ENTRY + "\n" + anchors[0] + anchors[0] + "".join(anchors[1:]) + '}\n'
        with self.assertRaisesRegex(SystemExit, "pause-menu site 1 call anchor is missing or ambiguous"):
            self.patcher.apply_text("main_068.c", duplicated)
        unexpected = '#include "cpu.h"\n' + self.patcher.PAUSE_MENU_ENTRY + "\n" + anchors[0].replace("f_700021f780", "f_700021f781") + "".join(anchors[1:]) + '}\n'
        with self.assertRaisesRegex(SystemExit, "pause-menu site 1 has an unexpected generated layout"):
            self.patcher.apply_text("main_068.c", unexpected)

    def test_pause_menu_generation_coverage_rejects_duplicates(self):
        self._mark_all_required_coverage()
        self.patcher._pause_menu_applied[3] = 2
        with self.assertRaisesRegex(SystemExit, r"pause-menu coverage .* non_single=\[3\]"):
            self.patcher.check_applied()

    def test_offline_season_initialized_gate_wraps_original_instruction(self):
        source = (
            '#include "cpu.h"\n'
            'void f_700005ff00(Cpu *c) {\n'
            '    FN_ENTER(0x700005ff00ull);\n'
            'L_700005ff00:;\n'
            f'{self.patcher.SEASON_INIT_ANCHOR}'
            '}\n'
        )
        patched = self.patcher.apply_text("main_009.c", source)
        self.assertIn("if (d3_mods_season() > 0) { c->x[0] = 1; } else {", patched)
        self.assertIn(self.patcher.SEASON_INIT_ORIGINAL, patched)
        self.assertIn(self.patcher.SEASON_INIT_TAG, patched)
        self.assertEqual(patched.count(self.patcher.SEASON_INIT_TAG), 1)
        self.assertEqual(self.patcher._season_init_applied, 1)
        self.assertIn(self.patcher.SEASON_DECL, patched)
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher._applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._pause_menu_applied = {i: 1 for i in range(1, 6)}
        self.patcher.check_applied()

    def test_offline_season_initialized_gate_rejects_missing_or_changed_instruction(self):
        altered_anchor = self.patcher.SEASON_INIT_ANCHOR.replace("0xc40ull", "0xc48ull")
        source = (
            '#include "cpu.h"\n'
            'void f_700005ff00(Cpu *c) {\n'
            f'{altered_anchor}'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "verified 2.7.6 season-initialization sequence is missing or ambiguous"):
            self.patcher.apply_text("main_009.c", source)

    def test_offline_season_init_rejects_matching_anchor_in_another_function(self):
        source = (
            '#include "cpu.h"\n'
            + self.patcher.SEASON_INIT_ENTRY + '\n'
            + self.patcher.SEASON_INIT_ANCHOR
            + '}\n'
            'void f_7000000000(Cpu *c) {\n'
            + self.patcher.SEASON_INIT_ANCHOR
            + '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "verified 2.7.6 season-initialization sequence is missing or ambiguous"):
            self.patcher.apply_text("main_duplicate_init_anchor.c", source)

    def test_offline_season_init_replay_rejects_tag_without_entry_anchor(self):
        source = (
            '#include "cpu.h"\n'
            + self.patcher.SEASON_INIT_ENTRY + '\n'
            + self.patcher.SEASON_INIT_ANCHOR
            + '}\n'
        )
        patched = self.patcher.apply_text("main_init_missing_entry.c", source)
        mutated = patched.replace(self.patcher.SEASON_INIT_ENTRY, "", 1)
        with self.assertRaisesRegex(SystemExit, "already-patched season-initialization layout is incomplete or ambiguous"):
            self.patcher.apply_text("main_init_missing_entry_replay.c", mutated)

    def test_offline_season_initialized_gate_rejects_duplicate_instruction_sequence(self):
        source = (
            '#include "cpu.h"\n'
            'void f_700005ff00(Cpu *c) {\n'
            f'{self.patcher.SEASON_INIT_ANCHOR}'
            f'{self.patcher.SEASON_INIT_ANCHOR}'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "verified 2.7.6 season-initialization sequence is missing or ambiguous"):
            self.patcher.apply_text("main_009.c", source)

    def test_offline_season_initialized_gate_requires_full_generation_coverage(self):
        self.patcher._applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        with self.assertRaisesRegex(SystemExit, "coverage is 0, expected exactly one"):
            self.patcher.check_applied()

    def test_offline_season_initialized_gate_rejects_duplicate_generation_hits(self):
        source = (
            '#include "cpu.h"\n'
            'void f_700005ff00(Cpu *c) {\n'
            f'{self.patcher.SEASON_INIT_ANCHOR}'
            '}\n'
        )
        patched = self.patcher.apply_text("main_009.c", source)
        self.patcher.apply_text("main_009.c", patched)
        self.assertEqual(self.patcher._season_init_applied, 2)
        self.patcher._applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        with self.assertRaisesRegex(SystemExit, "coverage is 2, expected exactly one"):
            self.patcher.check_applied()

    def test_offline_season_created_gate_wraps_original_instruction(self):
        source = (
            '#include "cpu.h"\n'
            f'{self.patcher.SEASON_CREATED_ENTRY}\n'
            f'{self.patcher.SEASON_CREATED_ANCHOR}'
            '    return;\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_036.c", source)
        self.assertIn("int season_ = d3_mods_season(); if (season_ > 0)", patched)
        self.assertIn("c->x[21] = (uint32_t)season_;", patched)
        self.assertIn(self.patcher.SEASON_CREATED_ORIGINAL, patched)
        self.assertIn(self.patcher.SEASON_CREATED_SUFFIX, patched)
        self.assertIn(self.patcher.SEASON_CREATED_PATCHED_ANCHOR, patched)
        self.assertIn(self.patcher.SEASON_CREATED_TAG, patched)
        self.assertEqual(patched.count(self.patcher.SEASON_CREATED_TAG), 1)
        self.assertEqual(self.patcher._season_created_applied, 1)
        self.assertIn(self.patcher.SEASON_DECL, patched)
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = 1
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher._applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = 1
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = 1
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._pause_menu_applied = {i: 1 for i in range(1, 6)}
        self.patcher.check_applied()

    def test_offline_season_created_gate_accepts_intervening_generated_statement(self):
        source = (
            '#include "cpu.h"\n'
            f'{self.patcher.SEASON_CREATED_ENTRY}\n'
            f'{self.patcher.SEASON_CREATED_ORIGINAL}'
            '    c->x[23] = (uint64_t)(c->x[23]);\n'
            f'{self.patcher.SEASON_CREATED_SUFFIX}'
            '}\n'
        )
        patched = self.patcher.apply_text("main_036_intervening.c", source)
        self.assertIn("c->x[23] = (uint64_t)(c->x[23]);", patched)
        self.assertIn(self.patcher.SEASON_CREATED_TAG, patched)
        self.assertEqual(self.patcher.apply_text("main_036_intervening.c", patched), patched)

    def test_offline_season_created_gate_accepts_legacy_generated_w64_cast(self):
        legacy_load = self.patcher.SEASON_CREATED_ORIGINAL.replace("(uint32_t)(v)", "(uint64_t)(v)")
        source = (
            '#include "cpu.h"\n'
            f'{self.patcher.SEASON_CREATED_ENTRY}\n'
            + legacy_load
            + self.patcher.SEASON_CREATED_SUFFIX
            + '}\n'
        )
        patched = self.patcher.apply_text("main_036_legacy.c", source)
        self.assertIn(legacy_load, patched)
        self.assertIn(self.patcher.SEASON_CREATED_TAG, patched)

    def test_offline_season_created_gate_accepts_generated_block_labels(self):
        source = (
            '#include "cpu.h"\n'
            f'{self.patcher.SEASON_CREATED_ENTRY}\n'
            'L_70001bd140:;\n'
            f'{self.patcher.SEASON_CREATED_ORIGINAL}'
            'L_70001bd144:;\n'
            '    { uint64_t ea = c->x[0] + 0x18ull; uint64_t v = LD64(ea); c->x[22] = (uint64_t)(v); }\n'
            'L_70001bd148:;\n'
            '    if (c->x[22] == 0) { goto L_70001bd14c; }\n'
            'L_70001bd14c:;\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_036_labels.c", source)
        self.assertIn("L_70001bd140:;", patched)
        self.assertIn("L_70001bd148:;", patched)
        self.assertIn(self.patcher.SEASON_CREATED_TAG, patched)
        self.assertEqual(self.patcher.apply_text("main_036_labels.c", patched), patched)

    def test_offline_season_created_gate_rejects_modified_branch_register(self):
        source = (
            '#include "cpu.h"\n'
            f'{self.patcher.SEASON_CREATED_ENTRY}\n'
            f'{self.patcher.SEASON_CREATED_ORIGINAL}'
            '    { uint64_t ea = c->x[0] + 0x18ull; uint64_t v = LD64(ea); c->x[22] = (uint64_t)(v); }\n'
            '    c->x[22] = c->x[22] + 1;\n'
            '    if (c->x[22] == 0) { goto L_70001bd14c; }\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_036_bad_condition.c", source)
        self.assertIn("c->x[22] = c->x[22] + 1;", patched)
        self.assertIn("if (c->x[22] == 0)", patched)

    def test_season_created_direct_instruction_hook_uses_exact_address_function_and_word(self):
        original_code = self.patcher.SEASON_CREATED_ORIGINAL.strip()
        rendered = self.patcher.render_verified_instruction(0x1BD140, 0x1BD030, 0xB9409115, original_code)
        self.assertIsNotNone(rendered)
        source = (
            '#include "cpu.h"\n'
            + self.patcher.SEASON_CREATED_ENTRY + "\n"
            + rendered
            + "}\n"
        )
        patched = self.patcher.apply_text("main_036_address_hook.c", source)
        self.assertIn(self.patcher.SEASON_CREATED_ADDRESS_TAG, patched)
        self.assertIn(self.patcher.SEASON_CREATED_TAG, patched)
        self.assertEqual(self.patcher._season_created_applied, 1)
        for args in (
            (0x1BD140, 0x1BD034, 0xB9409115, original_code),
            (0x1BD140, 0x1BD030, 0xB9409116, original_code),
        ):
            with self.subTest(args=args):
                with self.assertRaisesRegex(SystemExit, "verified instruction/function mismatch"):
                    self.patcher.render_verified_instruction(*args)

    def test_offline_season_created_gate_requires_full_generation_coverage(self):
        self.patcher._applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = 0
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        with self.assertRaisesRegex(SystemExit, "SetGameParamsForHero season-created target was not found"):
            self.patcher.check_applied()

    def test_offline_season_created_gate_requires_single_instruction_anchor(self):
        missing_target = (
            '#include "cpu.h"\n'
            f'{self.patcher.SEASON_CREATED_ENTRY}\n'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "verified 2.7.6 season-created sequence is missing or ambiguous"):
            self.patcher.apply_text("main_036.c", missing_target)
        altered_anchor = self.patcher.SEASON_CREATED_ANCHOR.replace("+ 0x90ull", "+ 0x94ull", 1)
        wrong_layout = (
            '#include "cpu.h"\n'
            f'{self.patcher.SEASON_CREATED_ENTRY}\n'
            f'{altered_anchor}'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "verified 2.7.6 season-created sequence is missing or ambiguous"):
            self.patcher.apply_text("main_036.c", wrong_layout)
        duplicate_anchor = (
            '#include "cpu.h"\n'
            f'{self.patcher.SEASON_CREATED_ENTRY}\n'
            f'{self.patcher.SEASON_CREATED_ANCHOR}'
            f'{self.patcher.SEASON_CREATED_ANCHOR}'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "verified 2.7.6 season-created sequence is missing or ambiguous"):
            self.patcher.apply_text("main_036.c", duplicate_anchor)

    def test_offline_season_created_gate_rejects_duplicate_generation_coverage(self):
        source = (
            '#include "cpu.h"\n'
            f'{self.patcher.SEASON_CREATED_ENTRY}\n'
            f'{self.patcher.SEASON_CREATED_ANCHOR}'
            '}\n'
        )
        patched = self.patcher.apply_text("main_036.c", source)
        self.patcher.apply_text("main_036.c", patched)
        self.assertEqual(self.patcher._season_created_applied, 2)
        self._mark_all_required_coverage()
        self.patcher._season_created_applied = 2
        with self.assertRaisesRegex(SystemExit, "season-created target coverage is 2, expected exactly one"):
            self.patcher.check_applied()

    def test_offline_season_confirm_callback_uses_runtime_override(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000351cb0(Cpu *c) {\n'
            '    FN_ENTER(0x7000351cb0ull);\n'
            '    if (COND_NE(c)) { goto L_7000351cec; }\n'
            '    return;\n'
            'L_7000351cec:;\n'
            '    return;\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_117.c", source)
        self.assertIn("if (!d3_mods_season_confirm(c) && COND_NE(c)) { goto L_7000351cec; }", patched)
        self.assertIn(self.patcher.SEASON_CONFIRM_TAG, patched)
        self.assertIn(self.patcher.SEASON_CONFIRM_DECL, patched)
        self.assertTrue(self.patcher._season_confirm_applied)
        self.assertEqual(self.patcher.apply_text("main_117_replay.c", patched), patched)

    def test_offline_season_confirm_replay_rejects_retained_original_condition(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000351cb0(Cpu *c) {\n'
            + self.patcher.SEASON_CONFIRM_ANCHOR
            + '    return;\n'
            + self.patcher.SEASON_CONFIRM_TARGET + '\n'
            + '    return;\n}\n'
        )
        patched = self.patcher.apply_text("main_confirm_anchor.c", source)
        mutated = patched.replace('    return;\n', self.patcher.SEASON_CONFIRM_ANCHOR + '    return;\n', 1)
        with self.assertRaisesRegex(SystemExit, "already-patched season-confirmation retains its original condition anchor"):
            self.patcher.apply_text("main_confirm_anchor_bad.c", mutated)

    def test_season_confirm_requires_unique_in_function_target_on_fresh_and_replay(self):
        base = (
            '#include "cpu.h"\n'
            + self.patcher.SEASON_CONFIRM_ENTRY + "\n"
            + self.patcher.SEASON_CONFIRM_ANCHOR
            + "    return;\n"
        )
        missing = base + "}\n"
        with self.assertRaisesRegex(SystemExit, "season-confirmation target must occur exactly once in the verified function"):
            self.patcher.apply_text("main_confirm_missing_target.c", missing)

        cross_function = base + "}\nvoid f_7000000000(Cpu *c) {\n" + self.patcher.SEASON_CONFIRM_TARGET + "\n}\n"
        with self.assertRaisesRegex(SystemExit, "season-confirmation target must occur exactly once in the verified function"):
            self.patcher.apply_text("main_confirm_cross_function_target.c", cross_function)

        valid = base + self.patcher.SEASON_CONFIRM_TARGET + "\n    return;\n}\n"
        patched = self.patcher.apply_text("main_confirm_target.c", valid)
        moved = patched.replace(self.patcher.SEASON_CONFIRM_INSERT, "", 1)
        moved = moved.replace(self.patcher.SEASON_CONFIRM_TARGET,
                              self.patcher.SEASON_CONFIRM_TARGET + "\n" + self.patcher.SEASON_CONFIRM_INSERT, 1)
        with self.assertRaisesRegex(SystemExit, "already-patched season-confirmation target is missing, duplicated, or misplaced"):
            self.patcher.apply_text("main_confirm_target_moved.c", moved)

    def test_preexisting_season_and_inflate_tags_cannot_move_outside_target_function(self):
        cases = (
            (
                "season confirmation",
                '#include "cpu.h"\n' + self.patcher.SEASON_CONFIRM_ENTRY + "\n"
                + self.patcher.SEASON_CONFIRM_INSERT
                + self.patcher.SEASON_CONFIRM_TARGET + "\n}\n",
                self.patcher.SEASON_CONFIRM_INSERT,
            ),
            (
                "SeasonDropUnlock2",
                '#include "cpu.h"\nvoid f_7000897800(Cpu *c) {\n'
                + self.patcher.SEASON_DROP2_INSERT + self.patcher.SEASON_DROP2_ANCHOR
                + self.patcher.SEASON_DROP2_TARGET + "\n}\n",
                self.patcher.SEASON_DROP2_INSERT,
            ),
            (
                "inflate check",
                '#include "cpu.h"\nvoid f_7000012d00(Cpu *c) {\n'
                + self.patcher.INFLATE_CHECK_INSERT + "    return;\n    "
                + self.patcher.INFLATE_CHECK_FUNCTION_ANCHOR + "\n}\n",
                self.patcher.INFLATE_CHECK_INSERT,
            ),
        )
        for label, patched, insertion in cases:
            with self.subTest(label=label):
                misplaced = patched.replace(insertion, "", 1) + "void f_7000000000(Cpu *c) {\n" + insertion + "}\n"
                with self.assertRaises(SystemExit):
                    self.patcher.apply_text("main_moved_tag.c", misplaced)

    def test_offline_season_confirm_callback_requires_exact_condition(self):
        wrong = (
            '#include "cpu.h"\n'
            'void f_7000351cb0(Cpu *c) {\n'
            '    if (COND_EQ(c)) { goto L_7000351cec; }\n'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "season-confirmation condition is missing or ambiguous"):
            self.patcher.apply_text("main_117.c", wrong)

    def test_offline_season_confirm_rejects_matching_condition_in_another_function(self):
        source = (
            '#include "cpu.h"\n'
            + self.patcher.SEASON_CONFIRM_ENTRY + '\n'
            + self.patcher.SEASON_CONFIRM_ANCHOR
            + '}\n'
            'void f_7000000000(Cpu *c) {\n'
            + self.patcher.SEASON_CONFIRM_ANCHOR
            + '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "season-confirmation condition is missing or ambiguous"):
            self.patcher.apply_text("main_duplicate_confirm_anchor.c", source)

    def test_offline_season_confirm_callback_requires_full_generation_coverage(self):
        self.patcher._applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = False
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        with self.assertRaisesRegex(SystemExit, "hero season-confirmation target was not found"):
            self.patcher.check_applied()

    def test_offline_season_drop_unlock2_inserts_guard_and_preserves_helper(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000897800(Cpu *c) {\n'
            f'{self.patcher.SEASON_DROP2_ANCHOR}'
            f'{self.patcher.SEASON_DROP2_TARGET}\n'
            '    return;\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_drop2.c", source)
        self.assertIn("if (d3_mods_season() > 0) { c->x[0] = 1; goto L_70008978f4; }", patched)
        self.assertIn(self.patcher.SEASON_DROP2_ANCHOR, patched)
        self.assertIn(self.patcher.SEASON_DROP2_TAG, patched)
        self.assertIn(self.patcher.SEASON_DECL, patched)
        self.assertTrue(self.patcher._season_drop2_applied)
        self.assertEqual(self.patcher.apply_text("main_drop2_replay.c", patched), patched)

    def test_offline_season_drop_unlock2_replay_rejects_moved_insertion(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000897800(Cpu *c) {\n'
            f'{self.patcher.SEASON_DROP2_ANCHOR}'
            f'{self.patcher.SEASON_DROP2_TARGET}\n'
            '    return;\n}\n'
        )
        patched = self.patcher.apply_text("main_drop2_replay_source.c", source)
        misplaced = patched.replace(self.patcher.SEASON_DROP2_INSERT, "", 1).replace(
            '    return;\n', self.patcher.SEASON_DROP2_INSERT + '    return;\n', 1
        )
        with self.assertRaisesRegex(SystemExit, "insertion moved from its verified call anchor"):
            self.patcher.apply_text("main_drop2_replay_moved.c", misplaced)

    def test_offline_season_drop_unlock2_rejects_duplicate_target_labels(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000897800(Cpu *c) {\n'
            f'{self.patcher.SEASON_DROP2_ANCHOR}'
            f'{self.patcher.SEASON_DROP2_TARGET}\n'
            '    return;\n}\n'
        )
        fresh_duplicate = source.replace('    return;\n', self.patcher.SEASON_DROP2_TARGET + '\n    return;\n', 1)
        with self.assertRaisesRegex(SystemExit, "target must occur exactly once"):
            self.patcher.apply_text("main_drop2_duplicate_fresh.c", fresh_duplicate)
        patched = self.patcher.apply_text("main_drop2_unique.c", source)
        replay_duplicate = patched.replace('    return;\n', self.patcher.SEASON_DROP2_TARGET + '\n    return;\n', 1)
        with self.assertRaisesRegex(SystemExit, "already-patched SeasonDropUnlock2 target is missing, duplicated, or escaped"):
            self.patcher.apply_text("main_drop2_duplicate_replay.c", replay_duplicate)

    def test_offline_season_drop_unlock2_rejects_cross_function_target(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000897800(Cpu *c) {\n'
            f'{self.patcher.SEASON_DROP2_ANCHOR}'
            '}\n'
            'void f_70008978f4(Cpu *c) {\n'
            f'{self.patcher.SEASON_DROP2_TARGET}\n'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "same generated function"):
            self.patcher.apply_text("main_drop2.c", source)

    def test_offline_season_drop_unlock2_requires_full_generation_coverage(self):
        self.patcher._applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = False
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        with self.assertRaisesRegex(SystemExit, "SeasonDropUnlock2 target was not found"):
            self.patcher.check_applied()

    def test_game_common_data_seasonal_gate_skips_original_condition_when_active(self):
        source = (
            '#include "cpu.h"\n'
            f'{self.patcher.GAME_COMMON_GATE_ENTRY}\n'
            f'{self.patcher.GAME_COMMON_GATE_ANCHOR}'
            '    return;\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_094.c", source)
        self.assertIn("if (d3_mods_season() <= 0)", patched)
        self.assertIn(self.patcher.GAME_COMMON_GATE_PATCHED_ANCHOR, patched)
        self.assertNotIn(self.patcher.GAME_COMMON_GATE_ANCHOR, patched)
        self.assertIn(self.patcher.GAME_COMMON_GATE_TAG, patched)
        self.assertIn(self.patcher.SEASON_DECL, patched)
        self.assertEqual(self.patcher._game_common_gate_applied, 1)

    def test_game_common_data_seasonal_gate_rejects_missing_or_changed_sequence(self):
        altered_anchor = self.patcher.GAME_COMMON_GATE_ANCHOR.replace(">> 18", ">> 19", 1)
        source = (
            '#include "cpu.h"\n'
            f'{self.patcher.GAME_COMMON_GATE_ENTRY}\n'
            f'{altered_anchor}'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "verified 2.7.6 GameCommonData seasonal-gate sequence is missing or ambiguous"):
            self.patcher.apply_text("main_094.c", source)

    def test_game_common_data_seasonal_gate_rejects_duplicate_instruction_sequence(self):
        source = (
            '#include "cpu.h"\n'
            f'{self.patcher.GAME_COMMON_GATE_ENTRY}\n'
            f'{self.patcher.GAME_COMMON_GATE_ANCHOR}'
            f'{self.patcher.GAME_COMMON_GATE_ANCHOR}'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "verified 2.7.6 GameCommonData seasonal-gate sequence is missing or ambiguous"):
            self.patcher.apply_text("main_094.c", source)

    def test_game_common_data_seasonal_gate_requires_full_generation_coverage(self):
        self.patcher._applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = 1
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = 0
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        with self.assertRaisesRegex(SystemExit, "GameCommonData seasonal gate target was not found"):
            self.patcher.check_applied()

    def test_game_common_data_seasonal_gate_rejects_duplicate_generation_coverage(self):
        source = (
            '#include "cpu.h"\n'
            f'{self.patcher.GAME_COMMON_GATE_ENTRY}\n'
            f'{self.patcher.GAME_COMMON_GATE_ANCHOR}'
            '}\n'
        )
        patched = self.patcher.apply_text("main_094.c", source)
        self.patcher.apply_text("main_094.c", patched)
        self.assertEqual(self.patcher._game_common_gate_applied, 2)
        self._mark_all_required_coverage()
        self.patcher._game_common_gate_applied = 2
        with self.assertRaisesRegex(SystemExit, "GameCommonData seasonal gate target coverage is 2, expected exactly one"):
            self.patcher.check_applied()

    def test_offline_season_service_queries_override_state_and_number(self):
        for hook_id, entry, insertion, tag in self.patcher.SEASON_SERVICE_PATCHES:
            source = '#include "cpu.h"\n' + entry + '\n    FN_ENTER(0x700072df90ull);\n    return;\n}\n'
            patched = self.patcher.apply_text(f"main_season_service_{hook_id}.c", source)
            self.assertIn(insertion.strip(), patched)
            self.assertIn(tag, patched)
        self.assertEqual(self.patcher._season_service_applied, {1, 2})
        self.assertEqual(self.patcher._season_service_counts, {1: 1, 2: 1})
        self.assertIn(self.patcher.SEASON_DECL, patched)

    def test_offline_season_service_queries_require_both_targets(self):
        self.patcher._applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1}
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        with self.assertRaisesRegex(SystemExit, r"season service target\(s\) \[2\]"):
            self.patcher.check_applied()

    def test_instant_enchant_variant_has_exact_original_and_replacement_words(self):
        self.assertEqual(self.patcher.D3_VARIANT_SITES[0x9E3250], (0x1E380018, (0x52800018,)))
        self.assertEqual(self.patcher.D3_VARIANT_SITES[0x40F9B0], (0x11025908, (0x11001508,)))
        self.assertEqual(self.patcher.D3_VARIANT_SITES[0x1DCFA4], (0x1101E108, (0x11000508,)))
        self.assertGreaterEqual(len(self.patcher.D3_VARIANT_SITES), 40)
        self.patcher._portal_cast_applied = False
        self.patcher.note_variant_applied(0x9E3250)
        self.assertTrue(self.patcher._portal_cast_applied)
        with self.assertRaisesRegex(SystemExit, "instant-portal.*rendered more than once"):
            self.patcher.note_variant_applied(0x9E3250)
        self.patcher.note_variant_applied(0x1DCFA4)
        self.assertTrue(self.patcher._instant_enchant_applied)
        with self.assertRaisesRegex(SystemExit, "rendered more than once"):
            self.patcher.note_variant_applied(0x1DCFA4)

    def test_blacksmith_instant_craft_variant_has_exact_words_and_single_coverage(self):
        self.patcher.note_variant_applied(0x40F9B0)
        self.assertTrue(self.patcher._instant_craft_applied)
        with self.assertRaisesRegex(SystemExit, "blacksmith instant-craft.*rendered more than once"):
            self.patcher.note_variant_applied(0x40F9B0)

    def test_blacksmith_instant_craft_variant_evidence_matches_both_builds(self):
        evidence = json.loads((ROOT / "ida_verified_blacksmith_craft_276.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["target_build_id_276"], EXPECTED_IDS["d3_2_7_6"])
        self.assertEqual(evidence["source_build_id_277"], EXPECTED_IDS["d3_2_7_7"])
        self.assertEqual(evidence["site"]["offset_277"], "0x40fa20")
        self.assertEqual(evidence["site"]["offset_276"], "0x40f9b0")
        self.assertEqual(evidence["site"]["instruction_276"], evidence["site"]["instruction_277"])
        self.assertEqual(evidence["site"]["original_word_276"], "0x11025908")
        self.assertIn("offsets_patch_only.inl:168", evidence["cross_checks"]["d3hack"]["source"])
        rows = [row for row in json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))["entries"]
                if row.get("address_277", "").lower() == "0x40fa20"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["address_276"].lower(), "0x40f9b0")
        self.assertEqual(rows[0]["confidence_status"], "unique")
        self.assertEqual(rows[0]["match_method"], "semantic_ida_exact")

    def test_instant_variant_rejects_unexpected_site(self):
        with self.assertRaisesRegex(SystemExit, "unexpected instruction-variant site"):
            self.patcher.note_variant_applied(0xDEADBEEF)

    def test_portal_variant_requires_full_generation_coverage(self):
        self._mark_all_required_coverage()
        self.patcher._portal_cast_applied = False
        with self.assertRaisesRegex(SystemExit, "instant-portal instruction-variant target was not rendered"):
            self.patcher.check_applied()

    def test_instant_enchant_variant_requires_full_generation_coverage(self):
        self._mark_all_required_coverage()

    def test_blacksmith_instant_craft_variant_requires_full_generation_coverage(self):
        self._mark_all_required_coverage()
        self.patcher._instant_craft_applied = False
        with self.assertRaisesRegex(SystemExit, "blacksmith instant-craft instruction-variant target was not rendered"):
            self.patcher.check_applied()

    def test_menu_visibility_patch_inserts_runtime_override_and_declaration(self):
        source = (
            '#include "cpu.h"\n'
            'void f_700035bf80(Cpu *c) {\n'
            '    FN_ENTER(0x700035bf80ull);\n'
            '    return;\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_000.c", source)
        self.assertIn("d3_menu_hidden((uint32_t)c->x[0], (uint32_t)c->x[1])", patched)
        self.assertIn("if (h_) { c->x[0] = h_ == 2; return; }", patched)
        self.assertEqual(patched.count(self.patcher.MENU_TAG), 1)
        self.assertIn(self.patcher.MENU_DECL, patched)
        self.patcher._applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher.check_applied()

    def test_menu_label_patch_maps_entry_id_and_declares_runtime_api(self):
        source = (
            '#include "cpu.h"\n'
            'void f_700035bbe0(Cpu *c) {\n'
            '    FN_ENTER(0x700035bbe0ull);\n'
            '    return;\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_000.c", source)
        self.assertIn("d3_menu_label_id((uint32_t)c->x[0])", patched)
        self.assertEqual(patched.count(self.patcher.MENU_LABEL_TAG), 1)
        self.assertIn(self.patcher.MENU_LABEL_DECL, patched)
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher.check_applied()

    def test_menu_label_patch_requires_full_generation_coverage(self):
        self.patcher._applied = True
        self.patcher._menu_applied = True
        with self.assertRaisesRegex(SystemExit, "menu label target was not found"):
            self.patcher.check_applied()

    def test_menu_button_direct_instruction_hook_uses_exact_selector_address_and_owner(self):
        rendered = self.patcher.render_verified_instruction(
            0x361818, 0x361780, 0xB8687928, self.patcher.MENU_BUTTON_ID_LOAD.strip()
        )
        self.assertEqual(
            rendered,
            self.patcher.MENU_BUTTON_ID_LOAD + "    " + self.patcher.MENU_BUTTON_ADDRESS_TAG + "\n"
            + self.patcher.MENU_BUTTON_INSERT,
        )
        source = (
            '#include "cpu.h"\n'
            + self.patcher.MENU_BUTTON_ENTRY + "\n"
            + self.patcher.MENU_BUTTON_TARGET + "\n"
            + rendered
            + self.patcher.MENU_BUTTON_BOUNDS_TARGET + "\n}\n"
        )
        patched = self.patcher.apply_text("main_071_address_hook.c", source)
        self.assertIn(self.patcher.MENU_BUTTON_DECL, patched)
        self.assertIn(self.patcher.MENU_BUTTON_ADDRESS_TAG, patched)
        self.assertEqual(self.patcher._menu_button_applied, 1)
        for args in (
            (0x361818, 0x361784, 0xB8687928, self.patcher.MENU_BUTTON_ID_LOAD.strip()),
            (0x361818, 0x361780, 0xB8687929, self.patcher.MENU_BUTTON_ID_LOAD.strip()),
            (0x361818, 0x361780, 0xB8687928, "wrong load"),
        ):
            with self.subTest(args=args):
                with self.assertRaisesRegex(SystemExit, "verified menu-selector instruction/function mismatch"):
                    self.patcher.render_verified_instruction(*args)

    def test_menu_button_patch_inserts_redirect_and_checks_same_function_label(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000361780(Cpu *c) {\n'
            '    FN_ENTER(0x7000361780ull);\n'
            f'{self.patcher.MENU_BUTTON_TARGET}\n'
            '    return;\n'
            f'{self.patcher.MENU_BUTTON_ANCHOR}'
            f'{self.patcher.MENU_BUTTON_BOUNDS_TARGET}\n'
            '    return;\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_071.c", source)
        expected = self.patcher.MENU_BUTTON_ID_LOAD + self.patcher.MENU_BUTTON_INSERT + self.patcher.MENU_BUTTON_DISPATCH
        self.assertIn(expected, patched)
        self.assertIn("d3_pc_settings_entry((uint32_t)c->x[8])", patched)
        self.assertIn("if (r_ < 0) goto L_70003617a4;", patched)
        self.assertIn(self.patcher.MENU_BUTTON_DECL, patched)
        self.assertEqual(self.patcher._menu_button_applied, 1)
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher.check_applied()

    def test_menu_button_replay_rejects_retained_original_selector_anchor(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000361780(Cpu *c) {\n'
            f'{self.patcher.MENU_BUTTON_TARGET}\n'
            f'{self.patcher.MENU_BUTTON_ANCHOR}'
            f'{self.patcher.MENU_BUTTON_BOUNDS_TARGET}\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_menu_button_anchor.c", source)
        mutated = patched.replace('}\n', self.patcher.MENU_BUTTON_ANCHOR + '}\n', 1)
        with self.assertRaisesRegex(SystemExit, "cannot identify function containing the menu button patch"):
            self.patcher.apply_text("main_menu_button_anchor_bad.c", mutated)

    def test_menu_button_replay_rejects_selector_anchor_in_another_function(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000361780(Cpu *c) {\n'
            f'{self.patcher.MENU_BUTTON_TARGET}\n'
            f'{self.patcher.MENU_BUTTON_ANCHOR}'
            f'{self.patcher.MENU_BUTTON_BOUNDS_TARGET}\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_menu_button_replay_source.c", source)
        mutated = patched + 'void f_7000000000(Cpu *c) {\n' + self.patcher.MENU_BUTTON_ANCHOR + '}\n'
        with self.assertRaisesRegex(SystemExit, "retains its original selector anchor"):
            self.patcher.apply_text("main_menu_button_replay_cross_function.c", mutated)

    def test_menu_button_patch_rejects_selector_anchor_in_another_function(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000361780(Cpu *c) {\n'
            f'{self.patcher.MENU_BUTTON_TARGET}\n'
            f'{self.patcher.MENU_BUTTON_ANCHOR}'
            f'{self.patcher.MENU_BUTTON_BOUNDS_TARGET}\n'
            '}\n'
            'void f_7000000000(Cpu *c) {\n'
            f'{self.patcher.MENU_BUTTON_ANCHOR}'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "selector/dispatch anchor is missing or ambiguous"):
            self.patcher.apply_text("main_menu_button_cross_function.c", source)

    def test_menu_button_patch_rejects_duplicate_target_label_in_another_function(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000361780(Cpu *c) {\n'
            f'{self.patcher.MENU_BUTTON_TARGET}\n'
            f'{self.patcher.MENU_BUTTON_ANCHOR}'
            f'{self.patcher.MENU_BUTTON_BOUNDS_TARGET}\n'
            '}\n'
            'void f_7000000000(Cpu *c) {\n'
            f'{self.patcher.MENU_BUTTON_TARGET}\n'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "targets must each occur once in the same generated function"):
            self.patcher.apply_text("main_menu_button_duplicate_target.c", source)

    def test_menu_button_patch_rejects_missing_dispatch_anchor(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000361780(Cpu *c) {\n'
            f'{self.patcher.MENU_BUTTON_ID_LOAD}'
            f'{self.patcher.MENU_BUTTON_TARGET}\n'
            f'{self.patcher.MENU_BUTTON_BOUNDS_TARGET}\n'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "selector/dispatch anchor is missing or ambiguous"):
            self.patcher.apply_text("main_071.c", source)

    def test_menu_button_patch_rejects_duplicate_selector_instruction(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000361780(Cpu *c) {\n'
            f'{self.patcher.MENU_BUTTON_ANCHOR}'
            f'{self.patcher.MENU_BUTTON_ID_LOAD}'
            f'{self.patcher.MENU_BUTTON_DISPATCH}'
            f'{self.patcher.MENU_BUTTON_TARGET}\n'
            f'{self.patcher.MENU_BUTTON_BOUNDS_TARGET}\n'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "selector/dispatch anchor is missing or ambiguous"):
            self.patcher.apply_text("main_071.c", source)

    def test_menu_button_patch_rejects_unexpected_target_layout(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000361780(Cpu *c) {\n'
            f'{self.patcher.MENU_BUTTON_ANCHOR}'
            f'{self.patcher.MENU_BUTTON_TARGET}\n'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "targets must each occur once in the same generated function"):
            self.patcher.apply_text("main_071.c", source)

    def test_menu_button_patch_rejects_cross_function_target(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000361780(Cpu *c) {\n'
            f'{self.patcher.MENU_BUTTON_ANCHOR}'
            f'{self.patcher.MENU_BUTTON_BOUNDS_TARGET}\n'
            '}\n'
            'void f_70003617a4(Cpu *c) {\n'
            f'{self.patcher.MENU_BUTTON_TARGET}\n'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "same generated function"):
            self.patcher.apply_text("main_071.c", source)

    def test_menu_button_generation_requires_exactly_one_target(self):
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        with self.assertRaisesRegex(SystemExit, "coverage is 0, expected exactly one"):
            self.patcher.check_applied()

        source = (
            '#include "cpu.h"\n'
            'void f_7000361780(Cpu *c) {\n'
            f'{self.patcher.MENU_BUTTON_TARGET}\n'
            '    return;\n'
            f'{self.patcher.MENU_BUTTON_ANCHOR}'
            f'{self.patcher.MENU_BUTTON_BOUNDS_TARGET}\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_071.c", source)
        self.patcher.apply_text("main_071.c", patched)
        self.assertEqual(self.patcher._menu_button_applied, 2)
        with self.assertRaisesRegex(SystemExit, "coverage is 2, expected exactly one"):
            self.patcher.check_applied()

    def test_options_tab_hooks_guard_multiplayer_and_privacy(self):
        for tab_id, (anchor, replacement) in enumerate(self.patcher.OPTIONS_TAB_PATCHES, start=1):
            source = '#include "cpu.h"\nvoid f_700020e200(Cpu *c) {\n' + anchor + '}\n'
            patched = self.patcher.apply_text(f"main_options_{tab_id}.c", source)
            self.assertIn(replacement.strip(), patched)
            self.assertIn(self.patcher.OPTIONS_DECL, patched)
        self.assertEqual(self.patcher._options_tabs_applied, {1, 2})
        self.assertEqual(self.patcher._options_tabs_counts, {1: 1, 2: 1})
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher.check_applied()

    def test_options_tab_replay_rejects_replacements_moved_between_same_function_sites(self):
        anchors = [anchor for anchor, _replacement in self.patcher.OPTIONS_TAB_PATCHES]
        source = '#include "cpu.h"\nvoid f_700020e200(Cpu *c) {\n' + "".join(anchors) + "}\n"
        patched = self.patcher.apply_text("main_options_order.c", source)
        first = self.patcher.OPTIONS_TAB_PATCHES[0][1]
        second = self.patcher.OPTIONS_TAB_PATCHES[1][1]
        placeholder = "/* temporary options replacement */\n"
        swapped = patched.replace(first, placeholder, 1).replace(second, first, 1).replace(placeholder, second, 1)
        with self.assertRaisesRegex(SystemExit, "Options tab replacements moved from their verified call-site order"):
            self.patcher.apply_text("main_options_order_bad.c", swapped)

    def test_online_status_replay_rejects_replacements_moved_within_same_function(self):
        anchors = [self.patcher.ONLINE_STATUS_PATCHES[index][0] for index in (0, 1)]
        source = '#include "cpu.h"\nvoid f_7000362700(Cpu *c) {\n' + "".join(anchors) + "}\n"
        patched = self.patcher.apply_text("main_online_order.c", source)
        first = self.patcher.ONLINE_STATUS_PATCHES[0][1]
        second = self.patcher.ONLINE_STATUS_PATCHES[1][1]
        placeholder = "/* temporary online replacement */\n"
        swapped = patched.replace(first, placeholder, 1).replace(second, first, 1).replace(placeholder, second, 1)
        with self.assertRaisesRegex(SystemExit, "online-status replacements moved from their verified call-site order"):
            self.patcher.apply_text("main_online_order_bad.c", swapped)

    def test_options_and_online_replays_reject_a_replacement_with_its_old_anchor(self):
        cases = [
            (anchor, replacement, f"options tab {tab_id}")
            for tab_id, (anchor, replacement) in enumerate(self.patcher.OPTIONS_TAB_PATCHES, start=1)
        ] + [
            (anchor, replacement, f"online status site {site_id}")
            for site_id, (anchor, replacement) in enumerate(self.patcher.ONLINE_STATUS_PATCHES, start=1)
        ]
        for anchor, replacement, label in cases:
            with self.subTest(label=label):
                source = '#include "cpu.h"\nvoid f_700020e200(Cpu *c) {\n' + replacement + anchor + "}\n"
                with self.assertRaisesRegex(SystemExit, "replacement is duplicated or incomplete"):
                    self.patcher.apply_text("main_inconsistent_replay.c", source)

    def test_options_and_online_replacements_must_stay_inside_generated_functions(self):
        cases = (
            (self.patcher.OPTIONS_TAB_PATCHES[0], self.patcher.OPTIONS_DECL, "options tab 1"),
            (self.patcher.ONLINE_STATUS_PATCHES[0], self.patcher.ONLINE_STATUS_DECL, "online status site 1"),
        )
        for (anchor, replacement), declaration, label in cases:
            with self.subTest(label=label, mode="replay"):
                replay = '#include "cpu.h"\n' + declaration + replacement
                with self.assertRaisesRegex(SystemExit, "replacement escaped its generated function"):
                    self.patcher.apply_text("main_outside_function_replay.c", replay)
            with self.subTest(label=label, mode="fresh"):
                fresh = '#include "cpu.h"\n' + anchor
                with self.assertRaisesRegex(SystemExit, "anchor escaped its generated function"):
                    self.patcher.apply_text("main_outside_function_fresh.c", fresh)

    def test_entry_tagged_replay_rejects_detached_menu_or_inflate_insertions(self):
        cases = (
            (self.patcher.MENU_SOURCE, self.patcher.MENU_INSERT, self.patcher.MENU_TAG),
            (self.patcher.MENU_LABEL_SOURCE, self.patcher.MENU_LABEL_INSERT, self.patcher.MENU_LABEL_TAG),
            (self.patcher.INFLATE_ENTRY, self.patcher.INFLATE_INSERT, self.patcher.INFLATE_TAG),
        )
        for entry, insertion, tag in cases:
            with self.subTest(tag=tag):
                source = '#include "cpu.h"\n' + entry + "\n    return;\n}\n"
                patched = self.patcher.apply_text("main_entry_tag.c", source)
                separator = "" if entry.endswith("\n") else "\n"
                detached = patched.replace(entry + separator + insertion, entry + separator + "    c->x[2] = 0;\n" + insertion, 1)
                with self.assertRaisesRegex(SystemExit, "not adjacent to its verified function entry"):
                    self.patcher.apply_text("main_entry_tag_detached.c", detached)

    def test_entry_tagged_replay_rejects_tag_moved_from_insertion(self):
        source = '#include "cpu.h"\n' + self.patcher.MENU_SOURCE + "\n    return;\n}\n"
        patched = self.patcher.apply_text("main_entry_tag_source.c", source)
        detached = patched.replace(self.patcher.MENU_TAG, "", 1).replace("    return;\n", self.patcher.MENU_TAG + "\n    return;\n", 1)
        with self.assertRaisesRegex(SystemExit, "tag/entry/insertion is duplicated or incomplete"):
            self.patcher.apply_text("main_entry_tag_moved.c", detached)

    def _entry_orphan_cases(self):
        return (
            *((entry, insertion, tag, f"season entry {hook_id}")
              for hook_id, entry, insertion, tag in self.patcher.SEASON_ENTRY_PATCHES),
            *((entry, insertion, tag, f"season service hook {hook_id}")
              for hook_id, entry, insertion, tag in self.patcher.SEASON_SERVICE_PATCHES),
            (self.patcher.MENU_SOURCE, self.patcher.MENU_INSERT, self.patcher.MENU_TAG, "menu visibility"),
            (self.patcher.MENU_LABEL_SOURCE, self.patcher.MENU_LABEL_INSERT, self.patcher.MENU_LABEL_TAG, "menu label"),
            (self.patcher.INFLATE_ENTRY, self.patcher.INFLATE_INSERT, self.patcher.INFLATE_TAG, "inflate_fast"),
            (self.patcher.INFLATE_CHECK_FUNCTION_ANCHOR, self.patcher.INFLATE_CHECK_INSERT,
             self.patcher.INFLATE_CHECK_TAG, "inflate check"),
            (self.patcher.TICK_ENTRY, self.patcher.TICK_INSERT, self.patcher.TICK_TAG, "world-step marker"),
            (self.patcher.UI_SOUND_ENTRY, self.patcher.UI_SOUND_INSERT, self.patcher.UI_SOUND_TAG, "UI sound-ID"),
            (self.patcher.UI_PLAY_ENTRY, self.patcher.UI_PLAY_INSERT, self.patcher.UI_PLAY_TAG, "UI sound-play"),
        )

    def test_fresh_entry_patches_reject_orphaned_untagged_insertions(self):
        for entry, insertion, tag, label in self._entry_orphan_cases():
            with self.subTest(label=label):
                newline = "" if entry.endswith("\n") else "\n"
                orphan = insertion.replace(tag, "", 1)
                source = (
                    '#include "cpu.h"\n'
                    + entry + newline + "    return;\n}\n"
                    + "void f_7000000000(Cpu *c) {\n" + orphan + "}\n"
                )
                self.assertNotIn(tag, source)
                self.assertIn(orphan.strip(), source)
                with self.assertRaisesRegex(SystemExit, f"untagged .*{label} insertion already exists"):
                    self.patcher.apply_text("main_orphan_insertion.c", source)

    def test_fresh_entry_patches_reject_orphaned_untagged_insertions_in_target_function(self):
        for entry, insertion, tag, label in self._entry_orphan_cases():
            for position in ("entry", "detached"):
                with self.subTest(label=label, position=position):
                    newline = "" if entry.endswith("\n") else "\n"
                    orphan = insertion.replace(tag, "", 1)
                    spacer = "" if position == "entry" else "    c->x[2] = 0;\n"
                    source = '#include "cpu.h"\n' + entry + newline + spacer + orphan + "}\n"
                    self.assertNotIn(tag, source)
                    self.assertIn(orphan.strip(), source)
                    with self.assertRaisesRegex(SystemExit, f"untagged .*{label} insertion already exists"):
                        self.patcher.apply_text("main_orphan_same_function.c", source)

    def test_orphaned_insertions_are_rejected_even_without_the_target_entry(self):
        for _entry, insertion, tag, label in self._entry_orphan_cases():
            with self.subTest(label=label):
                orphan = insertion.replace(tag, "", 1)
                source = '#include "cpu.h"\nvoid f_7000000000(Cpu *c) {\n' + orphan + "}\n"
                self.assertNotIn(tag, source)
                with self.assertRaisesRegex(SystemExit, f"untagged .*{label} insertion already exists"):
                    self.patcher.apply_text("main_orphan_without_target.c", source)

    def test_orphaned_menu_button_and_replacements_are_rejected_without_target_sites(self):
        cases = [(self.patcher.MENU_BUTTON_INSERT, self.patcher.MENU_BUTTON_TAG, "menu button handler")]
        cases.extend(
            (replacement, f"/* d3_gen_patch_276.py: {'multiplayer' if tab_id == 1 else 'privacy'} tab */",
             f"options tab {tab_id}")
            for tab_id, (_anchor, replacement) in enumerate(self.patcher.OPTIONS_TAB_PATCHES, start=1)
        )
        cases.extend(
            (replacement, "/* d3_gen_patch_276.py */", f"online status site {site_id}")
            for site_id, (_anchor, replacement) in enumerate(self.patcher.ONLINE_STATUS_PATCHES, start=1)
        )
        cases.extend(
            (insertion, tag, label)
            for insertion, label, tag in (
                (self.patcher.INSERT, "SeasonDropUnlock1", self.patcher.TAG),
                (self.patcher.SEASON_INIT_PATCHED_ANCHOR, "season initialization", self.patcher.SEASON_INIT_TAG),
                (self.patcher.SEASON_CREATED_PATCHED_ANCHOR, "season-created hook", self.patcher.SEASON_CREATED_TAG),
                (self.patcher.SEASON_CONFIRM_INSERT, "season confirmation", self.patcher.SEASON_CONFIRM_TAG),
                (self.patcher.SEASON_DROP2_INSERT, "SeasonDropUnlock2", self.patcher.SEASON_DROP2_TAG),
                (self.patcher.GAME_COMMON_GATE_PATCHED_ANCHOR, "GameCommonData seasonal gate", self.patcher.GAME_COMMON_GATE_TAG),
                *((insertion, f"pause-menu site {hook_id}", tag)
                  for hook_id, _anchor, insertion, tag in self.patcher.PAUSE_MENU_PATCHES_276),
                *((f"    if (d3_map_zoom_hints()) {{ c->x[30] = 0x{lr:x}ull; f_70001bb550(c); }}  {self.patcher.MAP_HINT_TAG}\n",
                   f"map-hint target {lr:#x}", self.patcher.MAP_HINT_TAG)
                  for lr in self.patcher.MAP_HINT_TARGET_LRS_276),
            )
        )
        for insertion, tag, label in cases:
            with self.subTest(label=label):
                orphan = insertion.replace(tag, "", 1)
                source = '#include "cpu.h"\nvoid f_7000000000(Cpu *c) {\n' + orphan + "}\n"
                self.assertNotIn(tag, source)
                with self.assertRaisesRegex(SystemExit, f"untagged .*{label} insertion already exists"):
                    self.patcher.apply_text("main_orphan_replacement_without_target.c", source)

    def test_tagged_insertions_reject_a_second_untagged_copy(self):
        for entry, insertion, tag, label in self._entry_orphan_cases():
            if label == "inflate check":
                continue  # the check-site patch replaces a larger instruction anchor, not an entry prefix
            with self.subTest(label=label):
                newline = "" if entry.endswith("\n") else "\n"
                source = '#include "cpu.h"\n' + entry + newline + "    return;\n}\n"
                patched = self.patcher.apply_text("main_tagged_and_orphan.c", source)
                orphan = insertion.replace(tag, "", 1)
                separator = "" if patched.endswith("\n") else "\n"
                mutated = patched[:-2] + orphan + patched[-2:] if patched.endswith("}\n") else patched + separator + orphan
                with self.assertRaisesRegex(SystemExit, f"tagged .*{label} insertion is duplicated"):
                    self.patcher.apply_text("main_tagged_and_orphan.c", mutated)

    def test_tagged_replacements_reject_a_second_untagged_copy(self):
        cases = [
            (anchor, replacement, f"/* d3_gen_patch_276.py: {'multiplayer' if tab_id == 1 else 'privacy'} tab */",
             f"options tab {tab_id}", self.patcher.OPTIONS_DECL)
            for tab_id, (anchor, replacement) in enumerate(self.patcher.OPTIONS_TAB_PATCHES, start=1)
        ] + [
            (anchor, replacement, "/* d3_gen_patch_276.py */", f"online status site {site_id}",
             self.patcher.ONLINE_STATUS_DECL)
            for site_id, (anchor, replacement) in enumerate(self.patcher.ONLINE_STATUS_PATCHES, start=1)
        ]
        for anchor, replacement, tag, label, declaration in cases:
            with self.subTest(label=label):
                source = '#include "cpu.h"\nvoid f_700020e200(Cpu *c) {\n' + anchor + "}\n"
                patched = self.patcher.apply_text("main_tagged_replacement.c", source)
                orphan = replacement.replace(tag, "", 1)
                mutated = patched[:-2] + orphan + patched[-2:]
                with self.assertRaisesRegex(SystemExit, f"tagged .*{label} insertion is duplicated"):
                    self.patcher.apply_text("main_tagged_replacement_duplicate.c", mutated)

    def test_menu_and_pause_replays_require_one_helper_declaration(self):
        cases = (
            ("menu visibility", self.patcher.MENU_SOURCE, self.patcher.MENU_DECL, self.patcher.MENU_TAG),
            ("menu label", self.patcher.MENU_LABEL_SOURCE, self.patcher.MENU_LABEL_DECL, self.patcher.MENU_LABEL_TAG),
        )
        for label, entry, declaration, tag in cases:
            source = '#include "cpu.h"\n' + entry + "\n    return;\n}\n"
            patched = self.patcher.apply_text("main_menu_decl.c", source)
            self.assertIn(tag, patched)
            for mutated in (
                patched.replace(declaration, "", 1),
                patched.replace(declaration, declaration * 2, 1),
            ):
                with self.subTest(label=label):
                    with self.assertRaisesRegex(SystemExit, "declaration is missing or duplicated"):
                        self.patcher.apply_text("main_bad_menu_decl.c", mutated)

    def test_options_and_online_replays_require_exact_helper_declarations(self):
        cases = [
            ("options", self.patcher.OPTIONS_TAB_PATCHES[0], self.patcher.OPTIONS_DECL),
            ("online", self.patcher.ONLINE_STATUS_PATCHES[0], self.patcher.ONLINE_STATUS_DECL),
        ]
        for label, (anchor, replacement), declaration in cases:
            for declaration_count in (0, 2):
                with self.subTest(label=label, declaration_count=declaration_count, mode="replay"):
                    source = (
                        '#include "cpu.h"\n'
                        + declaration * declaration_count
                        + 'void f_700020e200(Cpu *c) {\n'
                        + replacement
                        + "}\n"
                    )
                    with self.assertRaisesRegex(SystemExit, "declaration is missing or duplicated"):
                        self.patcher.apply_text("main_bad_replay_declaration.c", source)
            with self.subTest(label=label, mode="fresh_duplicate"):
                source = (
                    '#include "cpu.h"\n'
                    + declaration * 2
                    + 'void f_700020e200(Cpu *c) {\n'
                    + anchor
                    + "}\n"
                )
                with self.assertRaisesRegex(SystemExit, "declaration is missing or duplicated"):
                    self.patcher.apply_text("main_bad_fresh_declaration.c", source)

    def test_options_tab_hooks_require_both_sites(self):
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1}
        with self.assertRaisesRegex(SystemExit, r"options tab target.*\[2\]"):
            self.patcher.check_applied()

    def test_map_hint_patch_gates_only_four_zoom_prompts_in_six_call_handler(self):
        lrs = self.patcher.MAP_HINT_EXPECTED_LRS_276
        calls = "".join(f"    c->x[30] = 0x{lr:x}ull; f_70001bb550(c);\n" for lr in lrs)
        source = '#include "cpu.h"\n' + self.patcher.MAP_HINT_ENTRY + "\n" + calls + "}\n"
        patched = self.patcher.apply_text("main_map.c", source)
        self.assertEqual(patched.count(self.patcher.MAP_HINT_TAG), 4)
        for lr in self.patcher.MAP_HINT_TARGET_LRS_276:
            self.assertIn(f"c->x[30] = 0x{lr:x}ull; f_70001bb550(c); }}  {self.patcher.MAP_HINT_TAG}", patched)
        for lr in self.patcher.MAP_HINT_OTHER_LRS_276:
            self.assertIn(f"c->x[30] = 0x{lr:x}ull; f_70001bb550(c);", patched)
            self.assertNotIn(f"d3_map_zoom_hints()) {{ c->x[30] = 0x{lr:x}ull", patched)
        self.assertIn(self.patcher.MAP_HINT_DECL, patched)
        self.assertEqual(self.patcher._map_hints_applied, 4)
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher.check_applied()

    def test_map_hint_patch_rejects_tag_without_handler_entry(self):
        source = '#include "cpu.h"\n' + self.patcher.MAP_HINT_TAG + '\n'
        with self.assertRaisesRegex(SystemExit, "map-hint patch tag has no verified handler entry"):
            self.patcher.apply_text("main_map_tag_only.c", source)

    def test_map_hint_patch_rejects_duplicate_handler_entries(self):
        lrs = self.patcher.MAP_HINT_EXPECTED_LRS_276
        calls = "".join(f"    c->x[30] = 0x{lr:x}ull; f_70001bb550(c);\n" for lr in lrs)
        source = '#include "cpu.h"\n' + self.patcher.MAP_HINT_ENTRY + "\n" + calls + self.patcher.MAP_HINT_ENTRY + "\n" + calls + '}\n'
        with self.assertRaisesRegex(SystemExit, "map-hint handler entry is ambiguous"):
            self.patcher.apply_text("main_map_duplicate_entry.c", source)

    def test_map_hint_patch_rejects_tag_escaped_from_verified_function(self):
        lrs = self.patcher.MAP_HINT_EXPECTED_LRS_276
        calls = "".join(f"    c->x[30] = 0x{lr:x}ull; f_70001bb550(c);\n" for lr in lrs)
        source = '#include "cpu.h"\n' + self.patcher.MAP_HINT_ENTRY + "\n" + calls + '}\n'
        patched = self.patcher.apply_text("main_map_tag.c", source)
        mutated = patched + "void f_7000000000(Cpu *c) {\n" + self.patcher.MAP_HINT_TAG + "\n}\n"
        with self.assertRaisesRegex(SystemExit, "map-hint patch tag escaped its verified function"):
            self.patcher.apply_text("main_map_tag_bad.c", mutated)

    def test_map_hint_replay_rejects_target_calls_moved_out_of_verified_order(self):
        lrs = self.patcher.MAP_HINT_EXPECTED_LRS_276
        calls = "".join(f"    c->x[30] = 0x{lr:x}ull; f_70001bb550(c);\n" for lr in lrs)
        source = '#include "cpu.h"\n' + self.patcher.MAP_HINT_ENTRY + "\n" + calls + "}\n"
        patched = self.patcher.apply_text("main_map_order.c", source)
        first_lr, second_lr = self.patcher.MAP_HINT_TARGET_LRS_276[:2]

        def guarded(lr):
            return (
                f"if (d3_map_zoom_hints()) {{ c->x[30] = 0x{lr:x}ull; "
                f"f_70001bb550(c); }}  {self.patcher.MAP_HINT_TAG}"
            )

        first = guarded(first_lr)
        second = guarded(second_lr)
        placeholder = "/* temporary map hint */"
        swapped = patched.replace(first, placeholder, 1).replace(second, first, 1).replace(placeholder, second, 1)
        with self.assertRaisesRegex(SystemExit, "map-hint targets moved from their verified call-site order"):
            self.patcher.apply_text("main_map_order_bad.c", swapped)

    def test_map_hint_replay_rejects_target_calls_moved_across_untouched_sites(self):
        lrs = self.patcher.MAP_HINT_EXPECTED_LRS_276
        calls = "".join(f"    c->x[30] = 0x{lr:x}ull; f_70001bb550(c);\n" for lr in lrs)
        source = '#include "cpu.h"\n' + self.patcher.MAP_HINT_ENTRY + "\n" + calls + "}\n"
        patched = self.patcher.apply_text("main_map_interleave.c", source)
        first_target = self.patcher.MAP_HINT_TARGET_LRS_276[0]
        last_target = self.patcher.MAP_HINT_TARGET_LRS_276[-1]
        first_guard = (
            f"if (d3_map_zoom_hints()) {{ c->x[30] = 0x{first_target:x}ull; "
            f"f_70001bb550(c); }}  {self.patcher.MAP_HINT_TAG}"
        )
        last_guard = (
            f"if (d3_map_zoom_hints()) {{ c->x[30] = 0x{last_target:x}ull; "
            f"f_70001bb550(c); }}  {self.patcher.MAP_HINT_TAG}"
        )
        first_other = f"c->x[30] = 0x{self.patcher.MAP_HINT_OTHER_LRS_276[0]:x}ull; f_70001bb550(c);"
        placeholder = "/* temporary map ordering */"
        mutated = patched.replace(first_guard, placeholder, 1).replace(first_other, first_guard, 1)
        mutated = mutated.replace(placeholder, first_other, 1)
        with self.assertRaisesRegex(SystemExit, "map-hint targets moved from their verified call-site order"):
            self.patcher.apply_text("main_map_interleave_bad.c", mutated)

    def test_map_hint_patch_rejects_missing_zoom_target(self):
        lrs = list(self.patcher.MAP_HINT_EXPECTED_LRS_276)
        lrs.remove(self.patcher.MAP_HINT_TARGET_LRS_276[-1])
        calls = "".join(f"    c->x[30] = 0x{lr:x}ull; f_70001bb550(c);\n" for lr in lrs)
        source = '#include "cpu.h"\n' + self.patcher.MAP_HINT_ENTRY + "\n" + calls + "}\n"
        with self.assertRaisesRegex(SystemExit, "unexpected 2.7.6 map-helper layout"):
            self.patcher.apply_text("main_map.c", source)

    def test_map_hint_patch_rejects_duplicate_call_instruction(self):
        lrs = list(self.patcher.MAP_HINT_EXPECTED_LRS_276)
        lrs[-1] = lrs[0]
        calls = "".join(f"    c->x[30] = 0x{lr:x}ull; f_70001bb550(c);\n" for lr in lrs)
        source = '#include "cpu.h"\n' + self.patcher.MAP_HINT_ENTRY + "\n" + calls + "}\n"
        with self.assertRaisesRegex(SystemExit, "unexpected 2.7.6 map-helper layout"):
            self.patcher.apply_text("main_map.c", source)

    def test_map_hint_patch_rejects_unexpected_sixth_helper(self):
        lrs = list(self.patcher.MAP_HINT_EXPECTED_LRS_276)
        lrs[-1] = 0x70003E7500
        calls = "".join(f"    c->x[30] = 0x{lr:x}ull; f_70001bb550(c);\n" for lr in lrs)
        source = '#include "cpu.h"\n' + self.patcher.MAP_HINT_ENTRY + "\n" + calls + "}\n"
        with self.assertRaisesRegex(SystemExit, "unexpected 2.7.6 map-helper layout"):
            self.patcher.apply_text("main_map.c", source)

    def test_native_inflate_fast_entry_and_check_hooks(self):
        entry = '#include "cpu.h"\n' + self.patcher.INFLATE_ENTRY + '    return;\n}\n'
        patched_entry = self.patcher.apply_text("main_inflate.c", entry)
        self.assertIn("if (d3_inflate_fast(c)) return;", patched_entry)
        self.assertIn(self.patcher.INFLATE_DECL, patched_entry)
        check_source = (
            '#include "cpu.h"\nvoid f_7000012d00(Cpu *c) {\n'
            + self.patcher.INFLATE_CHECK_ANCHOR + '}\n'
        )
        patched_check = self.patcher.apply_text("main_inflate.c", check_source)
        self.assertIn("d3_inflate_check(c);", patched_check)
        self.assertEqual(patched_check.count(self.patcher.INFLATE_CHECK_TAG), 1)
        self.assertTrue(self.patcher._inflate_applied)
        self.assertTrue(self.patcher._inflate_check_applied)
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher.check_applied()

    def test_native_inflate_hooks_require_both_reference_sites(self):
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        with self.assertRaisesRegex(SystemExit, "native inflate_fast target was not found"):
            self.patcher.check_applied()

    def test_inflate_check_replay_rejects_retained_original_anchor(self):
        source = (
            '#include "cpu.h"\nvoid f_7000012d00(Cpu *c) {\n'
            + self.patcher.INFLATE_CHECK_ANCHOR + '}\n'
        )
        patched = self.patcher.apply_text("main_inflate_anchor.c", source)
        mutated = patched.replace('}\n', self.patcher.INFLATE_CHECK_ANCHOR + '}\n', 1)
        with self.assertRaisesRegex(SystemExit, "already-patched inflate-check retains its original anchor"):
            self.patcher.apply_text("main_inflate_anchor_bad.c", mutated)

    def test_inflate_check_replay_rejects_insertion_moved_to_another_function(self):
        source = (
            '#include "cpu.h"\n'
            + "void f_7000012d00(Cpu *c) {\n"
            + self.patcher.INFLATE_CHECK_ANCHOR + "}\n"
        )
        patched = self.patcher.apply_text("main_inflate_entry.c", source)
        moved = patched.replace(self.patcher.INFLATE_CHECK_INSERT, "", 1)
        moved += "void f_7000000000(Cpu *c) {\n" + self.patcher.INFLATE_CHECK_INSERT + "}\n"
        with self.assertRaisesRegex(SystemExit, "already-patched inflate-check escaped its verified function entry"):
            self.patcher.apply_text("main_inflate_entry_moved.c", moved)

    def test_inflate_check_replay_rejects_insertion_outside_generated_function(self):
        source = (
            '#include "cpu.h"\nvoid f_7000000000(Cpu *c) {\n'
            + self.patcher.INFLATE_CHECK_ANCHOR + "}\n"
        )
        patched = self.patcher.apply_text("main_inflate_replay.c", source)
        outside = patched.replace(self.patcher.INFLATE_CHECK_INSERT, "", 1)
        outside += self.patcher.INFLATE_CHECK_INSERT
        with self.assertRaisesRegex(SystemExit, "already-patched inflate check escaped its verified function"):
            self.patcher.apply_text("main_inflate_replay_outside.c", outside)

    def test_inflate_check_uses_unique_verified_tail_when_generated_entry_name_varies(self):
        source = (
            '#include "cpu.h"\n'
            + "void f_7000000000(Cpu *c) {\n"
            + self.patcher.INFLATE_CHECK_ANCHOR + "}\n"
        )
        patched = self.patcher.apply_text("main_inflate_entry_variant.c", source)
        self.assertIn(self.patcher.INFLATE_CHECK_INSERT, patched)
        self.assertEqual(patched.count(self.patcher.INFLATE_CHECK_TAG), 1)
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher.check_applied()

        with self.assertRaisesRegex(SystemExit, "inflate-check anchor is outside a generated function"):
            self.patcher.apply_text("main_inflate_naked.c", '#include "cpu.h"\n' + self.patcher.INFLATE_CHECK_ANCHOR)

    def test_ui_sound_observation_hooks_capture_id_and_origin(self):
        sound_source = '#include "cpu.h"\n' + self.patcher.UI_SOUND_ENTRY + '    return;\n}\n'
        play_source = '#include "cpu.h"\n' + self.patcher.UI_PLAY_ENTRY + '    return;\n}\n'
        patched_sound = self.patcher.apply_text("main_ui_sound.c", sound_source)
        patched_play = self.patcher.apply_text("main_ui_play.c", play_source)
        self.assertIn("d3_ui_sound_seen((uint32_t)c->x[0]);", patched_sound)
        self.assertIn("d3_ui_play_seen((uint32_t)c->x[0], c->x[30]);", patched_play)
        self.assertIn(self.patcher.UI_SOUND_DECL, patched_sound)
        self.assertIn(self.patcher.UI_PLAY_DECL, patched_play)
        self.assertTrue(self.patcher._ui_sound_applied)
        self.assertTrue(self.patcher._ui_play_applied)
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher.check_applied()

    def test_world_step_tick_hook_inserts_runtime_marker(self):
        source = '#include "cpu.h"\n' + self.patcher.TICK_ENTRY + '    return;\n}\n'
        patched = self.patcher.apply_text("main_world.c", source)
        self.assertIn("d3_tick_mark();", patched)
        self.assertIn(self.patcher.TICK_DECL, patched)
        self.assertEqual(patched.count(self.patcher.TICK_TAG), 1)
        self.assertTrue(self.patcher._tick_applied)

    def test_world_step_hook_requires_full_generation_coverage(self):
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        with self.assertRaisesRegex(SystemExit, "world-step target was not found"):
            self.patcher.check_applied()

    def test_online_status_hooks_replace_all_six_reference_sites(self):
        for site_id, (anchor, replacement) in enumerate(self.patcher.ONLINE_STATUS_PATCHES, start=1):
            source = '#include "cpu.h"\nvoid f_7000360000(Cpu *c) {\n' + anchor + '}\n'
            patched = self.patcher.apply_text(f"main_status_{site_id}.c", source)
            self.assertIn(replacement, patched)
            self.assertIn(self.patcher.ONLINE_STATUS_DECL, patched)
        self.assertEqual(self.patcher._online_status_applied, set(range(1, 7)))
        self.assertEqual(self.patcher._online_status_counts, {i: 1 for i in range(1, 7)})
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher.check_applied()

    def test_online_status_hooks_require_all_reference_sites(self):
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 6))
        with self.assertRaisesRegex(SystemExit, r"online status target\(s\) \[6\]"):
            self.patcher.check_applied()

    def test_menu_patch_requires_full_generation_coverage(self):
        self.patcher._applied = True
        with self.assertRaisesRegex(SystemExit, "menu visibility target was not found"):
            self.patcher.check_applied()

    def test_offline_season_patch_rejects_source_label_without_newline_anchor(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000492ef0(Cpu *c) {\n'
            + self.patcher.SOURCE_LABEL + self.patcher.TARGET_LABEL + '\n}\n'
        )
        with self.assertRaisesRegex(SystemExit, "SeasonDropUnlock1 source anchor is incomplete or ambiguous"):
            self.patcher.apply_text("main_malformed_drop_anchor.c", source)

    def test_offline_season_patch_uses_target_label_in_same_generated_function(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000492ef0(Cpu *c) {\n'
            '    FN_ENTER(0x7000492ef0ull);\n'
            'L_7000492ef0:;\n'
            '    c->x[30] = 0x7000492ef4ull; f_70004c64b0(c);\n'
            'L_7000492f04:;\n'
            '    return;\n'
            '}\n'
        )
        patched = self.patcher.apply_text("main_000.c", source)
        self.assertIn("if (d3_mods_season() > 0) { goto L_7000492f04; }", patched)
        self.assertEqual(patched.count(self.patcher.TAG), 1)
        self.assertIn(self.patcher.SEASON_DECL, patched)
        misplaced_label = patched.replace(self.patcher.SOURCE_LABEL + "\n", "", 1)
        misplaced_label += "void f_7000493000(Cpu *c) {\n" + self.patcher.SOURCE_LABEL + "\n}\n"
        with self.assertRaisesRegex(SystemExit, "already-patched SeasonDropUnlock1 escaped its verified function"):
            self.patcher.apply_text("main_moved_source_label.c", misplaced_label)
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher.check_applied()

    def test_offline_season_replay_rejects_insertion_moved_from_source_label(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000492ef0(Cpu *c) {\n'
            'L_7000492ef0:;\n'
            '    c->x[30] = 0x7000492ef4ull; f_70004c64b0(c);\n'
            'L_7000492f04:;\n'
            '    return;\n}\n'
        )
        patched = self.patcher.apply_text("main_drop1_replay_source.c", source)
        misplaced = patched.replace(self.patcher.INSERT, "", 1).replace(
            'L_7000492f04:;\n', 'L_7000492f04:;\n' + self.patcher.INSERT, 1
        )
        with self.assertRaisesRegex(SystemExit, "insertion moved from its verified source label"):
            self.patcher.apply_text("main_drop1_replay_moved.c", misplaced)

    def test_offline_season_replay_rejects_duplicate_target_label(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000492ef0(Cpu *c) {\n'
            'L_7000492ef0:;\n'
            '    c->x[30] = 0x7000492ef4ull; f_70004c64b0(c);\n'
            'L_7000492f04:;\n'
            '    return;\n}\n'
        )
        patched = self.patcher.apply_text("main_drop_target.c", source)
        mutated = patched.replace('    return;\n', self.patcher.TARGET_LABEL + '\n    return;\n', 1)
        with self.assertRaisesRegex(SystemExit, "already-patched SeasonDropUnlock1 labels are missing or duplicated"):
            self.patcher.apply_text("main_duplicate_drop_target.c", mutated)

    def test_offline_season_entry_hooks_and_challenge_signin_compatibility(self):
        for hook_id, entry, insertion, tag in self.patcher.SEASON_ENTRY_PATCHES:
            source = '#include "cpu.h"\n' + entry + '    return;\n}\n'
            patched = self.patcher.apply_text(f"main_season_{hook_id}.c", source)
            self.assertIn(insertion, patched)
            self.assertEqual(patched.count(tag), 1)
            self.assertIn(self.patcher.SEASON_DECL, patched)
            if hook_id == 1:
                self.assertIn("if (d3_mods_offline_online())", insertion)
            else:
                self.assertIn("if (d3_mods_season() > 0)", insertion)
        self.assertEqual(self.patcher._season_entries_applied, {1, 2})
        self.assertEqual(self.patcher._season_entries_counts, {1: 1, 2: 1})
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._season_entries_applied = {1, 2}
        self.patcher._season_init_applied = True
        self.patcher._season_created_applied = True
        self.patcher._season_confirm_applied = True
        self.patcher._season_drop2_applied = True
        self.patcher._game_common_gate_applied = True
        self.patcher._season_service_applied = {1, 2}
        self.patcher._instant_enchant_applied = True
        self.patcher._instant_craft_applied = True
        self.patcher.check_applied()

    def test_preexisting_season_entry_tags_are_validated_in_their_function(self):
        cases = [
            (hook_id, entry, insertion, tag, "season entry")
            for hook_id, entry, insertion, tag in self.patcher.SEASON_ENTRY_PATCHES
        ] + [
            (hook_id, entry, insertion, tag, "season service hook")
            for hook_id, entry, insertion, tag in self.patcher.SEASON_SERVICE_PATCHES
        ]
        for hook_id, entry, insertion, tag, label in cases:
            with self.subTest(label=label, hook_id=hook_id):
                original = '#include "cpu.h"\n' + entry + "    return;\n}\n"
                patched = self.patcher.apply_text("main_fresh.c", original)
                self.assertIn(entry + insertion, patched)
                valid = '#include "cpu.h"\n' + self.patcher.SEASON_DECL + entry + insertion + "    return;\n}\n"
                self.assertEqual(self.patcher.apply_text("main_patched.c", valid), valid)
                misplaced = (
                    '#include "cpu.h"\n' + self.patcher.SEASON_DECL + entry + "    return;\n}\n"
                    + "void f_7000000000(Cpu *c) {\n    " + tag + "\n}\n"
                )
                with self.assertRaisesRegex(SystemExit, "already-patched .* duplicated or incomplete"):
                    self.patcher.apply_text("main_misplaced.c", misplaced)

    def test_preexisting_simple_patch_tags_must_stay_in_target_functions(self):
        cases = (
            (self.patcher.MENU_SOURCE, self.patcher.MENU_INSERT, self.patcher.MENU_TAG, self.patcher.MENU_DECL, "menu visibility"),
            (self.patcher.MENU_LABEL_SOURCE, self.patcher.MENU_LABEL_INSERT, self.patcher.MENU_LABEL_TAG, self.patcher.MENU_LABEL_DECL, "menu label"),
            (self.patcher.INFLATE_ENTRY, self.patcher.INFLATE_INSERT, self.patcher.INFLATE_TAG, self.patcher.INFLATE_DECL, "inflate_fast"),
            (self.patcher.TICK_ENTRY, self.patcher.TICK_INSERT, self.patcher.TICK_TAG, self.patcher.TICK_DECL, "world-step marker"),
            (self.patcher.UI_SOUND_ENTRY, self.patcher.UI_SOUND_INSERT, self.patcher.UI_SOUND_TAG, self.patcher.UI_SOUND_DECL, "UI sound-ID"),
            (self.patcher.UI_PLAY_ENTRY, self.patcher.UI_PLAY_INSERT, self.patcher.UI_PLAY_TAG, self.patcher.UI_PLAY_DECL, "UI sound-play"),
        )
        for entry, insertion, tag, declaration, label in cases:
            with self.subTest(label=label):
                newline = "" if entry.endswith("\n") else "\n"
                source = '#include "cpu.h"\n' + entry + newline + "    return;\n}\n"
                patched = self.patcher.apply_text("main_fresh.c", source)
                self.assertIn(insertion, patched)
                self.assertEqual(self.patcher.apply_text("main_replay.c", patched), patched)
                for mutated in (patched.replace(declaration, "", 1), patched.replace(declaration, declaration * 2, 1)):
                    with self.subTest(label=label, declaration="mutated"):
                        with self.assertRaisesRegex(SystemExit, "declaration is missing or duplicated"):
                            self.patcher.apply_text("main_bad_replay_decl.c", mutated)
                misplaced = (
                    '#include "cpu.h"\n' + entry + newline + "    return;\n}\n"
                    + "void f_7000000000(Cpu *c) {\n" + insertion + "}\n"
                )
                with self.assertRaisesRegex(SystemExit, "escaped its verified function"):
                    self.patcher.apply_text("main_misplaced.c", misplaced)

    def test_offline_season_entry_coverage_requires_both_hooks(self):
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1, 2}
        self.patcher._online_status_applied = set(range(1, 7))
        self.patcher._map_hints_applied = 4
        self.patcher._inflate_applied = True
        self.patcher._inflate_check_applied = True
        self.patcher._tick_applied = True
        self.patcher._ui_sound_applied = True
        self.patcher._ui_play_applied = True
        self.patcher._season_entries_applied = {1}
        with self.assertRaisesRegex(SystemExit, r"offline-season entry hook\(s\) \[2\]"):
            self.patcher.check_applied()

    def test_patch_refuses_missing_or_cross_function_target_label(self):
        source = (
            '#include "cpu.h"\n'
            'void f_7000492ef0(Cpu *c) {\n'
            'L_7000492ef0:;\n'
            '}\n'
            'void f_7000492f04(Cpu *c) {\n'
            'L_7000492f04:;\n'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "same generated function"):
            self.patcher.apply_text("main_000.c", source)

    def test_patcher_rejects_duplicate_boolean_coverage_targets(self):
        fields = (
            "_applied", "_menu_applied", "_menu_label_applied", "_season_confirm_applied", "_season_drop2_applied",
            "_inflate_applied", "_inflate_check_applied", "_tick_applied", "_ui_sound_applied", "_ui_play_applied",
        )
        for field in fields:
            with self.subTest(field=field):
                self._mark_all_required_coverage()
                setattr(self.patcher, field, 2)
                with self.assertRaisesRegex(SystemExit, "coverage is 2, expected exactly one"):
                    self.patcher.check_applied()

    def test_patcher_requires_target_to_be_seen_for_full_generation(self):
        with self.assertRaisesRegex(SystemExit, "target was not found"):
            self.patcher.check_applied()


if __name__ == "__main__":
    unittest.main()



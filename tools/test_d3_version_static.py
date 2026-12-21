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

    def test_local_nso_must_match_expected_id(self):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            main = Path(directory) / "main"
            main.write_bytes(nso_header(bytes.fromhex(EXPECTED_IDS["d3_2_7_6"])))
            self.assertIn("matched", check_main_nso(main, EXPECTED_IDS["d3_2_7_6"]))
            with self.assertRaisesRegex(CheckError, "does not match"):
                check_main_nso(main, EXPECTED_IDS["d3_2_7_7"])


class WorkspaceChecks(unittest.TestCase):
    def test_checked_in_sources_pass_static_regressions(self):
        results = check_sources(ROOT)
        self.assertEqual(len(results), 3)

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
        self.assertIn("guest_call(c, d3_channelcontrol_setvolume())", source)
        mapping = json.loads((ROOT / "addr_map_277_to_276.json").read_text(encoding="utf-8"))
        rows = {row.get("address_277", "").lower(): row for row in mapping["entries"]}
        for source_offset, target_offset in (("0x31c1a0", "0x31c1a0"), ("0xa4d720", "0xa4d620"), ("0xa4e050", "0xa4df50")):
            self.assertEqual(rows[source_offset]["address_276"].lower(), target_offset)
            self.assertEqual(rows[source_offset]["match_method"], "ida_semantic_context")
            self.assertIn("ida_verified_music_volume_276.json", rows[source_offset]["cross_checks"]["ida_276_277"])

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

    def test_276_offline_challenge_rift_hook_is_explicit_and_covered(self):
        import d3_gen_patch_276
        self.assertEqual(d3_gen_patch_276.MOD_ENTRIES, {0x66b10, 0x4edc0, 0x185aa0, 0x185f70, 0x4b8430, 0x4f9720, 0x489210, 0x503cf0, 0x5281b0, 0x775bd0, 0x7763e0, 0x8db430, 0x8127a0, 0x96b3c0, 0x6a4a20, 0x6a5480, 0x4acd00, 0x4acc30, 0x4ace80, 0x4aca90, 0x8a4640})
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
        self.assertIn("if (game_is_d3_276()) fn = fn == F_BOOL_SET_277 ? F_BOOL_SET_276 : F_U32_SET_276;", source)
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
        self.assertIn("MOD_ENTRIES = {0x066b10, 0x4edc0, 0x185aa0, 0x185f70, 0x4b8430, 0x4f9720, 0x489210, 0x503cf0, 0x5281b0, 0x775bd0, 0x7763e0, 0x8db430, 0x8127a0, 0x96b3c0, 0x6a4a20, 0x6a5480, 0x4acd00, 0x4acc30, 0x4ace80, 0x4aca90, 0x8a4640}", patcher)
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
        entry276 = runtime.split("if (game_is_d3_276()) {", 1)[1].split("if (getenv(\"D3_TEST_RIFT_CLOSE\"))", 1)[0]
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
        d3_gen_patch_276._season_init_applied = 0
        d3_gen_patch_276._season_created_applied = 0
        d3_gen_patch_276._season_confirm_applied = False
        d3_gen_patch_276._season_drop2_applied = False
        d3_gen_patch_276._game_common_gate_applied = 0
        d3_gen_patch_276._season_service_applied = set()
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
        d3_gen_patch_276._online_status_applied = set()
        d3_gen_patch_276._map_hints_applied = 0
        d3_gen_patch_276._inflate_applied = False
        d3_gen_patch_276._inflate_check_applied = False
        d3_gen_patch_276._tick_applied = False
        d3_gen_patch_276._ui_sound_applied = False
        d3_gen_patch_276._ui_play_applied = False
        self.patcher = d3_gen_patch_276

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
            '}\n'
        )
        patched = self.patcher.apply_text("main_117.c", source)
        self.assertIn("if (!d3_mods_season_confirm(c) && COND_NE(c)) { goto L_7000351cec; }", patched)
        self.assertIn(self.patcher.SEASON_CONFIRM_TAG, patched)
        self.assertIn(self.patcher.SEASON_CONFIRM_DECL, patched)
        self.assertTrue(self.patcher._season_confirm_applied)

    def test_offline_season_confirm_callback_requires_exact_condition(self):
        wrong = (
            '#include "cpu.h"\n'
            'void f_7000351cb0(Cpu *c) {\n'
            '    if (COND_EQ(c)) { goto L_7000351cec; }\n'
            '}\n'
        )
        with self.assertRaisesRegex(SystemExit, "season-confirmation condition is missing or ambiguous"):
            self.patcher.apply_text("main_117.c", wrong)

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

    def test_options_tab_hooks_require_both_sites(self):
        self.patcher._applied = True
        self.patcher._menu_applied = True
        self.patcher._menu_label_applied = True
        self.patcher._menu_button_applied = True
        self.patcher._options_tabs_applied = {1}
        with self.assertRaisesRegex(SystemExit, r"options tab target.*\[2\]"):
            self.patcher.check_applied()

    def test_map_hint_patch_gates_only_four_zoom_prompts_in_six_call_handler(self):
        lrs = self.patcher.MAP_HINT_TARGET_LRS_276 + self.patcher.MAP_HINT_OTHER_LRS_276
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

    def test_map_hint_patch_rejects_missing_zoom_target(self):
        lrs = list(self.patcher.MAP_HINT_TARGET_LRS_276 + self.patcher.MAP_HINT_OTHER_LRS_276)
        lrs.remove(self.patcher.MAP_HINT_TARGET_LRS_276[-1])
        calls = "".join(f"    c->x[30] = 0x{lr:x}ull; f_70001bb550(c);\n" for lr in lrs)
        source = '#include "cpu.h"\n' + self.patcher.MAP_HINT_ENTRY + "\n" + calls + "}\n"
        with self.assertRaisesRegex(SystemExit, "unexpected 2.7.6 map-helper layout"):
            self.patcher.apply_text("main_map.c", source)

    def test_map_hint_patch_rejects_duplicate_call_instruction(self):
        lrs = list(self.patcher.MAP_HINT_TARGET_LRS_276 + self.patcher.MAP_HINT_OTHER_LRS_276)
        lrs[-1] = lrs[0]
        calls = "".join(f"    c->x[30] = 0x{lr:x}ull; f_70001bb550(c);\n" for lr in lrs)
        source = '#include "cpu.h"\n' + self.patcher.MAP_HINT_ENTRY + "\n" + calls + "}\n"
        with self.assertRaisesRegex(SystemExit, "unexpected 2.7.6 map-helper layout"):
            self.patcher.apply_text("main_map.c", source)

    def test_map_hint_patch_rejects_unexpected_sixth_helper(self):
        lrs = list(self.patcher.MAP_HINT_TARGET_LRS_276 + self.patcher.MAP_HINT_OTHER_LRS_276)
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

    def test_patcher_requires_target_to_be_seen_for_full_generation(self):
        with self.assertRaisesRegex(SystemExit, "target was not found"):
            self.patcher.check_applied()


if __name__ == "__main__":
    unittest.main()



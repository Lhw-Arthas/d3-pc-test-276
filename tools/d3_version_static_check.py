"""Static regression checks for Diablo III build-ID recognition and version selection.

This checks source invariants and, when supplied, local ExeFS main NSO headers. It does not
import the game generator, generate code, or claim that 2.7.6 runtime mappings are complete.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

BUILD_ID_BYTES = 20
NSO_BUILD_ID_FIELD_BYTES = 32
NSO_HEADER_BYTES = 0x60
NSO_BUILD_ID_OFFSET = 0x40
EXPECTED_IDS = {
    "d3_2_7_6": "9B9E182991F3F5B5F21746646854FA803B6D39A5",
    "d3_2_7_7": "2607A74F5DF7754CC0357B5DF7E496931355D8CA",
}


class CheckError(ValueError):
    """A static invariant or supplied NSO header did not pass validation."""


def parse_build_id_hex(value: str) -> bytes:
    """Parse the 20-byte (40 hex digit) ID used by runtime/game_addresses.c."""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", value):
        raise CheckError("build ID must contain exactly 40 hexadecimal digits (20 bytes)")
    return bytes.fromhex(value)


def read_nso_build_id(header: bytes) -> bytes:
    """Read the 20-byte build ID from a complete NSO header; field is 32 bytes at 0x40."""
    if len(header) < NSO_HEADER_BYTES:
        raise CheckError(f"truncated NSO header: need at least 0x{NSO_HEADER_BYTES:x} bytes")
    if header[:4] != b"NSO0":
        raise CheckError("invalid NSO magic (expected NSO0)")
    field = header[NSO_BUILD_ID_OFFSET:NSO_BUILD_ID_OFFSET + NSO_BUILD_ID_FIELD_BYTES]
    if len(field) != NSO_BUILD_ID_FIELD_BYTES:
        raise CheckError("truncated NSO build-ID field")
    # NSO reserves 32 bytes for the field; this project's IDs are 20-byte SHA-1 values.
    return field[:BUILD_ID_BYTES]


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CheckError(f"cannot read {path}: {exc}") from exc


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise CheckError(message)


def check_sources(workspace: Path) -> list[str]:
    """Check current D3 IDs, source-level NSO parsing and fail-closed ordering."""
    runtime_c = _read(workspace / "runtime/game_addresses.c")
    runtime_h = _read(workspace / "runtime/game_addresses.h")
    setup_c = _read(workspace / "runtime/d3_setup.c")
    gen_py = _read(workspace / "tools/gen.py")
    patch_276_py = _read(workspace / "tools/d3_gen_patch_276.py")
    makefile = _read(workspace / "Makefile")
    lasgen_spec = _read(workspace / "tools/lasgen.spec")
    mods_h = _read(workspace / "runtime/hle/d3_mods.h")
    mods_c = _read(workspace / "runtime/hle/d3_mods.c")
    inflate_c = _read(workspace / "runtime/hle/d3_inflate.c")
    clock_c = _read(workspace / "runtime/hle/d3_clock.c")
    nso_py = _read(workspace / "tools/nso.py")

    d3_entries = re.findall(
        r'\{\s*"(d3_2_7_[67])"\s*,\s*"[^"]*"\s*,\s*"([0-9A-Fa-f]+)"\s*,\s*&ga_d3_zero\s*\}',
        runtime_c,
    )
    _check(dict(d3_entries) == EXPECTED_IDS, "runtime/game_addresses.c D3 build-ID table differs from expected full IDs")
    _check(all(len(build_id) == 40 for _, build_id in d3_entries), "runtime D3 IDs must be full 40-digit IDs")

    # Public D3 predicates must each have a header declaration and one C definition.
    for name in ("game_is_d3", "game_is_d3_276", "game_is_d3_277"):
        _check(bool(re.search(rf"\bbool\s+{name}\s*\(\s*void\s*\)\s*;", runtime_h)),
               f"missing version API declaration: {name}")
        _check(len(re.findall(rf"\bbool\s+{name}\s*\(\s*void\s*\)\s*\{{", runtime_c)) == 1,
               f"version API definition missing or duplicated: {name}")

    # Runtime reads 0x60 bytes from the file start, checks NSO0, then copies 20 bytes at +0x40.
    _check(bool(re.search(r"uint8_t\s+hdr\s*\[\s*0x60\s*\]", runtime_c)), "runtime NSO header read must cover 0x60 bytes")
    _check(bool(re.search(r"fread\s*\(\s*hdr\s*,\s*1\s*,\s*sizeof\s+hdr\s*,\s*f\s*\)\s*==\s*sizeof\s+hdr\s*&&\s*!memcmp\s*\(\s*hdr\s*,\s*\"NSO0\"\s*,\s*4\s*\)", runtime_c)),
           "runtime must reject short headers and invalid NSO magic")
    _check(bool(re.search(r"memcpy\s*\(\s*id\s*,\s*hdr\s*\+\s*0x40\s*,\s*20\s*\)", runtime_c)),
           "runtime must use the first 20 bytes of the 32-byte NSO build-ID field")

    # Python's parser sees the 32-byte header field, then strips zero padding; it must not truncate to 20 field bytes.
    _check(bool(re.search(r"self\.build_id\s*=\s*raw\[0x40:0x60\]\.rstrip\(b'\\0'\)\.hex\(\)", nso_py)),
           "tools/nso.py build-ID extraction no longer covers the 32-byte NSO field")
    _check("D3_MAIN_BUILD_ID = '" + EXPECTED_IDS["d3_2_7_7"] + "'" in gen_py,
           "tools/gen.py must retain the full 2.7.7 build ID")
    _check("D3_MAIN_BUILD_ID_276 = '" + EXPECTED_IDS["d3_2_7_6"] + "'" in gen_py,
           "tools/gen.py must register the full 2.7.6 main build ID")
    _check(bool(re.search(r"d3_276\s*=\s*args\.name\s*==\s*'main'\s*and\s*m\.nso\.build_id\.upper\(\)\s*==\s*D3_MAIN_BUILD_ID_276", gen_py)),
           "tools/gen.py must route only the exact 2.7.6 build ID to its patcher")
    _check(bool(re.search(r"d3_277\s*=\s*args\.name\s*==\s*'main'\s*and\s*m\.nso\.build_id\.upper\(\)\.startswith\(D3_MAIN_BUILD_ID\)", gen_py)),
           "tools/gen.py 2.7.7 D3 routing changed; inspect before accepting")
    _check("import d3_gen_patch_276" in gen_py and "D3_MAIN_BUILD_ID_276 if d3_276 else D3_MAIN_BUILD_ID" in gen_py,
           "tools/gen.py must load and stamp the 2.7.6 patcher independently")
    route = re.search(r"if d3_276:(?P<body>.*?)\n    elif args\.name == 'main':", gen_py, re.S)
    _check(route is not None, "tools/gen.py D3 2.7.6/2.7.7 patcher branches are missing")
    if route:
        branches = re.split(r"\n        else:\n", route.group("body"), maxsplit=1)
        _check(len(branches) == 2, "tools/gen.py D3 patcher branches are not separated")
        if len(branches) == 2:
            patch_276_branch, patch_277_branch = branches
            _check("import d3_gen_patch_276" in patch_276_branch and
                   "RANDO_CODE, VARIANT_FN, D3_ENTRY = {}, 'd3_mods_word', set(d3_gen_patch_276.MOD_ENTRIES)" in patch_276_branch and
                   "D3_VARIANT_SITES.items()" in patch_276_branch and
                   "expected {orig:#010x}" in patch_276_branch and
                   "MOD_VARIANTS" not in patch_276_branch,
                   "2.7.6 patcher must use its isolated, individually verified variants and entry hooks")
            _check("MOD_ENTRIES = {0x066b10, 0x4edc0, 0x185aa0, 0x185f70, 0x4b8430, 0x4f9720, 0x489210, 0x503cf0, 0x5281b0, 0x775bd0, 0x7763e0, 0x8db430, 0x8127a0, 0x96b3c0, 0x6a4a20, 0x6a5480, 0x4acd00, 0x4acc30, 0x4ace80, 0x4aca90, 0x8a4640}" in patch_276_py and
                   "2.7.6 D3 entry-hook targets were not found" in gen_py and
                   "m.base + off not in starts" in gen_py,
                   "2.7.6 D3 entry-hook targets must be explicit and fail closed if a function entry is missing")
            _check("import d3_gen_patch" in patch_277_branch and
                   "set(d3_gen_patch.MOD_ENTRIES)" in patch_277_branch and
                   "d3_gen_patch.MOD_VARIANTS.items()" in patch_277_branch,
                   "2.7.7 variant and entry-hook behavior must remain in its original branch")

    _check(f'BUILD_ID = "{EXPECTED_IDS["d3_2_7_6"]}"' in patch_276_py,
           "2.7.6 patcher must guard its expected build ID")
    craft_evidence = json.loads(_read(workspace / "ida_verified_blacksmith_craft_276.json"))
    craft_site = craft_evidence.get("site", {})
    _check(craft_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
           craft_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
           craft_evidence.get("analysis_base") == "0x7100000000" and
           craft_site.get("offset_277", "").lower() == "0x40fa20" and
           craft_site.get("ida_va_277", "").lower() == "0x710040fa20" and
           craft_site.get("offset_276", "").lower() == "0x40f9b0" and
           craft_site.get("ida_va_276", "").lower() == "0x710040f9b0" and
           craft_site.get("instruction_277") == "ADD W8, W8, #0x96" and
           craft_site.get("instruction_276") == "ADD W8, W8, #0x96" and
           craft_site.get("original_word_277") == "0x11025908" and
           craft_site.get("original_word_276") == "0x11025908" and
           craft_site.get("replacement_word") == "0x11001508" and
           "offsets_patch_only.inl:168" in craft_evidence.get("cross_checks", {}).get("d3hack", {}).get("source", ""),
           "blacksmith instant-craft mapping must bind both build IDs, instruction context and d3hack evidence")
    pause_evidence = json.loads(_read(workspace / "ida_verified_pause_menu_276.json"))
    pause_sites = pause_evidence.get("sites", [])
    pause_expected = {
        ("0x21f55c", 2, "Console:NetworkOptions"),
        ("0x21f610", 4, "Console:Challenges"),
        ("0x21f65c", 5, "Console:Leaderboards"),
        ("0x21f6a4", 6, "ConsoleSeasonJourney:Title"),
        ("0x21f704", 9, "Console:ConnectToDemonwareSwitch"),
    }
    _check(pause_evidence.get("build_ids", {}).get("2.7.6") == EXPECTED_IDS["d3_2_7_6"] and
           pause_evidence.get("build_ids", {}).get("2.7.7") == EXPECTED_IDS["d3_2_7_7"] and
           pause_evidence.get("analysis_base") == "0x7100000000" and
           pause_evidence.get("function", {}).get("module_offset", "").lower() == "0x21f480" and
           len(pause_sites) == 5 and
           {(site.get("offset_276", "").lower(), site.get("menu_id"), site.get("label")) for site in pause_sites} == pause_expected and
           all(site.get("offset_276", "").lower() == site.get("offset_277", "").lower() and
               int(site["ida_va_276"], 16) == 0x7100000000 + int(site["offset_276"], 16) for site in pause_sites) and
           "not claimed" in pause_evidence.get("cross_checks", {}).get("d3_pc_test", "") and
           "not claimed" in pause_evidence.get("cross_checks", {}).get("d3hack", ""),
           "pause-menu evidence must bind the five IDs/labels across the two exact main builds without overstating sources")
    address_mapping = json.loads(_read(workspace / "addr_map_277_to_276.json"))
    mapping_rows = {row.get("address_277", "").lower(): row for row in address_mapping.get("entries", [])}
    _check(all(mapping_rows.get(offset, {}).get("address_276", "").lower() == offset and
               mapping_rows.get(offset, {}).get("match_method") == "ida_semantic_context" and
               "ida_verified_pause_menu_276.json" in mapping_rows.get(offset, {}).get("cross_checks", {}).get("ida_276_277", [])
               for offset, _, _ in pause_expected),
           "all pause-menu return offsets must be marked as two-build semantic mappings")
    closing_evidence = json.loads(_read(workspace / "ida_verified_f_closing_276.json"))
    closing_row = mapping_rows.get("0x8db530", {})
    _check(closing_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
           closing_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
           closing_evidence.get("site", {}).get("offset_277", "").lower() == "0x8db530" and
           closing_evidence.get("site", {}).get("offset_276", "").lower() == "0x8db430" and
           closing_evidence.get("site", {}).get("referencing_table_slot_offset", "").lower() == "0x10ffa40" and
           "same table slot" in closing_evidence.get("cross_checks", {}).get("ida_276_277", "") and
           closing_row.get("address_276", "").lower() == "0x8db430" and
           closing_row.get("confidence_status") == "unique" and
           closing_row.get("match_method") == "ida_semantic_context" and
           "ida_verified_f_closing_276.json" in closing_row.get("cross_checks", {}).get("ida_276_277", []),
           "F_CLOSING mapping must bind its two-build semantic/table-slot evidence")
    wait_evidence = json.loads(_read(workspace / "ida_verified_f_wait_276.json"))
    wait_row = mapping_rows.get("0x8a4740", {})
    _check(wait_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
           wait_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
           wait_evidence.get("analysis_base") == "0x7100000000" and
           wait_evidence.get("site", {}).get("offset_277", "").lower() == "0x8a4740" and
           wait_evidence.get("site", {}).get("offset_276", "").lower() == "0x8a4640" and
           wait_evidence.get("site", {}).get("function_size_277", "").lower() == "0xb0" and
           wait_evidence.get("site", {}).get("function_size_276", "").lower() == "0xb0" and
           wait_evidence.get("site", {}).get("referencing_table_slot_offset", "").lower() == "0x10fd448" and
           "same main+0x10FD448" in wait_evidence.get("cross_checks", {}).get("ida_276_277", "") and
           wait_row.get("address_276", "").lower() == "0x8a4640" and
           wait_row.get("confidence_status") == "unique" and
           wait_row.get("match_method") == "ida_semantic_context" and
           any("ida_verified_f_wait_276.json" in item for item in wait_row.get("cross_checks", {}).get("ida_276_277", [])),
           "F_WAIT mapping must bind paired LuaWait semantics and its two-build table slot")
    warp_evidence = json.loads(_read(workspace / "ida_verified_player_warp_276.json"))
    warp_row = mapping_rows.get("0x8c18d0", {})
    _check(warp_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
           warp_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
           warp_evidence.get("site", {}).get("offset_277", "").lower() == "0x8c18d0" and
           warp_evidence.get("site", {}).get("offset_276", "").lower() == "0x8c17d0" and
           warp_evidence.get("site", {}).get("referencing_table_slot_offset", "").lower() == "0x10fe770" and
           "same main+0x10FE770" in warp_evidence.get("cross_checks", {}).get("ida_276_277", "") and
           warp_row.get("address_276", "").lower() == "0x8c17d0" and
           warp_row.get("confidence_status") == "unique" and
           warp_row.get("match_method") == "ida_semantic_context" and
           "ida_verified_player_warp_276.json" in warp_row.get("cross_checks", {}).get("ida_276_277", []),
           "PlayerWarpToWaypoint mapping must bind its two-build semantic/table-slot evidence")
    pubfile_evidence = json.loads(_read(workspace / "ida_verified_pubfile_done_276.json"))
    pubfile_row = mapping_rows.get("0x70850", {})
    _check(pubfile_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
           pubfile_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
           pubfile_evidence.get("site", {}).get("offset_277", "").lower() == "0x70850" and
           pubfile_evidence.get("site", {}).get("offset_276", "").lower() == "0x70850" and
           pubfile_evidence.get("site", {}).get("caller_callback_setup_offset", "").lower() == "0x66b90" and
           pubfile_evidence.get("site", {}).get("alternate_candidate_offset_276", "").lower() == "0x70ec0" and
           "same main+0x66B90" in pubfile_evidence.get("cross_checks", {}).get("ida_276_277", "") and
           pubfile_row.get("address_276", "").lower() == "0x70850" and
           pubfile_row.get("confidence_status") == "unique" and
           pubfile_row.get("match_method") == "ida_semantic_context" and
           "ida_verified_pubfile_done_276.json" in pubfile_row.get("cross_checks", {}).get("ida_276_277", []),
           "publisher-file callback mapping must bind its two-build semantic/site evidence")
    volume_evidence = json.loads(_read(workspace / "ida_verified_music_volume_276.json"))
    volume_rows = {row.get("address_277", "").lower(): row for row in address_mapping.get("entries", [])}
    volume_sites = volume_evidence.get("sites", {})
    _check(volume_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
           volume_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
           volume_sites.get("music_group_setup", {}).get("offset_277", "").lower() == "0x31c1a0" and
           volume_sites.get("music_group_setup", {}).get("offset_276", "").lower() == "0x31c1a0" and
           volume_sites.get("channelcontrol_setvolume_wrapper", {}).get("offset_277", "").lower() == "0xa4d720" and
           volume_sites.get("channelcontrol_setvolume_wrapper", {}).get("offset_276", "").lower() == "0xa4d620" and
           volume_sites.get("channelcontrol_setvolume_impl", {}).get("offset_277", "").lower() == "0xa4e050" and
           volume_sites.get("channelcontrol_setvolume_impl", {}).get("offset_276", "").lower() == "0xa4df50" and
           "same main+0x31C1A0" in volume_evidence.get("cross_checks", {}).get("ida_276_277", "") and
           all(volume_rows.get(source, {}).get("address_276", "").lower() == target and
               volume_rows.get(source, {}).get("match_method") == "ida_semantic_context" and
               "ida_verified_music_volume_276.json" in volume_rows.get(source, {}).get("cross_checks", {}).get("ida_276_277", [])
               for source, target in (("0x31c1a0", "0x31c1a0"), ("0xa4d720", "0xa4d620"), ("0xa4e050", "0xa4df50"))),
           "music-volume mappings must bind two-build IDA evidence and version-specific call targets")
    volume_c = _read(workspace / "runtime/hle/d3_volume.c")
    _check("D3_CHANNELCONTROL_SETVOLUME_276 0x7000a4df50ull" in volume_c and
           "D3_CHANNELCONTROL_SETVOLUME_277 0x7000a4e050ull" in volume_c and
           "return game_is_d3_276() ? D3_CHANNELCONTROL_SETVOLUME_276 : D3_CHANNELCONTROL_SETVOLUME_277;" in volume_c and
           "guest_call(c, d3_channelcontrol_setvolume())" in volume_c,
           "music volume HLE must route ChannelControl::setVolume by D3 build")
    ui_play_runtime = _read(workspace / "runtime/hle/d3_menu.c")
    _check("D3_UI_PLAY_277 0x7000315e20ull" in ui_play_runtime and
           "D3_UI_PLAY_276 0x7000315e10ull" in ui_play_runtime and
           "return game_is_d3_276() ? D3_UI_PLAY_276 : D3_UI_PLAY_277;" in ui_play_runtime and
           "guest_call(c, d3_ui_play_target());" in ui_play_runtime and
           mapping_rows.get("0x315e20", {}).get("address_276", "").lower() == "0x315e10",
           "UI sound-play HLE must route the 2.7.6 guest target")
    pause_runtime = _read(workspace / "runtime/hle/d3_menu.c")
    _check('PAUSE_MENU_ENTRY = "void f_700021f480(Cpu *c) {"' in patch_276_py and
           "PAUSE_MENU_PATCHES_276 = tuple(" in patch_276_py and
           "int d3_pause_entry_shown(int id);" in patch_276_py and
           "pause-menu site {hook_id} call anchor is missing or ambiguous" in patch_276_py and
           "pause-menu site {hook_id} has an unexpected generated layout/function" in patch_276_py and
           "pause-menu coverage missing=" in patch_276_py and
           "expected exactly sites {sorted(expected_pause_sites)}" in patch_276_py and
           "d3_pause_entry_shown(int id)" in pause_runtime,
           "pause-menu patches must use the verified function, helper, and complete fail-closed coverage")
    _check("D3_VARIANT_SITES = {" in patch_276_py and
           "0x9E3250: (0x1E380018, (0x52800018,))" in patch_276_py and
           "0x7396D0: (0x1E28CD20, (0x1E2703E0,))" in patch_276_py and
           "0x40F9B0: (0x11025908, (0x11001508,))" in patch_276_py and
           "0x8874D0: (0xD101C3FF, (0xD65F03C0,))" in patch_276_py and
           "0x1DCFA4: (0x1101E108, (0x11000508,))" in patch_276_py and
           "0x349B98:" in patch_276_py and "0x7DF958:" in patch_276_py and
           "0x1BD07C:" in patch_276_py and "0x358A78:" in patch_276_py and
           "def note_variant_applied(offset: int)" in patch_276_py and
           "unexpected instruction-variant site" in patch_276_py and
           "instruction-variant coverage missing=" in patch_276_py and
           "expected every registered site exactly once" in patch_276_py and
           "if D3_PATCH and hasattr(D3_PATCH, 'note_variant_applied')" in gen_py,
           "2.7.6 cheat instruction variants must be exact-word checked and generation-covered")
    portal_evidence = json.loads(_read(workspace / "ida_verified_portal_cast_276.json"))
    portal_row = mapping_rows.get("0x9e3350", {})
    _check(portal_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
           portal_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
           portal_evidence.get("analysis_base") == "0x7100000000" and
           portal_evidence.get("site", {}).get("offset_277") == "0x9e3350" and
           portal_evidence.get("site", {}).get("offset_276") == "0x9e3250" and
           portal_evidence.get("site", {}).get("original_word_276") == "0x1e380018" and
           portal_evidence.get("site", {}).get("replacement_word") == "0x52800018" and
           portal_row.get("address_276", "").lower() == "0x9e3250" and
           portal_row.get("confidence_status") == "unique" and
           portal_row.get("match_method") == "exact" and
           "d3hack_main_module_offset" in str(portal_row.get("cross_checks", {}).get("d3hack", [])),
           "2.7.6 portal cheat mapping must bind exact instruction words, both build IDs and d3hack evidence")
    _check("tools/d3_gen_patch_276.py" in makefile and "'d3_gen_patch_276'" in lasgen_spec,
           "2.7.6 patcher must be included in GameLib identity and frozen generator imports")
    _check("int d3_mods_season(void);" in mods_h and bool(re.search(r"int\s+d3_mods_season\s*\(void\)\s*\{", mods_c)) and
           "int d3_mods_offline_online(void);" in patch_276_py and
           bool(re.search(r"int\s+d3_mods_offline_online\s*\(void\)\s*\{", mods_c)),
           "2.7.6 generated patches must call existing season/Challenge-Rift compatibility APIs")
    _check("d3_mods_season() > 0" in patch_276_py and "L_7000492ef0:;" in patch_276_py and
           "L_7000492f04:;" in patch_276_py,
           "2.7.6 SeasonDrop patch must use the validated source/target labels")
    season_init_evidence = json.loads(_read(workspace / "ida_verified_season_init_276.json"))
    _check(season_init_evidence.get("source_build_id") == EXPECTED_IDS["d3_2_7_6"] and
           season_init_evidence.get("analysis_base") == "0x7100000000" and
           season_init_evidence.get("function", {}).get("module_offset", "").lower() == "0x5ff00" and
           season_init_evidence.get("patch_site", {}).get("module_offset", "").lower() == "0x5ff0c" and
           season_init_evidence.get("patch_site", {}).get("ida_va", "").lower() == "0x710005ff0c" and
           season_init_evidence.get("patch_site", {}).get("instruction") == "AND W0, W8, #1" and
           int(season_init_evidence["patch_site"]["generator_guest_address"], 16) ==
           0x7000000000 + int(season_init_evidence["patch_site"]["module_offset"], 16) and
           "[OK/exact]" in season_init_evidence.get("cross_checks", {}).get("d3_pc_test", {}).get("mapping", "") and
           season_init_evidence.get("cross_checks", {}).get("d3hack", {}).get("module_offset", "").lower() == "0x5ff0c",
           "IsSeasonsInitialized evidence must bind the 2.7.6 AND instruction and independent reference records")
    _check('SEASON_INIT_ENTRY = "void f_700005ff00(Cpu *c) {"' in patch_276_py and
           "SEASON_INIT_ANCHOR = SEASON_INIT_PREFIX + SEASON_INIT_ORIGINAL + SEASON_INIT_RETURN" in patch_276_py and
           "SEASON_INIT_PATCHED_ANCHOR = (" in patch_276_py and
           "verified 2.7.6 season-initialization sequence is missing or ambiguous" in patch_276_py and
           "already-patched season-initialization layout is incomplete or ambiguous" in patch_276_py and
           "season-initialization patch tag is duplicated" in patch_276_py and
           "_season_init_applied != 1" in patch_276_py and
           "coverage is {_season_init_applied}, expected exactly one" in patch_276_py,
           "IsSeasonsInitialized generation coverage must fail closed for missing, duplicate and unexpected layouts")
    season_layout_evidence = json.loads(_read(workspace / "ida_verified_season_layout_276.json"))
    created_layout = season_layout_evidence.get("sites", {}).get("season_created", {})
    common_gate_layout = season_layout_evidence.get("sites", {}).get("game_common_gate", {})
    _check(season_layout_evidence.get("source_build_id") == EXPECTED_IDS["d3_2_7_6"] and
           season_layout_evidence.get("analysis_base") == "0x7100000000" and
           season_layout_evidence.get("generator_guest_base") == "0x7000000000" and
           created_layout.get("patch_site", {}).get("module_offset", "").lower() == "0x1bd140" and
           created_layout.get("patch_site", {}).get("ida_va", "").lower() == "0x71001bd140" and
           created_layout.get("patch_site", {}).get("instruction") == "LDR W21, [X8,#0x90]" and
           int(created_layout["patch_site"]["generator_guest_address"], 16) ==
           0x7000000000 + int(created_layout["patch_site"]["module_offset"], 16) and
           common_gate_layout.get("patch_site", {}).get("module_offset", "").lower() == "0x4cacb8" and
           common_gate_layout.get("patch_site", {}).get("ida_va", "").lower() == "0x71004cacb8" and
           common_gate_layout.get("patch_site", {}).get("instruction") == "TBZ W8, #0x12, loc_71004CACCC" and
           "d3-pc-test" in common_gate_layout.get("cross_checks", {}).get("d3_pc_test", {}).get("source", "") and
           "offsets_patch_only.inl:118" in common_gate_layout.get("cross_checks", {}).get("d3hack", {}).get("source", ""),
           "season-created and GameCommonData anchors must retain 2.7.6 IDA and cross-reference evidence")
    _check("SEASON_ENTRY_PATCHES = (" in patch_276_py and
           "void f_7000056b10(Cpu *c)" in patch_276_py and
           "void f_70001bf5f0(Cpu *c)" in patch_276_py and
           "SEASON_INIT_TAG = \"/* d3_gen_patch_276.py: season initialized */\"" in patch_276_py and
           "SEASON_CREATED_ENTRY = \"void f_70001bd030(Cpu *c) {\"" in patch_276_py and
           "SEASON_CREATED_ANCHOR = SEASON_CREATED_ORIGINAL + SEASON_CREATED_SUFFIX" in patch_276_py and
           "SEASON_CREATED_PATCHED_ANCHOR = (" in patch_276_py and
           "SEASON_CREATED_LABEL" not in patch_276_py and
           "verified 2.7.6 season-created sequence is missing or ambiguous" in patch_276_py and
           "already-patched season-created layout is incomplete or ambiguous" in patch_276_py and
           "SetGameParamsForHero season-created target was not found" in patch_276_py and
           "_season_created_applied != 1" in patch_276_py and
           "coverage is {_season_created_applied}, expected exactly one" in patch_276_py and
           "SEASON_CONFIRM_ENTRY = \"void f_7000351cb0(Cpu *c) {\"" in patch_276_py and
           "SEASON_CONFIRM_TAG = \"/* d3_gen_patch_276.py: season confirmation */\"" in patch_276_py and
           "d3_mods_season_confirm(c) && COND_NE(c)" in patch_276_py and
           "hero season-confirmation target was not found" in patch_276_py and
           "_season_confirm_applied" in patch_276_py and
           "SEASON_DROP2_ANCHOR = \"    c->x[30] = 0x700089788cull; f_700050e700(c);\\n\"" in patch_276_py and
           "SEASON_DROP2_TARGET = \"L_70008978f4:;\"" in patch_276_py and
           "d3_mods_season() > 0) { c->x[0] = 1; goto L_70008978f4; }" in patch_276_py and
           "SeasonDropUnlock2 target was not found" in patch_276_py and
           "_season_drop2_applied" in patch_276_py and
           "GAME_COMMON_GATE_ENTRY = \"void f_70004caba0(Cpu *c) {\"" in patch_276_py and
           "GAME_COMMON_GATE_ANCHOR = GAME_COMMON_GATE_CALL + GAME_COMMON_GATE_LOAD + GAME_COMMON_GATE_CONDITION + GAME_COMMON_GATE_SUFFIX" in patch_276_py and
           "GAME_COMMON_GATE_PATCHED_ANCHOR = (" in patch_276_py and
           "GAME_COMMON_GATE_LABEL" not in patch_276_py and
           "verified 2.7.6 GameCommonData seasonal-gate sequence is missing or ambiguous" in patch_276_py and
           "already-patched GameCommonData seasonal gate layout is incomplete or ambiguous" in patch_276_py and
           "GAME_COMMON_GATE_TAG = \"/* d3_gen_patch_276.py: GameCommonData seasonal gate */\"" in patch_276_py and
           "if (d3_mods_season() <= 0)" in patch_276_py and
           "GameCommonData seasonal gate target was not found" in patch_276_py and
           "_game_common_gate_applied != 1" in patch_276_py and
           "coverage is {_game_common_gate_applied}, expected exactly one" in patch_276_py and
           "SEASON_SERVICE_PATCHES = (" in patch_276_py and
           "void f_700072dfa0(Cpu *c) {" in patch_276_py and
           "void f_700072df90(Cpu *c) {" in patch_276_py and
           "d3_mods_season() > 0) { c->x[0] = (uint32_t)d3_mods_season(); return; }" in patch_276_py and
           "_season_service_applied != {1, 2}" in patch_276_py and
           "_season_entries_applied != {1, 2}" in patch_276_py and
           "case 0x7000056b10ull" in mods_c and "case 0x70001bf5f0ull" in mods_c and
           bool(re.search(r"uint32_t\s+d3_mods_season_created\s*\(uint32_t\s+v\)", mods_c)) and
           bool(re.search(r"int\s+d3_mods_season_confirm\s*\(Cpu\s*\*c\)", mods_c)),
           "offline-season hooks must use verified entries, cross-checked anchors and complete fail-closed coverage")
    menu_c = _read(workspace / "runtime/hle/d3_menu.c")
    menu_button_evidence = json.loads(_read(workspace / "ida_verified_menu_button_276.json"))
    _check(menu_button_evidence.get("source_build_id") == EXPECTED_IDS["d3_2_7_6"] and
           menu_button_evidence.get("analysis_base") == "0x7100000000" and
           menu_button_evidence.get("function", {}).get("module_offset", "").lower() == "0x361780" and
           menu_button_evidence.get("selector", {}).get("module_offset", "").lower() == "0x361818" and
           int(menu_button_evidence["selector"]["generator_guest_address"], 16) ==
           0x7000000000 + int(menu_button_evidence["selector"]["module_offset"], 16) and
           menu_button_evidence.get("cross_checks", {}).get("d3_pc_test") == [] and
           menu_button_evidence.get("cross_checks", {}).get("d3hack") == [] and
           "does not independently prove numeric meanings" in menu_button_evidence.get("selector", {}).get("semantic_scope", ""),
           "menu-button IDA evidence must bind to the exact 2.7.6 selector while preserving its cross-check limits")
    _check('MENU_BUTTON_ENTRY = "void f_7000361780(Cpu *c) {"' in patch_276_py and
           "MENU_BUTTON_ID_LOAD = (" in patch_276_py and "MENU_BUTTON_DISPATCH = (" in patch_276_py and
           "MENU_BUTTON_ANCHOR = MENU_BUTTON_ID_LOAD + MENU_BUTTON_DISPATCH" in patch_276_py and
           'MENU_BUTTON_BOUNDS_TARGET = "L_7000361970:;"' in patch_276_py and
           "verified 2.7.6 menu selector/dispatch anchor is missing or ambiguous" in patch_276_py and
           "menu button patch tag is duplicated" in patch_276_py and
           "already-patched menu button layout is incomplete or ambiguous" in patch_276_py and
           "_menu_button_applied != 1" in patch_276_py and
           "coverage is {_menu_button_applied}, expected exactly one" in patch_276_py,
           "2.7.6 menu-button generator coverage must reject missing, duplicate and unexpected selector layouts")
    _check("MENU_SOURCE = \"void f_700035bf80(Cpu *c) {\"" in patch_276_py and
           "d3_menu_hidden((uint32_t)c->x[0], (uint32_t)c->x[1])" in patch_276_py and
           "MENU_LABEL_SOURCE = \"void f_700035bbe0(Cpu *c) {\"" in patch_276_py and
           "d3_menu_label_id((uint32_t)c->x[0])" in patch_276_py and
           "MENU_BUTTON_TARGET = \"L_70003617a4:;\"" in patch_276_py and
           "d3_pc_settings_entry((uint32_t)c->x[8])" in patch_276_py and
           "_menu_applied" in patch_276_py and "_menu_label_applied" in patch_276_py and
           "_menu_button_applied" in patch_276_py and
           "d3_options_tab_shown(1)" in patch_276_py and "d3_options_tab_shown(2)" in patch_276_py and
           "_options_tabs_applied != {1, 2}" in patch_276_py and
           "ONLINE_STATUS_PATCHES = (" in patch_276_py and "set(range(1, 7))" in patch_276_py and
           "d3_online_status_shown()" in patch_276_py and
           "UI_SOUND_ENTRY = \"void f_70004e5e50(Cpu *c) {\\n    FN_ENTER(0x70004e5e50ull);\\n\"" in patch_276_py and
           "UI_PLAY_ENTRY = \"void f_7000315e10(Cpu *c) {\\n    FN_ENTER(0x7000315e10ull);\\n\"" in patch_276_py and
           "d3_ui_sound_seen((uint32_t)c->x[0])" in patch_276_py and
           "d3_ui_play_seen((uint32_t)c->x[0], c->x[30])" in patch_276_py and
           "UI sound-ID target was not found" in patch_276_py and "UI sound-play target was not found" in patch_276_py and
           "MAP_HINT_ENTRY = \"void f_70003e7250(Cpu *c) {\"" in patch_276_py and
           "MAP_HINT_CALL = re.compile(" in patch_276_py and
           "MAP_HINT_TARGET_LRS_276 = (0x70003E740C, 0x70003E7440, 0x70003E7474, 0x70003E74A8)" in patch_276_py and
           "MAP_HINT_OTHER_LRS_276 = (0x70003E73D8, 0x70003E74DC)" in patch_276_py and
           "len(matches) != 6" in patch_276_py and "set(call_lrs) != MAP_HINT_ALL_LRS_276" in patch_276_py and
           "expected six unique verified calls" in patch_276_py and
           "map-hint patch coverage is {applied}, expected four" in patch_276_py and
           "d3_map_zoom_hints()" in patch_276_py and
           bool(re.search(r"int\s+d3_menu_hidden\s*\(uint32_t\s+menu,\s*uint32_t\s+id\)", menu_c)) and
           bool(re.search(r"uint32_t\s+d3_menu_label_id\s*\(uint32_t\s+id\)", menu_c)) and
           bool(re.search(r"int\s+d3_pc_settings_entry\s*\(uint32_t\s+id\)", menu_c)) and
           bool(re.search(r"int\s+d3_options_tab_shown\s*\(int\s+which\)", menu_c)) and
           bool(re.search(r"int\s+d3_online_status_shown\s*\(void\)", menu_c)) and
           bool(re.search(r"int\s+d3_map_zoom_hints\s*\(void\)", menu_c)) and
           bool(re.search(r"void\s+d3_ui_sound_seen\s*\(uint32_t\s+id\)", menu_c)) and
           bool(re.search(r"void\s+d3_ui_play_seen\s*\(uint32_t\s+snd,\s*uint64_t\s+lr\)", menu_c)),
           "2.7.6 menu patches must target corroborated entries and existing runtime APIs")
    _check("INFLATE_ENTRY = \"void f_7000012590(Cpu *c) {\\n    FN_ENTER(0x7000012590ull);\\n\"" in patch_276_py and
           "INFLATE_CHECK_ANCHOR" in patch_276_py and "d3_inflate_fast(c)" in patch_276_py and
           "d3_inflate_check(c)" in patch_276_py and
           bool(re.search(r"bool\s+d3_inflate_fast\s*\(Cpu\s*\*c\)", inflate_c)) and
           bool(re.search(r"void\s+d3_inflate_check\s*\(Cpu\s*\*c\)", inflate_c)),
           "2.7.6 inflate patches must match the validated reference sites and runtime APIs")
    _check("TICK_ENTRY = \"void f_70007b7520(Cpu *c) {\\n    FN_ENTER(0x70007b7520ull);\\n\"" in patch_276_py and
           "d3_tick_mark()" in patch_276_py and
           bool(re.search(r"void\s+d3_tick_mark\s*\(void\)\s*\{", clock_c)),
           "2.7.6 world-step hook must match the exact mapped entry and runtime API")

    for version, build_id in (("276", EXPECTED_IDS["d3_2_7_6"]), ("277", EXPECTED_IDS["d3_2_7_7"])):
        setup_id = re.search(rf'D3_BUILD_ID_{version}\[\]\s*=\s*"([0-9A-Fa-f]+)"', setup_c)
        _check(setup_id is not None and setup_id.group(1).upper() == build_id,
               f"runtime/d3_setup.c must retain the exact 2.7.{version} setup Build ID")
    _check("uint8_t hdr[0x60], id[20]" in setup_c and
           bool(re.search(r'fread\s*\(\s*hdr\s*,\s*1\s*,\s*sizeof\s+hdr\s*,\s*f\s*\)\s*==\s*sizeof\s+hdr\s*&&\s*!memcmp\s*\(\s*hdr\s*,\s*"NSO0"\s*,\s*4\s*\)', setup_c)) and
           "memcpy(id, hdr + 0x40, 20)" in setup_c,
           "runtime/d3_setup.c must validate a complete NSO0 header and read its 20-byte ID at 0x40")
    _check('if (!strcmp(hex, D3_BUILD_ID_276)) return D3_MAIN_276;' in setup_c and
           'if (!strcmp(hex, D3_BUILD_ID_277)) return D3_MAIN_277;' in setup_c and
           'return D3_MAIN_UNSUPPORTED;' in setup_c,
           "D3 setup must select only the two exact known Build IDs and reject all others")
    _check('D3MainVersion existing_version = main_version("extracted/exefs/main");' in setup_c and
           'romfs_complete(existing_version)' in setup_c and
           'romfs_complete(update_version)' in setup_c and
           'rc == 0 && main_version("extracted/exefs/main") == wanted' in setup_c,
           "D3 setup must verify extraction success and version-specific completion on both fresh and cached data")
    _check('D3_ROMFS_BYTES_277' in setup_c and
           'if (version == D3_MAIN_277) return bytes >= D3_ROMFS_BYTES_277;' in setup_c and
           'if (version == D3_MAIN_276) return romfs_276_receipt_matches(bytes);' in setup_c and
           'if (unpacked && update_version == D3_MAIN_276) unpacked = write_276_romfs_receipt();' in setup_c,
           "2.7.7 exact minimum and 2.7.6 successful-extraction receipt must remain separate")
    _check('D3MainVersion wanted = pass == 0 ? D3_MAIN_277 : D3_MAIN_276;' in setup_c,
           "setup must prefer the still-supported 2.7.7 runtime if both updates are present")


    _check("static uint32_t gcall_fn(uint32_t fn)" in mods_c and
           "if (!game_is_d3_276()) return fn;" in mods_c and
           "default: return 0;  // 2.7.6 must not call an unverified 2.7.7 helper address." in mods_c and
           "uint32_t target = gcall_fn(fn);" in mods_c and
           "if (!target) { c->x[0] = 0; return 0; }" in mods_c and
           "guest_call(c, MAIN + target);" in mods_c and
           "case 0x4afb0: return 0x4afb0;" in mods_c and
           "case 0x520360: return 0x520260;" in mods_c and
           "case 0x72e090: return 0x72df90;" in mods_c and
           mods_c.index("if (!target) { c->x[0] = 0; return 0; }") < mods_c.index("guest_call(c, MAIN + target);"),
           "2.7.6 helper dispatch must reject unmapped targets and clear x0 before any guest call")

    accepted_d3_276 = re.search(r'if\s*\(\s*!strcmp\s*\(\s*v->key\s*,\s*"d3_2_7_6"\s*\)\s*\)\s*\{(?P<body>.*?)\n\s*\}', runtime_c, re.S)
    _check(accepted_d3_276 is not None and
           "return false;" not in accepted_d3_276.group("body") and
           "runtime/HLE address mappings are not fully validated" in accepted_d3_276.group("body"),
           "2.7.6 must be directly accepted with an explicit incomplete-mapping warning")
    _check("g_version = v;" in runtime_c and "g_ga = v->addrs;" in runtime_c and
           accepted_d3_276.start() < runtime_c.index("g_version = v;"),
           "accepted-version assignments were not found after 2.7.6 recognition")
    return [
        "source IDs: full 40-hex-digit values match expected 2.7.6/2.7.7 IDs",
        "NSO representation: runtime uses 20 ID bytes from the 32-byte field; Python reads the full field",
        "version APIs match; 2.7.6 is directly accepted with an explicit incomplete-mapping warning; setup accepts exact 2.7.6/2.7.7 IDs with separate RomFS checks",
    ]


def check_main_nso(path: Path, expected_id: str) -> str:
    """Validate one local main NSO header against an expected 40-digit ID."""
    wanted = parse_build_id_hex(expected_id)
    try:
        with path.open("rb") as stream:
            header = stream.read(NSO_HEADER_BYTES)
    except OSError as exc:
        raise CheckError(f"cannot read {path}: {exc}") from exc
    actual = read_nso_build_id(header)
    _check(actual == wanted, f"{path}: build ID {actual.hex().upper()} does not match {expected_id.upper()}")
    return f"{path}: {actual.hex().upper()} matched"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=Path(__file__).resolve().parent.parent,
                        help="repository root (default: inferred from this script)")
    parser.add_argument("--exefs-276", type=Path, help="2.7.6 ExeFS folder containing main")
    parser.add_argument("--exefs-277", type=Path, help="2.7.7 ExeFS folder containing main")
    args = parser.parse_args(argv)
    try:
        for result in check_sources(args.workspace.resolve()):
            print(f"PASS {result}")
        for version, folder in (("d3_2_7_6", args.exefs_276), ("d3_2_7_7", args.exefs_277)):
            if folder is not None:
                print("PASS " + check_main_nso(folder / "main", EXPECTED_IDS[version]))
    except CheckError as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

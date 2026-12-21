"""Build-specific 2.7.6 D3 patch set.

Registers every currently inventoried built-in cheat instruction/inline-C variant after exact original-word checks, plus
verified direct-return/call-through entry hooks, local Challenge Rift file/reward entries, the isolated God world-init path, and the existing offline-season/UI,
map-hint and audio patches. Full generation requires each registered cheat variant and entry boundary to appear exactly once.
The D3 runtime still contains other entry hooks whose 2.7.6 helper-call mappings are not established; those remain disabled.
"""
import re

BUILD_ID = "9B9E182991F3F5B5F21746646854FA803B6D39A5"
MOD_ENTRIES = {0x066b10, 0x4edc0, 0x185aa0, 0x185f70, 0x4b8430, 0x4f9720, 0x489210, 0x503cf0, 0x5281b0, 0x775bd0, 0x7763e0, 0x8db430, 0x8127a0, 0x96b3c0, 0x6a4a20, 0x6a5480, 0x4acd00, 0x4acc30, 0x4ace80, 0x4aca90, 0x8a4640}  # includes rift Wait and cosmetics license-revoke hooks.
SEASON_DECL = (
    "int d3_mods_season(void);  /* d3_gen_patch_276.py */\n"
    "int d3_mods_offline_online(void);  /* d3_gen_patch_276.py */\n"
)
SEASON_ENTRY_PATCHES = (
    (
        1,
        "void f_7000056b10(Cpu *c) {\n    FN_ENTER(0x7000056b10ull);\n",
        "    if (d3_mods_offline_online()) { c->x[0] = 1; return; }  /* d3_gen_patch_276.py: offline season / Challenge Rift */\n",
        "/* d3_gen_patch_276.py: offline season / Challenge Rift */",
    ),
    (
        2,
        "void f_70001bf5f0(Cpu *c) {\n    FN_ENTER(0x70001bf5f0ull);\n",
        "    if (d3_mods_season() > 0) { c->x[0] = 0; return; }  /* d3_gen_patch_276.py: validate seasonal hero */\n",
        "/* d3_gen_patch_276.py: validate seasonal hero */",
    ),
)
# IDA 2.7.6 main+0x5FF0C is AND W0, W8, #1 (the return expression),
# not a basic-block leader. Match the whole verified atomic-load/AND/RET body.
SEASON_INIT_ENTRY = "void f_700005ff00(Cpu *c) {"
SEASON_INIT_PREFIX = (
    "    c->x[8] = (uint64_t)(0x700114a000ull);\n"
    "    { uint64_t ea = c->x[8] + 0xc40ull; uint64_t v = LD64(ea); c->x[8] = (uint64_t)(v); }\n"
    "    c->x[8] = (uint64_t)(lda8(c->x[8]));\n"
)
SEASON_INIT_ORIGINAL = "    c->x[0] = (uint32_t)((uint32_t)c->x[8] & 0x1ull);\n"
SEASON_INIT_RETURN = "    return;\n"
SEASON_INIT_ANCHOR = SEASON_INIT_PREFIX + SEASON_INIT_ORIGINAL + SEASON_INIT_RETURN
SEASON_INIT_TAG = "/* d3_gen_patch_276.py: season initialized */"
SEASON_INIT_PATCHED_ANCHOR = (
    SEASON_INIT_PREFIX
    + "    if (d3_mods_season() > 0) { c->x[0] = 1; } else {\n"
    + SEASON_INIT_ORIGINAL
    + f"    }}  {SEASON_INIT_TAG}\n"
    + SEASON_INIT_RETURN
)
# These sites are interior instructions, not generated basic-block labels.
# Match the verified 2.7.6 function and the exact adjacent generated-C sequence.
SEASON_CREATED_ENTRY = "void f_70001bd030(Cpu *c) {"
SEASON_CREATED_ORIGINAL = (
    "    { uint64_t ea = c->x[8] + 0x90ull; uint64_t v = LD32(ea); c->x[21] = (uint64_t)(v); }\n"
)
SEASON_CREATED_SUFFIX = (
    "    { uint64_t ea = c->x[0] + 0x18ull; uint64_t v = LD64(ea); c->x[22] = (uint64_t)(v); }\n"
    "    if (c->x[22] == 0) { goto L_70001bd14c; }\n"
)
SEASON_CREATED_ANCHOR = SEASON_CREATED_ORIGINAL + SEASON_CREATED_SUFFIX
SEASON_CREATED_TAG = "/* d3_gen_patch_276.py: season created */"
SEASON_CREATED_PATCHED_ANCHOR = (
    "    { int season_ = d3_mods_season(); if (season_ > 0) { c->x[21] = (uint32_t)season_; } else {\n"
    + SEASON_CREATED_ORIGINAL
    + f"    }} }}  {SEASON_CREATED_TAG}\n"
    + SEASON_CREATED_SUFFIX
)
SEASON_CONFIRM_ENTRY = "void f_7000351cb0(Cpu *c) {"
SEASON_CONFIRM_ANCHOR = "    if (COND_NE(c)) { goto L_7000351cec; }\n"
SEASON_CONFIRM_DECL = "int d3_mods_season_confirm(Cpu *c);  /* d3_gen_patch_276.py */\n"
SEASON_CONFIRM_TAG = "/* d3_gen_patch_276.py: season confirmation */"
SEASON_DROP2_ANCHOR = "    c->x[30] = 0x700089788cull; f_700050e700(c);\n"
SEASON_DROP2_TARGET = "L_70008978f4:;"
SEASON_DROP2_TAG = "/* d3_gen_patch_276.py: SeasonDropUnlock2 */"
GAME_COMMON_GATE_ENTRY = "void f_70004caba0(Cpu *c) {"
GAME_COMMON_GATE_CALL = "    c->x[30] = 0x70004cacb4ull; f_700049f830(c);\n"
GAME_COMMON_GATE_LOAD = (
    "    { uint64_t ea = c->x[20] + 0x20ull; uint64_t v = LD32(ea); c->x[8] = (uint64_t)(v); }\n"
)
GAME_COMMON_GATE_CONDITION = "    if (((c->x[8] >> 18) & 1) == 0) { goto L_70004caccc; }\n"
GAME_COMMON_GATE_SUFFIX = (
    "    { uint64_t ea = c->x[19] + 0x30ull; uint64_t v = LD32(ea); c->x[8] = (uint64_t)(v); }\n"
    "    c->x[8] = (uint32_t)((uint32_t)c->x[8] | 0x2ull);\n"
    "    { uint64_t ea = c->x[19] + 0x30ull; ST32(ea, (uint32_t)c->x[8]); }\n"
    "    { uint64_t ea = c->x[20] + 0x20ull; uint64_t v = LD32(ea); c->x[8] = (uint64_t)(v); }\n"
    "L_70004caccc:;\n"
    "    if (((c->x[8] >> 20) & 1) == 0) { goto L_70004cacdc; }\n"
)
GAME_COMMON_GATE_ANCHOR = GAME_COMMON_GATE_CALL + GAME_COMMON_GATE_LOAD + GAME_COMMON_GATE_CONDITION + GAME_COMMON_GATE_SUFFIX
GAME_COMMON_GATE_TAG = "/* d3_gen_patch_276.py: GameCommonData seasonal gate */"
GAME_COMMON_GATE_PATCHED_ANCHOR = (
    GAME_COMMON_GATE_CALL
    + GAME_COMMON_GATE_LOAD
    + "    if (d3_mods_season() <= 0) {\n"
    + GAME_COMMON_GATE_CONDITION
    + f"    }}  {GAME_COMMON_GATE_TAG}\n"
    + GAME_COMMON_GATE_SUFFIX
)
PAUSE_MENU_ENTRY = "void f_700021f480(Cpu *c) {"
PAUSE_MENU_DECL = "int d3_pause_entry_shown(int id);  /* d3_gen_patch_276.py */\n"
PAUSE_MENU_PATCHES_276 = tuple(
    (
        hook_id,
        f"    c->x[30] = 0x{ret:010x}ull; f_700021f780(c);\n",
        f"    if (d3_pause_entry_shown({menu_id})) {{ c->x[30] = 0x{ret:010x}ull; f_700021f780(c); }}  /* d3_gen_patch_276.py: pause menu {hook_id} */\n",
        f"/* d3_gen_patch_276.py: pause menu {hook_id} */",
    )
    for hook_id, ret, menu_id in (
        (1, 0x700021F55C, 2),
        (2, 0x700021F610, 4),
        (3, 0x700021F65C, 5),
        (4, 0x700021F6A4, 6),
        (5, 0x700021F704, 9),
    )
)
D3_VARIANT_SITES = {
    0x9E3250: (0x1E380018, (0x52800018,)),
    0x7396D0: (0x1E28CD20, (0x1E2703E0,)), 0x7F8960: (0x14000002, (0x2A0003E0,)),
    0x9BC53C: (0x1E20CD08, (0x1E2703E8,)), 0x9BC828: (0x1E20CD08, (0x1E2703E8,)),
    0x20636C: (0x1E213800, (0xD503201F,)), 0x40F9B0: (0x11025908, (0x11001508,)),
    0x1DCFA4: (0x1101E108, (0x11000508,)),
    0x236D20: (0x321E0FE8, (0x52800008,)), 0x236D24: (0x52801689, (0x52800009,)),
    0x236D28: (0x321D0FEA, (0x5280000A,)), 0x236D30: (0x321C0FE8, (0x52800008,)),
    0x8818D4: (0xF9005BE0, (0xF9005BFA,)), 0x235840: (0xB9004513, (0xB900451F,)),
    0x2350C0: (0x540007CB, (0xD503201F,)), 0x6A2A9C: (0xEB08035F, (0xF100075F,)),
    0x882C0C: (0x340000C0, ((1, 'if ((uint32_t)c->x[0] == 0 || c->x[25] != 0) { goto L_7000882c24; }'),)),
    0x8874D0: (0xD101C3FF, (0xD65F03C0,)),
    0x8716A8: (0x540001C9, ((1, '{ extern int d3_mods_pet_keep(Cpu *c); if (COND_LS(c) || d3_mods_pet_keep(c)) { goto L_70008716e0; } }'),)),
    0x6A4A38: (0x340000C0, (0x14000006,)), 0x6A5520: (0x372002A8, (0xD503201F,)),
    0x6A255C: (0xBC685928, (0x1E2E1008,)),
    0x349B98: (0xBD406662, ((1, '{ union { uint32_t u; float f; } e = {LD32(c->x[19] + 0x64ull)}, d = {LD32(c->x[19] + 0x68ull)}; uint64_t cb_ = LD64(c->x[19] + 0xd0ull); if (!LD32(c->x[19] + 0x6cull) && e.f > 0.0f && d.f > e.f && (cb_ == 0x700019dab0ull || cb_ == 0x700019dc60ull)) e.u = d.u; c->v[2] = e.u; }'),)),
    0x7DF958: (0x2A0003F6, ((1, 'c->x[22] = (uint32_t)c->x[0]; c->x[0] = 150; c->x[23] = (uint32_t)(150u - (uint32_t)c->x[22]);'),)),
    0x47AD0C: (0x97FFFF41, (0xD503201F,)), 0x844BE4: (0x2A1F03E3, (0x52807CE3,)),
    0x4FB9E4: (0x540002E0, (0x14000017,)), 0x97F55C: (0x528BF529, (0x528F78E9,)),
    0x97F560: (0x72AB0C69, (0x72ABB289,)), 0x0BB550: (0xB9404789, (0x52801FE9,)),
    0x504C78: (0x2A1403E0, (0x12800000,)),
    0x88F82C: (0x340000C8, (0xD503201F,)), 0x88F834: (0x340009C8, (0xD503201F,)),
    0x88F83C: (0x54000C6C, (0x14000063,)), 0x88F9C4: (0x5400010D, (0xD503201F,)),
    0x88F9E0: (0x54001A84, (0x140000D4,)),
    0x4F9F1C: (0x34000520, (0x528000B9,)), 0x4F9F24: (0x7100091F, (0x14000028,)),
    0x4F98DC: (0x340000A8, (0xD503201F,)), 0x4F98EC: (0x340000C0, (0x14000006,)),
    0x04EE18: (0x54000EE9, (0x14000001,)), 0x04EF28: (0x54FFF7A8, (0x17FFFFBD,)),
    0x1BD07C: (0xB9409115, ((1, 'c->x[21] = LD32(c->x[8] + 0x90ull); if ((uint32_t)c->x[21]) { extern int d3_mods_season(void); c->x[21] = (uint32_t)d3_mods_season(); }'),)),
    0x358A78: (0x6B08001F, ((1, '{ uint32_t hs_ = (uint32_t)c->x[8]; if (hs_) hs_ = (uint32_t)c->x[0]; (void)(subs32(c, (uint32_t)c->x[0], hs_)); }'),)),
}
SEASON_SERVICE_PATCHES = (
    (
        1,
        "void f_700072dfa0(Cpu *c) {",
        "    if (d3_mods_season() > 0) { c->x[0] = 1; return; }  /* d3_gen_patch_276.py: season service state */\n",
        "/* d3_gen_patch_276.py: season service state */",
    ),
    (
        2,
        "void f_700072df90(Cpu *c) {",
        "    if (d3_mods_season() > 0) { c->x[0] = (uint32_t)d3_mods_season(); return; }  /* d3_gen_patch_276.py: season number */\n",
        "/* d3_gen_patch_276.py: season number */",
    ),
)
SOURCE_LABEL = "L_7000492ef0:;"
TARGET_LABEL = "L_7000492f04:;"
TAG = "/* d3_gen_patch_276.py: SeasonDropUnlock1 */"
INSERT = f"    if (d3_mods_season() > 0) {{ goto {TARGET_LABEL.split(':', 1)[0]}; }}  {TAG}\n"
MENU_SOURCE = "void f_700035bf80(Cpu *c) {"
MENU_DECL = "int d3_menu_hidden(uint32_t menu, uint32_t id);  /* d3_gen_patch_276.py */\n"
MENU_TAG = "/* d3_gen_patch_276.py: menu visibility */"
MENU_INSERT = (
    "    { int h_ = d3_menu_hidden((uint32_t)c->x[0], (uint32_t)c->x[1]); "
    f"if (h_) {{ c->x[0] = h_ == 2; return; }} }}  {MENU_TAG}\n"
)
MENU_LABEL_SOURCE = "void f_700035bbe0(Cpu *c) {"
MENU_LABEL_DECL = "uint32_t d3_menu_label_id(uint32_t id);  /* d3_gen_patch_276.py */\n"
MENU_LABEL_TAG = "/* d3_gen_patch_276.py: menu label id */"
MENU_LABEL_INSERT = f"    c->x[0] = d3_menu_label_id((uint32_t)c->x[0]);  {MENU_LABEL_TAG}\n"
# IDA 2.7.6 main+0x361780: load the selected menu action at +0x361818, then
# range-check and dispatch it through the 30-entry jump table. The load itself
# has no generated-C label because +0x36181C is not a basic-block leader.
MENU_BUTTON_ENTRY = "void f_7000361780(Cpu *c) {"
MENU_BUTTON_ID_LOAD = (
    "    { uint64_t ea = c->x[9] + (c->x[8] << 2); uint64_t v = LD32(ea); c->x[8] = (uint64_t)(v); }\n"
)
MENU_BUTTON_DISPATCH = (
    "    (void)(subs32(c, (uint32_t)c->x[8], 0x1dull));\n"
    "    if (COND_HI(c)) { goto L_7000361970; }\n"
)
MENU_BUTTON_ANCHOR = MENU_BUTTON_ID_LOAD + MENU_BUTTON_DISPATCH
MENU_BUTTON_TARGET = "L_70003617a4:;"
MENU_BUTTON_BOUNDS_TARGET = "L_7000361970:;"
MENU_BUTTON_DECL = "int d3_pc_settings_entry(uint32_t id);  /* d3_gen_patch_276.py */\n"
MENU_BUTTON_TAG = "/* d3_gen_patch_276.py: menu button handler */"
MENU_BUTTON_INSERT = (
    "    { int r_ = d3_pc_settings_entry((uint32_t)c->x[8]); "
    f"if (r_ < 0) goto {MENU_BUTTON_TARGET.split(':', 1)[0]}; c->x[8] = (uint32_t)r_; }}  {MENU_BUTTON_TAG}\n"
)
OPTIONS_DECL = "int d3_options_tab_shown(int which);  /* d3_gen_patch_276.py */\n"
OPTIONS_TAB_PATCHES = (
    (
        "    c->x[30] = 0x700020e24cull; f_7000210450(c);\n",
        "    if (d3_options_tab_shown(1)) { c->x[30] = 0x700020e24cull; f_7000210450(c); }  /* d3_gen_patch_276.py: multiplayer tab */\n",
    ),
    (
        "    c->x[30] = 0x700020e26cull; f_7000210450(c);\n",
        "    if (d3_options_tab_shown(2)) { c->x[30] = 0x700020e26cull; f_7000210450(c); }  /* d3_gen_patch_276.py: privacy tab */\n",
    ),
)
ONLINE_STATUS_DECL = "int d3_online_status_shown(void);  /* d3_gen_patch_276.py */\n"
ONLINE_STATUS_PATCHES = (
    (
        "    c->x[1] = (uint32_t)(0u | 0x1ull);\n    c->pc = c->x[8]; c->x[30] = 0x7000362798ull; rt_dispatch(c);\n",
        "    c->x[1] = (uint32_t)(d3_online_status_shown());  /* d3_gen_patch_276.py */\n    c->pc = c->x[8]; c->x[30] = 0x7000362798ull; rt_dispatch(c);\n",
    ),
    (
        "    c->x[1] = (uint32_t)(0u | 0x1ull);\n    c->pc = c->x[8]; c->x[30] = 0x70002212b8ull; rt_dispatch(c);\n",
        "    c->x[1] = (uint32_t)(d3_online_status_shown());  /* d3_gen_patch_276.py */\n    c->pc = c->x[8]; c->x[30] = 0x70002212b8ull; rt_dispatch(c);\n",
    ),
    (
        "    c->x[1] = (uint32_t)(0u | 0x1ull);\n    c->pc = c->x[8]; c->x[30] = 0x700036291cull; rt_dispatch(c);\n",
        "    c->x[1] = (uint32_t)(d3_online_status_shown());  /* d3_gen_patch_276.py */\n    c->pc = c->x[8]; c->x[30] = 0x700036291cull; rt_dispatch(c);\n",
    ),
    (
        "    c->x[1] = (uint32_t)(0u | 0x1ull);\n    c->pc = c->x[8]; c->x[30] = 0x7000362bfcull; rt_dispatch(c);\n",
        "    c->x[1] = (uint32_t)(d3_online_status_shown());  /* d3_gen_patch_276.py */\n    c->pc = c->x[8]; c->x[30] = 0x7000362bfcull; rt_dispatch(c);\n",
    ),
    (
        "    c->x[1] = (uint32_t)((uint32_t)c->x[19] & (uint32_t)c->x[8]);\n"
        "    { uint64_t ea = c->x[0] + 0x0ull; uint64_t v = LD64(ea); c->x[8] = (uint64_t)(v); }\n"
        "    { uint64_t ea = c->x[8] + 0x50ull; uint64_t v = LD64(ea); c->x[8] = (uint64_t)(v); }\n"
        "    c->pc = c->x[8]; c->x[30] = 0x7000362c30ull; rt_dispatch(c);\n",
        "    c->x[1] = (uint32_t)((uint32_t)c->x[19] & (uint32_t)c->x[8] & (uint32_t)d3_online_status_shown());  /* d3_gen_patch_276.py */\n"
        "    { uint64_t ea = c->x[0] + 0x0ull; uint64_t v = LD64(ea); c->x[8] = (uint64_t)(v); }\n"
        "    { uint64_t ea = c->x[8] + 0x50ull; uint64_t v = LD64(ea); c->x[8] = (uint64_t)(v); }\n"
        "    c->pc = c->x[8]; c->x[30] = 0x7000362c30ull; rt_dispatch(c);\n",
    ),
    (
        "    c->x[1] = (uint32_t)(0u | (uint32_t)c->x[20]);\n    c->pc = c->x[8]; c->x[30] = 0x70003605bcull; rt_dispatch(c);\n",
        "    c->x[1] = (uint32_t)(0u | ((uint32_t)c->x[20] & (uint32_t)d3_online_status_shown()));  /* d3_gen_patch_276.py */\n"
        "    c->pc = c->x[8]; c->x[30] = 0x70003605bcull; rt_dispatch(c);\n",
    ),
)
MAP_HINT_ENTRY = "void f_70003e7250(Cpu *c) {"
MAP_HINT_DECL = "int d3_map_zoom_hints(void);  /* d3_gen_patch_276.py */\n"
MAP_HINT_TAG = "/* d3_gen_patch_276.py: map hint */"
MAP_HINT_CALL = re.compile(
    r"^(?P<indent>[ \t]*)c->x\[30\] = (?P<lr>0x[0-9a-fA-F]+ull); f_70001bb550\(c\);$",
    re.MULTILINE,
)
# IDA 2.7.6 main+0x3E7250: only these four calls add the ZoomIn/ZoomOut/Recenter/ResetZoom hints.
# MoveMap (+0x3E73D8) and ConsoleUI:Close (+0x3E74DC) use the same helper but must not be gated.
MAP_HINT_TARGET_LRS_276 = (0x70003E740C, 0x70003E7440, 0x70003E7474, 0x70003E74A8)
MAP_HINT_OTHER_LRS_276 = (0x70003E73D8, 0x70003E74DC)
MAP_HINT_ALL_LRS_276 = frozenset((*MAP_HINT_TARGET_LRS_276, *MAP_HINT_OTHER_LRS_276))
INFLATE_ENTRY = "void f_7000012590(Cpu *c) {\n    FN_ENTER(0x7000012590ull);\n"
INFLATE_DECL = "_Bool d3_inflate_fast(Cpu *c); void d3_inflate_check(Cpu *c);  /* d3_gen_patch_276.py */\n"
INFLATE_TAG = "/* d3_gen_patch_276.py: native inflate_fast */"
INFLATE_INSERT = f"    if (d3_inflate_fast(c)) return;  {INFLATE_TAG}\n"
INFLATE_CHECK_ANCHOR = (
    "    c->sp = (uint64_t)(c->sp + 0xa0ull);\n    return;\n    rt_udf(c, 0x7000012d48ull);\n"
)
INFLATE_CHECK_TAG = "/* d3_gen_patch_276.py: inflate check */"
INFLATE_CHECK_INSERT = (
    "    c->sp = (uint64_t)(c->sp + 0xa0ull);\n"
    f"    d3_inflate_check(c);  {INFLATE_CHECK_TAG}\n"
    "    return;\n    rt_udf(c, 0x7000012d48ull);\n"
)
TICK_ENTRY = "void f_70007b7520(Cpu *c) {\n    FN_ENTER(0x70007b7520ull);\n"
TICK_DECL = "void d3_tick_mark(void);  /* d3_gen_patch_276.py */\n"
TICK_TAG = "/* d3_gen_patch_276.py: world step */"
TICK_INSERT = f"    d3_tick_mark();  {TICK_TAG}\n"
UI_SOUND_ENTRY = "void f_70004e5e50(Cpu *c) {\n    FN_ENTER(0x70004e5e50ull);\n"
UI_SOUND_DECL = "void d3_ui_sound_seen(uint32_t id);  /* d3_gen_patch_276.py */\n"
UI_SOUND_TAG = "/* d3_gen_patch_276.py: ui sound id */"
UI_SOUND_INSERT = f"    d3_ui_sound_seen((uint32_t)c->x[0]);  {UI_SOUND_TAG}\n"
UI_PLAY_ENTRY = "void f_7000315e10(Cpu *c) {\n    FN_ENTER(0x7000315e10ull);\n"
UI_PLAY_DECL = "void d3_ui_play_seen(uint32_t snd, uint64_t lr);  /* d3_gen_patch_276.py */\n"
UI_PLAY_TAG = "/* d3_gen_patch_276.py: ui sound play */"
UI_PLAY_INSERT = f"    d3_ui_play_seen((uint32_t)c->x[0], c->x[30]);  {UI_PLAY_TAG}\n"
_applied = False
_season_entries_applied = set()
_season_init_applied = 0
_season_created_applied = 0
_season_confirm_applied = False
_season_drop2_applied = False
_game_common_gate_applied = 0
_season_service_applied = set()
_variant_sites_applied = set()
_variant_tracking_started = False
_portal_cast_applied = False
_instant_enchant_applied = False
_instant_craft_applied = False
_pause_menu_applied = {}
_menu_applied = False
_menu_label_applied = False
_menu_button_applied = 0
_options_tabs_applied = set()
_online_status_applied = set()
_map_hints_applied = 0
_inflate_applied = False
_inflate_check_applied = False
_tick_applied = False
_ui_sound_applied = False
_ui_play_applied = False


def note_variant_applied(offset: int) -> None:
    """Record every registered 2.7.6 instruction variant exactly once."""
    global _portal_cast_applied, _instant_enchant_applied, _instant_craft_applied, _variant_tracking_started
    if offset not in D3_VARIANT_SITES:
        raise SystemExit(f"d3_gen_patch_276: unexpected instruction-variant site {offset:#x}")
    if offset in _variant_sites_applied:
        label = {0x9E3250: "instant-portal", 0x1DCFA4: "instant-enchant", 0x40F9B0: "blacksmith instant-craft"}.get(offset, "instruction-variant")
        raise SystemExit(f"d3_gen_patch_276: {label} instruction-variant site was rendered more than once")
    _variant_tracking_started = True
    _variant_sites_applied.add(offset)
    if offset == 0x9E3250:
        _portal_cast_applied = True
    elif offset == 0x1DCFA4:
        _instant_enchant_applied = True
    elif offset == 0x40F9B0:
        _instant_craft_applied = True


def _function_region(text: str, position: int):
    starts = list(re.finditer(r"^void f_[0-9a-fA-F]+\(Cpu \*c\) \{$", text, re.MULTILINE))
    current = None
    end = len(text)
    for match in starts:
        if match.start() <= position:
            current = match.start()
        elif current is not None:
            end = match.start()
            break
    return (current, end) if current is not None else None


def _validate_target(fn: str, text: str, position: int) -> None:
    region = _function_region(text, position)
    if region is None:
        raise SystemExit(f"d3_gen_patch_276: {fn}: cannot identify function containing {SOURCE_LABEL}")
    start, end = region
    if text.find(TARGET_LABEL, start, end) < 0:
        raise SystemExit(
            f"d3_gen_patch_276: {fn}: target {TARGET_LABEL} is not a label in the same generated function; "
            "refusing to emit the SeasonDropUnlock branch"
        )


def apply_text(fn: str, text: str) -> str:
    """Apply verified semantic patches to their generated C chunks."""
    global _applied, _season_entries_applied, _season_init_applied, _season_created_applied, _season_confirm_applied, _season_drop2_applied, _game_common_gate_applied, _season_service_applied
    global _instant_enchant_applied, _instant_craft_applied, _pause_menu_applied
    global _menu_applied, _menu_label_applied, _menu_button_applied, _map_hints_applied
    global _inflate_applied, _inflate_check_applied, _tick_applied, _ui_sound_applied, _ui_play_applied
    if TAG in text:
        _applied = True
        position = text.find(TAG)
        _validate_target(fn, text, position)
    elif SOURCE_LABEL in text:
        count = text.count(SOURCE_LABEL)
        if count != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: {SOURCE_LABEL} appears {count} times")
        position = text.find(SOURCE_LABEL)
        _validate_target(fn, text, position)
        text = text.replace(SOURCE_LABEL + "\n", SOURCE_LABEL + "\n" + INSERT, 1)
        if SEASON_DECL not in text:
            include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
            if include:
                text = text[:include.end()] + SEASON_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place runtime declaration after includes")
        _applied = True

    for hook_id, entry, insertion, tag in SEASON_ENTRY_PATCHES:
        if tag in text:
            _season_entries_applied.add(hook_id)
            continue
        if entry not in text:
            continue
        if text.count(entry) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: season entry {hook_id} is ambiguous")
        text = text.replace(entry, entry + insertion, 1)
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if SEASON_DECL not in text:
            if include:
                text = text[:include.end()] + SEASON_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place season-entry declaration after includes")
        _season_entries_applied.add(hook_id)

    if SEASON_INIT_TAG in text:
        if text.count(SEASON_INIT_TAG) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: season-initialization patch tag is duplicated")
        position = text.find(SEASON_INIT_TAG)
        region = _function_region(text, position)
        if region is None:
            raise SystemExit(f"d3_gen_patch_276: {fn}: cannot identify function containing season initialization")
        start, end = region
        body = text[start:end]
        if body.count(SEASON_INIT_ENTRY) != 1 or body.count(SEASON_INIT_PATCHED_ANCHOR) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: already-patched season-initialization layout is incomplete or ambiguous")
        _season_init_applied += 1
    elif SEASON_INIT_ENTRY in text:
        if text.count(SEASON_INIT_ENTRY) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: expected one IsSeasonsInitialized function entry")
        position = text.find(SEASON_INIT_ENTRY)
        region = _function_region(text, position)
        if region is None:
            raise SystemExit(f"d3_gen_patch_276: {fn}: cannot identify function containing season initialization")
        start, end = region
        body = text[start:end]
        if body.count(SEASON_INIT_ANCHOR) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: verified 2.7.6 season-initialization sequence is missing or ambiguous")
        patched_body = body.replace(SEASON_INIT_ANCHOR, SEASON_INIT_PATCHED_ANCHOR, 1)
        text = text[:start] + patched_body + text[end:]
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if SEASON_DECL not in text:
            if include:
                text = text[:include.end()] + SEASON_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place season-init declaration after includes")
        _season_init_applied += 1

    if SEASON_CREATED_TAG in text:
        if text.count(SEASON_CREATED_TAG) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: season-created patch tag is duplicated")
        if text.count(SEASON_CREATED_ENTRY) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: already-patched season-created function entry is missing or ambiguous")
        position = text.find(SEASON_CREATED_ENTRY)
        region = _function_region(text, position)
        if region is None:
            raise SystemExit(f"d3_gen_patch_276: {fn}: cannot identify function containing season-created patch")
        start, end = region
        body = text[start:end]
        if (body.count(SEASON_CREATED_PATCHED_ANCHOR) != 1 or
                text.count(SEASON_CREATED_PATCHED_ANCHOR) != 1 or
                body.count(SEASON_CREATED_ORIGINAL) != 1 or
                text.count(SEASON_CREATED_ORIGINAL) != 1):
            raise SystemExit(f"d3_gen_patch_276: {fn}: already-patched season-created layout is incomplete or ambiguous")
        _season_created_applied += 1
    elif SEASON_CREATED_ENTRY in text:
        if text.count(SEASON_CREATED_ENTRY) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: season-created function entry is ambiguous")
        position = text.find(SEASON_CREATED_ENTRY)
        region = _function_region(text, position)
        if region is None:
            raise SystemExit(f"d3_gen_patch_276: {fn}: cannot identify function containing season-created target")
        start, end = region
        body = text[start:end]
        if body.count(SEASON_CREATED_ANCHOR) != 1 or text.count(SEASON_CREATED_ANCHOR) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: verified 2.7.6 season-created sequence is missing or ambiguous")
        text = text[:start] + body.replace(SEASON_CREATED_ANCHOR, SEASON_CREATED_PATCHED_ANCHOR, 1) + text[end:]
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if SEASON_DECL not in text:
            if include:
                text = text[:include.end()] + SEASON_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place season-created declaration after includes")
        _season_created_applied += 1
    elif SEASON_CREATED_ORIGINAL in text or SEASON_CREATED_TAG in text:
        raise SystemExit(f"d3_gen_patch_276: {fn}: season-created instruction appeared outside its verified function")

    if SEASON_CONFIRM_TAG in text:
        _season_confirm_applied = True
    elif SEASON_CONFIRM_ENTRY in text:
        if text.count(SEASON_CONFIRM_ENTRY) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: season-confirmation entry is ambiguous")
        position = text.find(SEASON_CONFIRM_ENTRY)
        region = _function_region(text, position)
        if region is None:
            raise SystemExit(f"d3_gen_patch_276: {fn}: cannot identify function containing season-confirmation entry")
        start, end = region
        anchor_count = text[start:end].count(SEASON_CONFIRM_ANCHOR)
        if anchor_count != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: season-confirmation condition is missing or ambiguous")
        replacement = (
            "    if (!d3_mods_season_confirm(c) && COND_NE(c)) { goto L_7000351cec; }  "
            f"{SEASON_CONFIRM_TAG}\n"
        )
        text = text[:start] + text[start:end].replace(SEASON_CONFIRM_ANCHOR, replacement, 1) + text[end:]
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if SEASON_CONFIRM_DECL not in text:
            if include:
                text = text[:include.end()] + SEASON_CONFIRM_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place season-confirmation declaration after includes")
        _season_confirm_applied = True

    if SEASON_DROP2_TAG in text:
        _season_drop2_applied = True
    elif SEASON_DROP2_ANCHOR in text:
        if text.count(SEASON_DROP2_ANCHOR) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: SeasonDropUnlock2 anchor is ambiguous")
        position = text.find(SEASON_DROP2_ANCHOR)
        region = _function_region(text, position)
        if region is None:
            raise SystemExit(f"d3_gen_patch_276: {fn}: cannot identify function containing SeasonDropUnlock2")
        start, end = region
        if text.find(SEASON_DROP2_TARGET, start, end) < 0:
            raise SystemExit(
                f"d3_gen_patch_276: {fn}: SeasonDropUnlock2 target {SEASON_DROP2_TARGET} is not in the same generated function"
            )
        insertion = (
            "    if (d3_mods_season() > 0) { c->x[0] = 1; goto L_70008978f4; }  "
            f"{SEASON_DROP2_TAG}\n"
        )
        text = text[:position] + insertion + text[position:]
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if SEASON_DECL not in text:
            if include:
                text = text[:include.end()] + SEASON_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place SeasonDropUnlock2 declaration after includes")
        _season_drop2_applied = True

    if GAME_COMMON_GATE_TAG in text:
        if text.count(GAME_COMMON_GATE_TAG) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: GameCommonData seasonal gate patch tag is duplicated")
        if text.count(GAME_COMMON_GATE_ENTRY) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: already-patched GameCommonData function entry is missing or ambiguous")
        position = text.find(GAME_COMMON_GATE_ENTRY)
        region = _function_region(text, position)
        if region is None:
            raise SystemExit(f"d3_gen_patch_276: {fn}: cannot identify function containing GameCommonData seasonal gate")
        start, end = region
        body = text[start:end]
        if (body.count(GAME_COMMON_GATE_PATCHED_ANCHOR) != 1 or
                text.count(GAME_COMMON_GATE_PATCHED_ANCHOR) != 1 or
                body.count(GAME_COMMON_GATE_CONDITION) != 1 or
                text.count(GAME_COMMON_GATE_CONDITION) != 1 or
                body.count(GAME_COMMON_GATE_ANCHOR) != 0):
            raise SystemExit(f"d3_gen_patch_276: {fn}: already-patched GameCommonData seasonal gate layout is incomplete or ambiguous")
        _game_common_gate_applied += 1
    elif GAME_COMMON_GATE_ENTRY in text:
        if text.count(GAME_COMMON_GATE_ENTRY) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: GameCommonData seasonal gate function entry is ambiguous")
        position = text.find(GAME_COMMON_GATE_ENTRY)
        region = _function_region(text, position)
        if region is None:
            raise SystemExit(f"d3_gen_patch_276: {fn}: cannot identify function containing GameCommonData seasonal gate")
        start, end = region
        body = text[start:end]
        if body.count(GAME_COMMON_GATE_ANCHOR) != 1 or text.count(GAME_COMMON_GATE_ANCHOR) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: verified 2.7.6 GameCommonData seasonal-gate sequence is missing or ambiguous")
        text = text[:start] + body.replace(GAME_COMMON_GATE_ANCHOR, GAME_COMMON_GATE_PATCHED_ANCHOR, 1) + text[end:]
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if SEASON_DECL not in text:
            if include:
                text = text[:include.end()] + SEASON_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place GameCommonData gate declaration after includes")
        _game_common_gate_applied += 1
    elif GAME_COMMON_GATE_CONDITION in text or GAME_COMMON_GATE_TAG in text:
        raise SystemExit(f"d3_gen_patch_276: {fn}: GameCommonData seasonal-gate instruction appeared outside its verified function")

    for hook_id, anchor, insertion, tag in PAUSE_MENU_PATCHES_276:
        return_assignment = anchor.split(";", 1)[0]
        if tag in text:
            if text.count(tag) != 1 or text.count(insertion) != 1:
                raise SystemExit(f"d3_gen_patch_276: {fn}: pause-menu site {hook_id} tag/layout is duplicated or incomplete")
            if text.count(PAUSE_MENU_ENTRY) != 1:
                raise SystemExit(f"d3_gen_patch_276: {fn}: pause-menu function entry is missing or ambiguous")
            region = _function_region(text, text.find(PAUSE_MENU_ENTRY))
            if region is None or not (region[0] <= text.find(insertion) < region[1]):
                raise SystemExit(f"d3_gen_patch_276: {fn}: pause-menu site {hook_id} escaped its verified function")
            _pause_menu_applied[hook_id] = _pause_menu_applied.get(hook_id, 0) + 1
            continue
        if PAUSE_MENU_ENTRY in text:
            if text.count(PAUSE_MENU_ENTRY) != 1:
                raise SystemExit(f"d3_gen_patch_276: {fn}: pause-menu function entry is ambiguous")
            position = text.find(PAUSE_MENU_ENTRY)
            region = _function_region(text, position)
            if region is None:
                raise SystemExit(f"d3_gen_patch_276: {fn}: pause-menu site {hook_id} call anchor is outside its verified function")
            anchor_count = text.count(anchor)
            if anchor_count > 1:
                raise SystemExit(f"d3_gen_patch_276: {fn}: pause-menu site {hook_id} call anchor is missing or ambiguous")
            if anchor_count == 0:
                if return_assignment in text:
                    raise SystemExit(f"d3_gen_patch_276: {fn}: pause-menu site {hook_id} has an unexpected generated layout/function")
                raise SystemExit(f"d3_gen_patch_276: {fn}: pause-menu site {hook_id} call anchor is missing or ambiguous")
            start, end = region
            if not (start <= text.find(anchor) < end):
                raise SystemExit(f"d3_gen_patch_276: {fn}: pause-menu site {hook_id} call is outside its verified function")
            text = text.replace(anchor, insertion, 1)
            include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
            if PAUSE_MENU_DECL not in text:
                if include:
                    text = text[:include.end()] + PAUSE_MENU_DECL + text[include.end():]
                else:
                    raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place pause-menu declaration after includes")
            _pause_menu_applied[hook_id] = _pause_menu_applied.get(hook_id, 0) + 1
        elif return_assignment in text or tag in text:
            raise SystemExit(f"d3_gen_patch_276: {fn}: pause-menu site {hook_id} has an unexpected generated layout/function")

    for hook_id, entry, insertion, tag in SEASON_SERVICE_PATCHES:
        if tag in text:
            _season_service_applied.add(hook_id)
            continue
        if entry not in text:
            continue
        if text.count(entry) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: season service hook {hook_id} is ambiguous")
        text = text.replace(entry, entry + insertion, 1)
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if SEASON_DECL not in text:
            if include:
                text = text[:include.end()] + SEASON_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place season service declaration after includes")
        _season_service_applied.add(hook_id)

    if MENU_TAG in text:
        _menu_applied = True
    elif MENU_SOURCE in text:
        if text.count(MENU_SOURCE) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: expected one {MENU_SOURCE!r} entry")
        anchor_end = text.find("\n", text.find(MENU_SOURCE))
        if anchor_end < 0:
            raise SystemExit(f"d3_gen_patch_276: {fn}: malformed menu visibility function entry")
        text = text[:anchor_end + 1] + MENU_INSERT + text[anchor_end + 1:]
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if MENU_DECL not in text:
            if include:
                text = text[:include.end()] + MENU_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place menu runtime declaration after includes")
        _menu_applied = True

    if MENU_LABEL_TAG in text:
        _menu_label_applied = True
    elif MENU_LABEL_SOURCE in text:
        if text.count(MENU_LABEL_SOURCE) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: expected one {MENU_LABEL_SOURCE!r} entry")
        anchor_end = text.find("\n", text.find(MENU_LABEL_SOURCE))
        if anchor_end < 0:
            raise SystemExit(f"d3_gen_patch_276: {fn}: malformed menu label function entry")
        text = text[:anchor_end + 1] + MENU_LABEL_INSERT + text[anchor_end + 1:]
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if MENU_LABEL_DECL not in text:
            if include:
                text = text[:include.end()] + MENU_LABEL_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place menu-label declaration after includes")
        _menu_label_applied = True

    if MENU_BUTTON_TAG in text:
        if text.count(MENU_BUTTON_TAG) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: menu button patch tag is duplicated")
        position = text.find(MENU_BUTTON_TAG)
        region = _function_region(text, position)
        if region is None:
            raise SystemExit(f"d3_gen_patch_276: {fn}: cannot identify function containing the menu button patch")
        start, end = region
        body = text[start:end]
        patched_selector = MENU_BUTTON_ID_LOAD + MENU_BUTTON_INSERT + MENU_BUTTON_DISPATCH
        if (body.count(MENU_BUTTON_ENTRY) != 1 or body.count(patched_selector) != 1 or
                body.count(MENU_BUTTON_TARGET) != 1 or body.count(MENU_BUTTON_BOUNDS_TARGET) != 1):
            raise SystemExit(f"d3_gen_patch_276: {fn}: already-patched menu button layout is incomplete or ambiguous")
        _menu_button_applied += 1
    elif MENU_BUTTON_ENTRY in text:
        if text.count(MENU_BUTTON_ENTRY) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: expected one 2.7.6 menu button handler entry")
        position = text.find(MENU_BUTTON_ENTRY)
        region = _function_region(text, position)
        if region is None:
            raise SystemExit(f"d3_gen_patch_276: {fn}: cannot identify function containing the menu button handler")
        start, end = region
        body = text[start:end]
        if (body.count(MENU_BUTTON_ID_LOAD) != 1 or body.count(MENU_BUTTON_DISPATCH) != 1 or
                body.count(MENU_BUTTON_ANCHOR) != 1):
            raise SystemExit(f"d3_gen_patch_276: {fn}: verified 2.7.6 menu selector/dispatch anchor is missing or ambiguous")
        if body.count(MENU_BUTTON_TARGET) != 1 or body.count(MENU_BUTTON_BOUNDS_TARGET) != 1:
            raise SystemExit(
                f"d3_gen_patch_276: {fn}: menu button targets must each occur once in the same generated function"
            )
        patched_body = body.replace(
            MENU_BUTTON_ANCHOR,
            MENU_BUTTON_ID_LOAD + MENU_BUTTON_INSERT + MENU_BUTTON_DISPATCH,
            1,
        )
        text = text[:start] + patched_body + text[end:]
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if MENU_BUTTON_DECL not in text:
            if include:
                text = text[:include.end()] + MENU_BUTTON_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place menu button declaration after includes")
        _menu_button_applied += 1

    for tab_id, (anchor, replacement) in enumerate(OPTIONS_TAB_PATCHES, start=1):
        tag = f"/* d3_gen_patch_276.py: {'multiplayer' if tab_id == 1 else 'privacy'} tab */"
        if tag in text:
            _options_tabs_applied.add(tab_id)
            continue
        if anchor not in text:
            continue
        if text.count(anchor) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: options tab {tab_id} anchor is ambiguous")
        text = text.replace(anchor, replacement, 1)
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if OPTIONS_DECL not in text:
            if include:
                text = text[:include.end()] + OPTIONS_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place options-tab declaration after includes")
        _options_tabs_applied.add(tab_id)

    for site_id, (anchor, replacement) in enumerate(ONLINE_STATUS_PATCHES, start=1):
        if replacement in text:
            _online_status_applied.add(site_id)
            continue
        if anchor not in text:
            continue
        if text.count(anchor) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: online status site {site_id} anchor is ambiguous")
        text = text.replace(anchor, replacement, 1)
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if ONLINE_STATUS_DECL not in text:
            if include:
                text = text[:include.end()] + ONLINE_STATUS_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place online-status declaration after includes")
        _online_status_applied.add(site_id)

    if MAP_HINT_ENTRY in text:
        position = text.find(MAP_HINT_ENTRY)
        region = _function_region(text, position)
        if region is None:
            raise SystemExit(f"d3_gen_patch_276: {fn}: cannot identify the map-hint handler")
        start, end = region
        body = text[start:end]
        existing = body.count(MAP_HINT_TAG)
        matches = list(MAP_HINT_CALL.finditer(body))
        if existing == 0:
            call_lrs = [int(match.group("lr")[:-3], 16) for match in matches]
            if len(matches) != 6 or len(set(call_lrs)) != 6 or set(call_lrs) != MAP_HINT_ALL_LRS_276:
                raise SystemExit(
                    f"d3_gen_patch_276: {fn}: unexpected 2.7.6 map-helper layout; "
                    f"expected six unique verified calls, got {[hex(lr) for lr in call_lrs]}"
                )
            body = MAP_HINT_CALL.sub(
                lambda match: (
                    f"{match.group('indent')}if (d3_map_zoom_hints()) {{ "
                    f"c->x[30] = {match.group('lr')}; f_70001bb550(c); }}  {MAP_HINT_TAG}"
                    if int(match.group("lr")[:-3], 16) in MAP_HINT_TARGET_LRS_276 else match.group(0)
                ),
                body,
            )
            text = text[:start] + body + text[end:]
            include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
            if MAP_HINT_DECL not in text:
                if include:
                    text = text[:include.end()] + MAP_HINT_DECL + text[include.end():]
                else:
                    raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place map-hint declaration after includes")
        elif existing != 4 or len(matches) != 2 or {
            int(match.group("lr")[:-3], 16) for match in matches
        } != set(MAP_HINT_OTHER_LRS_276):
            raise SystemExit(f"d3_gen_patch_276: {fn}: partially applied or duplicate map-hint layout")

        applied = body.count(MAP_HINT_TAG)
        if applied != 4:
            raise SystemExit(f"d3_gen_patch_276: {fn}: map-hint patch coverage is {applied}, expected four")
        for lr in MAP_HINT_TARGET_LRS_276:
            guarded = (
                f"if (d3_map_zoom_hints()) {{ c->x[30] = 0x{lr:x}ull; "
                f"f_70001bb550(c); }}  {MAP_HINT_TAG}"
            )
            if body.count(guarded) != 1:
                raise SystemExit(f"d3_gen_patch_276: {fn}: zoom-hint target {lr:#x} is missing or duplicated")
        for lr in MAP_HINT_OTHER_LRS_276:
            untouched = f"c->x[30] = 0x{lr:x}ull; f_70001bb550(c);"
            if body.count(untouched) != 1:
                raise SystemExit(f"d3_gen_patch_276: {fn}: non-zoom map helper {lr:#x} changed unexpectedly")
        _map_hints_applied += applied

    if INFLATE_TAG in text:
        _inflate_applied = True
    elif INFLATE_ENTRY in text:
        if text.count(INFLATE_ENTRY) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: inflate_fast entry is ambiguous")
        text = text.replace(INFLATE_ENTRY, INFLATE_ENTRY + INFLATE_INSERT, 1)
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if INFLATE_DECL not in text:
            if include:
                text = text[:include.end()] + INFLATE_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place inflate declaration after includes")
        _inflate_applied = True

    if INFLATE_CHECK_TAG in text:
        _inflate_check_applied = True
    elif INFLATE_CHECK_ANCHOR in text:
        if text.count(INFLATE_CHECK_ANCHOR) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: inflate-check anchor is ambiguous")
        text = text.replace(INFLATE_CHECK_ANCHOR, INFLATE_CHECK_INSERT, 1)
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if INFLATE_DECL not in text:
            if include:
                text = text[:include.end()] + INFLATE_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place inflate-check declaration after includes")
        _inflate_check_applied = True

    if TICK_TAG in text:
        _tick_applied = True
    elif TICK_ENTRY in text:
        if text.count(TICK_ENTRY) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: world-step entry is ambiguous")
        text = text.replace(TICK_ENTRY, TICK_ENTRY + TICK_INSERT, 1)
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if TICK_DECL not in text:
            if include:
                text = text[:include.end()] + TICK_DECL + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place world-step declaration after includes")
        _tick_applied = True

    for entry, declaration, tag, insert, label in (
        (UI_SOUND_ENTRY, UI_SOUND_DECL, UI_SOUND_TAG, UI_SOUND_INSERT, "UI sound-ID"),
        (UI_PLAY_ENTRY, UI_PLAY_DECL, UI_PLAY_TAG, UI_PLAY_INSERT, "UI sound-play"),
    ):
        if tag in text:
            if tag == UI_SOUND_TAG:
                _ui_sound_applied = True
            else:
                _ui_play_applied = True
            continue
        if entry not in text:
            continue
        if text.count(entry) != 1:
            raise SystemExit(f"d3_gen_patch_276: {fn}: {label} entry is ambiguous")
        text = text.replace(entry, entry + insert, 1)
        include = re.search(r'^#include "(?:simd|cpu)\.h"\n(?:#include "simd\.h"\n)?', text, re.MULTILINE)
        if declaration not in text:
            if include:
                text = text[:include.end()] + declaration + text[include.end():]
            else:
                raise SystemExit(f"d3_gen_patch_276: {fn}: cannot place {label} declaration after includes")
        if tag == UI_SOUND_TAG:
            _ui_sound_applied = True
        else:
            _ui_play_applied = True
    return text


def check_applied() -> None:
    """Require every enabled patch target to have been seen during full main generation."""
    if not _applied:
        raise SystemExit("d3_gen_patch_276: SeasonDropUnlock1 target was not found in generated main C")
    if not _menu_applied:
        raise SystemExit("d3_gen_patch_276: menu visibility target was not found in generated main C")
    if not _menu_label_applied:
        raise SystemExit("d3_gen_patch_276: menu label target was not found in generated main C")
    if _menu_button_applied != 1:
        raise SystemExit(
            f"d3_gen_patch_276: menu button handler target coverage is {_menu_button_applied}, expected exactly one"
        )
    if _options_tabs_applied != {1, 2}:
        missing = sorted({1, 2} - _options_tabs_applied)
        raise SystemExit(f"d3_gen_patch_276: options tab target(s) {missing} were not found in generated main C")
    if _online_status_applied != set(range(1, 7)):
        missing = sorted(set(range(1, 7)) - _online_status_applied)
        raise SystemExit(f"d3_gen_patch_276: online status target(s) {missing} were not found in generated main C")
    if _map_hints_applied != 4:
        raise SystemExit(f"d3_gen_patch_276: expected four map-hint call patches, found {_map_hints_applied}")
    if not _inflate_applied:
        raise SystemExit("d3_gen_patch_276: native inflate_fast target was not found in generated main C")
    if not _inflate_check_applied:
        raise SystemExit("d3_gen_patch_276: inflate check target was not found in generated main C")
    if not _tick_applied:
        raise SystemExit("d3_gen_patch_276: world-step target was not found in generated main C")
    if not _ui_sound_applied:
        raise SystemExit("d3_gen_patch_276: UI sound-ID target was not found in generated main C")
    if not _ui_play_applied:
        raise SystemExit("d3_gen_patch_276: UI sound-play target was not found in generated main C")
    if _season_entries_applied != {1, 2}:
        missing = sorted({1, 2} - _season_entries_applied)
        raise SystemExit(f"d3_gen_patch_276: offline-season entry hook(s) {missing} were not found in generated main C")
    if _season_init_applied != 1:
        raise SystemExit(
            f"d3_gen_patch_276: offline-season initialization target coverage is {_season_init_applied}, expected exactly one"
        )
    if _season_created_applied == 0:
        raise SystemExit("d3_gen_patch_276: SetGameParamsForHero season-created target was not found in generated main C")
    if _season_created_applied != 1:
        raise SystemExit(
            f"d3_gen_patch_276: SetGameParamsForHero season-created target coverage is {_season_created_applied}, expected exactly one"
        )
    if not _season_confirm_applied:
        raise SystemExit("d3_gen_patch_276: hero season-confirmation target was not found in generated main C")
    if not _season_drop2_applied:
        raise SystemExit("d3_gen_patch_276: SeasonDropUnlock2 target was not found in generated main C")
    if _game_common_gate_applied == 0:
        raise SystemExit("d3_gen_patch_276: GameCommonData seasonal gate target was not found in generated main C")
    if _game_common_gate_applied != 1:
        raise SystemExit(
            f"d3_gen_patch_276: GameCommonData seasonal gate target coverage is {_game_common_gate_applied}, expected exactly one"
        )
    if _season_service_applied != {1, 2}:
        missing = sorted({1, 2} - _season_service_applied)
        raise SystemExit(f"d3_gen_patch_276: season service target(s) {missing} were not found in generated main C")
    if not _portal_cast_applied:
        raise SystemExit("d3_gen_patch_276: instant-portal instruction-variant target was not rendered")
    if not _instant_enchant_applied:
        raise SystemExit("d3_gen_patch_276: instant-enchant instruction-variant target was not rendered")
    if not _instant_craft_applied:
        raise SystemExit("d3_gen_patch_276: blacksmith instant-craft instruction-variant target was not rendered")
    if _variant_tracking_started:
        missing_variants = set(D3_VARIANT_SITES) - _variant_sites_applied
        unexpected_variants = _variant_sites_applied - set(D3_VARIANT_SITES)
        if missing_variants or unexpected_variants:
            raise SystemExit(
                f"d3_gen_patch_276: instruction-variant coverage missing={sorted(missing_variants)}, "
                f"unexpected={sorted(unexpected_variants)}; expected every registered site exactly once"
            )
    expected_pause_sites = set(range(1, 6))
    missing_pause_sites = expected_pause_sites - set(_pause_menu_applied)
    duplicate_pause_sites = sorted(site for site, count in _pause_menu_applied.items() if count != 1)
    if missing_pause_sites or duplicate_pause_sites or set(_pause_menu_applied) != expected_pause_sites:
        raise SystemExit(
            f"d3_gen_patch_276: pause-menu coverage missing={sorted(missing_pause_sites)}, "
            f"non_single={duplicate_pause_sites}, expected exactly sites {sorted(expected_pause_sites)}"
        )

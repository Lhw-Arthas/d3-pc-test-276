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
    migration_progress = _read(workspace / "MIGRATION_PROGRESS.md")
    setup_c = _read(workspace / "runtime/d3_setup.c")
    loader_c = _read(workspace / "runtime/loader.c")
    gen_py = _read(workspace / "tools/gen.py")
    patch_276_py = _read(workspace / "tools/d3_gen_patch_276.py")
    makefile = _read(workspace / "Makefile")
    lasgen_spec = _read(workspace / "tools/lasgen.spec")
    mods_h = _read(workspace / "runtime/hle/d3_mods.h")
    mods_c = _read(workspace / "runtime/hle/d3_mods.c")
    mouse_c = _read(workspace / "runtime/hle/d3_mouse.c")
    declared_fn_ids = set(re.findall(r"\b(F_[A-Z0-9_]+)\s*=", mods_c))
    referenced_fn_ids = set(re.findall(r"\bF_[A-Z0-9_]+\b", mods_c))
    _check(bool(declared_fn_ids) and bool(referenced_fn_ids),
           "runtime/hle/d3_mods.c function-ID scan must find definitions and references")
    _check(referenced_fn_ids <= declared_fn_ids,
           f"runtime/hle/d3_mods.c references undeclared F_* function IDs: {sorted(referenced_fn_ids - declared_fn_ids)}")
    inflate_c = _read(workspace / "runtime/hle/d3_inflate.c")
    clock_c = _read(workspace / "runtime/hle/d3_clock.c")
    fonts_c = _read(workspace / "runtime/hle/d3_fonts.c")
    nso_py = _read(workspace / "tools/nso.py")
    shader_prep_c = _read(workspace / "runtime/nvn/shader_prep.c")
    shader_seen_c = _read(workspace / "runtime/nvn/shader_seen.c")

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

    # The font SDK targets are hard-coded guest addresses without 2.7.6 evidence; do not install hooks there.
    fonts_init = re.search(r"void\s+d3_fonts_init\s*\(\s*void\s*\)\s*\{(?P<body>.*?)\n\}", fonts_c, re.S)
    _check(fonts_init is not None and "game_is_d3_276()" in fonts_init.group("body") and
           fonts_init.group("body").index("game_is_d3_276()") < fonts_init.group("body").index("hle_override("),
           "2.7.6 must skip font SDK hooks before installing unverified guest addresses")

    # Runtime reads 0x60 bytes from the file start, checks NSO0, then copies 20 bytes at +0x40.
    _check(bool(re.search(r"uint8_t\s+hdr\s*\[\s*0x60\s*\]", runtime_c)), "runtime NSO header read must cover 0x60 bytes")
    _check(bool(re.search(r"fread\s*\(\s*hdr\s*,\s*1\s*,\s*sizeof\s+hdr\s*,\s*f\s*\)\s*==\s*sizeof\s+hdr\s*&&\s*!memcmp\s*\(\s*hdr\s*,\s*\"NSO0\"\s*,\s*4\s*\)", runtime_c)),
           "runtime must reject short headers and invalid NSO magic")
    _check(bool(re.search(r"memcpy\s*\(\s*id\s*,\s*hdr\s*\+\s*0x40\s*,\s*20\s*\)", runtime_c)),
           "runtime must use the first 20 bytes of the 32-byte NSO build-ID field")

    # Match the runtime's fixed 20-byte build-ID read; stripping padding from the 32-byte field would erase a valid trailing zero.
    _check("NSO_BUILD_ID_OFFSET = 0x40" in nso_py and "NSO_BUILD_ID_BYTES = 20" in nso_py and
           "return raw[NSO_BUILD_ID_OFFSET:end].hex()" in nso_py and
           "self.build_id = read_build_id(raw)" in nso_py and
           "if len(raw) < 0x100:" in nso_py and
           "if raw[:4] != b'NSO0':" in nso_py and
           "assert raw[:4] == b'NSO0'" not in nso_py and
           "raw[0x40:0x60].rstrip" not in nso_py and
           "import lz4.block" not in nso_py.split("class Nso:", 1)[0] and
           "compressed = bool(flags & (1 << i))" in nso_py and
           "NSO_FLAG_ZBIC_COMPRESSION = 1 << 7" in nso_py and
           bool(re.search(r"if compressed:\s+if flags & NSO_FLAG_ZBIC_COMPRESSION:\s+raise ValueError", nso_py)) and
           bool(re.search(r"if compressed:[\s\S]*?if flags & NSO_FLAG_ZBIC_COMPRESSION:[\s\S]*?import lz4\.block\s+data = lz4\.block\.decompress", nso_py)),
           "tools/nso.py must read exactly the runtime's first 20 NSO build-ID bytes and defer LZ4 import until needed")
    shader_file = shader_prep_c.split("static void idx_file(const char *path) {", 1)[1].split("static void idx_nso(", 1)[0]
    shader_nso = shader_prep_c.split("static void idx_nso(const char *path) {", 1)[1].split("static void idx_dir(", 1)[0]
    _check(all("if (fseek(f, 0, SEEK_END) != 0)" in body and
               "long n = ftell(f);" in body and
               "fseek(f, 0, SEEK_SET) != 0" in body and
               "== len && !ferror(f)" in body
               for body in (shader_file, shader_nso)) and
           shader_file.index("fseek(f, 0, SEEK_END) != 0") < shader_file.index("long n = ftell(f);") <
           shader_file.index("fseek(f, 0, SEEK_SET) != 0") < shader_file.index("uint8_t *d = malloc(len);") <
           shader_file.index("fread(d, 1, len, f)") and
           shader_nso.index("fseek(f, 0, SEEK_END) != 0") < shader_nso.index("long n = ftell(f);") <
           shader_nso.index("fseek(f, 0, SEEK_SET) != 0") < shader_nso.index("uint8_t *raw = malloc(len);") <
           shader_nso.index("fread(raw, 1, len, f)"),
           "shader archive/NSO readers must check both seeks and complete reads before parsing")
    seen_hset = shader_seen_c.split("static bool hs_add(HSet *s, uint64_t h)", 1)[1].split("static bool hs_has", 1)[0]
    seen_reader = shader_seen_c.split("static char *read_all(const char *path) {", 1)[1].split("// ------------------------------------------------------------------ the queue and the writer", 1)[0]
    seen_note = shader_seen_c.split("void shader_seen_note(const ShaderRec *r) {", 1)[1].split("// ------------------------------------------------------------------ preparation", 1)[0]
    seen_writer = shader_seen_c.split("static bool write_lines(char **tab, size_t n)", 1)[1].split("static void *writer", 1)[0]
    seen_batch = seen_writer.split("static void write_batch(void)", 1)[1]
    seen_prep_done = shader_seen_c.split("void shader_seen_prep_done(uint64_t game, const char *keep) {", 1)[1].split("\n}", 1)[0]
    _check("if (!t) return false;" in seen_hset and seen_hset.index("if (!t) return false;") < seen_hset.index("free(s->t);"),
           "shader-seen hash-set growth must preserve the existing set on allocation failure")
    _check(seen_reader.index("if (fseek(f, 0, SEEK_END) != 0)") < seen_reader.index("long n = ftell(f);") <
           seen_reader.index("if (n < 0 || fseek(f, 0, SEEK_SET) != 0)") < seen_reader.index("calloc(1, len + 1)") <
           seen_reader.index("fread(d, 1, len, f) != len || ferror(f)"),
           "shader-seen file reads must check seeks, size and full input before returning data")
    _check("fflush(f) != 0" in seen_writer and
           seen_writer.index("memmove(tab, tab + i") < seen_writer.index("q_retry = tab;") <
           seen_writer.index("q_retry_n = n - i;") < seen_writer.index("return false;"),
           "shader-seen failed writes must retain the unwritten suffix for a later retry")
    _check(seen_batch.index("pthread_mutex_lock(&q_lock);") < seen_batch.index("char **retry = q_retry;") <
           seen_batch.index("q_retry = NULL, q_retry_n = 0;") < seen_batch.index("pthread_mutex_unlock(&q_lock);") <
           seen_batch.index("if (retry && !write_lines(retry, retry_n)) return;") < seen_batch.index("char **tab = q_tab;") and
           "while (!q_n && !q_retry) pthread_cond_wait(&q_cond, &q_lock);" in shader_seen_c and
           seen_writer.index("q_retry_n = n - i;") < seen_writer.index("pthread_cond_signal(&q_cond);") and
           "if (fresh) remove(SEEN_FILE);" in seen_writer,
           "shader-seen writer must wake for retries and detach retry state under the queue lock before newer entries")
    _check("char *copy = strdup(line);" in seen_note and
           seen_note.index("if (!copy)") < seen_note.index("realloc(q_tab") <
           seen_note.index("if (!tab)") < seen_note.index("hs_add(&q_seen") <
           seen_note.index("q_tab[q_n++] = copy;"),
           "shader-seen queue must allocate each record and queue capacity before marking it queued")
    _check("if (d) {" in seen_prep_done and
           seen_prep_done.index("if (d) {") < seen_prep_done.index("snprintf(d, 64") <
           seen_prep_done.index("memcpy(d + o, keep, n);") <
           seen_prep_done.index("bool written = shader_cache_write(SEEN_FILE, d, (size_t)o + n);") <
           seen_prep_done.index("if (written && known_loaded)"),
           "shader-seen version rewrite must tolerate allocation failure and update memory state only after write")
    shader_hash = shader_prep_c.split("uint64_t shader_stage_hash(", 1)[1].split("// ------------------------------------------------------------------ stale-program detector", 1)[0]
    shader_fp_len = shader_prep_c.split("static uint32_t fp_len(", 1)[1].split("static void fp_sample", 1)[0]
    shader_keep = shader_prep_c.split("void shader_code_keep(", 1)[1].split("// A record's shader from cache", 1)[0]
    shader_code_remove = shader_prep_c.split("static void code_remove(uint64_t h)", 1)[1].split("static void code_load_dir", 1)[0]
    _check("s->const_size > UINT32_MAX - s->const_offset" in shader_hash and
           shader_hash.index("UINT32_MAX - s->const_offset") < shader_hash.index("shader_code_hash(") and
           "s->const_size <= UINT32_MAX - s->const_offset" in shader_fp_len and
           shader_keep.index("uint64_t h = shader_stage_hash(s);") < shader_keep.index("uint32_t len = s->const_offset + s->const_size") and
           "if (!h) return;" in shader_keep and
           "static bool code_has(uint64_t h)" in shader_prep_c and
           shader_keep.index("bool exists = code_has(h);") < shader_keep.index("uint8_t *buf = malloc(") <
           shader_keep.index("if (!buf) return;") < shader_keep.index("bool fresh = code_add(h);") and
           "if (!fresh) { free(buf); return; }" in shader_keep and
           "code_set[j] = 0;" in shader_code_remove and "code_n--;" in shader_code_remove and
           "while (code_set[slot]) slot = (slot + 1) & (code_cap - 1);" in shader_code_remove and
           shader_keep.index("if (!shader_cache_write(path, buf, 8 + (size_t)len))") < shader_keep.index("code_remove(h);") and
           shader_keep.split("if (!shader_cache_write(path, buf, 8 + (size_t)len))", 1)[1].index("code_remove(h);") <
           shader_keep.split("if (!shader_cache_write(path, buf, 8 + (size_t)len))", 1)[1].index("free(buf);"),
           "shader stage hashing/fingerprinting must reject overflowing 32-bit code lengths")
    shader_seen_add = shader_prep_c.split("static bool seen_add(uint64_t h)", 1)[1].split("static const char *rec_path", 1)[0]
    shader_first = shader_prep_c.split("void shader_first_visit(", 1)[1].split("// ------------------------------------------------------------------ index of the game files' shaders", 1)[0]
    shader_code_add = shader_prep_c.split("static bool code_add(uint64_t h)", 1)[1].split("static void code_load_dir", 1)[0]
    shader_filter = shader_prep_c.split("if (seen && seen_game != game) {", 1)[1].split("shader_seen_prep_done(game, keep);", 1)[0]
    _check("if (!t) return false;" in shader_seen_add and
           shader_seen_add.index("if (!t) return false;") < shader_seen_add.index("free(rec_seen);") and
           "if (!t) { pthread_mutex_unlock(&lock); return; }" in shader_first and
           shader_first.index("if (!t) { pthread_mutex_unlock(&lock); return; }") < shader_first.index("free(seen);") and
           "if (!t) return false;" in shader_code_add and
           shader_code_add.index("if (!t) return false;") < shader_code_add.index("free(code_set);") and
           shader_filter.index("if (keep) {") < shader_filter.index("memcpy(keep + n, line, l)"),
           "shader recorder/seen table growth failures must not dereference or discard old allocations")
    shader_bnsh = shader_prep_c.split("static void idx_bnsh(", 1)[1].split("static void idx_file(", 1)[0]
    _check(all(fragment in shader_bnsh for fragment in (
               "pbin > fsz || fsz - pbin < 0x38",
               "pc > fsz || fsz - pc < 0x20",
               "pctl > fsz || fsz - pctl < 0x750")) and
           "pbin + 0x38 > fsz" not in shader_bnsh and
           "pc + 0x20 > fsz" not in shader_bnsh and
           "pctl + 0x750 > fsz" not in shader_bnsh and
           shader_bnsh.index("pbin > fsz") < shader_bnsh.index("rd64(d, b + pbin + 8") and
           shader_bnsh.index("pc > fsz") < shader_bnsh.index("rd64(d, b + pc + 8") and
           shader_bnsh.index("pctl > fsz") < shader_bnsh.index("rd32(d, b + pctl + 0x700"),
           "BNSH nested offsets must use overflow-safe spans before dereferences")
    shader_blob = shader_prep_c.split("static uint8_t *blob_read(", 1)[1].split("// ------------------------------------------------------------------ the player's own shader copies", 1)[0]
    shader_list = shader_prep_c.split("char *shader_prep_list_text(void) {", 1)[1].split("static pthread_mutex_t prep_one", 1)[0]
    _check("if (!e || !b || !files || e->file >= (uint32_t)idx_nfiles) return NULL;" in shader_blob and
           "if (!d) return NULL;" in shader_blob and
           "!idx_files[e->file].path" in shader_blob and
           "fread(d, 1, e->size, *f) != e->size || ferror(*f)" in shader_blob and
           shader_list.index("if (fseek(f, 0, SEEK_END) != 0)") < shader_list.index("long n = ftell(f);") <
           shader_list.index("if (n < 0 || fseek(f, 0, SEEK_SET) != 0)") < shader_list.index("char *list = calloc(1, len + 1);") <
           shader_list.index("fread(list, 1, len, f) != len || ferror(f)"),
           "shader blob/list readers must reject invalid sources, allocation failures, failed seeks, and short reads")
    _check("static bool idx_src_reserve(void) {" in shader_prep_c and
           "if (!files) return false;" in shader_prep_c and
           "if (!t) return;" in shader_prep_c and "if (!t) return false;" in shader_prep_c and
           "if (stored_path && idx_src_reserve())" in shader_file and
           "if (ok && !idx_src_reserve()) ok = false;" in shader_nso and
           "idx_files = realloc(idx_files" not in shader_prep_c and
           "free(seg);" in shader_nso,
           "shader index allocation failures must preserve existing tables and avoid dangling source entries")
    _check("bool compressed = (flags & (1u << sg)) != 0;" in shader_nso and
           "uint64_t file_size = compressed ? csize : size;" in shader_nso and
           "foff <= (uint64_t)n && file_size <= (uint64_t)n - foff" in shader_nso and
           "if (ok && compressed) ok = rt_lz4_decompress(raw + foff, csize, seg, size) == size;" in shader_nso and
           "else if (ok) memcpy(seg, raw + foff, size);" in shader_nso and
           "csize >= size" not in shader_nso,
           "shader NSO indexing must bound stored bytes by compression mode and copy declared uncompressed size")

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
            _check("MOD_ENTRIES = {0x066b10, 0x4edc0, 0x185aa0, 0x185f70, 0x4b8430, 0x4f9720, 0x489210, 0x503cf0, 0x5281b0, 0x775bd0, 0x7763e0, 0x8db430, 0x8127a0, 0x96b3c0, 0x6a4a20, 0x6a5480, 0x4acd00, 0x4acc30, 0x4ace80, 0x4aca90, 0x8a4640, 0x7346a0, 0x88dde0, 0x0c8000, 0x6cc600, 0x47ff40}" in patch_276_py and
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
    mapping_entries = address_mapping.get("entries", [])
    mapping_summary = {status: sum(row.get("confidence_status") == status for row in mapping_entries)
                       for status in ("unique", "multiple", "unmatched")}
    _check(address_mapping.get("summary") == mapping_summary and
           sum(mapping_summary.values()) == len(mapping_entries) and mapping_summary["multiple"] == 0,
           f"address-map summary must match entry statuses with no unresolved multiple rows: summary={address_mapping.get('summary')}, actual={mapping_summary}, entries={len(mapping_entries)}")
    mapping_sources = [row.get("address_277", "").lower() for row in mapping_entries]
    mapping_rows = {row.get("address_277", "").lower(): row for row in mapping_entries}
    _check(bool(mapping_entries) and all(re.fullmatch(r"0x[0-9a-f]{1,8}", source) for source in mapping_sources) and
           len(mapping_sources) == len(set(mapping_sources)),
           "address map must have well-formed, unique 2.7.7 source offsets")
    unique_rows = [row for row in mapping_entries if row.get("confidence_status") == "unique"]
    _check(all(re.fullmatch(r"0x[0-9a-f]{1,8}", row.get("address_276", "").lower()) and
               row.get("candidates_276") == [row.get("address_276")] for row in unique_rows),
           "unique address-map rows must have one well-formed target candidate")
    entries_match = re.search(r"MOD_ENTRIES\s*=\s*\{([^}]*)\}", patch_276_py)
    enabled_entries = set(re.findall(r"0x[0-9a-fA-F]+", entries_match.group(1))) if entries_match else set()
    unique_targets = {hex(int(row.get("address_276", "0"), 16)) for row in unique_rows}
    missing_entry_targets = sorted(hex(int(target, 16)) for target in enabled_entries
                                   if hex(int(target, 16)) not in unique_targets)
    _check(bool(enabled_entries) and not missing_entry_targets,
           f"every enabled 2.7.6 HLE entry must appear as a unique address-map target; missing={missing_entry_targets}")
    entry_normalizations = set(re.findall(
        r"addr\s*==\s*MAIN\s*\+\s*(0x[0-9a-fA-F]+)\)\s*addr\s*=\s*MAIN\s*\+\s*(0x[0-9a-fA-F]+)", mods_c))
    expected_entry_normalizations = {
        (row.get("address_276", "").lower(), row.get("address_277", "").lower())
        for row in unique_rows
        if int(row.get("address_276", "0"), 16) in {int(item, 16) for item in enabled_entries}
        and int(row.get("address_276", "0"), 16) != int(row.get("address_277", "0"), 16)
    }
    normalized_entry_pairs = {(left.lower(), right.lower()) for left, right in entry_normalizations}
    _check(expected_entry_normalizations <= normalized_entry_pairs,
           f"every relocated MOD_ENTRIES target must normalize to its source HLE case; missing={sorted(expected_entry_normalizations - normalized_entry_pairs)}")
    reverse_call_map = re.search(r"k_276_entry_call_pairs\[\]\s*=\s*\{(?P<body>.*?)\n\};", mods_c, re.S)
    reverse_call_pairs = {(source.lower(), target.lower()) for source, target in re.findall(
        r"\{\s*(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)\s*\}", reverse_call_map.group("body") if reverse_call_map else "")}
    expected_reverse_call_pairs = {(source, target) for target, source in expected_entry_normalizations}
    _check(reverse_call_map is not None and expected_reverse_call_pairs == reverse_call_pairs,
           f"call_orig reverse map must exactly cover relocated MOD_ENTRIES; missing={sorted(expected_reverse_call_pairs - reverse_call_pairs)}, extra={sorted(reverse_call_pairs - expected_reverse_call_pairs)}")
    _check(all(mapping_rows.get(offset, {}).get("address_276", "").lower() == offset and
               mapping_rows.get(offset, {}).get("match_method") == "ida_semantic_context" and
               "ida_verified_pause_menu_276.json" in mapping_rows.get(offset, {}).get("cross_checks", {}).get("ida_276_277", [])
               for offset, _, _ in pause_expected),
           "all pause-menu return offsets must be marked as two-build semantic mappings")
    helper_router = mods_c.split("static uint32_t gcall_fn(uint32_t fn)", 1)[1].split("\n}", 1)[0]
    helper_routes = re.findall(r"case\s+(0x[0-9a-fA-F]+):\s*return\s+(0x[0-9a-fA-F]+);", helper_router)
    helper_sources = [source.lower() for source, _ in helper_routes]
    # (a helper gets here through a unique address-map row, or - for an offset the map does not track - through a
    # dedicated two-build IDA evidence file that names the same offset_277/offset_276 pair. Either way the route is
    # bound to explicit evidence; the pairs are collected lazily so unrelated routes stay independent of these files.)
    pickup_evidence = json.loads(_read(workspace / "ida_verified_leg_pickup_276.json"))
    pickup_entry = pickup_evidence.get("entry", {})
    pickup_router = re.search(r"case\s+0x4f53b0:\s*return\s+(0x[0-9a-fA-F]+);", helper_router)
    _check(pickup_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
           pickup_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
           pickup_evidence.get("analysis_base") == "0x7100000000" and
           pickup_evidence.get("offset_basis") == "main-module runtime-relative offsets; not NSO file offsets" and
           pickup_entry.get("offset_277", "").lower() == "0x4f53b0" and
           pickup_entry.get("offset_276", "").lower() == "0x4f52b0" and
           pickup_entry.get("function_size_both", "").lower() == "0x78" and
           len(pickup_entry.get("instruction_parity", [])) == 30 and
           pickup_router is not None and pickup_router.group(1).lower() == "0x4f52b0" and
           "if (game_is_d3_276() || !(g_settings.d3_extras & D3X_LEG_PICKUP)) return 0;" not in mods_c,
           "D3X_LEG_PICKUP must route 0x4f53b0 through its paired two-build IDA evidence and stay enabled on 2.7.6")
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
           "if (on < 0) on = game_is_d3() && !game_is_d3_276()" in volume_c and
           all(mapping_rows.get(offset, {}).get("confidence_status") == "unmatched" for offset in ("0x185dce0", "0x185dce8")) and
           "guest_call(c, d3_channelcontrol_setvolume())" in volume_c,
           "music volume hook must route the validated function and disable access to unmatched 2.7.7 group globals")
    clock_c = _read(workspace / "runtime/hle/d3_clock.c")
    clock_log_offsets = ("0x1767b34", "0x11509e8", "0x1154df8", "0x181b838", "0x181b83c", "0x114a840")
    clock_frame = clock_c.split("void d3_clock_frame(uint64_t now, uint64_t period_ns, uint64_t lost_ns) {", 1)[1].split("static int off = -1;", 1)[0]
    _check(clock_frame.strip().startswith("if (game_is_d3_276()) return;"),
           "2.7.6 must return from d3_clock_frame before the 2.7.7-only clock integration")
    _check("extern bool game_is_d3_276(void);" in clock_c and
           "on = !game_is_d3_276() && getenv(\"D3_CLOCK_LOG\") != NULL;" in clock_c and
           "log = !game_is_d3_276() && getenv(\"D3_CLOCK_LOG\")" in clock_c and
           clock_c.count("every = !game_is_d3_276() && getenv(\"D3_CLOCK_LOG\")") == 2 and
           "log4 = !game_is_d3_276() && getenv(\"D3_CLOCK_LOG\")" in clock_c and
           "log3 = !game_is_d3_276() && getenv(\"D3_CLOCK_LOG\")" in clock_c and
           all(mapping_rows.get(offset, {}).get("confidence_status") == "unmatched" for offset in clock_log_offsets),
           "D3_CLOCK_LOG probes must stay disabled on 2.7.6 while their referenced globals are unmatched")
    autosave_pump = mods_c.split("static void autosave_pump(Cpu *c)", 1)[1].split("// Camera zoom-out", 1)[0]
    _check("gcall3(c, player_by_index_fn(), i, 0, 0)" in autosave_pump and
           "F_PLAYER_BY_INDEX," not in autosave_pump and
           "static uint32_t player_by_index_fn(void) { return F_PLAYER_BY_INDEX_277; }" in mods_c,
           "quit-save and autosave player lookups must use the routed helper instead of an undefined/unrouted function ID")
    ui_play_runtime = _read(workspace / "runtime/hle/d3_menu.c")
    ui_sound_run = ui_play_runtime.split("void d3_ui_sound_run(Cpu *c)", 1)[1].split("// The map's button hints", 1)[0]
    _check("D3_UI_PLAY_277 0x7000315e20ull" in ui_play_runtime and
           "D3_UI_PLAY_276 0x7000315e10ull" in ui_play_runtime and
           "return game_is_d3_276() ? D3_UI_PLAY_276 : D3_UI_PLAY_277;" in ui_play_runtime and
           "guest_call(c, d3_ui_play_target());" in ui_play_runtime and
           mapping_rows.get("0x315e20", {}).get("address_276", "").lower() == "0x315e10" and
           "if (game_is_d3_276())" in ui_sound_run and
           ui_sound_run.index("if (game_is_d3_276())") < ui_sound_run.index("0x700114b760ull") and
           "the 2.7.6 sound-context pointer is not validated" in ui_sound_run,
           "UI sound-play must route its function and fail closed before reading the unvalidated 2.7.6 context pointer")
    ring_mouse = mouse_c.split("int d3_mouse_ring(Cpu *c) {", 1)[1].split("\n}", 1)[0]
    _check(ring_mouse.lstrip().startswith("if (game_is_d3_276()) return 0;") and
           ring_mouse.index("game_is_d3_276()") < ring_mouse.index("c->x[1]") and
           "0x389cd0" not in patch_276_py.lower() and "0x389d40" not in patch_276_py.lower(),
           "ring-mouse handling must fail closed before reading its unverified 2.7.6 layout and remain uninstalled")
    hero_screen = mouse_c.split("static bool hero_screen(Cpu *c, float out[2]) {", 1)[1].split("\n}", 1)[0]
    _check(hero_screen.lstrip().startswith("if (game_is_d3_276()) {") and
           "pointer steering skipped: 2.7.6 Player/ACD position offsets are not validated" in hero_screen and
           hero_screen.index("game_is_d3_276()") < hero_screen.index("gcall(c, F_PLAYER_BY_PAD") and
           hero_screen.index("game_is_d3_276()") < hero_screen.index("LD32(pl + PLAYER_ACD)") and
           hero_screen.index("game_is_d3_276()") < hero_screen.index("acd + ACD_POS") and
           hero_screen.index("s_p1 = 0;") < hero_screen.index("gcall(c, F_PLAYER_BY_PAD"),
           "mouse hero projection must not read unverified 2.7.6 player/ACD member offsets")
    identify_ring = mods_c.split("case MAIN + 0x389d40:", 1)[1].split("// Mods > Darkening of Tristram Look", 1)[0]
    _check("if (!game_is_d3_276() && idtest == 1 && M64(GOT_APPGLOBALS) == MAIN + O_APPGLOBALS)" in identify_ring and
           identify_ring.index("!game_is_d3_276()") < identify_ring.index("guest_call(c, MAIN + F_IDPROGRESS);"),
           "test-only identify-progress guest call must remain disabled on 2.7.6 until its target is mapped")
    lua_test = mods_c.split("static void lua_error_test(Cpu *c) {", 1)[1].split("static int rift_close", 1)[0]
    _check("if (!d3_lua_error_test || game_is_d3_276()) return;" in lua_test and
           lua_test.index("game_is_d3_276()") < lua_test.index("guest_call(c, MAIN + F_LUA_THROW);"),
           "test-only Lua throw guest call must remain disabled on 2.7.6 until its target is mapped")
    dispatch_c = _read(workspace / "runtime/dispatch.c")
    sj_test = dispatch_c.split("static void sj_error_test(Cpu *c) {", 1)[1].split("\n}", 1)[0]
    _check('#include "game_addresses.h"' in dispatch_c and
           sj_test.lstrip().startswith("if (game_is_d3_276()) return;"),
           "Lua catch test must not rewrite a 2.7.6 frame to the unvalidated 2.7.7 Wait target")
    no_outline = mods_c.split("case 0x7000487070ull:", 1)[1].split("case 0x70007ee280ull:", 1)[0]
    glory_extra = mods_c.split("case 0x70007ee280ull:", 1)[1].split("case 0x7000181060ull:", 1)[0]
    entry_match = re.search(r"MOD_ENTRIES\s*=\s*\{([^}]*)\}", patch_276_py)
    entry_offsets = {int(value, 16) for value in re.findall(r"0x[0-9a-fA-F]+", entry_match.group(1))} if entry_match else set()
    _check(0x487070 not in entry_offsets and 0x7ee280 not in entry_offsets and
           no_outline.lstrip().startswith("{  // ACDCanBeHighlighted") and
           "if (game_is_d3_276()) return 0;" in no_outline and
           no_outline.index("if (game_is_d3_276()) return 0;") < no_outline.index("gcall3(c, 0xb88b0"),
           "No Outline helper case must fail closed on 2.7.6 before its unmapped helper calls")
    _check(glory_extra.lstrip().startswith("{  // SPlayersUpdate") and
           "if (game_is_d3_276()) return 0;" in glory_extra and
           glory_extra.index("if (game_is_d3_276()) return 0;") < glory_extra.index("call_orig(c, addr);"),
           "Permanent Nephalem Glory case must fail closed on 2.7.6 before its unmapped helper sequence")
    call_set = mods_c.split("static void call_set(Cpu *c", 1)[1].split("static void set_bool", 1)[0]
    _check("if (fn == F_BOOL_SET_277) fn = F_BOOL_SET_276;" in call_set and
           "else if (fn == F_U32_SET_277) fn = F_U32_SET_276;" in call_set and
           "else { *c = save; return; }" in call_set and
           call_set.index("else { *c = save; return; }") < call_set.index("guest_call(c, MAIN + fn);"),
           "2.7.6 XVar setter routing must restore CPU state and reject unknown setter IDs before guest_call")
    _check("if (on < 0) on = !game_is_d3_276() && (getenv(\"D3_RETRO_LOOK\") != NULL || (g_settings.d3_extras & D3X_RETRO_LOOK));" in mods_c and
           "case MAIN + 0x389d40:" in mods_c,
           "Darkening of Tristram look must stay disabled on 2.7.6 without a verified entry hook")
    identify_case = mods_c.split("case MAIN + F_IDPROGRESS:", 1)[1].split("case MAIN + F_PAYBONUS:", 1)[0]
    _check("if (game_is_d3_276()) return 0;" in identify_case and
           identify_case.index("game_is_d3_276()") < identify_case.index("M64(GOT_APPGLOBALS)"),
           "identify-progress case must fail closed on 2.7.6 before reading 2.7.7 AppGlobals")
    amiibo_give = mods_c.split("static void amiibo_portal_give(Cpu *c, uint32_t acd_id) {", 1)[1].split("static void unlock_cosmetics", 1)[0]
    _check("if (game_is_d3_276()) return;" in amiibo_give and
           amiibo_give.index("game_is_d3_276()") < amiibo_give.index("gcall3(c, F_SNO_OF"),
           "Amiibo Portal item creation must fail closed on 2.7.6 before unvalidated helpers")
    for helper_name, marker, helper_call in (
        ("test_look", "static void test_look(Cpu *c) {", "gcall3(c, F_PLFIRST"),
        ("tmog_scan", "static void tmog_scan(Cpu *c, uint64_t player) {", "gcall3(c, F_GBPOOL"),
        ("rift_close_test", "static void rift_close_test(Cpu *c) {", "getenv(\"D3_TEST_RIFT_CLOSE\")"),
        ("tour_step", "static void tour_step(Cpu *c, uint64_t addr) {", "getenv(\"D3_TEST_TOUR\")"),
    ):
        body = mods_c.split(marker, 1)[1].split("\n}", 1)[0]
        _check(body.lstrip().startswith("if (game_is_d3_276()) return;") and
               body.index("game_is_d3_276()") < body.index(helper_call),
               f"2.7.7-only diagnostic {helper_name} must fail closed on 2.7.6 at its own entry")
    pet_variant = re.search(r"0x8716A8:\s*\(.*?d3_mods_pet_keep\(c\)", patch_276_py)
    pet_keep = mods_c.split("int d3_mods_pet_keep(Cpu *c) {", 1)[1].split("// game functions", 1)[0]
    _check(pet_variant is not None and "game_is_d3_276()" not in pet_keep,
           "2.7.6 Temporary Pets Stay variant must call the mapped pet helper, not fail closed")
    for callback, marker, dangerous in (
        ("d3_mods_damage", "void d3_mods_damage(Cpu *c) {", "c->sp + DP_DAMAGE"),
    ):
        body = mods_c.split(marker, 1)[1].split("\n}", 1)[0]
        _check(re.match(r"\s*if\s*\(\s*game_is_d3_276\(\)\s*\)\s*return\s*(?:0\s*)?;", body) is not None and
               body.index("game_is_d3_276()") < body.index(dangerous) and
               "d3_mods_damage" not in patch_276_py,
               f"2.7.7-only callback {callback} must fail closed before reading version-specific state and stay uninstalled on 2.7.6")
    xp_case = mods_c.split("case MAIN + F_XP_ADD:", 1)[1].split("case MAIN + F_CURRENCY:", 1)[0]
    _check("if (game_is_d3_276()) return 0;" in xp_case and
           xp_case.index("if (game_is_d3_276()) return 0;") < xp_case.index("c->x[3]") and
           "F_XP_ADD" not in patch_276_py,
           "unverified 2.7.6 ExperienceAdd must remain uninstalled and fail closed before reading its arguments")
    mods_diagnostics = mods_c.split("case MAIN + F_GAME_ERROR:", 1)[1].split("case MAIN + F_HUD_BUFF:", 1)[0]
    heap_watch = mods_c.split("static void d3_mem_watch(void) {", 1)[1].split("// No amiibo Cooldown", 1)[0]
    cooldown = mods_c.split("static void amiibo_cooldown(void) {", 1)[1].split("// Save before quitting", 1)[0]
    _check("if (code == 0x82 && !game_is_d3_276() && (c->x[30] - MAIN) == 0xa36f54)" in mods_diagnostics and
           "if (code == 0x82 && !game_is_d3_276())" in mods_diagnostics and
           "if (game_is_d3_276() && heap_every > 0)" in heap_watch and
           heap_watch.index("game_is_d3_276() && heap_every > 0") < heap_watch.index("M64(0x1a50690)"),
           "optional heap diagnostics must not dereference unvalidated 2.7.7 globals on 2.7.6")
    _check("if (game_is_d3_276())" in cooldown and
           cooldown.index("if (game_is_d3_276())") < cooldown.index("M64(0x1150b40 + 8 * i)") and
           "2.7.6 XVar pointers are not validated" in cooldown and
           mapping_rows.get("0x1150b40", {}).get("confidence_status") == "unmatched" and
           mapping_rows.get("0x1150b48", {}).get("confidence_status") == "unmatched",
           "amiibo cooldown must fail closed before reading unmatched 2.7.7 XVar pointers")
    zoom_pump = mods_c.split("static void zoom_pump(void) {", 1)[1].split("// Gameplay > Darkening of Tristram Event", 1)[0]
    tristram_pump = mods_c.split("static void tristram_pump(void) {", 1)[1].split("void d3_mods_pump", 1)[0]
    _check("if (game_is_d3_276())" in zoom_pump and zoom_pump.index("if (game_is_d3_276())") < zoom_pump.index("memcmp(") and
           "observer/SNO globals are not validated for 2.7.6" in zoom_pump and
           "if (game_is_d3_276())" in tristram_pump and
           tristram_pump.index("if (game_is_d3_276())") < tristram_pump.index("M32(V_ANNIV_STATUS + 0xb0)") and
           "2.7.6 XVar is not validated" in tristram_pump and
           all(mapping_rows.get(offset, {}).get("confidence_status") == "unmatched" for offset in ("0x1a1c9f0", "0x1159058")),
           "2.7.6 must fail closed before camera observer and anniversary XVar global reads")
    initworld_case = mods_c.split("case MAIN + F_INITWORLD:", 1)[1].split("case MAIN + F_PUBFILE:", 1)[0]
    _check('if (!game_is_d3_276() && getenv("D3_TEST_RIFT_CLOSE")) g_test_thread = kernel_current_thread_id();' in initworld_case and
           'if (!game_is_d3_276() && getenv("D3_TEST_TOUR")) g_tour_thread = kernel_current_thread_id();' in initworld_case,
           "diagnostic rift-close and tour test threads must not start with unvalidated 2.7.7 helper sets on 2.7.6")
    _check('if (!game_is_d3_276() && getenv("D3_TEST_RIFT_CLOSE")) g_test_thread = kernel_current_thread_id();' in initworld_case and
           'if (!game_is_d3_276() && getenv("D3_TEST_TOUR")) g_tour_thread = kernel_current_thread_id();' in initworld_case and
           'if (!game_is_d3_276() && getenv("D3_TMOG_SCAN")) {' in initworld_case and
           'if (!game_is_d3_276() && getenv("D3_TEST_LOOK")) test_look(c);' in initworld_case and
           'scan_env = !game_is_d3_276() && getenv("D3_TMOG_SCAN") != NULL;' in mods_c and
           'if (!game_is_d3_276() && getenv("D3_TEST_LOOK")' in mods_c,
           "2.7.7-only diagnostic rift/tour/transmog tests must not run in the 2.7.6 path")
    pause_runtime = _read(workspace / "runtime/hle/d3_menu.c")
    _check(all(patch_276_py.count(f"_increment_coverage(_{name}_counts, {site})") == 2 for name, site in (
               ("season_entries", "hook_id"), ("season_service", "hook_id"),
               ("options_tabs", "tab_id"), ("online_status", "site_id"))) and
           all(f"_{name}_counts, {expected}" in patch_276_py for name, expected in (
               ("season_entries", "{1, 2}"), ("season_service", "{1, 2}"),
               ("options_tabs", "{1, 2}"), ("online_status", "set(range(1, 7))"))) and
           'non_single = sorted(site for site, count in counts.items() if count != 1)' in patch_276_py and
           'exact-once coverage missing={missing}' in patch_276_py,
           "multi-site season/menu/status patches must count fresh and replay hits and reject non-single coverage")
    _check('def _validate_entry_tagged_patch(fn: str, text: str, entry: str, patch: str, tag: str, label: str) -> None:' in patch_276_py and
           'not adjacent to its verified function entry' in patch_276_py and
           '_validate_entry_tagged_patch(fn, text, MENU_SOURCE, MENU_INSERT, MENU_TAG, "menu visibility")' in patch_276_py and
           '_validate_entry_tagged_patch(fn, text, MENU_LABEL_SOURCE, MENU_LABEL_INSERT, MENU_LABEL_TAG, "menu label")' in patch_276_py and
           '_validate_entry_tagged_patch(fn, text, INFLATE_ENTRY, INFLATE_INSERT, INFLATE_TAG, "inflate_fast")' in patch_276_py and
           '_validate_entry_tagged_patch(fn, text, TICK_ENTRY, TICK_INSERT, TICK_TAG, "world-step marker")' in patch_276_py and
           '_validate_entry_tagged_patch(fn, text, entry, insert, tag, label)' in patch_276_py and
           'def _reject_orphan_insertion(fn: str, text: str, insertion: str, label: str) -> None:' in patch_276_py and
           'def _check_tagged_insertion_has_no_orphan(fn: str, text: str, insertion: str, label: str) -> None:' in patch_276_py and
           'untagged_text.count(untagged_insertion) > 1' in patch_276_py and
           'untagged {label} insertion already exists' in patch_276_py and
           'untagged = re.sub(r"/\\* d3_gen_patch_276\\.py(?:\\s*:\\s*.*?)?\\s*\\*/", "", insertion)' in patch_276_py and
           '(INFLATE_CHECK_INSERT, "inflate check", INFLATE_CHECK_TAG)' in patch_276_py and
           'orphan_checks = [' in patch_276_py and
           'for tab_id, (_anchor, replacement) in enumerate(OPTIONS_TAB_PATCHES, start=1)' in patch_276_py and
           'f"options tab {tab_id}"' in patch_276_py and
           '(INSERT, "SeasonDropUnlock1", TAG)' in patch_276_py and
           '(SEASON_INIT_PATCHED_ANCHOR, "season initialization", SEASON_INIT_TAG)' in patch_276_py and
           '(SEASON_CREATED_PATCHED_ANCHOR, "season-created hook", SEASON_CREATED_TAG)' in patch_276_py and
           '(SEASON_CONFIRM_INSERT, "season confirmation", SEASON_CONFIRM_TAG)' in patch_276_py and
           '(SEASON_DROP2_INSERT, "SeasonDropUnlock2", SEASON_DROP2_TAG)' in patch_276_py and
           '(GAME_COMMON_GATE_PATCHED_ANCHOR, "GameCommonData seasonal gate", GAME_COMMON_GATE_TAG)' in patch_276_py and
           'for hook_id, _anchor, insertion, tag in PAUSE_MENU_PATCHES_276' in patch_276_py and
           'for lr in MAP_HINT_TARGET_LRS_276' in patch_276_py and
           '(MENU_BUTTON_INSERT, "menu button handler", MENU_BUTTON_TAG)' in patch_276_py and
           'for tab_id, (_anchor, replacement) in enumerate(OPTIONS_TAB_PATCHES, start=1)' in patch_276_py and
           '(replacement, f"online status site {site_id}", "/* d3_gen_patch_276.py */")' in patch_276_py and
           '_reject_orphan_insertion(fn, text, replacement, f"options tab {tab_id}")' not in patch_276_py and
           '_reject_orphan_insertion(fn, text, replacement, f"online status site {site_id}")' not in patch_276_py and
           'for insertion, label, tag in orphan_checks:' in patch_276_py and
           'if tag in text:\n            _check_tagged_insertion_has_no_orphan(fn, text, insertion, label)' in patch_276_py and
           'else:\n            _reject_orphan_insertion(fn, text, insertion, label)' in patch_276_py and
           'untagged_text.count(untagged_insertion) > 1' in patch_276_py and
           patch_276_py.index('for insertion, label, tag in orphan_checks:') < patch_276_py.index('    if TAG in text:') and
           '_reject_orphan_insertion(fn, text, insertion, f"season entry {hook_id}")' in patch_276_py and
           '_reject_orphan_insertion(fn, text, insertion, f"season service hook {hook_id}")' in patch_276_py and
           '_reject_orphan_insertion(fn, text, MENU_INSERT, "menu visibility")' in patch_276_py and
           '_reject_orphan_insertion(fn, text, MENU_LABEL_INSERT, "menu label")' in patch_276_py and
           '_reject_orphan_insertion(fn, text, INFLATE_INSERT, "inflate_fast")' in patch_276_py and
           '_reject_orphan_insertion(fn, text, TICK_INSERT, "world-step marker")' in patch_276_py and
           '_reject_orphan_insertion(fn, text, insert, label)' in patch_276_py and
           'def _require_declaration(fn: str, text: str, declaration: str, label: str) -> None:' in patch_276_py and
           'statements = re.findall(r"[^;]+;", declaration)' in patch_276_py and
           '_require_declaration(fn, text, SEASON_DECL, "season initialization")' in patch_276_py and
           '_require_declaration(fn, text, SEASON_DECL, "SeasonDropUnlock1")' in patch_276_py and
           'SeasonDropUnlock1 source anchor is incomplete or ambiguous' in patch_276_py and
           'already-patched SeasonDropUnlock1 labels are missing or duplicated' in patch_276_py and
           'insertion moved from its verified source label' in patch_276_py and
           '_require_declaration(fn, text, SEASON_DECL, f"season entry {hook_id}")' in patch_276_py and
           '_require_declaration(fn, text, SEASON_DECL, "season-created hook")' in patch_276_py and
           '_require_declaration(fn, text, SEASON_DECL, "SeasonDropUnlock2")' in patch_276_py and
           'insertion moved from its verified call anchor' in patch_276_py and
           '_require_declaration(fn, text, SEASON_DECL, "GameCommonData seasonal gate")' in patch_276_py and
           '_require_declaration(fn, text, SEASON_DECL, f"season entry {hook_id}")' in patch_276_py and
           '_require_declaration(fn, text, SEASON_DECL, f"season service hook {hook_id}")' in patch_276_py and
           '_require_declaration(fn, text, SEASON_DECL, "SeasonDropUnlock2")' in patch_276_py and
           '_require_declaration(fn, text, SEASON_CONFIRM_DECL, "season confirmation")' in patch_276_py and
           'SEASON_CONFIRM_TARGET = "L_7000351cec:;"' in patch_276_py and
           'season-confirmation target must occur exactly once in the verified function' in patch_276_py and
           'already-patched season-confirmation target is missing, duplicated, or misplaced' in patch_276_py and
           '_require_declaration(fn, text, MENU_BUTTON_DECL, "menu button handler")' in patch_276_py and
           '_require_declaration(fn, text, MENU_DECL, "menu visibility")' in patch_276_py and
           '_require_declaration(fn, text, MENU_LABEL_DECL, "menu label")' in patch_276_py and
           '_require_declaration(fn, text, MENU_BUTTON_DECL, "menu button handler")' in patch_276_py and
           '_require_declaration(fn, text, PAUSE_MENU_DECL, f"pause-menu site {hook_id}")' in patch_276_py and
           '_require_declaration(fn, text, MAP_HINT_DECL, "map-hint hook")' in patch_276_py and
           '_require_declaration(fn, text, INFLATE_DECL, "inflate_fast")' in patch_276_py and
           '_require_declaration(fn, text, INFLATE_DECL, "inflate check")' in patch_276_py and
           '_require_declaration(fn, text, TICK_DECL, "world-step marker")' in patch_276_py and
           '_require_declaration(fn, text, declaration, label)' in patch_276_py and
           '_require_declaration(fn, text, MAP_HINT_DECL, "map-hint hook")' in patch_276_py and
           '_require_declaration(fn, text, INFLATE_DECL, "inflate_fast")' in patch_276_py and
           '_require_declaration(fn, text, INFLATE_DECL, "inflate check")' in patch_276_py and
           '_require_declaration(fn, text, TICK_DECL, "world-step marker")' in patch_276_py and
           '_require_declaration(fn, text, declaration, label)' in patch_276_py and
           'text.count(SEASON_CONFIRM_DECL) != 1' in patch_276_py and
           '_validate_replacement(fn, text, anchor, replacement, OPTIONS_DECL,' in patch_276_py and
           '_validate_replacement(fn, text, anchor, replacement, ONLINE_STATUS_DECL,' in patch_276_py and
           '_function_region(text, text.find(replacement)) is None' in patch_276_py and
           'options tab {tab_id} anchor escaped its generated function' in patch_276_py and
           'online status site {site_id} anchor escaped its generated function' in patch_276_py and
           'pause-menu patch insertions moved from their verified call-site order' in patch_276_py and
           'positions != sorted(positions)' in patch_276_py and
           'Options tab replacements moved from their verified call-site order' in patch_276_py and
           'option_regions[0] == option_regions[1] and option_positions != sorted(option_positions)' in patch_276_py and
           'online-status replacements moved from their verified call-site order' in patch_276_py and
           'online_sites_by_function.setdefault(region, []).append((site_id, position))' in patch_276_py and
           'already-patched pause-menu site {hook_id} retains its original call anchor' in patch_276_py and
           'already-patched season-confirmation retains its original condition anchor' in patch_276_py and
           'INFLATE_CHECK_ENTRY = "void f_7000012d00(Cpu *c) {"' in patch_276_py and
           'if INFLATE_CHECK_ENTRY in text:' in patch_276_py and
           'already-patched inflate-check escaped its verified function entry' in patch_276_py and
           '_validate_tagged_patch(fn, text, INFLATE_CHECK_FUNCTION_ANCHOR, INFLATE_CHECK_INSERT, INFLATE_CHECK_TAG, "inflate check")' in patch_276_py and
           'already-patched inflate-check retains its original anchor' in patch_276_py and
           'MAP_HINT_EXPECTED_LRS_276 = (MAP_HINT_OTHER_LRS_276[0], *MAP_HINT_TARGET_LRS_276, MAP_HINT_OTHER_LRS_276[1])' in patch_276_py and
           'tuple(call_lrs) != MAP_HINT_EXPECTED_LRS_276' in patch_276_py and
           'observed_lrs != MAP_HINT_EXPECTED_LRS_276' in patch_276_py and
           'map-hint targets moved from their verified call-site order' in patch_276_py and
           'observed_lrs != MAP_HINT_EXPECTED_LRS_276' in patch_276_py,
           "tagged generator replays must require exactly one helper declaration before counting coverage")
    declaration_contract_counts = {
        '_require_declaration(fn, text, SEASON_DECL, "SeasonDropUnlock1")': 2,
        '_require_declaration(fn, text, SEASON_DECL, f"season entry {hook_id}")': 2,
        '_require_declaration(fn, text, SEASON_DECL, "season initialization")': 2,
        '_require_declaration(fn, text, SEASON_DECL, "season-created hook")': 2,
        '_require_declaration(fn, text, SEASON_CONFIRM_DECL, "season confirmation")': 1,
        '_require_declaration(fn, text, SEASON_DECL, "SeasonDropUnlock2")': 2,
        '_require_declaration(fn, text, SEASON_DECL, "GameCommonData seasonal gate")': 2,
        '_require_declaration(fn, text, SEASON_DECL, f"season service hook {hook_id}")': 2,
        '_require_declaration(fn, text, MENU_DECL, "menu visibility")': 2,
        '_require_declaration(fn, text, MENU_LABEL_DECL, "menu label")': 2,
        '_require_declaration(fn, text, MENU_BUTTON_DECL, "menu button handler")': 2,
        '_require_declaration(fn, text, PAUSE_MENU_DECL, f"pause-menu site {hook_id}")': 2,
        '_require_declaration(fn, text, MAP_HINT_DECL, "map-hint hook")': 1,
        '_require_declaration(fn, text, INFLATE_DECL, "inflate_fast")': 2,
        '_require_declaration(fn, text, INFLATE_DECL, "inflate check")': 2,
        '_require_declaration(fn, text, TICK_DECL, "world-step marker")': 2,
        '_require_declaration(fn, text, declaration, label)': 2,
    }
    for contract, expected in declaration_contract_counts.items():
        _check(patch_276_py.count(contract) == expected,
               f"generator declaration contract occurrence changed: {contract!r}")
    _check('def _function_region(text: str, position: int):' in patch_276_py and
           'if position < 0 or position >= len(text):' in patch_276_py and
           're.compile(r"^\\}$", re.MULTILINE).search(text, current, limit)' in patch_276_py and
           'if closing is None or position >= closing.start():' in patch_276_py and
           'return current, closing.end()' in patch_276_py,
           "generated-function region checks must stop at the real column-zero closing brace")
    _check('"void f_700021f480(Cpu *c) {"' in patch_276_py and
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
    pet_glory_evidence = json.loads(_read(workspace / "ida_verified_pet_glory_helpers_276.json"))
    pet_glory_sites = [pet_glory_evidence.get("entry", {}), *pet_glory_evidence.get("helpers", [])]
    _check(pet_glory_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
           pet_glory_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
           pet_glory_evidence.get("analysis_base") == "0x7100000000" and
           pet_glory_evidence.get("entry", {}).get("offset_277", "").lower() == "0x7347a0" and
           pet_glory_evidence.get("entry", {}).get("offset_276", "").lower() == "0x7346a0" and
           {(site.get("offset_277", "").lower(), site.get("offset_276", "").lower()) for site in pet_glory_sites} ==
           {("0x7347a0", "0x7346a0"), ("0x9a3270", "0x9a3170"), ("0x69f610", "0x69f510"),
            ("0x46fb30", "0x46fac0"), ("0x478150", "0x4780e0"), ("0x51fc70", "0x51fb70"),
            ("0x669cb0", "0x669bb0")} and
           all(mapping_rows.get(site["offset_277"].lower(), {}).get("address_276", "").lower() == site["offset_276"].lower() and
               mapping_rows.get(site["offset_277"].lower(), {}).get("confidence_status") == "unique" for site in pet_glory_sites) and
           "case 0x7347a0: return 0x7346a0;" in mods_c and
           "case 0x9a3270: return 0x9a3170;" in mods_c and
           "case 0x69f610: return 0x69f510;" in mods_c and
           "case 0x46fb30: return 0x46fac0;" in mods_c and
           "addr == MAIN + 0x7346a0) addr = MAIN + 0x7347a0" in mods_c,
           "pet-Nephalem-Glory entry and every helper must bind paired IDA/map evidence and the explicit 2.7.6 router")
    ancient_loot_evidence = json.loads(_read(workspace / "ida_verified_ancient_loot_276.json"))
    ancient_loot_sites = [ancient_loot_evidence.get("entry", {}), *ancient_loot_evidence.get("helpers", [])]
    _check(ancient_loot_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
           ancient_loot_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
           ancient_loot_evidence.get("analysis_base") == "0x7100000000" and
           ancient_loot_evidence.get("offset_basis") == "main-module runtime-relative offsets; no NSO file-header adjustment" and
           ancient_loot_evidence.get("entry", {}).get("offset_277", "").lower() == "0x88dee0" and
           ancient_loot_evidence.get("entry", {}).get("offset_276", "").lower() == "0x88dde0" and
           ancient_loot_evidence.get("entry", {}).get("function_size_277", "").lower() == "0x3b0" and
           ancient_loot_evidence.get("entry", {}).get("function_size_276", "").lower() == "0x3b0" and
           {site.get("name"): site.get("function_size_both") for site in ancient_loot_evidence.get("helpers", [])} ==
           {"ItemIsLegendary": "0x84", "ItemCanBeAlwaysAncient": "0x74", "ItemCanBeAncient": "0x48"} and
           {(site.get("offset_277", "").lower(), site.get("offset_276", "").lower()) for site in ancient_loot_sites} ==
           {("0x88dee0", "0x88dde0"), ("0x4f48e0", "0x4f47e0"), ("0x50e910", "0x50e810"),
            ("0x504f90", "0x504e90")} and
           all(mapping_rows.get(site["offset_277"].lower(), {}).get("address_276", "").lower() == site["offset_276"].lower() and
               mapping_rows.get(site["offset_277"].lower(), {}).get("confidence_status") == "unique" for site in ancient_loot_sites) and
           all(f"case {site['offset_277']}: return {site['offset_276']};" in mods_c for site in ancient_loot_evidence.get("helpers", [])) and
           "addr == MAIN + 0x88dde0) addr = MAIN + 0x88dee0" in mods_c and
           "The 2.7.6 entry is independently named sym_LootRollForAncientLegendary" in ancient_loot_evidence.get("cross_checks", {}).get("d3hack", ""),
           "Ancient/Primal loot entry and predicates must bind paired IDA/map evidence and explicit 2.7.6 routing")
    seasonal_evidence = json.loads(_read(workspace / "verified_seasonal_helper_276.json"))
    seasonal_function = seasonal_evidence.get("function", {})
    seasonal_row = mapping_rows.get("0x4c8df0", {})
    seasonal_router = mods_c.split("static uint32_t gcall_fn(uint32_t fn)", 1)[1].split("\n}", 1)[0]
    _check(seasonal_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
           seasonal_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
           seasonal_evidence.get("analysis_base") == "0x7100000000" and
           seasonal_evidence.get("offset_basis") == "main-module runtime-relative offsets; no NSO file-header adjustment" and
           seasonal_function.get("offset_277", "").lower() == "0x4c8df0" and
           seasonal_function.get("offset_276", "").lower() == "0x4c8cf0" and
           seasonal_function.get("return_contract") == "bool/no-argument" and
           "bool (*)()" in seasonal_function.get("d3hack_276_semantics", "") and
           seasonal_row.get("address_276", "").lower() == "0x4c8cf0" and
           seasonal_row.get("confidence_status") == "unique" and seasonal_row.get("match_method") == "exact" and
           seasonal_row.get("candidates_276") == ["0x4c8cf0"] and
           "source/program/offsets.hpp:188" in seasonal_evidence.get("cross_checks", {}).get("d3hack_sources", []) and
           "source/program/symbols/game.inc:61" in seasonal_evidence.get("cross_checks", {}).get("d3hack_sources", []) and
           "source/program/main.cpp:136-143" in seasonal_evidence.get("cross_checks", {}).get("d3hack_sources", []) and
           "No 2.7.6 IDA boundary/decompilation is claimed" in seasonal_function.get("d3hack_276_semantics", "") and
           "case 0x4c8df0: return 0x4c8cf0;" in seasonal_router and
           mods_c.count("F_IS_SEASONAL") == 2 and
           'gcall3(c, F_IS_SEASONAL, 0, 0, 0) & 1 ? "seasonal" : "non-seasonal"' in mods_c,
           "GameIsSeasonal diagnostic route must bind exact d3hack symbol/type evidence without overstating 2.7.6 IDA")
    attack_evidence = json.loads(_read(workspace / "verified_attack_speed_276.json"))
    attack_row = mapping_rows.get("0x6cc700", {})
    attack_helper_row = mapping_rows.get("0x46fb80", {})
    attack_runtime_case = mods_c.split("case MAIN + F_ATKSPEED:", 1)[1].split("\n    case MAIN + F_INSLOT:", 1)[0]
    attack_checks = {
        "build IDs and address basis": attack_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
                                       attack_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
                                       attack_evidence.get("analysis_base") == "0x7100000000" and
                                       attack_evidence.get("offset_basis") == "main-module runtime-relative offsets; no NSO file-header adjustment",
        "entry map and name": attack_evidence.get("entry", {}).get("offset_277", "").lower() == "0x6cc700" and
                              attack_evidence.get("entry", {}).get("offset_276", "").lower() == "0x6cc600" and
                              attack_row.get("address_276", "").lower() == "0x6cc600" and
                              attack_row.get("confidence_status") == "unique" and attack_row.get("match_method") == "exact" and
                              attack_row.get("candidates_276") == ["0x6cc600"] and "sym_attack_speed" in str(attack_row.get("cross_checks", {}).get("d3hack", [])),
        "setter map and name": attack_evidence.get("helper", {}).get("offset_277", "").lower() == "0x46fb80" and
                               attack_evidence.get("helper", {}).get("offset_276", "").lower() == "0x46fb10" and
                               attack_helper_row.get("address_276", "").lower() == "0x46fb10" and
                               attack_helper_row.get("confidence_status") == "unique" and attack_helper_row.get("match_method") == "exact" and
                               "sym_ACD_AttributesSetFloat" in str(attack_helper_row.get("cross_checks", {}).get("d3hack", [])),
        "d3hack source scope": set(attack_evidence.get("cross_checks", {}).get("d3hack_sources", [])) == {
                                  "source/program/offsets.hpp:46", "source/program/d3/hooks/util.hpp:13-29",
                                  "source/program/offsets.hpp:266", "source/program/symbols/player_actor.inc:19"} and
                               "No 2.7.6 IDA boundary/decompilation is claimed" in attack_evidence.get("entry", {}).get("limitation", "") and
                               "No 2.7.6 IDA boundary/decompilation is claimed" in attack_evidence.get("helper", {}).get("limitation", ""),
        "runtime call-through and helper routing": "0x6cc600" in patch_276_py and
                                                  "addr == MAIN + 0x6cc600) addr = MAIN + 0x6cc700" in mods_c and
                                                  "case 0x46fb80: return 0x46fb10;" in mods_c and
                                                  "call_orig(c, original_addr);" in attack_runtime_case and
                                                  "case MAIN + F_ATKSPEED:" in mods_c,
    }
    _check(all(attack_checks.values()),
           f"attack-speed route must bind exact named entry/helper evidence and call through the target build; failed={sorted(k for k, v in attack_checks.items() if not v)}")
    currency_evidence = json.loads(_read(workspace / "verified_currency_276.json"))
    currency_row = mapping_rows.get("0x47ffb0", {})
    currency_runtime_case = mods_c.split("case MAIN + F_CURRENCY:", 1)[1].split("\n    case MAIN + F_CR_HANDLE:", 1)[0]
    currency_checks = {
        "build IDs and address basis": currency_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
                                       currency_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
                                       currency_evidence.get("analysis_base") == "0x7100000000" and
                                       currency_evidence.get("offset_basis") == "main-module runtime-relative offsets; no NSO file-header adjustment",
        "unique named currency function": currency_evidence.get("function", {}).get("offset_277", "").lower() == "0x47ffb0" and
                                          currency_evidence.get("function", {}).get("offset_276", "").lower() == "0x47ff40" and
                                          currency_row.get("address_276", "").lower() == "0x47ff40" and
                                          currency_row.get("confidence_status") == "unique" and
                                          currency_row.get("match_method") == "exact" and currency_row.get("candidates_276") == ["0x47ff40"] and
                                          "sym_ACD_ModifyCurrencyAmount" in str(currency_row.get("cross_checks", {}).get("d3hack", [])),
        "named d3hack prototype": set(currency_evidence.get("cross_checks", {}).get("d3hack_sources", [])) == {
                                       "source/program/offsets.hpp:267", "source/program/symbols.cpp:190",
                                       "source/program/symbols/player_actor.inc:20"} and
                                    "No 2.7.6 IDA boundary/decompilation is claimed" in currency_evidence.get("function", {}).get("limitation", ""),
        "runtime entry and original call-through": "0x47ff40" in patch_276_py and
                                                   "addr == MAIN + 0x47ff40) addr = MAIN + 0x47ffb0" in mods_c and
                                                   "case MAIN + F_CURRENCY:" in mods_c and
                                                   "call_orig(c, original_addr);" in currency_runtime_case and
                                                   "if (game_is_d3_276())" in currency_runtime_case and
                                                   "2.7.6 balance query skipped" in currency_runtime_case and
                                                   "gcall3(c, 0x502430" in currency_runtime_case,
    }
    _check(all(currency_checks.values()),
           f"currency multiplier route must bind its exact named 2.7.6 entry and avoid unvalidated logging calls; failed={sorted(k for k, v in currency_checks.items() if not v)}")
    relocated_hook_checks = {
        "pet-glory entry call-through": "call_orig(c, original_addr);" in mods_c.split("case MAIN + F_PAYBONUS:", 1)[1].split("case MAIN + F_MOVESPEED:", 1)[0],
        "pet-glory helpers use version router": "guest_call(c, MAIN + F_FASTGETF)" not in mods_c and
                                                "guest_call(c, MAIN + F_ACDGETF)" not in mods_c and
                                                "gcallf(c, F_FASTGETF" in mods_c and "gcallf(c, F_ACDGETF" in mods_c and
                                                "uint32_t target = gcall_fn(fn);" in mods_c,
        "ancient-loot call-through": mods_c.split("case MAIN + F_ANCIENT:", 1)[1].split("case MAIN + F_INITWORLD:", 1)[0].count(
                                       "call_orig(c, original_addr);") == 2 and
                                     "call_orig(c, addr);" not in mods_c.split("case MAIN + F_ANCIENT:", 1)[1].split(
                                         "case MAIN + F_INITWORLD:", 1)[0],
    }
    _check(all(relocated_hook_checks.values()),
           f"relocated 2.7.6 hooks must call through their original build target and route typed helpers; failed={sorted(k for k, v in relocated_hook_checks.items() if not v)}")
    move_evidence = json.loads(_read(workspace / "verified_move_speed_276.json"))
    move_row = mapping_rows.get("0xc8000", {})
    move_checks = {
        "build IDs": move_evidence.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
                     move_evidence.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"],
        "base and offset basis": move_evidence.get("analysis_base") == "0x7100000000" and
                                 move_evidence.get("offset_basis") == "main-module runtime-relative offsets; no NSO file-header adjustment",
        "same function offsets": move_evidence.get("function", {}).get("offset_277", "").lower() == "0xc8000" and
                                 move_evidence.get("function", {}).get("offset_276", "").lower() == "0xc8000",
        "exact unique mapping": move_row.get("address_276", "").lower() == "0xc8000" and
                                move_row.get("confidence_status") == "unique" and move_row.get("match_method") == "exact" and
                                move_row.get("candidates_276") == ["0xc8000"],
        "named d3hack symbol": "sym_move_speed" in str(move_row.get("cross_checks", {}).get("d3hack", [])) and
                               "source/program/offsets.hpp:45" in move_evidence.get("cross_checks", {}).get("d3hack_sources", []) and
                               "source/program/d3/hooks/util.hpp:32-42" in move_evidence.get("cross_checks", {}).get("d3hack_sources", []),
        "scope limitation": "No 2.7.6 IDA boundary/decompilation is claimed" in
                            move_evidence.get("function", {}).get("d3hack_276_semantics", ""),
        "entry and runtime dispatch": "0x0c8000" in patch_276_py and "case MAIN + F_MOVESPEED:" in mods_c,
    }
    _check(all(move_checks.values()),
           f"mouse move-speed entry must bind exact map and named d3hack signature evidence; failed={sorted(k for k, v in move_checks.items() if not v)}")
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
           "body.count(SEASON_INIT_ANCHOR) != 1 or text.count(SEASON_INIT_ANCHOR) != 1" in patch_276_py and
           "already-patched season-initialization layout is incomplete or ambiguous" in patch_276_py and
           "season-initialization patch tag is duplicated" in patch_276_py and
           "text.count(SEASON_INIT_ENTRY) != 1 or text.count(SEASON_INIT_PATCHED_ANCHOR) != 1" in patch_276_py and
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
           "VERIFIED_INSTRUCTION_SITES = {0x1BD140, 0x361818}" in patch_276_py and
           "def render_verified_instruction(module_offset: int, function_offset: int, word: int, original_code: str):" in patch_276_py and
           "if (D3_PATCH and hasattr(D3_PATCH, 'render_verified_instruction')" in gen_py and
           "a - self.base, entry - self.base, original_word" in gen_py and
           "direct_patch.rstrip('\\n')" in gen_py and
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
           "anchor_count != 1 or text.count(SEASON_CONFIRM_ANCHOR) != 1" in patch_276_py and
           "hero season-confirmation target was not found" in patch_276_py and
           "_season_confirm_applied" in patch_276_py and
           "SEASON_DROP2_ANCHOR = \"    c->x[30] = 0x700089788cull; f_700050e700(c);\\n\"" in patch_276_py and
           "SEASON_DROP2_TARGET = \"L_70008978f4:;\"" in patch_276_py and
           "d3_mods_season() > 0) { c->x[0] = 1; goto L_70008978f4; }" in patch_276_py and
           "SeasonDropUnlock2 target must occur exactly once in the same generated function" in patch_276_py and
           "already-patched SeasonDropUnlock2 target is missing, duplicated, or escaped" in patch_276_py and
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
           menu_button_evidence.get("selector", {}).get("instruction") == "LDR W8, [X9, X8, LSL#2]" and
           menu_button_evidence.get("selector", {}).get("instruction_word") == "0xB8687928" and
           menu_button_evidence.get("cross_checks", {}).get("d3_pc_test") == [] and
           menu_button_evidence.get("cross_checks", {}).get("d3hack") == [] and
           "does not independently prove numeric meanings" in menu_button_evidence.get("selector", {}).get("semantic_scope", ""),
           "menu-button IDA evidence must bind to the exact 2.7.6 selector while preserving its cross-check limits")
    _check('MENU_BUTTON_ENTRY = "void f_7000361780(Cpu *c) {"' in patch_276_py and
           "MENU_BUTTON_ID_LOAD = (" in patch_276_py and "MENU_BUTTON_DISPATCH = (" in patch_276_py and
           "MENU_BUTTON_ANCHOR = MENU_BUTTON_ID_LOAD + MENU_BUTTON_DISPATCH" in patch_276_py and
           'MENU_BUTTON_BOUNDS_TARGET = "L_7000361970:;"' in patch_276_py and
           "verified 2.7.6 menu selector/dispatch anchor is missing or ambiguous" in patch_276_py and
           "text.count(MENU_BUTTON_ANCHOR) != 1" in patch_276_py and
           "text.count(MENU_BUTTON_INSERT) != 1" in patch_276_py and
           "text.count(MENU_BUTTON_TARGET) != 1" in patch_276_py and
           "text.count(MENU_BUTTON_BOUNDS_TARGET) != 1" in patch_276_py and
           "menu button patch tag is duplicated" in patch_276_py and
           "already-patched menu button handler retains its original selector anchor" in patch_276_py and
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
           "_validate_replacement(fn, text, anchor, replacement, OPTIONS_DECL," in patch_276_py and
           "_validate_replacement(fn, text, anchor, replacement, ONLINE_STATUS_DECL," in patch_276_py and
           "if text.count(OPTIONS_DECL) != 1:" in patch_276_py and
           "if text.count(ONLINE_STATUS_DECL) != 1:" in patch_276_py and
           "d3_online_status_shown()" in patch_276_py and
           "UI_SOUND_ENTRY = \"void f_70004e5e50(Cpu *c) {\\n    FN_ENTER(0x70004e5e50ull);\\n\"" in patch_276_py and
           "UI_PLAY_ENTRY = \"void f_7000315e10(Cpu *c) {\\n    FN_ENTER(0x7000315e10ull);\\n\"" in patch_276_py and
           "d3_ui_sound_seen((uint32_t)c->x[0])" in patch_276_py and
           "d3_ui_play_seen((uint32_t)c->x[0], c->x[30])" in patch_276_py and
           "if not count:" in patch_276_py and "if count != 1:" in patch_276_py and
           "_ui_sound_applied" in patch_276_py and "_ui_play_applied" in patch_276_py and
           "MAP_HINT_ENTRY = \"void f_70003e7250(Cpu *c) {\"" in patch_276_py and
           "map-hint patch tag has no verified handler entry" in patch_276_py and
           "map-hint handler entry is ambiguous" in patch_276_py and
           "MAP_HINT_CALL = re.compile(" in patch_276_py and
           "MAP_HINT_TARGET_LRS_276 = (0x70003E740C, 0x70003E7440, 0x70003E7474, 0x70003E74A8)" in patch_276_py and
           "MAP_HINT_OTHER_LRS_276 = (0x70003E73D8, 0x70003E74DC)" in patch_276_py and
           'MAP_HINT_EXPECTED_LRS_276 = (MAP_HINT_OTHER_LRS_276[0], *MAP_HINT_TARGET_LRS_276, MAP_HINT_OTHER_LRS_276[1])' in patch_276_py and
           'tuple(call_lrs) != MAP_HINT_EXPECTED_LRS_276' in patch_276_py and
           "map-hint patch tag escaped its verified function" in patch_276_py and
           "expected six ordered verified calls" in patch_276_py and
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
    inflate_messages = json.loads(_read(workspace / "verified_inflate_messages_276.json"))
    _check(inflate_messages.get("source_build_id_277") == EXPECTED_IDS["d3_2_7_7"] and
           inflate_messages.get("target_build_id_276") == EXPECTED_IDS["d3_2_7_6"] and
           "find_276_addrs.py" in inflate_messages.get("method", "") and
           "extern bool game_is_d3_276(void);" in inflate_c,
           "inflate error messages must bind both exact main builds and the runtime version API")
    expected_messages = (
        ("invalid_distance_too_far_back", "invalid distance too far back", "0xe18b6e", "0xe18bb2", "MSG_BAD_DIST"),
        ("invalid_distance_code", "invalid distance code", "0xe32ee1", "0xe32fee", "MSG_BAD_DCODE"),
        ("invalid_literal_length_code", "invalid literal/length code", "0xe73cba", "0xe73dbf", "MSG_BAD_LCODE"),
    )
    for name, text, offset_277, offset_276, symbol in expected_messages:
        item = inflate_messages.get("strings", {}).get(name, {})
        row = mapping_rows.get(offset_277, {})
        _check(item.get("text") == text and item.get("offset_277") == offset_277 and
               item.get("offset_276") == offset_276 and
               item.get("occurrences_277") == 1 and item.get("occurrences_276") == 1 and
               row.get("address_276") == offset_276 and row.get("confidence_status") == "unique" and
               row.get("match_method") == "unique_exact_rodata_string" and
               row.get("cross_checks", {}).get("binary_string") == text,
               f"inflate message {name} must retain its unique exact string evidence and address mapping")
        for version, offset in (("277", offset_277), ("276", offset_276)):
            address = 0x7000000000 + int(offset, 16)
            _check(bool(re.search(rf"#define\s+{symbol}_{version}\s+0x{address:x}ull\b", inflate_c)),
                   f"inflate message {name}/{version} must use the verified runtime VA")
        local = symbol.lower()
        _check(f"uint64_t {local} = game_is_d3_276() ? {symbol}_276 : {symbol}_277;" in inflate_c and
               f"msg = {local}, mode = MODE_BAD" in inflate_c and
               not re.search(rf"\bmsg\s*=\s*{symbol}\b", inflate_c),
               f"inflate error branch {name} must select the version-specific guest pointer")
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
    addon_setup = setup_c.split("static void unpack_aoc_data(", 1)[1].split("static void try_pc_fonts(", 1)[0]
    _check(addon_setup.index("DeleteFileW(tmp);") < addon_setup.index("run_wait(cmd, log, NULL)") and
           "bool ok = rc == 0 && GetFileAttributesExW(tmp, GetFileExInfoStandard, &a)" in addon_setup and
           addon_setup.index("rc == 0 && GetFileAttributesExW") < addon_setup.index("MoveFileExW(tmp, img, MOVEFILE_REPLACE_EXISTING)"),
           "add-on extraction must remove stale temp output and require successful hactool before promotion")
    update_loop = setup_c.split("for (int pass = 0; pass < 2 && !u; pass++)", 1)[1].split("if (!u) {", 1)[0]
    _check('if (!rt_remove_game_file("extracted", "exefs"))' in update_loop and
           update_loop.index('rt_remove_game_file("extracted", "exefs")') < update_loop.index("run_wait(cmd, log, NULL)") and
           update_loop.index("run_wait(cmd, log, NULL)") < update_loop.index('main_version("extracted/exefs/main") == wanted'),
           "each setup update candidate must clear stale ExeFS before hactool and verify the newly extracted main")
    file_reader = loader_c.split("static uint8_t *read_file(", 1)[1].split("static void load_nso(", 1)[0]
    _check(file_reader.index("if (fseek(f, 0, SEEK_END) != 0)") < file_reader.index("long end = ftell(f);") and
           "if (end < 0 || fseek(f, 0, SEEK_SET) != 0)" in file_reader and
           "uint8_t *p = malloc(n ? n : 1);" in file_reader and
           "if (!p)" in file_reader and
           "if (fread(p, 1, n, f) != n || ferror(f))" in file_reader and
           file_reader.index("fread(p, 1, n, f) != n") < file_reader.index("*len = n;"),
           "runtime NSO file reader must check seek, length, allocation and complete reads before publishing length")
    _check(bool(re.search(r"if\s*\(!raw\s*\|\|\s*len\s*<\s*0x100\s*\|\|\s*memcmp\(raw,\s*\"NSO0\",\s*4\)\)", loader_c)) and
           bool(re.search(r"if\s*\(\(flags\s*&\s*0x80u\)\s*&&\s*\(flags\s*&\s*0x7u\)\)\s*FATAL\([^;]*ZBIC/Zstandard", loader_c)) and
           bool(re.search(r"uint32_t\s+file_size\s*=\s*flags\s*&\s*\(1\s*<<\s*i\)\s*\?\s*csize\s*:\s*seg\[i\]\[2\]", loader_c)) and
           bool(re.search(r"if\s*\(seg\[i\]\[0\]\s*>\s*len\s*\|\|\s*file_size\s*>\s*len\s*-\s*seg\[i\]\[0\]\)\s*FATAL", loader_c)) and
           "uint64_t data_end = (uint64_t)seg[2][1] + seg[2][2] + bss;" in loader_c and
           "uint64_t module_limit = base == MAIN_BASE ? SDK_BASE : base == SDK_BASE ? HLE_BASE : GUEST_LO;" in loader_c and
           "module_limit <= base || size > module_limit - base" in loader_c and
           bool(re.search(r"\(uint64_t\)seg\[i\]\[1\]\s*\+\s*seg\[i\]\[2\]\s*>\s*size\)\s*FATAL", loader_c)) and
           "m->data_size = (uint64_t)seg[2][2] + bss;" in loader_c and
           "if (mod0 > size - 0x1c || (mod0 & 3) || memcmp((const void *)(base + mod0), \"MOD0\", 4))" in loader_c and
           "if ((int64_t)dynamic_off < -(int64_t)mod0" in loader_c and
           "if (dynamic_off_u & 7)" in loader_c and
           loader_c.count("for (uint64_t da = m->dynamic; da <= m->dynamic_end - 16; da += 16)") == 2 and
           "if (!dynamic_terminated) FATAL" in loader_c and
           "case DT_STRSZ:" in loader_c and "size - d[1] < 8" in loader_c and
           "m->nsyms > (size - sym_off) / sizeof(Elf64Sym)" in loader_c and
           "m->strsz > size - str_off" in loader_c and
           "if (s->name >= m->strsz) return NULL;" in loader_c and
           "memchr(name, 0, (size_t)(m->strsz - s->name))" in loader_c and
           "if (symidx >= m->nsyms) FATAL" in loader_c and
           "if (s->value >= m->size) FATAL" in loader_c and
           "d[1] & (sizeof(uint64_t) - 1)" in loader_c and
           "d[1] & (sizeof(uint32_t) - 1)" in loader_c and
           "if (d[1] && (d[1] >= size || (d[1] & 3))) FATAL" in loader_c and
           "m->init_array_sz % sizeof(uint64_t)" in loader_c and
           "m->init_array <= base" in loader_c and "m->fini_array <= base" in loader_c,
           "runtime NSO loader must bound module, MOD0, dynamic, symbol/string and segment ranges")
    relocate_c = loader_c.split("static void relocate(", 1)[1].split("void loader_load(", 1)[0]
    _check("relasz > m->size - rela_off" in relocate_c and "pltsz > m->size - jmprel_off" in relocate_c and
           "relasz % sizeof(Elf64Rela)" in relocate_c and "pltsz % sizeof(Elf64Rela)" in relocate_c and
           "rela_off % sizeof(uint64_t)" in relocate_c and "(r[i].off & (sizeof(uint64_t) - 1))" in relocate_c and
           "m->size - r[i].off < sizeof(uint64_t)" in relocate_c and
           "if (r[i].addend < 0 || (uint64_t)r[i].addend > m->size)" in relocate_c,
           "runtime relocator must validate relocation table and target ranges before accessing entries")

    lz4_decoder = loader_c.split("size_t rt_lz4_decompress(", 1)[1].split("static uint8_t *read_file(", 1)[0]
    _check("#include <stdint.h>" in loader_c and
           "if (s >= se || lit > SIZE_MAX - 255)" in lz4_decoder and
           "if (s >= se || ml > SIZE_MAX - 255)" in lz4_decoder and
           "if ((size_t)(se - s) < 2) return SIZE_MAX;" in lz4_decoder and
           lz4_decoder.index("if (!off || off > (size_t)(d - dst)") < lz4_decoder.index("uint8_t *m = d - off;") and
           "ml > (size_t)(de - d)" in lz4_decoder and
           "return SIZE_MAX;" in lz4_decoder and
           lz4_decoder.count("break;") == 1 and
           "if (got != seg[i][2]) FATAL" in loader_c,
           "runtime LZ4 decoder must bound extension reads, offset bytes, distance and match output before pointer use")

    _check("static uint32_t gcall_fn(uint32_t fn)" in mods_c and
           "if (!game_is_d3_276()) return fn;" in mods_c and
           "default: return 0;  // 2.7.6 must not call an unverified 2.7.7 helper address." in mods_c and
           "uint32_t target = gcall_fn(fn);" in mods_c and
           "if (!target) { c->x[0] = 0; return 0; }" in mods_c and
           "guest_call(c, MAIN + target);" in mods_c and
           "case 0x4afb0: return 0x4afb0;" in mods_c and
           "case 0x70850: return 0x70850;" in mods_c and
           "case 0x520360: return 0x520260;" in mods_c and
           "case 0x72e090: return 0x72df90;" in mods_c and
           mods_c.index("if (!target) { c->x[0] = 0; return 0; }") < mods_c.index("guest_call(c, MAIN + target);"),
           "2.7.6 helper dispatch must reject unmapped targets and clear x0 before any guest call")

    accepted_d3_276 = re.search(r'if\s*\(\s*!strcmp\s*\(\s*v->key\s*,\s*"d3_2_7_6"\s*\)\s*\)\s*\{(?P<body>.*?)\n\s*\}', runtime_c, re.S)
    _check(accepted_d3_276 is not None and
           "return false;" not in accepted_d3_276.group("body") and
           "runtime/HLE address mappings are not fully validated" in accepted_d3_276.group("body"),
           "2.7.6 must be directly accepted with an explicit incomplete-mapping warning")
    current_snapshot = re.search(r"## Current snapshot \(2026-12-22\)(?P<body>.*?)(?=\n## )", migration_progress, re.S)
    _check(current_snapshot is not None and
           "2.7.6 direct startup is allowed for migration diagnostics" in current_snapshot.group("body") and
           "runtime/HLE mappings are incomplete" in current_snapshot.group("body") and
           "not full support or runtime validation" in current_snapshot.group("body") and
           "Phase B" in current_snapshot.group("body") and "Phase C" in current_snapshot.group("body"),
           "MIGRATION_PROGRESS.md current snapshot must match the diagnostic-only 2.7.6 policy and incomplete phases")
    _check("g_version = v;" in runtime_c and "g_ga = v->addrs;" in runtime_c and
           accepted_d3_276.start() < runtime_c.index("g_version = v;"),
           "accepted-version assignments were not found after 2.7.6 recognition")
    return [
        "source IDs: full 40-hex-digit values match expected 2.7.6/2.7.7 IDs",
        "NSO representation: runtime and Python read exactly the first 20 build-ID bytes; trailing zeros are preserved",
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

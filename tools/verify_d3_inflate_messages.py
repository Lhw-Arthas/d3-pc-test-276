"""Read-only verification of D3 inflate message offsets using find_276_addrs.py.

Uses player-owned main NSOs and the external mapper's NSO/rodata parser, not
code generation or IDA. The mapper must expose NSO.rodata (decoded bytes).
Run with the normal project tools Python, with lz4 installed:
    python -I tools/verify_d3_inflate_messages.py
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import sys

# -I deliberately excludes the script directory from sys.path.
TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
from d3_version_static_check import CheckError, EXPECTED_IDS  # noqa: E402


def verify_messages(evidence: dict, main_277, main_276) -> list[str]:
    """Reject mismatched builds, absent/duplicate strings or incorrect offsets."""
    if (evidence.get("source_build_id_277") != EXPECTED_IDS["d3_2_7_7"] or
            evidence.get("target_build_id_276") != EXPECTED_IDS["d3_2_7_6"]):
        raise CheckError("inflate message evidence must bind both registered build IDs")
    strings = evidence.get("strings", {})
    if not strings:
        raise CheckError("inflate message evidence must contain strings")
    results = []
    for version, main in (("277", main_277), ("276", main_276)):
        if main.module_id[:20].hex().upper() != EXPECTED_IDS[f"d3_2_7_{version[-1]}"]:
            raise CheckError(f"{version}: main build ID does not match")
        rodata = main.rodata
        for name, item in strings.items():
            needle = item["text"].encode("ascii") + b"\0"
            if len(needle) < 2 or b"\0" in needle[:-1]:
                raise CheckError(f"{name}: expected one nonempty NUL-terminated string")
            first = rodata.find(needle)
            if (item[f"occurrences_{version}"] != 1 or first < 0 or
                    rodata.find(needle, first + 1) >= 0):
                raise CheckError(f"{version}/{name}: string is not unique")
            offset = main.rodata_mem_off + first
            if offset != int(item[f"offset_{version}"], 16):
                raise CheckError(f"{version}/{name}: module offset differs from evidence")
            results.append(f"{version}/{name}: unique main+0x{offset:x}")
    return results


def main() -> int:
    parent = TOOLS.parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mapper", type=Path, default=parent / "tools/find_276_addrs.py")
    parser.add_argument("--main-277", type=Path, default=parent / "2.7.7-exefs/main")
    parser.add_argument("--main-276", type=Path, default=parent / "2.7.6-exefs/main")
    parser.add_argument("--evidence", type=Path, default=TOOLS.parent / "verified_inflate_messages_276.json")
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("d3_address_mapper", args.mapper)
    if spec is None or spec.loader is None:
        parser.error("cannot load the supplied address mapper")
    mapper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mapper)
    evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
    for result in verify_messages(evidence, mapper.NSO(args.main_277), mapper.NSO(args.main_276)):
        print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

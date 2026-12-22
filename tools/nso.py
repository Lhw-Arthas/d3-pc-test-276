"""NSO loader: decompress segments, build the memory image, parse MOD0/dynamic info."""
import struct
import sys

DT_NULL, DT_NEEDED, DT_PLTRELSZ, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_RELA, DT_RELASZ = 0, 1, 2, 4, 5, 6, 7, 8
DT_STRSZ, DT_JMPREL, DT_RELACOUNT = 10, 23, 0x6FFFFFF9
R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT, R_AARCH64_RELATIVE = 257, 1025, 1026, 1027

NSO_BUILD_ID_OFFSET = 0x40
NSO_BUILD_ID_BYTES = 20  # The runtime identifies game versions from the first 20 bytes of this 32-byte field.
NSO_FLAG_ZBIC_COMPRESSION = 1 << 7  # Newer NSOs use Zstandard-based ZBIC, not a regular LZ4 block.


def read_build_id(raw):
    """Read the 20-byte NSO build ID without stripping valid trailing zero bytes."""
    end = NSO_BUILD_ID_OFFSET + NSO_BUILD_ID_BYTES
    if len(raw) < end:
        raise ValueError(f"truncated NSO build ID: need 0x{end:x} bytes, got 0x{len(raw):x}")
    return raw[NSO_BUILD_ID_OFFSET:end].hex()


class Nso:
    def __init__(self, path):
        with open(path, 'rb') as f:
            raw = f.read()
        if len(raw) < 0x100:
            raise ValueError(f"{path}: truncated NSO header (got 0x{len(raw):x} bytes, need 0x100)")
        if raw[:4] != b'NSO0':
            raise ValueError(f"{path}: invalid NSO magic {raw[:4]!r}")
        flags = struct.unpack_from('<I', raw, 0xC)[0]
        self.build_id = read_build_id(raw)
        segs = []
        for i in range(3):
            file_off, mem_off, dec_size = struct.unpack_from('<III', raw, 0x10 + i * 0x10)
            stored_size = struct.unpack_from('<I', raw, 0x60 + i * 4)[0]
            compressed = bool(flags & (1 << i))
            file_size = stored_size if compressed else dec_size
            end = file_off + file_size
            if file_off > len(raw) or end > len(raw):
                name = ('text', 'rodata', 'data')[i]
                raise ValueError(
                    f"{path}: {name} segment out of file bounds "
                    f"(file_off=0x{file_off:x}, stored_size=0x{file_size:x}, file_size=0x{len(raw):x})"
                )
            data = raw[file_off:end]
            if compressed:
                if flags & NSO_FLAG_ZBIC_COMPRESSION:
                    raise ValueError(
                        f"{path}: NSO uses ZBIC/Zstandard compression (flag 0x80); "
                        "tools/nso.py supports standard LZ4-compressed NSO segments only"
                    )
                import lz4.block
                data = lz4.block.decompress(data, uncompressed_size=dec_size)
            if len(data) != dec_size:
                name = ('text', 'rodata', 'data')[i]
                raise ValueError(
                    f"{path}: decompressed {name} segment size mismatch "
                    f"(got 0x{len(data):x}, expected 0x{dec_size:x})"
                )
            segs.append((mem_off, data))
        self.bss_size = struct.unpack_from('<I', raw, 0x3C)[0]
        self.text = (segs[0][0], len(segs[0][1]))
        self.rodata = (segs[1][0], len(segs[1][1]))
        self.data = (segs[2][0], len(segs[2][1]))
        end = segs[2][0] + len(segs[2][1]) + self.bss_size
        self.size = (end + 0xFFF) & ~0xFFF
        img = bytearray(self.size)
        for off, d in segs:
            img[off:off + len(d)] = d
        self.image = img
        self._parse_mod0()

    def u32(self, off): return struct.unpack_from('<I', self.image, off)[0]
    def u64(self, off): return struct.unpack_from('<Q', self.image, off)[0]

    def _parse_mod0(self):
        mod0 = self.u32(4)
        assert self.image[mod0:mod0 + 4] == b'MOD0'
        rel = lambda i: mod0 + struct.unpack_from('<i', self.image, mod0 + 4 + i * 4)[0]
        self.dynamic, self.bss_start, self.bss_end = rel(0), rel(1), rel(2)
        self.eh_start, self.eh_end, self.module_obj = rel(3), rel(4), rel(5)
        dyn = {}
        needed = []
        off = self.dynamic
        while True:
            tag, val = self.u64(off), self.u64(off + 8)
            off += 16
            if tag == DT_NULL:
                break
            if tag == DT_NEEDED:
                needed.append(val)
            dyn.setdefault(tag, val)
        self.dyn = dyn
        strtab = dyn.get(DT_STRTAB, 0)
        self.strtab = strtab
        self.needed = [self.cstr(strtab + n) for n in needed]
        # dynsym count from DT_HASH nchain
        self.syms = []
        if DT_HASH in dyn and DT_SYMTAB in dyn:
            nchain = self.u32(dyn[DT_HASH] + 4)
            st = dyn[DT_SYMTAB]
            for i in range(nchain):
                o = st + i * 24
                name, info, other, shndx = struct.unpack_from('<IBBH', self.image, o)
                value, size = struct.unpack_from('<QQ', self.image, o + 8)
                self.syms.append((self.cstr(strtab + name), info, shndx, value, size))
        self.relocs = []
        for base_tag, size_tag in ((DT_RELA, DT_RELASZ), (DT_JMPREL, DT_PLTRELSZ)):
            if base_tag in dyn:
                b, n = dyn[base_tag], dyn[size_tag] // 24
                for i in range(n):
                    r_off, r_info, r_add = struct.unpack_from('<QQq', self.image, b + i * 24)
                    self.relocs.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))

    def cstr(self, off):
        end = self.image.index(b'\0', off)
        return self.image[off:end].decode('utf-8', 'replace')

    def imports(self):
        return [s for s in self.syms if s[0] and s[2] == 0]

    def exports(self):
        return [s for s in self.syms if s[0] and s[2] != 0]


if __name__ == '__main__':
    from collections import Counter
    for p in sys.argv[1:]:
        n = Nso(p)
        print(f'== {p}  build {n.build_id[:16]}  image 0x{n.size:x}')
        print(f'  text 0x{n.text[0]:x}+0x{n.text[1]:x}  ro 0x{n.rodata[0]:x}+0x{n.rodata[1]:x}  '
              f'data 0x{n.data[0]:x}+0x{n.data[1]:x}  bss 0x{n.bss_size:x}')
        print(f'  needed {n.needed}  syms {len(n.syms)}  imports {len(n.imports())}  exports {len(n.exports())}')
        print(f'  relocs {dict(Counter(r[1] for r in n.relocs))}')

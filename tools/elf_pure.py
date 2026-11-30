#!/usr/bin/env python3
"""
elf_pure.py — Harici arac gerektirmeyen (binutils/readelf/objdump YOK), salt
Python standart kutuphanesiyle yazilmis ELF (GraalVM native-image ciktisi dahil)
section-header ayristirici.

NEDEN
  elf_inspect.sh (bu projede) RHEL'de readelf/objdump/objcopy'ye ihtiyac duyar.
  Analiz makineniz offline bir Windows istasyonuysa ve binary'yi RHEL'e tasimadan
  once ilk triyaj yapmak istiyorsaniz, bu modul ELF32/ELF64, LE/BE section
  tablosunu dogrudan ayristirir ve istenen section'larin ham baytlarini
  (.rodata, .data, .data.rel.ro vb.) hic harici arac kullanmadan cikarir.

  Tamamen offline calisir: internet veya pip kurulumu gerekmez (sadece
  struct/pathlib/dataclasses gibi stdlib modulleri).

KAPSAM / SINIRLAR
  - Bu bir disassembler DEGILDIR. Sadece section header tablosunu okur ve
    ham section baytlarini cikarir. Kod akisi/fonksiyon mantigi icin
    Ghidra/radare2/objdump kullanin (elf_inspect.sh bunlara isaret eder).
  - Program header (segment) tablosu ayristirilmaz; stripped binary'lerde
    section header tablosu bazen eksik olabilir (nadir, kasitli strip
    durumunda) — bu durumda ElfError firlatilir.
  - Dynamic symbol table (.dynsym/.dynstr) ayristirmaz; bu bir genisletme
    noktasidir (bkz. CLAUDE.md "Genisletme noktalari").

KULLANIM (CLI)
  python elf_pure.py <binary> [--out report.json] [--dump-dir cikti_dizini]

  python elf_pure.py app_native --dump-dir reports\\app_native_sections
    -> section listesini yazdirir, debug section uyarisi verir,
       --dump-dir verilirse her section'i <dump-dir>/<section_adi>.bin
       olarak diske yazar (secret_scanner.py ile taranmaya hazir).

KULLANIM (kutuphane olarak, analyze.py icinde)
  from elf_pure import ElfFile
  elf = ElfFile.from_path(path)
  elf.sections            # list[Section]
  elf.section_bytes(".rodata")   # bytes | None
  elf.debug_sections()    # list[str]
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

ELF_MAGIC = b"\x7fELF"

# sh_type degerleri (ilgi duyulanlar)
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_DYNSYM = 11

# sh_flags bitleri
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4


class ElfError(Exception):
    pass


@dataclass
class Section:
    index: int
    name: str
    sh_type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    addralign: int
    entsize: int

    @property
    def writable(self) -> bool:
        return bool(self.flags & SHF_WRITE)

    @property
    def is_debug(self) -> bool:
        return self.name.startswith(".debug_") or self.name in (".symtab", ".strtab")


@dataclass
class ElfFile:
    data: bytes
    is_64: bool
    little_endian: bool
    e_type: int
    e_machine: int
    sections: list = field(default_factory=list)

    @classmethod
    def from_bytes(cls, data: bytes) -> "ElfFile":
        if len(data) < 20 or data[:4] != ELF_MAGIC:
            raise ElfError("ELF magic (0x7f 'ELF') bulunamadi — bu bir ELF binary degil.")

        ei_class = data[4]   # 1=32bit, 2=64bit
        ei_data = data[5]    # 1=little-endian, 2=big-endian
        if ei_class not in (1, 2):
            raise ElfError(f"Bilinmeyen EI_CLASS: {ei_class}")
        if ei_data not in (1, 2):
            raise ElfError(f"Bilinmeyen EI_DATA: {ei_data}")

        is_64 = ei_class == 2
        little_endian = ei_data == 1
        endian = "<" if little_endian else ">"

        if is_64:
            # e_type,e_machine,e_version,e_entry,e_phoff,e_shoff,e_flags,
            # e_ehsize,e_phentsize,e_phnum,e_shentsize,e_shnum,e_shstrndx
            fmt = endian + "HHIQQQIHHHHHH"
            ehsize = 64
        else:
            fmt = endian + "HHIIIIIHHHHHH"
            ehsize = 52

        if len(data) < ehsize:
            raise ElfError("Dosya ELF header boyutundan kisa; bozuk/kesik dosya.")

        fields = struct.unpack_from(fmt, data, 16)
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
         e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = fields

        sections: list[Section] = []
        if e_shoff and e_shnum:
            shdr_fmt = endian + ("IIQQQQIIQQ" if is_64 else "IIIIIIIIII")
            shdr_size = struct.calcsize(shdr_fmt)

            raw_sections = []
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                if off + shdr_size > len(data):
                    raise ElfError(f"Section header tablosu dosya sinirinin disina tasiyor (index={i}).")
                vals = struct.unpack_from(shdr_fmt, data, off)
                raw_sections.append(vals)

            # shstrtab (section adlarinin tutuldugu string table) section'ini bul
            shstrtab_bytes = b""
            if 0 <= e_shstrndx < len(raw_sections):
                _, _, _, _, s_off, s_size = raw_sections[e_shstrndx][:6]
                shstrtab_bytes = data[s_off:s_off + s_size]

            def read_name(name_off: int) -> str:
                end = shstrtab_bytes.find(b"\x00", name_off)
                if end == -1:
                    end = len(shstrtab_bytes)
                return shstrtab_bytes[name_off:end].decode("utf-8", errors="replace")

            for i, vals in enumerate(raw_sections):
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = vals
                sections.append(Section(
                    index=i,
                    name=read_name(sh_name),
                    sh_type=sh_type,
                    flags=sh_flags,
                    addr=sh_addr,
                    offset=sh_offset,
                    size=sh_size,
                    link=sh_link,
                    info=sh_info,
                    addralign=sh_addralign,
                    entsize=sh_entsize,
                ))
        else:
            raise ElfError(
                "Section header tablosu yok (e_shoff/e_shnum=0) — binary strip "
                "edilmis olabilir. Bu modul sadece section tablosunu okuyabilir; "
                "program header/segment analizi icin elf_inspect.sh + readelf -l "
                "kullanin."
            )

        return cls(data=data, is_64=is_64, little_endian=little_endian,
                   e_type=e_type, e_machine=e_machine, sections=sections)

    @classmethod
    def from_path(cls, path) -> "ElfFile":
        data = Path(path).read_bytes()
        return cls.from_bytes(data)

    def section(self, name: str) -> Section | None:
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def section_bytes(self, name: str) -> bytes | None:
        s = self.section(name)
        if s is None or s.sh_type == SHT_NULL:
            return None
        if s.sh_type == 8:  # SHT_NOBITS (.bss) — dosyada veri yok
            return b""
        return self.data[s.offset:s.offset + s.size]

    def debug_sections(self) -> list[str]:
        return [s.name for s in self.sections if s.is_debug]

    def writable_sections(self) -> list[Section]:
        return [s for s in self.sections if s.writable and s.sh_type != SHT_NULL]

    def summary(self) -> dict:
        return {
            "bits": 64 if self.is_64 else 32,
            "endian": "little" if self.little_endian else "big",
            "e_type": self.e_type,
            "e_machine": self.e_machine,
            "section_count": len(self.sections),
            "debug_sections": self.debug_sections(),
            "sections": [
                {
                    "name": s.name, "type": s.sh_type, "size": s.size,
                    "offset": s.offset, "writable": s.writable,
                }
                for s in self.sections
            ],
        }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binary", help="ELF binary (orn. GraalVM native-image ciktisi)")
    ap.add_argument("--out", help="JSON ozet raporu cikti yolu")
    ap.add_argument("--dump-dir", help="Her section'i ayri .bin dosyasi olarak buraya yaz")
    args = ap.parse_args()

    try:
        elf = ElfFile.from_path(args.binary)
    except ElfError as e:
        print(f"[HATA] {e}", file=sys.stderr)
        sys.exit(1)

    print(f"ELF{'64' if elf.is_64 else '32'}, {'little' if elf.little_endian else 'big'}-endian, "
          f"e_type={elf.e_type}, e_machine={elf.e_machine}")
    print(f"{len(elf.sections)} section bulundu:\n")
    for s in elf.sections:
        flags = []
        if s.writable:
            flags.append("W")
        if s.flags & SHF_ALLOC:
            flags.append("A")
        if s.flags & SHF_EXECINSTR:
            flags.append("X")
        marker = " [DEBUG]" if s.is_debug else ""
        print(f"  [{s.index:3d}] {s.name:24s} type={s.sh_type:2d} size={s.size:10d} "
              f"off={s.offset:10d} flags={''.join(flags) or '-':3s}{marker}")

    dbg = elf.debug_sections()
    if dbg:
        print(f"\n[UYARI] Debug section'lar bulundu: {', '.join(dbg)}")
        print("        Kaynak dosya yolu / fonksiyon-degisken adlari / satir numaralari sizmis olabilir.")
    else:
        print("\nDebug section bulunamadi (iyi isaret).")

    if args.dump_dir:
        out_dir = Path(args.dump_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        print(f"\nSection'lar '{out_dir}' dizinine yaziliyor:")
        for s in elf.sections:
            if s.sh_type == SHT_NULL or s.size == 0:
                continue
            data = elf.section_bytes(s.name) or b""
            safe_name = s.name.lstrip(".").replace("/", "_") or f"section_{s.index}"
            fpath = out_dir / f"{safe_name}.bin"
            fpath.write_bytes(data)
            print(f"  {s.name:24s} -> {fpath} ({len(data)} bayt)")
        print(f"\nSonraki adim: python secret_scanner.py {out_dir} --out reports/elf_sections_secrets.json --no-recurse-archives")

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(elf.summary(), indent=2), encoding="utf-8")
        print(f"\nOzet rapor: {out_path}")


if __name__ == "__main__":
    main()

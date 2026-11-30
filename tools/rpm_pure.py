#!/usr/bin/env python3
"""
rpm_pure.py — Harici arac gerektirmeyen (rpm/rpm2cpio/cpio YOK), salt Python
standart kutuphanesiyle yazilmis RPM paket ayristirici.

NEDEN
  rpm_inspect.sh (bu projede) RHEL'de rpm/rpm2cpio/cpio araclarina ihtiyac
  duyar. Analiz makineniz offline bir Windows istasyonuysa ve RPM'i RHEL'e
  tasimadan once ilk triyaj yapmak istiyorsaniz, bu modul:
    - RPM lead + signature header + ana header'i ayristirip metadata
      (ad/surum/mimari), scriptlet'ler (%pre/%post/%preun/%postun) ve dosya
      listesini cikarir,
    - Payload'u (genelde gzip veya xz sikistirmali cpio "newc" arsivi)
      stdlib ile (gzip/lzma/bz2) acar,
    - cpio arsivini ayristirip her dosyanin adini ve icerigini verir.

  Tamamen offline calisir: internet veya pip kurulumu gerekmez. ZSTD ile
  sikistirilmis RPM payload'lari icin (bazi RHEL9 paketleri varsayilan
  olarak zstd kullanir) sadece sistemde "zstandard" pip paketi onceden
  kurulmussa calisir; degilse acik bir hata verir ve rpm_inspect.sh'i
  (gercek rpm2cpio ile) RHEL'de kullanmanizi onerir.

KAPSAM / SINIRLAR
  - RPM format spesifikasyonunun tamamini degil, analiz icin gerekli
    tag'leri (NAME/VERSION/RELEASE/ARCH, PREIN/POSTIN/PREUN/POSTUN,
    BASENAMES/DIRNAMES/DIRINDEXES, PAYLOADCOMPRESSOR/PAYLOADFORMAT)
    ayristirir.
  - Imza dogrulama (GPG) YAPMAZ — sadece okur. Imza dogrulamasi icin
    gercek `rpm -K` (RHEL'de) kullanin.
  - delta RPM, RPM v3 (cok eski) formatlari test edilmemistir.

KULLANIM (CLI)
  python rpm_pure.py <paket.rpm> [--extract-dir cikti_dizini] [--out report.json]

KULLANIM (kutuphane olarak, analyze.py icinde)
  from rpm_pure import RpmPackage
  pkg = RpmPackage.from_path(path)
  pkg.metadata            # dict
  pkg.scripts             # dict: {"prein": "...", "postin": "...", ...}
  pkg.filelist            # list[str]
  for name, data in pkg.iter_payload_files():
      ...
"""

from __future__ import annotations

import argparse
import bz2
import gzip
import json
import lzma
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

LEAD_MAGIC = b"\xed\xab\xee\xdb"
HEADER_MAGIC = b"\x8e\xad\xe8"  # + 1 bayt versiyon (genelde 0x01)

# Ilgilendigimiz RPM tag numaralari (bkz. rpm/lib/rpmtag.h)
TAG_NAME = 1000
TAG_VERSION = 1001
TAG_RELEASE = 1002
TAG_ARCH = 1022
TAG_OS = 1021
TAG_PREIN = 1023
TAG_POSTIN = 1024
TAG_PREUN = 1025
TAG_POSTUN = 1026
TAG_BASENAMES = 1117
TAG_DIRNAMES = 1118
TAG_DIRINDEXES = 1116
TAG_PAYLOADFORMAT = 1124
TAG_PAYLOADCOMPRESSOR = 1125
TAG_SUMMARY = 1004
TAG_PRETRANS = 1151
TAG_POSTTRANS = 1152

RPM_STRING = 6
RPM_BIN = 7
RPM_STRING_ARRAY = 8
RPM_I18NSTRING = 9
RPM_INT32 = 4


class RpmError(Exception):
    pass


def _read_header_block(data: bytes, pos: int) -> tuple[dict, int]:
    """Signature veya ana header blogunu okur. (tag->deger sozlugu, bir sonraki ofset) dondurur."""
    if data[pos:pos + 3] != HEADER_MAGIC:
        raise RpmError(f"Header magic bulunamadi (offset={pos}); dosya bozuk veya desteklenmeyen RPM surumu.")
    # magic(3) + version(1) + reserved(4) = 8 bayt intro
    nindex, hsize = struct.unpack_from(">II", data, pos + 8)
    index_start = pos + 16
    store_start = index_start + nindex * 16
    store_end = store_start + hsize

    if store_end > len(data):
        raise RpmError("Header store dosya sinirinin disina tasiyor; dosya kesik/bozuk olabilir.")

    entries = []
    for i in range(nindex):
        off = index_start + i * 16
        tag, rtype, data_off, count = struct.unpack_from(">IIII", data, off)
        entries.append((tag, rtype, data_off, count))

    values: dict[int, object] = {}
    for tag, rtype, data_off, count in entries:
        abs_off = store_start + data_off
        try:
            if rtype == RPM_STRING or rtype == RPM_I18NSTRING:
                end = data.find(b"\x00", abs_off)
                values[tag] = data[abs_off:end if end != -1 else abs_off].decode("utf-8", errors="replace")
            elif rtype == RPM_STRING_ARRAY:
                vals = []
                cur = abs_off
                for _ in range(count):
                    end = data.find(b"\x00", cur)
                    if end == -1:
                        break
                    vals.append(data[cur:end].decode("utf-8", errors="replace"))
                    cur = end + 1
                values[tag] = vals
            elif rtype == RPM_INT32:
                vals = list(struct.unpack_from(f">{count}I", data, abs_off))
                values[tag] = vals if count != 1 else vals[0]
            elif rtype == RPM_BIN:
                values[tag] = data[abs_off:abs_off + count]
            # Diger tipler (INT8/16/64 vb.) bu analiz icin kritik degil, atlaniyor.
        except (struct.error, IndexError):
            continue

    next_pos = store_end
    return values, next_pos


@dataclass
class RpmPackage:
    raw_tags: dict = field(default_factory=dict)
    payload: bytes = b""
    payload_compressor: str = "gzip"
    payload_format: str = "cpio"

    @classmethod
    def from_bytes(cls, data: bytes) -> "RpmPackage":
        if data[:4] != LEAD_MAGIC:
            raise RpmError("RPM lead magic (0xedabeedb) bulunamadi — bu bir RPM dosyasi degil.")

        pos = 96  # lead sabit 96 bayt

        # Signature header (tag/degerleri genelde kullanmiyoruz ama atlamamiz gerekiyor)
        _sig_values, pos = _read_header_block(data, pos)

        # Signature header'dan sonra 8-bayt hizalama paddingi var
        pad = (-pos) % 8
        pos += pad

        # Ana header
        main_values, pos = _read_header_block(data, pos)

        payload = data[pos:]

        pkg = cls(raw_tags=main_values, payload=payload)
        pkg.payload_compressor = str(main_values.get(TAG_PAYLOADCOMPRESSOR, "gzip"))
        pkg.payload_format = str(main_values.get(TAG_PAYLOADFORMAT, "cpio"))
        return pkg

    @classmethod
    def from_path(cls, path) -> "RpmPackage":
        return cls.from_bytes(Path(path).read_bytes())

    @property
    def metadata(self) -> dict:
        return {
            "name": self.raw_tags.get(TAG_NAME),
            "version": self.raw_tags.get(TAG_VERSION),
            "release": self.raw_tags.get(TAG_RELEASE),
            "arch": self.raw_tags.get(TAG_ARCH),
            "os": self.raw_tags.get(TAG_OS),
            "summary": self.raw_tags.get(TAG_SUMMARY),
            "payload_format": self.payload_format,
            "payload_compressor": self.payload_compressor,
        }

    @property
    def scripts(self) -> dict:
        out = {}
        for key, tag in (
            ("pretrans", TAG_PRETRANS), ("prein", TAG_PREIN), ("postin", TAG_POSTIN),
            ("preun", TAG_PREUN), ("postun", TAG_POSTUN), ("posttrans", TAG_POSTTRANS),
        ):
            val = self.raw_tags.get(tag)
            if val:
                out[key] = val
        return out

    @property
    def filelist(self) -> list[str]:
        basenames = self.raw_tags.get(TAG_BASENAMES) or []
        dirnames = self.raw_tags.get(TAG_DIRNAMES) or []
        dirindexes = self.raw_tags.get(TAG_DIRINDEXES) or []
        if not isinstance(dirindexes, list):
            dirindexes = [dirindexes]
        files = []
        for base, dir_idx in zip(basenames, dirindexes):
            dirname = dirnames[dir_idx] if 0 <= dir_idx < len(dirnames) else ""
            files.append(dirname + base)
        return files

    def _decompressed_payload(self) -> bytes:
        comp = (self.payload_compressor or "gzip").lower()
        tried = []

        def try_gzip():
            tried.append("gzip")
            return gzip.decompress(self.payload)

        def try_xz():
            tried.append("xz/lzma")
            return lzma.decompress(self.payload)

        def try_bz2():
            tried.append("bzip2")
            return bz2.decompress(self.payload)

        def try_zstd():
            tried.append("zstd")
            try:
                import zstandard  # type: ignore
            except ImportError as e:
                raise RpmError(
                    "Bu RPM payload'u 'zstd' ile sikistirilmis ama Python 'zstandard' "
                    "paketi bu ortamda kurulu degil (offline oldugu icin pip install "
                    "yapilamiyor olabilir). Alternatif: RHEL'de rpm_inspect.sh "
                    "(gercek rpm2cpio) kullanin."
                ) from e
            dctx = zstandard.ZstdDecompressor()
            return dctx.decompress(self.payload)

        order = {
            "gzip": [try_gzip, try_xz, try_bz2, try_zstd],
            "xz": [try_xz, try_gzip, try_bz2, try_zstd],
            "lzma": [try_xz, try_gzip, try_bz2, try_zstd],
            "bzip2": [try_bz2, try_gzip, try_xz, try_zstd],
            "zstd": [try_zstd, try_xz, try_gzip, try_bz2],
        }.get(comp, [try_gzip, try_xz, try_bz2, try_zstd])

        last_err = None
        for fn in order:
            try:
                return fn()
            except Exception as e:  # noqa: BLE001 - kasitli: sirayla deniyoruz
                last_err = e
                continue
        raise RpmError(
            f"Payload hicbir yontemle acilamadi (denenen: {tried}; bildirilen compressor: "
            f"{self.payload_compressor}). Son hata: {last_err}"
        )

    def iter_payload_files(self):
        """cpio 'newc' arsivindeki her dosyayi (ad, icerik) olarak verir."""
        data = self._decompressed_payload()
        pos = 0
        MAGIC_LEN = 6
        HDR_LEN = 110  # 6 bayt magic + 13 alan * 8 hex karakter
        while pos + HDR_LEN <= len(data):
            magic = data[pos:pos + 6]
            if magic not in (b"070701", b"070702"):
                break  # trailer'a ulasildi ya da format beklenmedik
            fields_hex = data[pos + 6:pos + HDR_LEN]
            try:
                vals = [int(fields_hex[i:i + 8], 16) for i in range(0, 13 * 8, 8)]
            except ValueError:
                break
            (_ino, mode, _uid, _gid, _nlink, _mtime, filesize,
             _devmaj, _devmin, _rdevmaj, _rdevmin, namesize, _check) = vals

            name_start = pos + HDR_LEN
            name_end = name_start + namesize
            if name_end > len(data):
                break
            name = data[name_start:name_end - 1].decode("utf-8", errors="replace")  # NUL haric

            data_start = name_end + ((4 - (name_end % 4)) % 4)
            data_end = data_start + filesize
            if data_end > len(data):
                break
            content = data[data_start:data_end]

            if name == "TRAILER!!!":
                break

            is_regular = (mode & 0xF000) == 0x8000
            if is_regular and filesize > 0:
                yield name, content

            pos = data_end + ((4 - (data_end % 4)) % 4)

    def extract_to(self, out_dir) -> int:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        count = 0
        for name, content in self.iter_payload_files():
            rel = name.lstrip("./").lstrip("/")
            if not rel:
                continue
            target = out_dir / rel
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
                count += 1
            except OSError as e:
                print(f"[!] Yazilamadi: {rel} ({e})", file=sys.stderr)
        return count


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rpm_path", help="RPM paket dosyasi")
    ap.add_argument("--extract-dir", help="Payload icerigini buraya cikar")
    ap.add_argument("--out", help="JSON rapor (metadata + scriptler + dosya listesi)")
    args = ap.parse_args()

    try:
        pkg = RpmPackage.from_path(args.rpm_path)
    except RpmError as e:
        print(f"[HATA] {e}", file=sys.stderr)
        sys.exit(1)

    print("=== Metadata ===")
    for k, v in pkg.metadata.items():
        print(f"  {k}: {v}")

    print("\n=== Scriptlet'ler ===")
    scripts = pkg.scripts
    if not scripts:
        print("  (yok)")
    for name, content in scripts.items():
        print(f"\n--- %{name} ---")
        print(content)

    files = pkg.filelist
    print(f"\n=== Dosya listesi ({len(files)}) ===")
    for f in files[:50]:
        print(f"  {f}")
    if len(files) > 50:
        print(f"  ... ve {len(files) - 50} dosya daha")

    if args.extract_dir:
        try:
            count = pkg.extract_to(args.extract_dir)
            print(f"\n{count} dosya '{args.extract_dir}' icine cikarildi.")
            print(f"Sonraki adim: python secret_scanner.py {args.extract_dir} --out reports/rpm_secrets.json")
        except RpmError as e:
            print(f"[HATA] Payload cikarilamadi: {e}", file=sys.stderr)

    if args.out:
        report = {
            "metadata": pkg.metadata,
            "scripts": scripts,
            "filelist": files,
        }
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nRapor: {out_path}")


if __name__ == "__main__":
    main()

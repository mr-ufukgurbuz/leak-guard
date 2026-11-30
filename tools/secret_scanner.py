#!/usr/bin/env python3
"""
secret_scanner.py — Kendi binary/jar/rpm/çıkarılmış-dosya ağacınız için
statik string + entropi + regex tabanlı sızıntı taraması.

AMAÇ
  GraalVM native-image ELF binary'leri, fat/shaded JAR'lar, RPM içinden
  çıkarılmış dosya ağaçları ve düz config dosyaları üzerinde:
    - ASCII ve UTF-16LE (Java'nın bazı native image string tablolarında
      kullandığı) okunabilir metin bloklarını çıkarır,
    - Bilinen "hassas veri" regex kalıplarına (API key, private key header,
      JWT, connection string, iç hostname/IP, parola atamaları, JDBC/AMQP/
      Kafka URI'leri vb.) karşı tarar,
    - Yüksek Shannon entropili blokları (olası gömülü anahtar/sertifika/
      base64 sır) işaretler,
    - .jar/.zip dosyalarını otomatik açıp içindeki her girişi ayrı ayrı tarar
      (deflate sıkıştırması ham taramayı anlamsız kıldığı için).

  Yalnızca KENDİNİZE AİT binary/paketler üzerinde, kendi güvenlik
  denetiminiz için kullanılmak üzere yazılmıştır.

KULLANIM
  python secret_scanner.py <dosya-veya-klasor> [--out report.json] [--min-entropy 4.3]
                            [--min-str-len 6] [--context 40] [--no-recurse-archives]

  python secret_scanner.py C:\\path\\to\\app.jar --out reports\\app_jar.json
  python secret_scanner.py /extracted/rpm/root --out reports/rpm_root.json
  python secret_scanner.py ./native-image-binary --out reports/native.json

ÇIKTI
  JSON rapor: her bulgu için dosya yolu (arşiv içiyse iç yol dahil), ofset,
  kural adı, eşleşen kısaltılmış bağlam, entropi skoru (varsa).
  Ayrıca konsola kısa bir özet tablo basılır.
"""

# ONEMLI (uyumluluk): RHEL 8/9'un varsayilan `python3`'u genelde 3.9'dur (bazen
# daha eski). Bu dosyada `list[tuple[...]]`, `float | None` gibi PEP 585/604
# tip ipuclari kullaniliyor; `float | None` sozdizimi Python 3.10 ONCESINDE,
# bu satir olmadan, IMPORT ANINDA TypeError ile patlar. `from __future__ import
# annotations` tum tip ipuclarini (deger olarak degil) string olarak birakir,
# boylece asla calisma zamaninda degerlendirilmez ve dosya Python 3.8+'ta da
# güvenle calisir. YENI KOD EKLERKEN BU SATIRI SILMEYIN / KALDIRMAYIN.
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import zipfile
from dataclasses import dataclass, asdict
from pathlib import Path

# ----------------------------------------------------------------------------
# Regex kural seti — iş ihtiyacına göre genişletin (iç domain adınızı,
# mesajlaşma broker pattern'lerinizi, lisans sunucu URL'lerinizi ekleyin).
# ----------------------------------------------------------------------------
RULES: list[tuple[str, re.Pattern]] = [
    ("aws_access_key_id", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("aws_secret_like", re.compile(rb"(?i)aws_secret_access_key\s*[=:]\s*[\"']?[A-Za-z0-9/+=]{30,}")),
    ("private_key_header", re.compile(rb"-----BEGIN (RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----")),
    ("certificate_header", re.compile(rb"-----BEGIN CERTIFICATE-----")),
    ("pgp_private", re.compile(rb"-----BEGIN PGP PRIVATE KEY BLOCK-----")),
    ("jwt_token", re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("generic_api_key_assign", re.compile(rb"(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|client[_-]?secret)\s*[=:]\s*[\"']?[A-Za-z0-9_\-\.]{12,}")),
    ("password_assign", re.compile(rb"(?i)(password|passwd|pwd)\s*[=:]\s*[\"']?[^\s\"'<>]{4,}")),
    ("jdbc_url", re.compile(rb"jdbc:[a-zA-Z0-9]+://[^\s\"'<>]+")),
    ("amqp_url", re.compile(rb"amqps?://[^\s\"'<>]+")),
    ("kafka_bootstrap", re.compile(rb"(?i)bootstrap\.servers\s*[=:]\s*[^\s\"'<>]+")),
    ("mqtt_url", re.compile(rb"mqtts?://[^\s\"'<>]+")),
    ("generic_url_with_creds", re.compile(rb"[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s\"'<>]*:[^\s\"'<>]*@[^\s\"'<>]+")),
    ("private_ipv4", re.compile(rb"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b")),
    ("slack_webhook", re.compile(rb"https://hooks\.slack\.com/services/[A-Za-z0-9/]+")),
    ("generic_env_secret_var", re.compile(rb"(?i)[A-Z_]{2,}_(SECRET|TOKEN|PASSWORD|KEY)\s*=")),
    ("base64_blob_long", re.compile(rb"(?:[A-Za-z0-9+/]{4}){20,}={0,2}")),
    ("java_internal_package_hint", re.compile(rb"\b(?:[a-z][a-z0-9]*\.){2,}(?:internal|messaging|crypto|security|kafka|rabbit|license)\.[A-Za-z0-9_$.]+")),
]

MIN_STR_LEN_DEFAULT = 6
MIN_ENTROPY_DEFAULT = 4.3  # 0..8 arası; 4.3+ genelde base64/rasgele anahtar/sertifika adayıdır


@dataclass
class Finding:
    source: str          # dosya yolu (arşiv içiyse "arsiv.jar!ic/yol/Dosya.class")
    offset: int
    rule: str
    context: str
    entropy: float | None = None


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    length = len(data)
    ent = 0.0
    for count in freq.values():
        p = count / length
        ent -= p * math.log2(p)
    return ent


def extract_ascii_strings(data: bytes, min_len: int):
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    for m in pattern.finditer(data):
        yield m.start(), m.group()


def extract_utf16le_strings(data: bytes, min_len: int):
    # Her karakter arasında \x00 bulunan okunabilir ASCII aralığı (basit UTF-16LE yakalama)
    pattern = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    for m in pattern.finditer(data):
        raw = m.group()
        text = raw.decode("utf-16-le", errors="ignore").encode("utf-8")
        yield m.start(), text


def snippet(data: bytes, start: int, length: int, context: int) -> str:
    lo = max(0, start - context)
    hi = min(len(data), start + length + context)
    chunk = data[lo:hi]
    try:
        return chunk.decode("utf-8", errors="replace")
    except Exception:
        return repr(chunk)


def scan_bytes(data: bytes, source_label: str, min_str_len: int, min_entropy: float, context: int) -> list[Finding]:
    findings: list[Finding] = []

    # 1) Regex kuralları — ham bayt akışı üzerinde (ASCII odaklı)
    for rule_name, pattern in RULES:
        for m in pattern.finditer(data):
            findings.append(Finding(
                source=source_label,
                offset=m.start(),
                rule=rule_name,
                context=snippet(data, m.start(), len(m.group()), context),
            ))

    # 2) Yüksek entropili "kelimeler" (olası gömülü anahtar/sertifika/sır)
    # Hem ASCII hem UTF-16LE çıkarılan string'ler üzerinde entropi hesapla.
    for start, s in extract_ascii_strings(data, min_str_len):
        if len(s) >= 20:  # çok kısa string'lerde entropi anlamsız
            ent = shannon_entropy(s)
            if ent >= min_entropy:
                findings.append(Finding(
                    source=source_label,
                    offset=start,
                    rule="high_entropy_ascii_blob",
                    context=snippet(data, start, len(s), context),
                    entropy=round(ent, 2),
                ))

    for start, s in extract_utf16le_strings(data, min_str_len):
        if len(s) >= 20:
            ent = shannon_entropy(s)
            if ent >= min_entropy:
                findings.append(Finding(
                    source=source_label,
                    offset=start,
                    rule="high_entropy_utf16le_blob",
                    context=snippet(data, start, len(s), context),
                    entropy=round(ent, 2),
                ))

    return findings


def scan_file(path: Path, min_str_len: int, min_entropy: float, context: int,
              recurse_archives: bool, archive_prefix: str = "") -> list[Finding]:
    label = archive_prefix + str(path) if not archive_prefix else archive_prefix

    suffix = path.suffix.lower()
    if recurse_archives and suffix in (".jar", ".zip", ".war", ".ear"):
        return scan_zip_like(path, min_str_len, min_entropy, context, archive_prefix or str(path))

    try:
        data = path.read_bytes()
    except Exception as e:
        print(f"[!] Okunamadi: {path} ({e})", file=sys.stderr)
        return []

    return scan_bytes(data, label or str(path), min_str_len, min_entropy, context)


def scan_zip_like(path: Path, min_str_len: int, min_entropy: float, context: int, label_prefix: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                try:
                    data = zf.read(info.filename)
                except Exception as e:
                    print(f"[!] Zip girisi okunamadi: {label_prefix}!{info.filename} ({e})", file=sys.stderr)
                    continue
                inner_label = f"{label_prefix}!{info.filename}"
                # İç içe jar/zip (örn. BOOT-INF/lib/*.jar) varsa da aç
                if info.filename.lower().endswith((".jar", ".zip", ".war")):
                    try:
                        import io
                        with zipfile.ZipFile(io.BytesIO(data)) as inner_zf:
                            for inner_info in inner_zf.infolist():
                                if inner_info.is_dir():
                                    continue
                                try:
                                    inner_data = inner_zf.read(inner_info.filename)
                                except Exception:
                                    continue
                                findings.extend(scan_bytes(
                                    inner_data,
                                    f"{inner_label}!{inner_info.filename}",
                                    min_str_len, min_entropy, context,
                                ))
                        continue
                    except zipfile.BadZipFile:
                        pass  # düz dosya gibi tara
                findings.extend(scan_bytes(data, inner_label, min_str_len, min_entropy, context))
    except zipfile.BadZipFile as e:
        print(f"[!] Gecersiz zip/jar: {path} ({e})", file=sys.stderr)
    return findings


def iter_target_files(root: Path):
    if root.is_file():
        yield root
    else:
        for p in root.rglob("*"):
            if p.is_file():
                yield p


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="Taranacak dosya veya klasor (ELF binary, jar, rpm'den cikarilmis agac, vs.)")
    ap.add_argument("--out", help="JSON rapor cikti yolu (verilmezse sadece konsola ozet basilir)")
    ap.add_argument("--min-entropy", type=float, default=MIN_ENTROPY_DEFAULT)
    ap.add_argument("--min-str-len", type=int, default=MIN_STR_LEN_DEFAULT)
    ap.add_argument("--context", type=int, default=40, help="Bulgu etrafinda kac byte baglam gosterilsin")
    ap.add_argument("--no-recurse-archives", action="store_true", help="jar/zip/war icine inme, ham bayt olarak tara")
    ap.add_argument("--max-findings-per-rule", type=int, default=200, help="Her kural icin rapora yazilacak max bulgu (asiri buyuk raporu onlemek icin)")
    args = ap.parse_args()

    root = Path(args.target)
    if not root.exists():
        print(f"Hedef bulunamadi: {root}", file=sys.stderr)
        sys.exit(1)

    recurse = not args.no_recurse_archives
    all_findings: list[Finding] = []
    file_count = 0
    for f in iter_target_files(root):
        file_count += 1
        all_findings.extend(scan_file(f, args.min_str_len, args.min_entropy, args.context, recurse))

    # Kural basina limitle
    by_rule: dict[str, list[Finding]] = {}
    for fnd in all_findings:
        by_rule.setdefault(fnd.rule, []).append(fnd)
    limited: list[Finding] = []
    for rule, items in by_rule.items():
        limited.extend(items[: args.max_findings_per_rule])

    print(f"\n=== Tarama tamamlandi: {file_count} dosya/girdi tarandi, {len(limited)} bulgu ===\n")
    summary: dict[str, int] = {}
    for fnd in limited:
        summary[fnd.rule] = summary.get(fnd.rule, 0) + 1
    for rule, count in sorted(summary.items(), key=lambda x: -x[1]):
        print(f"  {rule:32s} {count}")

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps([asdict(f) for f in limited], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"\nDetayli rapor: {out_path}")
    else:
        print("\nIpucu: --out reports\\ornek.json ile detayli JSON rapor alabilirsiniz.")


if __name__ == "__main__":
    main()

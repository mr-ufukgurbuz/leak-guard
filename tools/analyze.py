#!/usr/bin/env python3
"""
analyze.py — LeakGuard'in TEK GIRIS NOKTASI (master CLI).

Elinize ne gelirse gelsin (GraalVM native-image ELF binary, fat/shaded JAR,
RPM paketi, duz config dosyasi, veya bunlarin herhangi bir kombinasyonunu
iceren bir klasor) TEK bir komutla, TAMAMEN OFFLINE, salt Python standart
kutuphanesiyle analiz eder:

  - Dosya turunu magic byte'lardan otomatik tespit eder (uzantiya guvenmez),
  - JAR/ZIP/WAR icine, RPM payload'una, ic ice gecmis JAR'lara (BOOT-INF/lib/*)
    ve RPM icindeki ELF binary'lere kadar OTOMATIK OLARAK ICERI INER,
  - Her katmanda secret_scanner.py kurallarini (API key, private key,
    JDBC/AMQP/Kafka URI, ic IP, parola, yuksek entropi) ve
    graalvm_config_audit.py kontrollerini (binary'ye gomulen sir dosyasi
    pattern'leri, ifsa olan ic sinif adlari) uygular,
    - ELF binary'lerde section tablosunu okur (elf_pure.py), debug sembolu
      kaldiginda uyarir, .rodata/.data icerigini tarar,
    - RPM paketlerinde (rpm_pure.py) metadata/scriptlet/payload'u ayristirir,
  - "Bu dosya sifreli/sikistirilmis gorunuyor, kim bu anahtari tutuyor?"
    sorusunu isaretlemek icin tum dosya icerigi uzerinde genel entropi
    taramasi da yapar,
  - Tek bir konsolide JSON + Markdown rapor uretir (onem derecesine gore
    siralanmis).

Internet erisimi veya pip kurulumu GEREKTIRMEZ. RHEL'de gercek rpm/readelf
araclariyla daha derin analiz icin rpm_inspect.sh / elf_inspect.sh /
runtime_leak_test.sh'e bakin (bu araclar sistem binutils/rpm paketlerini
kullanir, onlar da offline RHEL ortaminda zaten kuruludur).

KULLANIM
  python analyze.py <dosya-veya-klasor> [secenekler]

  python analyze.py app.jar --out reports\\app.json --md reports\\app.md
  python analyze.py app_native_binary --out reports\\native.json
  python analyze.py paket.rpm --out reports\\rpm.json --dump-dir reports\\rpm_dump
  python analyze.py C:\\dagitim\\klasoru --out reports\\full.json --md reports\\full.md

SECENEKLER
  --out PATH                JSON rapor
  --md PATH                 Okunabilir Markdown ozet rapor
  --dump-dir PATH           Taranan her "yaprak" dosyayi (ic ice JAR/RPM
                             icerikleri dahil) buraya da fiziksel olarak yaz
  --min-entropy FLOAT        (varsayilan 4.3) yuksek entropi esigi
  --min-str-len INT          (varsayilan 6) string cikarma min uzunluk
  --context INT              (varsayilan 40) bulgu baglam penceresi (bayt)
  --max-depth INT            (varsayilan 6) ic ice arsiv/binary inme siniri
  --max-file-size-mb INT     (varsayilan 500) bu boyuttan buyuk dosyalar
                             atlanir (bellekte tam okuma riski); buyuk
                             dosyalar icin elf_inspect.sh/rpm_inspect.sh
                             kullanin (streaming, disk tabanli)
  --max-findings-per-rule INT (varsayilan 200) rapor sismesini onler
  --whole-file-entropy-sample-kb INT (varsayilan 64) "olasi sifreli/sikistirilmis
                             blok" tespiti icin dosyanin basindan kac KB
                             okunacak
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import zipfile
from dataclasses import asdict
from pathlib import Path

# Bu dosyayla ayni dizindeki diger modulleri import edebilmek icin:
sys.path.insert(0, str(Path(__file__).resolve().parent))

import secret_scanner as ss  # noqa: E402
import graalvm_config_audit as gca  # noqa: E402
from elf_pure import ElfFile, ElfError, ELF_MAGIC  # noqa: E402
from rpm_pure import RpmPackage, RpmError, LEAD_MAGIC as RPM_MAGIC  # noqa: E402

ZIP_MAGIC = b"PK\x03\x04"
ZIP_EMPTY_MAGIC = b"PK\x05\x06"

INTERESTING_ELF_SECTIONS = (".rodata", ".data", ".data.rel.ro")

# secret_scanner kurallari icin kabaca onem derecesi — gerceklerle yakinlik ve
# "bunu gorursen hemen bakmalisin" seviyesine gore. Kendi ortaminiza gore
# tools/analyze.py SEVERITY_MAP'i duzenleyebilirsiniz (bkz. CLAUDE.md).
SEVERITY_MAP = {
    "private_key_header": "high",
    "pgp_private": "high",
    "aws_access_key_id": "high",
    "aws_secret_like": "high",
    "generic_url_with_creds": "high",
    "slack_webhook": "high",
    "generic_api_key_assign": "medium",
    "password_assign": "medium",
    "jwt_token": "medium",
    "jdbc_url": "medium",
    "amqp_url": "medium",
    "kafka_bootstrap": "medium",
    "mqtt_url": "medium",
    "generic_env_secret_var": "medium",
    "certificate_header": "medium",
    "private_ipv4": "low",
    "java_internal_package_hint": "low",
    "base64_blob_long": "low",
    "high_entropy_ascii_blob": "low",
    "high_entropy_utf16le_blob": "low",
}


def basename_of(label: str) -> str:
    """Label '...' hem '/' hem (Windows'tan gelen) '\\' hem de ic-arsiv ayraci
    '!' icerebilir; bunlarin hepsinden bagimsiz gercek dosya adini dondurur."""
    last = label.replace("\\", "/").rsplit("/", 1)[-1]
    last = last.rsplit("!", 1)[-1]
    return last


def sanitize_label_to_relpath(label: str) -> Path:
    norm = label.replace("\\", "/").replace("!", "/")
    norm = norm.lstrip("/")
    # Surucu harfi (C:) gibi tehlikeli/anlamsiz parcalari temizle
    parts = [p for p in norm.split("/") if p not in ("", ".", "..")]
    parts = [p.replace(":", "_") for p in parts]
    return Path(*parts) if parts else Path("_")


class AnalysisContext:
    def __init__(self, min_str_len, min_entropy, context, max_depth,
                 max_file_size_mb, max_findings_per_rule, dump_dir,
                 whole_file_entropy_sample_kb):
        self.findings: list[dict] = []
        self.file_count = 0
        self.skipped_too_large = 0
        self.kind_counts: dict[str, int] = {}
        self.min_str_len = min_str_len
        self.min_entropy = min_entropy
        self.context = context
        self.max_depth = max_depth
        self.max_file_size_bytes = max_file_size_mb * 1024 * 1024
        self.max_findings_per_rule = max_findings_per_rule
        self.dump_dir = Path(dump_dir) if dump_dir else None
        self.whole_file_entropy_sample_bytes = whole_file_entropy_sample_kb * 1024

    def add(self, analyzer: str, source: str, rule: str, severity: str, detail: dict | None = None):
        self.findings.append({
            "analyzer": analyzer,
            "source": source,
            "rule": rule,
            "severity": severity,
            "detail": detail or {},
        })

    def count_kind(self, kind: str):
        self.kind_counts[kind] = self.kind_counts.get(kind, 0) + 1

    def maybe_dump(self, label: str, data: bytes):
        if self.dump_dir is None:
            return
        if len(data) > self.max_file_size_bytes:
            return
        rel = sanitize_label_to_relpath(label)
        target = self.dump_dir / rel
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        except OSError as e:
            print(f"[!] dump-dir'e yazilamadi: {label} ({e})", file=sys.stderr)


def run_secret_scan(data: bytes, label: str, ctx: AnalysisContext):
    findings = ss.scan_bytes(data, label, ctx.min_str_len, ctx.min_entropy, ctx.context)
    for f in findings:
        severity = SEVERITY_MAP.get(f.rule, "info")
        detail = {"offset": f.offset, "context": f.context}
        if f.entropy is not None:
            detail["entropy"] = f.entropy
        ctx.add("secret_scanner", label, f.rule, severity, detail)


def run_graal_config_check(label: str, data: bytes, ctx: AnalysisContext):
    base = basename_of(label)
    tmp: list[dict] = []
    if base == "resource-config.json":
        gca.analyze_resource_config(label, data, tmp)
    elif base in ("reflect-config.json", "jni-config.json", "proxy-config.json"):
        gca.analyze_class_list_config(label, data, tmp, base.replace(".json", "").replace("-", "_"))
    elif base == "serialization-config.json":
        gca.analyze_class_list_config(label, data, tmp, "serialization_config")
    else:
        return
    for item in tmp:
        severity = item.get("severity", "info")
        detail = {k: v for k, v in item.items() if k not in ("file", "issue", "severity")}
        ctx.add("graalvm_config_audit", label, item["issue"], severity, detail)


def check_whole_file_entropy(data: bytes, label: str, ctx: AnalysisContext):
    """Dosyanin tamami 'rastgele/sifreli/sikistirilmis' gorunumundeyse isaretler.
    Bu bir KANIT degildir — sadece 'burada muhtemelen deşifre edilmesi gereken
    bir blok var' diyen bir ipuçu. Maliyeti sinirlamak icin sadece ilk N KB
    orneklenir."""
    if len(data) < 256:
        return
    sample = data[:ctx.whole_file_entropy_sample_bytes]
    ent = ss.shannon_entropy(sample)
    # Esik 7.0: duz metin/config ~4-5, base64 ~5.5-6 entropiye sahipken, gercek
    # rastgele/sifreli veri KUCUK orneklerde (bkz. istatistiksel kuponcu problemi)
    # bile genelde 7.0'in uzerine cikar (300 bayt rastgele veri icin olcum ~7.2-7.4,
    # 1KB+ icin ~7.8+). 7.5 esigi kucuk (<512 bayt) sifreli dosyalari kacirabiliyordu.
    if ent >= 7.0:
        ctx.add("entropy_heuristic", label, "possible_encrypted_or_compressed_blob", "info", {
            "entropy": round(ent, 3),
            "sample_bytes": len(sample),
            "explain": "Dosyanin tamamina yakini rastgele gorunuyor (yuksek entropi). "
                       "Sifreli bir config/anahtar/sertifika olabilir ya da zaten "
                       "sikistirilmis bir format (jar/zip/gzip) olabilir. Hangisi "
                       "oldugunu dogrulamak icin dosya uzantisina/magic byte'lara "
                       "ve uygulamanin bu dosyayi nasil actigina (hangi anahtarla) bakin.",
        })


def detect_kind(data: bytes, label: str) -> str:
    if data[:4] == ELF_MAGIC:
        return "elf"
    if data[:4] == ZIP_MAGIC or data[:4] == ZIP_EMPTY_MAGIC:
        return "zip"
    if data[:4] == RPM_MAGIC:
        return "rpm"
    low = label.lower()
    if low.endswith((".jar", ".zip", ".war", ".ear")):
        return "zip"
    return "generic"


def analyze_blob(data: bytes, label: str, ctx: AnalysisContext, depth: int = 0):
    if depth > ctx.max_depth:
        ctx.add("analyze", label, "max_depth_exceeded", "info",
                {"explain": f"Ic ice arsiv/binary inme siniri ({ctx.max_depth}) asildi, atlandi."})
        return
    if len(data) > ctx.max_file_size_bytes:
        ctx.skipped_too_large += 1
        ctx.add("analyze", label, "file_too_large_skipped", "info",
                {"size_bytes": len(data), "limit_bytes": ctx.max_file_size_bytes,
                 "explain": "Bu boyuttaki dosyalar bellek riski nedeniyle atlandi. "
                            "--max-file-size-mb ile sinri yukseltebilir, ya da RHEL'de "
                            "elf_inspect.sh/rpm_inspect.sh (disk tabanli, streaming) kullanabilirsiniz."})
        return

    ctx.file_count += 1
    kind = detect_kind(data, label)
    ctx.count_kind(kind)

    if kind == "elf":
        analyze_elf_blob(data, label, ctx, depth)
    elif kind == "zip":
        analyze_zip_blob(data, label, ctx, depth)
    elif kind == "rpm":
        analyze_rpm_blob(data, label, ctx, depth)
    else:
        ctx.maybe_dump(label, data)
        run_secret_scan(data, label, ctx)
        if basename_of(label) in gca.CONFIG_FILENAMES:
            run_graal_config_check(label, data, ctx)
        check_whole_file_entropy(data, label, ctx)


def analyze_elf_blob(data: bytes, label: str, ctx: AnalysisContext, depth: int):
    ctx.maybe_dump(label, data)
    try:
        elf = ElfFile.from_bytes(data)
    except ElfError as e:
        ctx.add("elf", label, "elf_parse_error", "info", {"error": str(e)})
        return

    dbg = elf.debug_sections()
    if dbg:
        ctx.add("elf", label, "elf_debug_symbols_present", "medium", {
            "sections": dbg,
            "explain": "Binary'de debug section'lar var; kaynak dosya yolu/fonksiyon-"
                       "degisken adlari/satir numaralari sizmis olabilir. GraalVM build "
                       "'-g' ile derlenmis olabilir.",
        })

    for sec_name in INTERESTING_ELF_SECTIONS:
        sec_bytes = elf.section_bytes(sec_name)
        if sec_bytes:
            sec_label = f"{label}::{sec_name}"
            ctx.maybe_dump(sec_label, sec_bytes)
            run_secret_scan(sec_bytes, sec_label, ctx)
            check_whole_file_entropy(sec_bytes, sec_label, ctx)


def analyze_zip_blob(data: bytes, label: str, ctx: AnalysisContext, depth: int):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                try:
                    inner = zf.read(info.filename)
                except Exception as e:  # noqa: BLE001
                    ctx.add("zip", label, "zip_entry_read_error", "info",
                            {"entry": info.filename, "error": str(e)})
                    continue
                inner_label = f"{label}!{info.filename}"
                analyze_blob(inner, inner_label, ctx, depth + 1)
    except zipfile.BadZipFile as e:
        ctx.add("zip", label, "zip_parse_error", "info", {"error": str(e)})


def analyze_rpm_blob(data: bytes, label: str, ctx: AnalysisContext, depth: int):
    # NOT: RPM'in ham baytlarini buraya dump ETMIYORUZ: asagida payload icindeki
    # dosyalar "{label}!{ic-yol}" seklinde, "/" ayraciyla bu label'in ALTINDA bir
    # dizin agaci olarak dump edilecek. Ham dosyayi da tam bu label ile (dosya
    # olarak) yazmaya calismak, ayni adin hem dosya hem dizin olmasina (ve
    # Windows'ta WinError 183'e) yol acar. Orijinal RPM zaten diskte mevcut.
    try:
        pkg = RpmPackage.from_bytes(data)
    except RpmError as e:
        ctx.add("rpm", label, "rpm_parse_error", "info", {"error": str(e)})
        return

    ctx.add("rpm", label, "rpm_metadata", "info", {"metadata": pkg.metadata})

    for script_name, content in pkg.scripts.items():
        script_label = f"{label}::%{script_name}"
        run_secret_scan(content.encode("utf-8", errors="replace"), script_label, ctx)

    try:
        for fname, content in pkg.iter_payload_files():
            inner_label = f"{label}!{fname}"
            analyze_blob(content, inner_label, ctx, depth + 1)
    except RpmError as e:
        ctx.add("rpm", label, "rpm_payload_undecodable", "info", {
            "error": str(e),
            "explain": "Payload bu ortamda acilamadi (orn. zstd sikistirma + "
                       "'zstandard' pip paketi yok). RHEL'de rpm_inspect.sh "
                       "(gercek rpm2cpio) ile tekrar deneyin.",
        })


def analyze_path(path: Path, ctx: AnalysisContext):
    if path.is_file():
        try:
            data = path.read_bytes()
        except OSError as e:
            ctx.add("analyze", str(path), "file_read_error", "info", {"error": str(e)})
            return
        analyze_blob(data, str(path), ctx)
    elif path.is_dir():
        for p in sorted(path.rglob("*")):
            if not p.is_file():
                continue
            rel = str(p.relative_to(path)).replace("\\", "/")
            try:
                data = p.read_bytes()
            except OSError as e:
                ctx.add("analyze", rel, "file_read_error", "info", {"error": str(e)})
                continue
            analyze_blob(data, rel, ctx)
    else:
        print(f"Hedef dosya/dizin degil: {path}", file=sys.stderr)
        sys.exit(1)


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="Analiz edilecek dosya veya klasor")
    ap.add_argument("--out", help="JSON rapor cikti yolu")
    ap.add_argument("--md", help="Markdown ozet rapor cikti yolu")
    ap.add_argument("--dump-dir", help="Taranan her yaprak dosyayi buraya da fiziksel olarak yaz")
    ap.add_argument("--min-entropy", type=float, default=ss.MIN_ENTROPY_DEFAULT)
    ap.add_argument("--min-str-len", type=int, default=ss.MIN_STR_LEN_DEFAULT)
    ap.add_argument("--context", type=int, default=40)
    ap.add_argument("--max-depth", type=int, default=6)
    ap.add_argument("--max-file-size-mb", type=int, default=500)
    ap.add_argument("--max-findings-per-rule", type=int, default=200)
    ap.add_argument("--whole-file-entropy-sample-kb", type=int, default=64)
    args = ap.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"Hedef bulunamadi: {target}", file=sys.stderr)
        sys.exit(1)

    ctx = AnalysisContext(
        min_str_len=args.min_str_len,
        min_entropy=args.min_entropy,
        context=args.context,
        max_depth=args.max_depth,
        max_file_size_mb=args.max_file_size_mb,
        max_findings_per_rule=args.max_findings_per_rule,
        dump_dir=args.dump_dir,
        whole_file_entropy_sample_kb=args.whole_file_entropy_sample_kb,
    )

    analyze_path(target, ctx)

    # Kural/analyzer basina limitle (asiri buyuk raporu onlemek icin)
    by_key: dict[tuple, list[dict]] = {}
    for f in ctx.findings:
        key = (f["analyzer"], f["rule"])
        by_key.setdefault(key, []).append(f)
    limited: list[dict] = []
    for key, items in by_key.items():
        limited.extend(items[: ctx.max_findings_per_rule])
    limited.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))

    sev_counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in limited:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

    print(f"\n=== Analiz tamamlandi ===")
    print(f"Taranan dosya/girdi sayisi : {ctx.file_count}")
    print(f"Tur dagilimi               : {ctx.kind_counts}")
    if ctx.skipped_too_large:
        print(f"Boyut siniri nedeniyle atlanan: {ctx.skipped_too_large}")
    print(f"\nOnem derecesine gore bulgu sayisi:")
    for sev in ("high", "medium", "low", "info"):
        print(f"  {sev.upper():6s}: {sev_counts[sev]}")

    high_and_medium = [f for f in limited if f["severity"] in ("high", "medium")]
    if high_and_medium:
        print(f"\n--- Oncelikli bulgular (high/medium, ilk 25) ---")
        for f in high_and_medium[:25]:
            print(f"  [{f['severity'].upper():6s}] {f['analyzer']:20s} {f['rule']:35s} {f['source']}")

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        report = {
            "summary": {
                "file_count": ctx.file_count,
                "kind_counts": ctx.kind_counts,
                "skipped_too_large": ctx.skipped_too_large,
                "severity_counts": sev_counts,
            },
            "findings": limited,
        }
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nJSON rapor: {out_path}")

    if args.md:
        md_path = Path(args.md)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        lines = ["# LeakGuard Raporu", ""]
        lines.append(f"- Taranan dosya/girdi sayisi: **{ctx.file_count}**")
        lines.append(f"- Tur dagilimi: `{ctx.kind_counts}`")
        lines.append("")
        lines.append("## Onem derecesine gore ozet")
        lines.append("")
        lines.append("| Onem | Sayi |")
        lines.append("|---|---|")
        for sev in ("high", "medium", "low", "info"):
            lines.append(f"| {sev.upper()} | {sev_counts[sev]} |")
        lines.append("")
        lines.append("## Oncelikli bulgular (high / medium)")
        lines.append("")
        if not high_and_medium:
            lines.append("_High/medium seviyede bulgu yok._")
        else:
            lines.append("| Onem | Analiz | Kural | Kaynak |")
            lines.append("|---|---|---|---|")
            for f in high_and_medium:
                src = f["source"].replace("|", "\\|")
                lines.append(f"| {f['severity'].upper()} | {f['analyzer']} | {f['rule']} | `{src}` |")
        lines.append("")
        lines.append("## Tum bulgular (JSON rapora bakin)")
        lines.append("")
        lines.append(f"Detayli JSON rapor icin: `{args.out or '(--out verilmedi)'}`")
        md_path.write_text("\n".join(lines), encoding="utf-8")
        print(f"Markdown rapor: {md_path}")

    if not args.out and not args.md:
        print("\nIpucu: --out reports\\rapor.json --md reports\\rapor.md ile kalici rapor alabilirsiniz.")


if __name__ == "__main__":
    main()

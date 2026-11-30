#!/usr/bin/env python3
"""
graalvm_config_audit.py — GraalVM native-image build-time config dosyalarini
(reflect-config.json, resource-config.json, serialization-config.json,
proxy-config.json, jni-config.json) denetler.

NEDEN ONEMLI
  Bu dosyalar normalde sadece BUILD sirasinda native-image derleyicisine
  "hangi siniflari reflection icin tut, hangi kaynaklari (resource) binary
  icine gom" demek icin kullanilir. Ama cok yaygin bir hata: bu dosyalar
  yanlislikla:
    (a) dagitilan JAR/RPM paketinin icinde (META-INF/native-image/**) kalir,
    (b) resource-config.json'daki "includes" pattern'leri *.key, *.pem,
        *.p12, *.jks, application-secret.yml gibi SIR DOSYALARINI da
        binary'nin icine resource olarak gomer — yani "sifreli config"
        dedigimiz dosyanin ACIK ANAHTARI/SERTIFIKASI binary'nin icinde
        duz veri olarak tasinir.
    (c) reflect-config.json'daki tam sinif adlari ic paket yapinizi,
        mesajlasma/crypto katmanlarinizin mimarisini disariya aciklar.

  Bu script, bir JAR dosyasini veya cikarilmis bir dizin agacini tarayip
  bu config dosyalarini bulur, parse eder ve asagidaki riskleri raporlar:
    - resource-config.json "includes" desenleri icinde key/pem/p12/jks/
      secret/credential/password gecen pattern'ler,
    - reflect-config.json / jni-config.json icinde "internal", "crypto",
      "messaging", "kafka", "rabbit", "license" gibi hassas paket adlari,
    - serialization-config.json icinde ic veri modeli siniflarinin tam
      path'leri (dis dunyaya protokol/semantik sizdirabilir).

KULLANIM
  python graalvm_config_audit.py <jar-veya-dizin> [--out report.json]

  python graalvm_config_audit.py C:\\path\\to\\app.jar --out reports\\graal_cfg.json
  python graalvm_config_audit.py /extracted/app/root --out reports/graal_cfg.json
"""

# ONEMLI (uyumluluk): RHEL 8/9'un varsayilan `python3`'u genelde 3.9'dur.
# `from __future__ import annotations`, dosyadaki tip ipuclarini (ileride
# eklenecekler dahil) calisma zamaninda degerlendirilmekten muaf tutar; bu
# satiri YENI KOD EKLERKEN SILMEYIN (bkz. secret_scanner.py'deki aciklama).
# NOT: Bu satir dosyadaki ILK ifade olmak ZORUNDADIR (docstring haric).
from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from pathlib import Path

# Not: taranan deger, GraalVM'in KENDI regex pattern string'i (ornegin ".*\.jks$").
# Bu nedenle burada "$"/"^" gibi anchor kullanmiyoruz; aksi halde GraalVM pattern'inin
# kendi anchor karakterleri (literal "$" metni) eslesmeyi bozar. Alt dize arama yeterli.
SENSITIVE_RESOURCE_PATTERNS = re.compile(
    r"(?i)(\.key\b|\.pem\b|\.p12\b|\.jks\b|\.pfx\b|\.crt\b|secret|credential|password|private[-_]?key|keystore|truststore)"
)

SENSITIVE_PACKAGE_HINTS = re.compile(
    r"(?i)(internal|crypto|security|messaging|kafka|rabbit|mq|license|auth|token|session|vault)"
)

CONFIG_FILENAMES = {
    "reflect-config.json",
    "resource-config.json",
    "serialization-config.json",
    "proxy-config.json",
    "jni-config.json",
    "resource-bundles.json",
}


def iter_config_jsons_from_dir(root: Path):
    for p in root.rglob("*.json"):
        if p.name in CONFIG_FILENAMES or "native-image" in str(p.parent).replace("\\", "/"):
            # Windows'ta relative_to() ters egik cizgi (\) dondurur; raporun ve
            # asagidaki "/" tabanli ayristirmanin tutarli olmasi icin normalize et.
            rel = str(p.relative_to(root)).replace("\\", "/")
            yield rel, p.read_bytes()


def iter_config_jsons_from_jar(jar_path: Path):
    with zipfile.ZipFile(jar_path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            base = name.rsplit("/", 1)[-1]
            if base in CONFIG_FILENAMES or "META-INF/native-image" in name:
                yield name, zf.read(name)
            # BOOT-INF/lib/*.jar gibi ic jarlar icinde de ara
            if name.lower().endswith((".jar", ".war")):
                try:
                    import io
                    with zipfile.ZipFile(io.BytesIO(zf.read(name))) as inner:
                        for inner_info in inner.infolist():
                            if inner_info.is_dir():
                                continue
                            inner_base = inner_info.filename.rsplit("/", 1)[-1]
                            if inner_base in CONFIG_FILENAMES or "META-INF/native-image" in inner_info.filename:
                                yield f"{name}!{inner_info.filename}", inner.read(inner_info.filename)
                except zipfile.BadZipFile:
                    pass


def analyze_resource_config(name: str, data: bytes, findings: list):
    try:
        obj = json.loads(data)
    except Exception as e:
        findings.append({"file": name, "issue": "json_parse_error", "detail": str(e)})
        return

    # GraalVM resource-config.json formatlari surume gore degisebilir:
    # {"resources": {"includes": [{"pattern": "..."}]}} veya eski format dogrudan liste.
    includes = []
    if isinstance(obj, dict):
        res = obj.get("resources", obj)
        if isinstance(res, dict):
            includes = res.get("includes", [])
        elif isinstance(res, list):
            includes = res
    elif isinstance(obj, list):
        includes = obj

    for item in includes:
        pattern = item.get("pattern") if isinstance(item, dict) else str(item)
        if pattern and SENSITIVE_RESOURCE_PATTERNS.search(pattern):
            findings.append({
                "file": name,
                "issue": "sensitive_resource_pattern_embedded_in_binary",
                "pattern": pattern,
                "severity": "high",
                "explain": "Bu desenle eslesen dosyalar build sirasinda native-image binary'sinin icine "
                           "gomuluyor olabilir; yani disk uzerinde 'sifreli' olsa bile acik hali binary'den "
                           "cikarilabilir.",
            })


def analyze_class_list_config(name: str, data: bytes, findings: list, file_kind: str):
    try:
        obj = json.loads(data)
    except Exception as e:
        findings.append({"file": name, "issue": "json_parse_error", "detail": str(e)})
        return

    names = []
    if isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict) and "name" in item:
                names.append(item["name"])
            elif isinstance(item, str):
                names.append(item)

    for cls_name in names:
        if SENSITIVE_PACKAGE_HINTS.search(cls_name):
            findings.append({
                "file": name,
                "issue": f"sensitive_class_exposed_in_{file_kind}",
                "class": cls_name,
                "severity": "medium",
                "explain": "Bu sinif adi ic mimariniz (crypto/messaging/internal/license vb.) hakkinda "
                           "bilgi sizdirabilir; config dosyasi dagitim paketinde kalmamali.",
            })


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="JAR dosyasi veya cikarilmis dizin")
    ap.add_argument("--out", help="JSON rapor cikti yolu")
    args = ap.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"Hedef bulunamadi: {target}", file=sys.stderr)
        sys.exit(1)

    configs = []
    if target.is_file() and target.suffix.lower() in (".jar", ".war", ".ear", ".zip"):
        configs = list(iter_config_jsons_from_jar(target))
    elif target.is_dir():
        configs = list(iter_config_jsons_from_dir(target))
    else:
        print("Hedef ne jar/war/zip ne de dizin.", file=sys.stderr)
        sys.exit(1)

    if not configs:
        print("Hic GraalVM native-image config dosyasi bulunamadi "
              "(META-INF/native-image/** veya *-config.json).")
        print("Not: Bu, config'lerin binary'ye build sirasinda gomulup paketten "
              "temizlendigini gosterebilir — ki bu iyi bir isarettir. Ama binary'nin "
              "kendisini de secret_scanner.py ile taramayi unutmayin.")
        return

    findings = []
    print(f"{len(configs)} config dosyasi bulundu:\n")
    for name, data in configs:
        print(f"  - {name} ({len(data)} bayt)")
        base = name.rsplit("/", 1)[-1].split("!")[-1]
        if base == "resource-config.json":
            analyze_resource_config(name, data, findings)
        elif base in ("reflect-config.json", "jni-config.json", "proxy-config.json"):
            analyze_class_list_config(name, data, findings, base.replace(".json", "").replace("-", "_"))
        elif base == "serialization-config.json":
            analyze_class_list_config(name, data, findings, "serialization_config")

    print(f"\n=== {len(findings)} bulgu ===\n")
    for f in findings:
        sev = f.get("severity", "info")
        print(f"[{sev.upper():6s}] {f['file']} :: {f['issue']}")
        if "pattern" in f:
            print(f"          pattern = {f['pattern']}")
        if "class" in f:
            print(f"          class   = {f['class']}")

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(findings, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nDetayli rapor: {out_path}")


if __name__ == "__main__":
    main()

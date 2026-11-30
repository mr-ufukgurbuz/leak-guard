#!/usr/bin/env bash
#
# rpm_inspect.sh — RPM paketini (kurmadan) inceler ve icerigini cikarir.
#
# RHEL 8/9 uzerinde calistirilmak uzere yazilmistir (rpm, cpio paketleri
# standart kurulumda bulunur).
#
# AMAC
#   - Paket metadata'sini (builder host, imzalayan, build tarihi) gormek,
#   - Dosya listesini cikarmak,
#   - %pre/%post/%preun/%postun scriptlet'lerini (genelde duz shell script,
#     ic sunucu adresleri / kurulum sirlari burada sizabilir) gostermek,
#   - Paketi cpio ile fiziksel olarak cikarip secret_scanner.py ve
#     graalvm_config_audit.py ile taranmaya hazir hale getirmek.
#
# KULLANIM
#   chmod +x rpm_inspect.sh
#   ./rpm_inspect.sh /path/to/paket.rpm [cikti-dizini]
#
set -euo pipefail

RPM="${1:-}"
if [[ -z "$RPM" || ! -f "$RPM" ]]; then
    echo "Kullanim: $0 <paket.rpm> [cikti-dizini]" >&2
    exit 1
fi

for tool in rpm rpm2cpio cpio; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "[!] '$tool' bulunamadi. RHEL'de genelde kurulu gelir; eksikse: sudo dnf install -y rpm cpio" >&2
        exit 1
    fi
done

NAME=$(basename "$RPM" .rpm)
OUT="${2:-rpm_inspect_out_${NAME}}"
mkdir -p "$OUT/extracted"

echo "=== Paket metadata (rpm -qip) ==="
rpm -qip "$RPM" | tee "$OUT/metadata.txt"

echo
echo "=== Imza / checksum bilgisi (rpm -qpv --nosignature karsilastirmasi icin -K) ==="
rpm -Kv "$RPM" 2>&1 | tee "$OUT/signature.txt" || true

echo
echo "=== Dosya listesi (rpm -qlp), sahiplik ve izinlerle (rpm -qlvp) ==="
rpm -qlvp "$RPM" | tee "$OUT/filelist.txt"

echo
echo "=== Scriptlet'ler (%pre, %post, %preun, %postun, %trigger*) ==="
echo "--- %pre ---"           | tee    "$OUT/scriptlets.txt"
rpm -q --scripts -p "$RPM"    | tee -a "$OUT/scriptlets.txt" || true
echo
echo "[NOT] Scriptlet'leri manuel inceleyin: $OUT/scriptlets.txt"
echo "      Iç hostname, kurulum sirri, varsayilan kullanici/parola, lisans"
echo "      sunucu URL'si gibi bilgiler burada DUZ METIN olarak bulunabilir."

echo
echo "=== Bagimliliklar (rpm -qRp) ==="
rpm -qRp "$RPM" | tee "$OUT/requires.txt"

echo
echo "=== Icerigi cikariyorum (rpm2cpio + cpio) ==="
(
    cd "$OUT/extracted"
    rpm2cpio "$(cd "$(dirname "$RPM")" && pwd)/$(basename "$RPM")" | cpio -idmv 2>&1 | tail -20
)
echo "  -> $OUT/extracted/ icine cikarildi"

echo
echo "=== systemd unit dosyalari var mi? (ExecStart/env parametreleri sizdirabilir) ==="
find "$OUT/extracted" -path '*/systemd/system/*.service' -o -path '*/systemd/system/*.socket' 2>/dev/null \
    | tee "$OUT/systemd_units.txt" || true
if [[ -s "$OUT/systemd_units.txt" ]]; then
    while read -r unit; do
        echo "--- $unit ---"
        cat "$unit"
        echo
    done < "$OUT/systemd_units.txt" | tee "$OUT/systemd_units_content.txt"
fi

echo
echo "=== Tamamlandi. Cikti dizini: $OUT ==="
echo
echo "Sonraki adimlar:"
echo "  python3 secret_scanner.py $OUT/extracted --out reports/rpm_${NAME}_secrets.json"
echo "  python3 graalvm_config_audit.py $OUT/extracted --out reports/rpm_${NAME}_graal.json"

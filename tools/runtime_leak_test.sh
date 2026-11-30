#!/usr/bin/env bash
#
# runtime_leak_test.sh — Calisan native-image/Java sürecinin bellek ve
# syscall davranisini inceleyerek "diskte sifreli ama bellekte acik" veya
# "acilista disari acilan beklenmedik baglanti" tipi sizintilari arar.
#
# ONEMLI
#   - Bu script SADECE KENDI test/sahip oldugunuz ortaminizda, yetkiniz
#     dahilindeki bir surece karsi calistirilmalidir.
#   - Bellek dump'i icin root (veya surecin sahibi + uygun ptrace izni)
#     ve 'gdb' gereklidir. RHEL'de: sudo dnf install -y gdb strace
#   - /proc/sys/kernel/yama/ptrace_scope degeri 1/2 ise baska bir kullaniciya
#     ait surece attach kisitlanabilir; kendi sahip oldugunuz surecte veya
#     root ile calistirin.
#   - Production ortaminda calistirmadan once performans/kesinti etkisini
#     degerlendirin (gdb attach sureci kisa sure durdurur; buyuk heap'lerde
#     bellek dump'i disk I/O ve sure gerektirir).
#
# KULLANIM
#   chmod +x runtime_leak_test.sh
#   sudo ./runtime_leak_test.sh <PID> [cikti-dizini] [strace-sure-saniye]
#
#   Ornek:
#     sudo ./runtime_leak_test.sh 12345 reports/runtime_12345 15
#
set -euo pipefail

PID="${1:-}"
if [[ -z "$PID" ]] || ! [[ -d "/proc/$PID" ]]; then
    echo "Kullanim: $0 <PID> [cikti-dizini] [strace-sure-saniye]" >&2
    echo "Mevcut Java/native-image surecleri:" >&2
    pgrep -af 'java|native-image|[Yy]our-app' 2>/dev/null || true
    exit 1
fi

OUT="${2:-runtime_leak_out_${PID}}"
STRACE_SECONDS="${3:-10}"
mkdir -p "$OUT"

echo "=== Surec bilgisi ==="
ps -fp "$PID" | tee "$OUT/ps.txt"
echo
echo "cmdline:"
tr '\0' ' ' < "/proc/$PID/cmdline" | tee "$OUT/cmdline.txt"
echo
echo "=== Ortam degiskenleri (/proc/$PID/environ) — PAROLA/TOKEN iceren env var'lar burada duz metin olur ==="
if [[ -r "/proc/$PID/environ" ]]; then
    tr '\0' '\n' < "/proc/$PID/environ" | tee "$OUT/environ.txt"
    if grep -qiE '(password|secret|token|key)=' "$OUT/environ.txt"; then
        echo "[UYARI] Ortam degiskenlerinde hassas gorunen deger(ler) var — yukariya bakin." | tee -a "$OUT/environ.txt"
    fi
else
    echo "(okunamadi — root gerekebilir)" | tee "$OUT/environ.txt"
fi

echo
echo "=== Acik dosyalar (lsof benzeri, /proc/$PID/fd) ==="
ls -la "/proc/$PID/fd" 2>/dev/null | tee "$OUT/open_fds.txt" || echo "(okunamadi)" | tee "$OUT/open_fds.txt"

echo
echo "=== Acik TCP/UDP baglantilar (ss ile, bu PID'e ait) ==="
if command -v ss >/dev/null 2>&1; then
    ss -tupn 2>/dev/null | grep -E "pid=${PID}," | tee "$OUT/connections.txt" || \
        echo "(bu PID icin aktif baglanti bulunamadi veya ss root gerektiriyor)" | tee "$OUT/connections.txt"
else
    echo "(ss komutu yok: sudo dnf install -y iproute)" | tee "$OUT/connections.txt"
fi

echo
echo "=== Bellek haritasi (/proc/$PID/maps) ==="
cat "/proc/$PID/maps" | tee "$OUT/maps.txt"

if command -v gdb >/dev/null 2>&1; then
    echo
    echo "=== gdb ile yazilabilir/anonim bellek bolgelerini dump ediyorum ==="
    echo "    (Bu islem surec kisa bir sure donabilir/duraklayabilir.)"
    MEMDIR="$OUT/mem_dumps"
    mkdir -p "$MEMDIR"

    GDB_CMDS="$OUT/_gdb_commands.txt"
    : > "$GDB_CMDS"
    i=0
    while read -r line; do
        range=$(echo "$line" | awk '{print $1}')
        perms=$(echo "$line" | awk '{print $2}')
        # Sadece yazilabilir (w) bolgeler: calisirken deseifre edilen config/anahtar
        # genelde heap/stack/anon mmap gibi yazilabilir bolgelerde durur.
        if [[ "$perms" == *w* ]]; then
            start="0x${range%-*}"
            end="0x${range#*-}"
            i=$((i+1))
            echo "dump memory $MEMDIR/region_${i}_${range//\//_}.bin $start $end" >> "$GDB_CMDS"
        fi
    done < "$OUT/maps.txt"
    echo "detach" >> "$GDB_CMDS"
    echo "quit" >> "$GDB_CMDS"

    if gdb -p "$PID" -batch -x "$GDB_CMDS" > "$OUT/gdb_output.txt" 2>&1; then
        TOTAL=$(find "$MEMDIR" -name '*.bin' | wc -l)
        TOTAL_SIZE=$(du -sh "$MEMDIR" 2>/dev/null | cut -f1)
        echo "  $TOTAL bolge dump edildi, toplam $TOTAL_SIZE -> $MEMDIR/"
    else
        echo "[!] gdb attach basarisiz oldu (root/ptrace izni gerekebilir). Detay: $OUT/gdb_output.txt" >&2
    fi
else
    echo "[!] gdb bulunamadi, bellek dump'i atlandi. Kurulum: sudo dnf install -y gdb" >&2
fi

if command -v strace >/dev/null 2>&1; then
    echo
    echo "=== strace ile ${STRACE_SECONDS}s boyunca syscall gozlemi (dosya/ag) ==="
    timeout "${STRACE_SECONDS}" strace -f -tt \
        -e trace=network,openat,open,connect,sendto,recvfrom \
        -p "$PID" -o "$OUT/strace.log" 2>&1 || true
    echo "  -> $OUT/strace.log (acilan dosyalar, baglanilan adres/port'lar burada)"
    echo "  Ozet (benzersiz connect/openat hedefleri):"
    grep -oE '(connect|openat)\([^)]*\)' "$OUT/strace.log" 2>/dev/null | sort -u | tee "$OUT/strace_summary.txt" || true
else
    echo "[!] strace bulunamadi. Kurulum: sudo dnf install -y strace" >&2
fi

echo
echo "=== Tamamlandi. Cikti dizini: $OUT ==="
echo
echo "Sonraki adim — dump edilen bellek bolgelerini secret_scanner.py ile tarayin:"
echo "  python3 secret_scanner.py $OUT/mem_dumps --out reports/runtime_${PID}_secrets.json --no-recurse-archives"
echo
echo "Not: Bellek dump'lari genelde buyuk ve çok gürültülü (JVM/GraalVM heap, GC artigi"
echo "icerir); --min-entropy degerini yukselterek (orn. 4.6) gurultuyu azaltabilirsiniz."

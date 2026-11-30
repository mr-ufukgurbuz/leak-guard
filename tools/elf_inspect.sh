#!/usr/bin/env bash
#
# elf_inspect.sh — GraalVM native-image ELF binary'si icin statik inceleme.
#
# RHEL 8/9 uzerinde calistirilmak uzere yazilmistir (readelf/objdump/file
# binutils paketinden gelir; genelde onceden kuruludur, degilse:
#   sudo dnf install -y binutils file
#
# AMAC
#   Native-image binary'nin section haritasini cikarmak, GraalVM'e ozgu
#   (SVM / isolate / heap) section'lari isaretlemek, .rodata/.data
#   bolumlerini ayri dosyalara dump edip secret_scanner.py ile taranmaya
#   hazir hale getirmek, ve debug bilgisi kalip kalmadigini kontrol etmek.
#
# KULLANIM
#   chmod +x elf_inspect.sh
#   ./elf_inspect.sh /path/to/native-image-binary [cikti-dizini]
#
#   Varsayilan cikti dizini: ./elf_inspect_out_<binary-adi>/
#
# SONRAKI ADIM
#   python3 secret_scanner.py elf_inspect_out_<ad>/ --out reports/elf_<ad>.json
#
set -euo pipefail

BIN="${1:-}"
if [[ -z "$BIN" || ! -f "$BIN" ]]; then
    echo "Kullanim: $0 <native-image-binary> [cikti-dizini]" >&2
    exit 1
fi

for tool in readelf objdump file strings; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "[!] '$tool' bulunamadi. RHEL'de: sudo dnf install -y binutils file" >&2
        exit 1
    fi
done

NAME=$(basename "$BIN")
OUT="${2:-elf_inspect_out_${NAME}}"
mkdir -p "$OUT"

echo "=== file ==="
file "$BIN" | tee "$OUT/file.txt"

echo
echo "=== ELF header ==="
readelf -h "$BIN" | tee "$OUT/header.txt"

echo
echo "=== Section basliklari (readelf -S) ==="
readelf -S "$BIN" | tee "$OUT/sections.txt"

echo
echo "=== Debug bilgisi var mi? (.debug_* section kontrolu) ==="
if readelf -S "$BIN" 2>/dev/null | grep -q '\.debug_'; then
    echo "[UYARI] Binary icinde .debug_* section'lar bulundu — kaynak dosya yollari, " \
         "fonksiyon/degisken adlari, satir numaralari sizmis olabilir. GraalVM build " \
         "'-g' veya '-H:+SourceLevelDebug' ile derlenmis olabilir." | tee "$OUT/debug_warning.txt"
    readelf -S "$BIN" | grep '\.debug_' | tee -a "$OUT/debug_warning.txt"
else
    echo "Debug section bulunamadi (iyi isaret)." | tee "$OUT/debug_warning.txt"
fi

echo
echo "=== GraalVM/SVM'e ozgu section'lar (svm_heap, svm_method vb. isim ipuclari) ==="
readelf -S "$BIN" 2>/dev/null | grep -iE 'svm|graal|isolate|heap' | tee "$OUT/svm_sections.txt" || \
    echo "(Dogrudan isimle eslesen section bulunamadi; GraalVM surumune gore section adlari degisebilir — .rodata/.data icindeki sinif metadata'sina bakin.)" | tee "$OUT/svm_sections.txt"

echo
echo "=== Dinamik baglanti / gerekli kutuphaneler ==="
readelf -d "$BIN" 2>/dev/null | tee "$OUT/dynamic.txt" || echo "(statik link, dynamic section yok)" | tee "$OUT/dynamic.txt"

echo
echo "=== .rodata ve .data bolumlerini dump ediyorum (secret_scanner.py ile taranacak) ==="
for SEC in .rodata .data .data.rel.ro; do
    SAFE_NAME=$(echo "$SEC" | tr -d '.')
    if objcopy -O binary --only-section="$SEC" "$BIN" "$OUT/dump_${SAFE_NAME}.bin" 2>/dev/null; then
        SIZE=$(stat -c%s "$OUT/dump_${SAFE_NAME}.bin" 2>/dev/null || echo 0)
        echo "  $SEC -> dump_${SAFE_NAME}.bin ($SIZE bayt)"
    else
        echo "  $SEC bulunamadi/cikarilamadi (objcopy yoksa: sudo dnf install -y binutils)"
    fi
done

echo
echo "=== Tum okunabilir string'ler (min 6 karakter, ASCII) ==="
strings -n 6 "$BIN" > "$OUT/strings_all.txt"
wc -l "$OUT/strings_all.txt"

echo
echo "=== Olasi Java sinif/paket adlari (strings icinden regex ile) ==="
grep -oE '[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*){2,}' "$OUT/strings_all.txt" \
    | sort -u > "$OUT/possible_class_names.txt" || true
wc -l "$OUT/possible_class_names.txt"
echo "  -> $OUT/possible_class_names.txt (ic paket/sinif isim sizintisini gormek icin inceleyin)"

echo
echo "=== Tamamlandi. Cikti dizini: $OUT ==="
echo
echo "Sonraki adim (bu makinede python3 varsa):"
echo "  python3 secret_scanner.py $OUT --out reports/elf_${NAME}.json"
echo
echo "Disassemble etmek isterseniz (buyuk binary'lerde yavas olabilir):"
echo "  objdump -d \"$BIN\" > $OUT/disasm.txt"
echo
echo "Ghidra/radare2 ile daha derin analiz icin binary'yi oldugu gibi kullanabilirsiniz:"
echo "  r2 -A \"$BIN\""

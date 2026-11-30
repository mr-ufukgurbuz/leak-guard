#!/usr/bin/env bash
#
# runtime_discover.sh — Elinizdeki bir RPM paket adindan, JAR dosya yolundan,
# native-image binary adindan ya da systemd servis adindan, O ANDA CALISAN
# surecin PID'ini OTOMATIK bulur ve runtime_leak_test.sh'i bu PID'e karsi
# calistirir. Boylece "once PID bul, sonra elle gir" adimini atlarsiniz.
#
# Ayrica (--rpm modunda) paketin kurulu dosya listesindeki config/anahtar/
# sertifika benzeri dosyalarin, SU AN calisan surec tarafindan GERCEKTEN acik
# tutulup tutulmadigini (/proc/<pid>/fd ile) CAPRAZ KONTROL eder. Bu, "bu
# config diskte sifreli ama uygulama onu su an actimi, hangi dosyadan okuyor"
# sorusunu dogrudan yanitlar.
#
# RHEL 8/9 uzerinde calistirilmak uzere yazilmistir. Ayni dizindeki
# runtime_leak_test.sh'e bagimlidir (onu alt surec olarak cagirir — kod
# tekrari yok).
#
# ONEMLI
#   - Sadece KENDI test/sahip oldugunuz ortaminizdaki, yetkiniz dahilindeki
#     bir surece karsi calistirin.
#   - Bellek dump'i icin (runtime_leak_test.sh araciligiyla) root + gdb
#     gerekir.
#
# KULLANIM
#   chmod +x runtime_discover.sh runtime_leak_test.sh
#
#   # RPM paket adindan (rpm -q ile kurulu oldugu dogrulanir, dosya listesi
#   # ve varsa systemd servisi uzerinden PID bulunur):
#   sudo ./runtime_discover.sh --rpm benim-uygulamam
#
#   # Dogrudan JAR dosya yolundan/adindan (calisan 'java ... -jar X.jar'
#   # komut satirinda arama yapar):
#   sudo ./runtime_discover.sh --jar /opt/app/app.jar
#
#   # Native-image binary adindan/yolundan:
#   sudo ./runtime_discover.sh --binary /opt/app/bin/native_app
#
#   # systemd servis adindan (en guvenilir yol, servis varsa):
#   sudo ./runtime_discover.sh --service benim-uygulamam.service
#
#   # Birden fazla surec eslesirse hepsini analiz et:
#   sudo ./runtime_discover.sh --rpm benim-uygulamam --all
#
# SECENEKLER
#   --out DIZIN              cikti dizini on eki (varsayilan: runtime_discover_out)
#   --strace-seconds N       strace gozlem suresi (varsayilan: 10)
#   --all                    birden fazla eslesen surecin HEPSINI analiz et
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
    cat >&2 <<'EOF'
Kullanim:
  runtime_discover.sh --rpm <paket-adi>      [--out DIZIN] [--strace-seconds N] [--all]
  runtime_discover.sh --jar <jar-yolu/adi>   [--out DIZIN] [--strace-seconds N] [--all]
  runtime_discover.sh --binary <yol/ad>      [--out DIZIN] [--strace-seconds N] [--all]
  runtime_discover.sh --service <servis-adi> [--out DIZIN] [--strace-seconds N]
EOF
}

MODE=""
TARGET=""
OUT=""
STRACE_SECONDS=10
ALL=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --rpm) MODE="rpm"; TARGET="${2:-}"; shift 2 ;;
        --jar) MODE="jar"; TARGET="${2:-}"; shift 2 ;;
        --binary) MODE="binary"; TARGET="${2:-}"; shift 2 ;;
        --service) MODE="service"; TARGET="${2:-}"; shift 2 ;;
        --out) OUT="${2:-}"; shift 2 ;;
        --strace-seconds) STRACE_SECONDS="${2:-}"; shift 2 ;;
        --all) ALL=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "[!] Bilinmeyen secenek: $1" >&2; usage; exit 1 ;;
    esac
done

if [[ -z "$MODE" || -z "$TARGET" ]]; then
    usage
    exit 1
fi

if ! command -v "$SCRIPT_DIR/runtime_leak_test.sh" >/dev/null 2>&1 && [[ ! -f "$SCRIPT_DIR/runtime_leak_test.sh" ]]; then
    echo "[!] runtime_leak_test.sh bulunamadi (beklenen konum: $SCRIPT_DIR/runtime_leak_test.sh)" >&2
    exit 1
fi

CONFIG_LIKE_FILES=()

# ---------------------------------------------------------------------------
# PID adaylarini topla
# ---------------------------------------------------------------------------
declare -a PIDS=()

case "$MODE" in
    rpm)
        if ! command -v rpm >/dev/null 2>&1; then
            echo "[!] 'rpm' komutu bulunamadi; bu mod RHEL ortaminda calistirilmali." >&2
            exit 1
        fi
        if ! rpm -q "$TARGET" >/dev/null 2>&1; then
            echo "[!] '$TARGET' paketi kurulu degil (rpm -q basarisiz)." >&2
            exit 1
        fi

        echo "=== '$TARGET' paketinin dosya listesi ==="
        PKG_FILES="$(rpm -ql "$TARGET")"
        echo "$PKG_FILES"
        echo

        # Config/anahtar/sertifika benzeri dosyalari isaretle (capraz kontrol icin)
        while IFS= read -r f; do
            [[ -z "$f" ]] && continue
            if [[ "$f" =~ \.(conf|cfg|properties|ya?ml|json|jks|p12|pem|key|crt|pfx|env)$ ]] || \
               [[ "$f" == *secret* || "$f" == *credential* ]]; then
                CONFIG_LIKE_FILES+=("$f")
            fi
        done <<< "$PKG_FILES"

        # 1) systemd servisi uzerinden PID (en guvenilir)
        SERVICE_FILE="$(echo "$PKG_FILES" | grep -E '\.service$' | head -1 || true)"
        if [[ -n "$SERVICE_FILE" ]]; then
            SERVICE_NAME="$(basename "$SERVICE_FILE")"
            echo "Systemd servisi bulundu: $SERVICE_NAME"
            MAINPID="$(systemctl show -p MainPID --value "$SERVICE_NAME" 2>/dev/null || echo 0)"
            if [[ "$MAINPID" != "0" && -n "$MAINPID" ]]; then
                PIDS+=("$MAINPID")
                echo "  -> MainPID: $MAINPID"
            else
                echo "  -> Servis tanimli ama su an calismiyor gibi gorunuyor (MainPID=0)."
            fi
        fi

        # 2) Servisten bulunamadiysa: paketin jar/bin/sbin dosyalarini cmdline'da ara
        if [[ ${#PIDS[@]} -eq 0 ]]; then
            while IFS= read -r f; do
                [[ -z "$f" ]] && continue
                while IFS= read -r p; do
                    [[ -n "$p" ]] && PIDS+=("$p")
                done < <(pgrep -f -- "$f" 2>/dev/null || true)
            done < <(echo "$PKG_FILES" | grep -E '\.jar$|/bin/[^/]+$|/sbin/[^/]+$' || true)
        fi
        ;;

    jar|binary)
        while IFS= read -r p; do
            [[ -n "$p" ]] && PIDS+=("$p")
        done < <(pgrep -f -- "$TARGET" 2>/dev/null || true)
        ;;

    service)
        MAINPID="$(systemctl show -p MainPID --value "$TARGET" 2>/dev/null || echo 0)"
        if [[ "$MAINPID" != "0" && -n "$MAINPID" ]]; then
            PIDS+=("$MAINPID")
        fi
        ;;

    *)
        echo "[!] Gecersiz mod: $MODE" >&2
        exit 1
        ;;
esac

# Benzersizlestir (siralayip tekrarlari at)
if [[ ${#PIDS[@]} -gt 0 ]]; then
    mapfile -t PIDS < <(printf "%s\n" "${PIDS[@]}" | sort -un)
fi

if [[ ${#PIDS[@]} -eq 0 ]]; then
    echo "[!] Eslesen CALISAN surec bulunamadi." >&2
    echo "    Olasi nedenler: uygulama su an calismiyor, ya da --jar/--binary ile" >&2
    echo "    verdiginiz deger calisan komut satirinda (pgrep -f eslesmesi) gecmiyor." >&2
    echo "    Ipucu: 'ps -ef | grep java' ile calisan java surecleri listeleyip" >&2
    echo "    dogru jar/binary yolunu/adini kontrol edin." >&2
    exit 1
fi

echo
echo "=== Eslesen calisan surec(ler) ==="
for p in "${PIDS[@]}"; do
    CMD="$(ps -o cmd= -p "$p" 2>/dev/null || echo '(ps okunamadi — surec kapanmis olabilir)')"
    echo "  PID $p -> $CMD"
done

if [[ ${#PIDS[@]} -gt 1 && "$ALL" -eq 0 ]]; then
    echo
    echo "[!] Birden fazla eslesen surec var. Hepsini analiz etmek icin --all ekleyin," >&2
    echo "    ya da runtime_leak_test.sh'i tek bir PID ile dogrudan cagirin:" >&2
    echo "      sudo ./runtime_leak_test.sh <PID> [cikti-dizini] [strace-sure]" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# --rpm modunda: config-benzeri dosyalarin SU AN acik olup olmadigini kontrol et
# ---------------------------------------------------------------------------
cross_check_open_configs() {
    local pid="$1"
    if [[ ${#CONFIG_LIKE_FILES[@]} -eq 0 ]]; then
        return
    fi
    echo
    echo "=== '$TARGET' paketinin config/anahtar/sertifika benzeri dosyalari — PID $pid tarafindan ACIK mi? ==="
    if [[ ! -r "/proc/$pid/fd" ]]; then
        echo "  (/proc/$pid/fd okunamadi — root gerekebilir)"
        return
    fi
    local open_targets
    open_targets="$(ls -la "/proc/$pid/fd" 2>/dev/null | awk '{print $NF}' | sort -u || true)"
    for f in "${CONFIG_LIKE_FILES[@]}"; do
        if echo "$open_targets" | grep -qF -- "$f"; then
            echo "  [ACIK]  $f  <- su an bu surec tarafindan okunuyor/tutuluyor"
        else
            echo "  [kapali] $f  (su an acik degil; diskte durup duruyor olabilir, ya da hic kullanilmiyor)"
        fi
    done
    echo
    echo "  Not: 'ACIK' isaretli dosyalar, uygulamanin runtime'da gercekten OKUDUGU"
    echo "  config/anahtar/sertifikalardir — bellek dump'inda (mem_dumps/) bu dosyalarin"
    echo "  DESIFRE EDILMIS halini aramak en mantiklisi. 'kapali' olanlar da yine disk"
    echo "  uzerinde risk tasir (secret_scanner.py ile zaten taranmis olmali)."
}

# ---------------------------------------------------------------------------
# Her PID icin runtime_leak_test.sh'i calistir
# ---------------------------------------------------------------------------
for p in "${PIDS[@]}"; do
    THIS_OUT="${OUT:-runtime_discover_out}_${p}"
    echo
    echo "############################################################"
    echo "# PID $p icin runtime_leak_test.sh calistiriliyor -> $THIS_OUT"
    echo "############################################################"
    if [[ "$MODE" == "rpm" ]]; then
        cross_check_open_configs "$p"
    fi
    "$SCRIPT_DIR/runtime_leak_test.sh" "$p" "$THIS_OUT" "$STRACE_SECONDS" || \
        echo "[!] runtime_leak_test.sh PID $p icin hata ile bitti, devam ediliyor." >&2
done

echo
echo "=== Tamamlandi ==="
echo "Her PID icin olusan '*_mem_dumps' dizinini secret_scanner.py ile tarayin:"
for p in "${PIDS[@]}"; do
    THIS_OUT="${OUT:-runtime_discover_out}_${p}"
    echo "  python3 secret_scanner.py $THIS_OUT/mem_dumps --out reports/runtime_${p}_secrets.json --no-recurse-archives --min-entropy 4.6"
done

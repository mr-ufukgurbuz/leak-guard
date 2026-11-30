# LeakGuard

*[English](README.md)*

Kendi GraalVM native-image binary'leriniz, fat/shaded JAR'larınız ve RPM
paketleriniz üzerinde **kendi güvenlik denetiminizi** yapmak için,
**tamamen offline** çalışan bir araç seti. Amaç: "bu paketten dışarıya
sızdırılabilecek bir bilgi (API key, iç hostname, mesajlaşma topic adı,
şifreleme anahtarı, iç sınıf/paket mimarisi vb.) var mı?" sorusunu
sistematik olarak yanıtlamak.

> **Kapsam:** Bu araçlar sadece **sahip olduğunuz / yetkili olduğunuz**
> yazılımlar üzerinde kullanılmak için tasarlandı. `runtime_leak_test.sh`
> çalışan bir sürece `gdb` ile attach olur — bunu yalnızca kendi test
> ortamınızdaki kendi sürecinize karşı çalıştırın.
>
> **Offline garantisi:** `tools/` altındaki tüm Python araçları SADECE
> standart kütüphane kullanır — internet erişimi veya `pip install`
> gerektirmez. Bu, hava boşluklu (air-gapped) bir analiz istasyonunda bile
> çalışır. Bash script'leri RHEL'de zaten kurulu olan sistem paketlerini
> (rpm, binutils, gdb, strace) kullanır; onlar da internet gerektirmez.

---

## Hızlı başlangıç — `analyze.py` (TEK giriş noktası)

Elinize JAR mı, RPM mi, çıplak native-image binary'si mi, yoksa bunların
hepsini içeren bir dağıtım klasörü mü geldiğini bilmeseniz de **tek
komutla** başlayın:

```powershell
python tools\analyze.py C:\herhangi\bir\dosya-veya-klasor --out reports\rapor.json --md reports\rapor.md --dump-dir reports\dump
```

Bu komut **otomatik olarak**:
- dosya türünü magic byte'lardan tespit eder (ELF / JAR-ZIP / RPM / düz dosya),
- JAR içine, iç içe JAR'lara (`BOOT-INF/lib/*.jar`), RPM payload'una, **RPM
  içindeki ELF binary'lere** kadar kendiliğinden iner,
- her katmanda secret/entropy taraması ve GraalVM config denetimi yapar,
- "bu dosya şifreli/sıkıştırılmış görünüyor" diye şüpheli yüksek-entropili
  blokları işaretler,
- hepsini **önem derecesine göre** (high/medium/low/info) sıralanmış tek
  bir JSON + Markdown rapor olarak verir,
- `--dump-dir` verilirse, taranan her katmanı (iç içe jar içerikleri, RPM'den
  çıkan dosyalar, ELF section'ları) diske de yazar — ileride elle/Ghidra ile
  bakmak için.

**Önerilen ilk komut, elinizdeki gerçek dağıtım klasörünü verin:**

```powershell
python tools\analyze.py <dagitim-klasoru> --out reports\full.json --md reports\full.md --dump-dir reports\dump
```

Raporu önce `reports\full.md` üzerinden okuyun (high/medium bulgular
tablo halinde), detay için `reports\full.json`'a bakın.

### Önemli seçenekler

| Seçenek | Açıklama |
|---|---|
| `--min-entropy` | Yüksek entropi eşiği (varsayılan 4.3; string-bazlı tarama için) |
| `--max-depth` | İç içe arşiv/binary inme sınırı (varsayılan 6) |
| `--max-file-size-mb` | Bu boyuttan büyük dosyalar atlanır (varsayılan 500 — bellek riski); büyük dosyalar için RHEL'deki `.sh` araçlarını kullanın (disk tabanlı/streaming) |
| `--dump-dir` | Her katmanı fiziksel olarak diske de yaz |

---

## Araçlar (detaylı / tek tek kullanım)

| Araç | Nerede çalışır | Ne yapar |
|---|---|---|
| **[`tools/analyze.py`](tools/analyze.py)** | Windows / Linux (salt Python 3.9+) | **Master CLI** — yukarıdaki hızlı başlangıç. Diğer tüm modülleri birleştirir. |
| [`tools/secret_scanner.py`](tools/secret_scanner.py) | Windows / Linux | ELF/JAR/ZIP/düz dosya/dizin üzerinde string + Shannon entropi + regex (API key, private key, JDBC/AMQP/Kafka URI, iç IP, parola ataması...) taraması |
| [`tools/graalvm_config_audit.py`](tools/graalvm_config_audit.py) | Windows / Linux | JAR veya çıkarılmış dizin içindeki `META-INF/native-image/**/*.json` (reflect/resource/serialization-config) dosyalarını bulup, binary'ye gömülmüş olabilecek sır dosyası pattern'lerini ve ifşa olan iç sınıf adlarını raporlar |
| [`tools/elf_pure.py`](tools/elf_pure.py) | Windows / Linux (**harici araç gerektirmez**) | ELF section header tablosunu salt Python ile ayrıştırır, debug section kontrolü yapar, section'ları `.bin` olarak diske döker |
| [`tools/rpm_pure.py`](tools/rpm_pure.py) | Windows / Linux (**harici araç gerektirmez**) | RPM lead/signature/header'ı salt Python ile ayrıştırır (metadata, scriptlet, dosya listesi), payload'u (gzip/xz/bzip2; zstd için opsiyonel `zstandard` paketi) açıp cpio içeriğini çıkarır |
| [`tools/elf_inspect.sh`](tools/elf_inspect.sh) | RHEL 8/9 (binutils) | `readelf`/`objdump`/`objcopy` ile daha eksiksiz ELF analizi (segment tablosu, dinamik bağlantılar, disassemble'a hazırlık) |
| [`tools/rpm_inspect.sh`](tools/rpm_inspect.sh) | RHEL 8/9 (rpm, cpio) | Gerçek `rpm`/`rpm2cpio` ile (zstd dahil tüm sıkıştırma türleri, imza doğrulama) tam RPM analizi |
| [`tools/runtime_leak_test.sh`](tools/runtime_leak_test.sh) | RHEL 8/9 (gdb, strace), root | Verilen **PID**'in ortam değişkenleri, açık dosya/soket, yazılabilir bellek bölgelerinin dump'ı, kısa süreli syscall gözlemi |
| [`tools/runtime_discover.sh`](tools/runtime_discover.sh) | RHEL 8/9 (rpm/pgrep/systemctl), root | Elinizdeki **RPM paket adı / JAR yolu / binary adı / systemd servis adından** çalışan sürecin PID'ini **otomatik bulur**, RPM'in config/anahtar/sertifika dosyalarının runtime'da gerçekten açık olup olmadığını çapraz kontrol eder, sonra `runtime_leak_test.sh`'i o PID'e karşı tetikler |

**Ne zaman `analyze.py` yeterli, ne zaman `.sh` script'lerine geçmeli?**
- `analyze.py` ilk triyaj için her zaman yeterli ve Windows'tan da çalışır.
- `rpm_pure.py` **zstd** sıkıştırmalı RPM'leri açamazsa (RHEL9'da bazı
  paketler varsayılan olarak zstd kullanır) veya `elf_pure.py` segment/
  dynamic-symbol seviyesinde daha derin bilgi gerektiren bir soru sorarsanız,
  RHEL'deki `.sh` script'lerine (gerçek `rpm2cpio`/`readelf`) geçin.
- Gerçek disassemble (fonksiyon mantığı, lisans kontrolü vb.) için her
  zaman Ghidra/radare2/objdump gerekir — bu araçlar onu sağlamaz, sadece
  oraya giden ham veriyi (section dump'ları) hazırlar.

---

## Önerilen iş akışı (adım adım, elle de yapmak isterseniz)

Config şifreleme mekanizmasını bilmiyorsanız, sıralama **"anahtar
binary'nin içinde mi?"** sorusunu en başta cevaplamaya göre kuruludur
(zaten `analyze.py` bunu tek seferde yapar; aşağıdaki adımlar onun
"kaputun altında" ne yaptığını gösterir):

### 1. JAR/config taraması

```powershell
python tools\secret_scanner.py app.jar --out reports\app_secrets.json
python tools\graalvm_config_audit.py app.jar --out reports\app_graalcfg.json
```

`graalvm_config_audit.py` bulguları **"high"** severity veriyorsa (örn.
`resource-config.json` içinde `*.jks`, `*.pem`, `secret` geçen bir
`pattern`), bu, o dosyaların **native-image derlemesi sırasında binary'nin
içine gömüldüğü** anlamına gelir.

### 2. RPM'i açın

Windows'tan (offline, harici araçsız):
```powershell
python tools\rpm_pure.py paket.rpm --extract-dir reports\rpm_extract --out reports\rpm_meta.json
python tools\secret_scanner.py reports\rpm_extract --out reports\rpm_secrets.json
```

RHEL'de (zstd dahil, imza doğrulamalı, tam):
```bash
chmod +x tools/*.sh
./tools/rpm_inspect.sh paket.rpm reports/rpm_out
python3 tools/secret_scanner.py reports/rpm_out/extracted --out reports/rpm_secrets.json
```

`scriptlets.txt`/scriptlet çıktısını **elle de** okuyun — serbest metin
shell dosyalarıdır ve regex kuralları her kalıbı yakalamayabilir.

### 3. Native-image ELF binary'sini inceleyin

Windows'tan (offline):
```powershell
python tools\elf_pure.py native-image-binary --dump-dir reports\elf_sections --out reports\elf_meta.json
python tools\secret_scanner.py reports\elf_sections --out reports\elf_secrets.json --no-recurse-archives
```

RHEL'de (tam, disassemble'a hazırlık dahil):
```bash
./tools/elf_inspect.sh /path/to/native-image-binary reports/elf_out
```

Daha derin disassemble gerekiyorsa:
```bash
objdump -d /path/to/binary > reports/elf_out/disasm.txt
r2 -A /path/to/binary        # radare2
ghidra                        # GUI, proje olarak ice aktarip analiz edin
```

### 4. (Opsiyonel, en hassas adım) Runtime bellek testi

Sadece **kendi test ortamınızda**, uygulamayı siz başlatıp, **yetkili
olduğunuz** bir sürece karşı.

**PID'i elle bilmiyorsanız** (genelde böyle başlarsınız — elinizde RPM
paket adı, JAR yolu veya systemd servis adı vardır, PID değil),
`runtime_discover.sh` ile başlayın — PID'i otomatik bulur:

```bash
chmod +x tools/*.sh

# RPM paket adindan (systemd servisi varsa oradan, yoksa dosya listesi
# uzerinden calisan surece otomatik eslesir; ayrica paketin config/anahtar/
# sertifika dosyalarinin runtime'da ACIK olup olmadigini da gosterir):
sudo ./tools/runtime_discover.sh --rpm benim-uygulamam

# JAR dosya yolundan/adindan:
sudo ./tools/runtime_discover.sh --jar /opt/app/app.jar

# Native-image binary'den:
sudo ./tools/runtime_discover.sh --binary /opt/app/bin/native_app

# systemd servis adindan (en guvenilir):
sudo ./tools/runtime_discover.sh --service benim-uygulamam.service
```

Bu, arka planda sizin için `runtime_leak_test.sh`'i doğru PID ile
tetikler. **PID'i zaten biliyorsanız**, doğrudan:

```bash
sudo ./tools/runtime_leak_test.sh <PID> reports/runtime_out 15
python3 tools/secret_scanner.py reports/runtime_out/mem_dumps --out reports/runtime_secrets.json --no-recurse-archives --min-entropy 4.6
```

Bu adım şu soruları cevaplar: **"Config disk'te şifreli, ama uygulama onu
deşifre ettikten sonra bellekte açık mı duruyor?"** ve (`--rpm` modunda)
**"Paketteki hangi config/anahtar dosyası runtime'da gerçekten
kullanılıyor, hangisi sadece diskte duruyor?"**

---

## RHEL ortamına taşıma ve ilk çalıştırma (henüz o ortama erişiminiz yoksa)

Bu klasördeki her şey düz metin dosyası (Python + Bash script'leri) —
derlenmiş/platforma özel bir ikili YOK. Yani **tüm klasörü olduğu gibi
kopyalamanız** yeterli; ekstra kurulum/derleme gerekmez.

### 1. Klasörü RHEL makinesine taşıyın

Ortamınız offline olduğu için hangi yöntem uygun, kurumunuzun veri
transfer prosedürüne göre siz karar verirsiniz. Yaygın seçenekler:

- **USB/harici disk** (hava boşluklu ortamlar için en olası yöntem) —
  kurumunuzun dosya tarama/onay sürecinden geçirin.
- **`scp`/`rsync`/WinSCP** — eğer bu Windows makinesiyle RHEL arasında
  (internete açık olmasa da) herhangi bir iç ağ bağlantısı varsa:
  ```powershell
  scp -r LeakGuard kullanici@rhel-host:/home/kullanici/
  ```
- **Dahili bir Git/Artifact sunucunuz varsa** oraya push edip RHEL'den
  pull edebilirsiniz.

Kolaylık olsun diye tek bir `.zip` dosyası da hazırlayabilirim — taşımak
için tek dosya yeterli olur.

### 2. RHEL'de ilk kontroller (sırayla yapın)

```bash
cd LeakGuard

# 1) Python surumunu kontrol edin — bu ONEMLI:
python3 --version
```

**Eğer çıktı `Python 3.6.x` ise** (RHEL8'in bazı kurulumlarında `python3`
paketi hâlâ 3.6'dır ve bu sürüm `from __future__ import annotations`
özelliğini desteklemez — Python araçları import anında hata verir):

```bash
# RHEL8/9'da genelde modul akisi ile daha yeni bir surum kurulabilir:
sudo dnf module list python3*        # mevcut surumleri gorun
sudo dnf module enable python39      # veya python311/python312, mevcutsa
sudo dnf install python39            # ya da: python3.9, python3.11 vb.
python3.9 --version                  # dogrulayin, ve asagida 'python3' yerine 'python3.9' kullanin
```

Python 3.7 ve üzeri her sürüm güvenle çalışır (3.9+ önerilir).

```bash
# 2) Script'lere calistirma izni verin (kopyalama/zip acma izinleri
#    sifirlamis olabilir):
chmod +x tools/*.sh

# 3) Saglik kontrolu (CLAUDE.md §7 ile ayni):
python3 -c "import sys; sys.path.insert(0,'tools'); import analyze, secret_scanner, graalvm_config_audit, elf_pure, rpm_pure; print('Tum moduller OK')"
python3 tools/secret_scanner.py tools/secret_scanner.py
```

Her iki komut da hatasız çalışmalı; ikincisi en az bir bulgu basmalı
(kuralların kendi tanım metniyle eşleşmesi — bu normal, gerçek bir
sızıntı değil, sadece aracın çalıştığının kanıtı).

### 3. Gerçek analiz — önerilen sıra (riskten güvenliye)

1. **Önce sadece okuma/statik analiz** (hiçbir sisteme dokunmaz):
   ```bash
   python3 tools/analyze.py /path/to/app.jar --out reports/app.json --md reports/app.md
   ```
2. **Sonra RHEL'e özel derin statik analiz** (gerçek `rpm`/`readelf`
   araçlarıyla, hâlâ sadece okuma):
   ```bash
   ./tools/rpm_inspect.sh /path/to/paket.rpm reports/rpm_out
   ./tools/elf_inspect.sh /path/to/native-image-binary reports/elf_out
   ```
3. **En son, sadece gerekliyse, runtime analizi** (root gerekir, çalışan
   bir sürece `gdb` ile kısaca attach olur — önce zararsız bir test
   süreciyle deneyin, doğrudan prod'a karşı değil):
   ```bash
   sudo ./tools/runtime_discover.sh --service benim-uygulamam.service
   ```

Bir adımda hata/beklenmedik çıktı görürseniz, çıktıyı bana yapıştırın —
birlikte RHEL'e özel olarak hata ayıklayabiliriz (burada RHEL'e erişimim
yok, sadece sizin paylaştığınız çıktı üzerinden ilerleyebilirim).

---

## Bu projeyi düzenlemek / geliştirmek isteyen bir yapay zeka için

Bkz. [`CLAUDE.md`](CLAUDE.md) — kod tabanının haritası, yeni kural/analiz
türü ekleme kılavuzu, test yöntemi ve güvenlik/etik sınırları orada
(İngilizce yazılmıştır).

---

## Sonraki adımlar / genişletme fikirleri

- **Özelleştirilmiş regex kuralları**: şirketinizin gerçek iç domain
  deseni, mesajlaşma broker adlandırma kuralı, lisans sunucu URL şablonu
  gibi bilgileri verirseniz `secret_scanner.py`'deki `RULES` listesine
  özel, daha isabetli kurallar eklerim (false positive oranını düşürür).
- **CFR/Vineflower decompile otomasyonu**: dağıtımda düz `.class`
  dosyaları kalan bir bileşen varsa, otomatik decompile + okunabilirlik
  raporu eklenebilir.
- **CI entegrasyonu**: build pipeline'ınıza, her release RPM/JAR'ı
  otomatik olarak `analyze.py`'dan geçirip "high" bulguda build'i
  kırabilecek bir adım ekleyebiliriz.
- **Anahtar yönetimi önerisi**: adım 1-3 "anahtar binary'de gömülü"
  sonucunu doğrularsa, bunun yerine önerilebilecek desenler (ortam
  değişkeni + ayrı dağıtılan anahtar, HSM/Vault entegrasyonu, native-image
  `-H:-IncludeResources` ile config'i build-time'da hariç tutma) üzerine
  birlikte çalışabiliriz.

Hangi artefaktla (JAR, RPM, native binary) başlamak istediğinizi
söylerseniz, elinizdeki gerçek dosya üzerinde birlikte ilerleyebiliriz.

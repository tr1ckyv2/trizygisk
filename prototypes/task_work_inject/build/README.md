# tr1inj GKI/KMI derleme, doğrulama ve imza

Tek komutla, değişmeyen `tr1inj_proto.c` + `Makefile` ile stok GKI
`android16-6.12` aarch64 ağacında modül üretir, KMI'yi doğrular ve istenirse
imzalar.

## Gereksinimler

- Hazır GKI `android16-6.12` aarch64 derleme ağacı (`KDIR`); içinde
  `Module.symvers`, `gki/aarch64/symbols`, `scripts/sign-file` ve `.config`
  bulunur. Ağaç, hedef cihazın çekirdeğiyle aynı KMI/CRC'yi taşımalıdır.
- DDK/NDK r30 LLVM araç zinciri `PATH`'te (`clang`, `ld.lld`, `llvm-*`,
  `rustc` gerekirse) veya `CC`/`CROSS_COMPILE`/`LLVM` ortam değişkenleriyle.
  Script `ARCH=arm64 LLVM=1` kullanır.
- Doğrulama aracı için `cargo` (Rust). Anahtar repoya konmaz.

## Tek komut

```sh
# Stok cihaz release'i: adb shell uname -r
REL=6.12.97-android16-7-g68cbc68b62af-ab17208047-4k

# Out-of-tree (repo dışı geçici staging ile)
./build-module.sh --kdir /path/to/gki-android16-6.12 \
  --release "$REL" --out /tmp/tr1inj-prod

# In-tree (KDIR/drivers/misc/tr1inj_proto_build_<pid> içine kopyalar, iş bitince siler)
./build-module.sh --kdir /path/to/gki-android16-6.12 --mode in-tree \
  --release "$REL" --out /tmp/tr1inj-intree

# Test modu (TR1INJ_TESTING=1)
./build-module.sh --kdir /path/to/gki-android16-6.12 \
  --release "$REL" --testing --out /tmp/tr1inj-test

# Opsiyonel imza (anahtar yolu parametre; repo dışında tutun)
./build-module.sh --kdir /path/to/gki-android16-6.12 \
  --release "$REL" --sign-key /secure/signing_key.pem \
  --sign-cert /secure/signing_key.x509 --out /tmp/tr1inj-signed
```

Çıktı: `--out` altında `tr1inj_proto.ko`. Script sonunda
`tr1inj_module_check` çalışır; rapor `RESULT: PASS` değilse veya herhangi bir
adım hata verirse sıfırdan farklı kodla çıkar. (`--sign-cert` verilmezse
`<key>.x509`, `<key-prefix>.x509` veya anahtar PEM'in içindeki sertifika
kullanılır.) `--out` verilmezse çıktı `build/out/` altına yazılır (repo
`.gitignore`'da).

### Neler olur?

1. `--release` / `KERNELRELEASE` / `KDIR/include/config/kernel.release` stok
   release'i belirler. Gerekirse `KDIR` içindeki `include/config/kernel.release`
   ve `include/generated/utsrelease.h` bu release'e güncellenir; böylece `.ko`
   içindeki `vermagic` cihazın beklediği KMI dizesi olur.
2. Kbuild modülü `M=<staging> modules` ile derler (`TR1INJ_TESTING=1` test
   modunda verilir). `out-of-tree` geçici staging kullanır; `in-tree` kaynağı
   `KDIR/drivers/misc/tr1inj_proto_build_<pid>` altına kopyalayıp aynı ağaçta
   derler, sonra o dizini temizler. Kaynak ağacın Kconfig/Makefile'ına dokunulmaz.
3. `pahole` çalışmıyorsa yalnız modül BTF üretimi atlanır
   (`CONFIG_DEBUG_INFO_BTF_MODULES=`); kaynak/davranış değişmez. Gerçek
   `pahole` varsa BTF normal üretilir.
4. İstenirse `scripts/sign-file` ile imza eklenir. Hash varsayılanı `KDIR`
   `.config` içindeki `CONFIG_MODULE_SIG_HASH`'tir (bu ağaçta `sha1`).
5. `tr1inj_module_check` çalışır:
   - `vermagic` beklenen KMI dizesiyle tam eşleşir,
   - `__versions` içinde `module_layout` vardır ve CRC'si `Module.symvers`
     ile aynıdır (`0x81dc4d9e`), tüm sürüm CRC'leri eşleşir,
   - tanımsız tüm semboller `Module.symvers` ve KMI izin listesinde
     (`gki/aarch64/symbols` birleşimi) vardır,
   - `.modinfo` içindeki `MODULE_LICENSE` GPL uyumludur; GPL-only ithalat
     GPL dışı lisansla reddedilir,
   - ELF64 little-endian, ET_REL, `EM_AARCH64` (aarch64) ve vermagic
     `aarch64` içerir,
   - `kallsyms_lookup_name` (ve `--forbid` ile eklenen semboller) yoktur.

Doğrulayıcıyı ayrıca çağırmak için:

```sh
target/debug/tr1inj_module_check \
  --module /tmp/tr1inj-prod/tr1inj_proto.ko \
  --symvers /path/to/gki/Module.symvers \
  --whitelist /path/to/gki/gki/aarch64/symbols \
  --vermagic "$REL SMP preempt mod_unload modversions aarch64"
```

Çıkış kodları: `0` temiz, `1` doğrulama/parse hatası (rapor `FAIL`), `2`
kullanım/dosya hatası. İstenen vermagic `--release` ve `.config`'ten
hesaplanır; özel bir yapılandırmada `--vermagic` ile açıkça verilebilir.

## lkmloader kaynağı ve lisansı

`preinit/bin/lkmloader`, [Rouyashiki/lkmloader](https://github.com/Rouyashiki/lkmloader)
reposundan alınan `lkmloader` aracıdır (vendored kaynak:
`kernelsu/lkmloader/`). MIT lisanslıdır; Copyright (c) 2026 Anatdx. MIT, telif
bildirimi ve izin metninin kopyalarda korunmasını şart koşar; bu nedenle
`LICENSE.lkmloader` modül ZIP'ine eklenir.

## İmza ve `CONFIG_MODULE_SIG_FORCE`

- Stok cihaz çekirdeğinde `CONFIG_MODULE_SIG_FORCE=y` ise çekirdek, imzasız
  veya çekirdeğin güvendiği anahtarla imzalanmamış modülü yüklemez; yükleme
  `module verification failed: signature and/or required key missing` /
  `EKEYREJECTED` (`Operation not permitted`) ile reddedilir. `module.sig_enforce=1`
  açılışı da aynı zorunluluğu getirir.
- Gereken: özel anahtarı cihazın güvendiği sertifikaya (çekirdeğe gömülü
  `CONFIG_SYSTEM_TRUSTED_KEYS` veya GKI/OEM imza anahtarı) ait olan bir PEM
  anahtar + X.509 sertifika. Modülü o anahtarla, çekirdeğin kabul ettiği hash
  algoritmasıyla (`CONFIG_MODULE_SIG_HASH`, bu ağaçta `sha1`) imzalayın.
- Stok GKI/OEM özel imza anahtarı herkese açık değildir. Kendi ürettiğiniz
  kendinden imzalı anahtar, ancak cihaz o sertifikaya güveniyorsa (ör. test
  cihazında `CONFIG_MODULE_SIG_FORCE` kapalıysa veya anahtar çekirdeğe
  eklenmişse) yüklenir. `lkmloader` modülü çekirdeğin modül yükleme/signature
  denetimini atlatamaz.
- `--sign-key` verilmezse script imzasız `.ko` üretir ve bunu açıkça uyarır.
  İmzasız modül, `CONFIG_MODULE_SIG_FORCE=y` olan stok cihazda **yüklenmez**.
- Anahtar/sertifika repoya girmemeli; script yalnızca verilen yolu okur ve
  çıktıya `.sig` dosyası bırakmaz. İmzalı `.ko`'yu sonradan `strip` etmeyin
  (imza ELF sonuna eklenir).

## Cihazda kısa kontrol listesi (OnePlus 13, android16-6.12, lkmloader)

1. Cihazda release'i al: `adb shell uname -r` → örn.
   `6.12.97-android16-7-g68cbc68b62af-ab17208047-4k`.
2. Aynı sürüm/Commit'ten GKI `KDIR` ile derle:
   `./build-module.sh --kdir "$KDIR" --release "$REL" --out /tmp/tr1inj-prod`.
   Test amaçlıysa `--testing` ekleyin. Rapor `RESULT: PASS` olmalı.
3. Stokta `CONFIG_MODULE_SIG_FORCE=y` varsa `--sign-key` (ve gerekirse
   `--sign-cert`) ile cihazın güvendiği anahtarla imzalayın; raporda
   `signature: present` görün. Anahtar yoksa yükleme başarısız olur; bunu
   bekleyin.
4. Modülü cihaza kopyalayın:
   `adb push /tmp/tr1inj-prod/tr1inj_proto.ko /data/local/tmp/`.
5. Kendi `lkmloader` yönteminizle `/data/local/tmp/tr1inj_proto.ko` dosyasını
   yükleyin. Yükleme sonrası `adb shell lsmod | grep tr1inj_proto` (veya
   `/proc/modules`) ve `adb shell dmesg | grep -iE 'tr1inj|module verification'`
   ile sonucu doğrulayın; imza reddi `EKEYREJECTED`/`verification failed`
   olarak görünür.
6. Test sonrası modülü `lkmloader`/`rmmod tr1inj_proto` ile kaldırın ve
   `dmesg`'de BUG/panic olmadığını kontrol edin.

## QEMU/doğrulama notu

QEMU test kernel'i `CONFIG_MODULE_SIG_FORCE` kapalıdır; bu yüzden QEMU'da
imzasız yeni `.ko` yüklenir. İmza adımı geçici bir anahtarla ayrıca test
edilir; anahtar repoda tutulmaz. Host testleri:

```sh
cargo test --offline -p tr1inj-check
cargo clippy --offline --all-targets -- -D warnings
cargo fmt --check
```

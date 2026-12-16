# trizygisk

[English](README.md) | **Türkçe** | [Русский](README.ru.md) | [简体中文](README.zh-CN.md)

`trizygisk`, sıfırdan yazılmış, `zygote`/Zygisk enjeksiyonu kullanmayan bir GKI politika ve bağlayıcı mimarisidir. Çekirdek modülü hedef, mount görünümü (view) ve bağlama durumunu tutar. Kullanıcı alanındaki `Tr1Hook` süreç kimliğini doğrular, görünüm kökünü hazırlar ve çekirdeğin verdiği bağlama jetonunu yönetir.

Bu proje başka bir root/Zygisk modülünün dosyalarına yama yapmaz. Kasumi Next ile kurulan uyum, aynı savunmacı ilkelerin bağımsız bir uygulamasıdır; Kasumi Next'in ikilileriyle veya özel ABI'siyle bağlantı kurmaz.

> Bu depo bir kancalama (hook), ELF yükleyici veya kod enjeksiyon motoru değildir. Gerçek mount kurulumu ve hedefe özgü bağlama işlemleri bu katmanın dışındadır. Buradaki "bağlama", çekirdeğin tanıdığı bir hedef + görünüm nesli + jeton kaydıdır.

## 1. Seçilen hedef ve sürümler

| Alan | Seçim |
|---|---|
| Çekirdek mimarisi | `arm64` |
| GKI dalı | GKI 2.0 ACK `android16-6.12` (Linux `6.12.97`) |
| Çekirdek yapısı | Rust-for-Linux `CONFIG_RUST=y`, Linux 6.12 `miscdevice` / `ioctl` API'si |
| `KDIR` | `/path/to/gki/kernel/build` (Makefile varsayılanı; gerçek `android16-6.12` GKI derleme ağacıyla değiştirin) |
| Çekirdek modülü dili | `no_std` Rust, `kernel` crate; Kbuild v6.12 `no_std` ve edisyon bayraklarını kendisi ekler |
| Çekirdek araç zinciri | Android Rust `1.82.0.p2` (`linux-x86/1.82.0.p2`, `rustc 1.82.0-dev`), LLVM/Clang 19 uyumlu GKI ortamı, `bindgen 0.72.1` |
| Kullanıcı alanı | Rust `edition = "2024"`, hedef `aarch64-linux-android` (`arm64-v8a`) |
| Bu makinedeki kullanıcı alanı araç zinciri | `rustc 1.100.1`, `cargo 1.100.1` |

Çekirdek modülü Cargo ile değil, Kbuild ile çekirdeğin kendi `rustc` ve `kernel` crate'i kullanılarak derlenir. Bu nedenle `kernel_lkm` Cargo çalışma alanının dışındadır. `kernel_lkm/Cargo.toml` kaynak manifestosunda `edition = "2024"` yazar; gerçek çekirdek derlemesinde `no_std` ve edisyonu Kbuild'in `rust_common_flags` bayrakları belirler. Çekirdek kaynağı 2021 ve 2024'te geçerli sözdizimi kullanır ve `#![no_std]` niteliğini kendisi eklemez. Modülü hedef cihazın tam KMI'sına ve çekirdeği derleyen aynı Rust araç zincirine göre ayrı derleyin.

GKI Rust sembolleri için `RUSTC_FORCE_RUSTC_VERSION=rustc-android` ayarlanmalıdır; aksi halde `kernel` ve `core` sembol hash'leri GKI `vmlinux.symvers` ile uyuşmaz. KDIR'da `CONFIG_RUST_INLINE_HELPERS=y` ve `RUSTC_CLANG_LLVM_COMPATIBLE=y` bulunmalıdır.

Kbuild, `Kbuild` dosyasında iki kapı uygular:

1. `CONFIG_RUST=y` olmalıdır.
2. Çekirdek sürümü en az `6.12` olmalıdır; kullanılan `MiscDevice::ioctl` ve `UserSlice` API'leri bu seriye göredir.

## 2. Haberleşme arayüzü: özel `misc` cihaz + `ioctl`

`/dev/gki_linker` bir `misc` karakter cihazıdır. Neden `ioctl`:

- Yeni bir KMI sembolü ihraç etmez; modül mevcut çekirdek sembollerini kullanan bağımsız bir modüldür (stok GKI'de imzasız modül KMI kısıtı için §6'ya bakın).
- `netlink` aile kaydı veya `sysfs` düğüm ağacı gerektirmez.
- Sabit boyutlu, kopyalanan yapılar ve tek bir kilitli durum makinesi sağlar.
- Cihaz düğümü erişimi SELinux/izinlerle daraltılabilir.

Özel `ioctl` sihirli numarası `0xEC`'dir. Tüm yükler sabit boyutludur; dolgu alanları açıkça yazılmıştır ve iki tarafta `static_assert`/test ile kilitlenmiştir.

| Komut | Numara | Yön | Yük boyutu | Görev |
|---|---|---:|---:|---|
| `GKI_LINKER_GET_ABI` | `0x00` | oku | 64 | ABI sürümü, sınırlar, profil adı, yetenek maskesi |
| `GKI_LINKER_VIEW_REGISTER` | `0x10` | yaz | 168 | Görünümü kaydet; yüksek nesil eski bağlamaları geçersiz kılar |
| `GKI_LINKER_VIEW_REMOVE` | `0x11` | yaz | 24 | Görünümü kaldır; `FORCE` ile hedefleri ve bağlamaları da temizle |
| `GKI_LINKER_TARGET_REGISTER` | `0x20` | yaz | 72 | Hedefi `(pid, start_time)` ile kaydet |
| `GKI_LINKER_TARGET_LOOKUP` | `0x21` | oku/yaz | 96 | Hedefin güncel görünüm neslini ve bağlama durumunu döndür |
| `GKI_LINKER_TARGET_REMOVE` | `0x22` | yaz | 24 | Hedefi ve varsa bağlamasını kaldır |
| `GKI_LINKER_BIND` | `0x30` | oku/yaz | 56 | Hedefi görünüm nesline bağla; jeton üret |
| `GKI_LINKER_UNBIND` | `0x31` | yaz | 40 | Jeton eşleşiyorsa bağlamayı kaldır |

Hata kodları:

| `errno` | Anlamı |
|---|---|
| `EPERM` | Çağıranın süreç grubu kimliği bildirilen `linker_pid` ile uyuşmuyor veya hedef UID uygulama aralığının dışında |
| `ENOENT` | Görünüm, hedef veya bağlama yok |
| `EAGAIN` | Görünüm nesli veya bağlama jetonu eskimiş |
| `EEXIST` | Aynı görünüm nesli farklı kök kimliğiyle kaydedilmiş |
| `EBUSY` | Görünüm hâlâ kullanımda ya da hedef zaten bağlı ve değiştirilemez |
| `ENOSPC` | Sabit tablo sınırı aşıldı |
| `EINVAL` / `ENOTTY` | Geçersiz alan/ABI ya da bilinmeyen komut |

Sabit sınırlar: en fazla 64 hedef, 16 görünüm, 128 bayt yol, 32 bayt uygulama etiketi (en fazla 31 ASCII karakter).

### Çekirdek durum makinesi

- **Görünüm nesli:** Aynı `view_id` için daha yüksek `generation` kaydedilirse görünüm güncellenir ve o görünümdeki tüm etkin bağlamalar tek kilit altında geçersiz kılınır. Hedefler kalır; yeniden bağlanmaları gerekir. Aynı nesil ve aynı kök kimliği idempotenttir; farklı kök kimliği `EEXIST` döndürür.
- **PID yeniden kullanımı:** Aynı `pid` farklı `start_time` ile gelirse eski hedef ve bağlaması silinir. Eski bağlama jetonu yeni sürece etki edemez.
- **Bağlama:** Hedef, görünüm ve güncel görünüm nesli eşleşmelidir. Her hedefin en fazla bir bağlaması olur. Jetonlar sıfırdan farklıdır ve etkin bir jetonla çakışmayacak biçimde tekilden artar.
- **Çağıran denetimi:** `BIND` ve `UNBIND` istekleri, çağıranın süreç grubu kimliğinin (`current!().group_leader().pid()`) istekteki `linker_pid` değerine eşit olmasını ister.
- **Güvenli temizleme:** `TARGET_REMOVE` hedefin bağlamasını da siler. `VIEW_REMOVE` `FORCE` olmadan hedef varsa `EBUSY` döndürür; `FORCE` ile o görünümdeki tüm hedefleri ve bağlamaları tek işlemde temizler. `UNBIND` eski bir jetona yeni bağlamayı silme izni vermez (`EAGAIN`).

## 3. Mount / yol tutarlılığı (Kasumi Next uyumlu kurgu)

Çekirdek tarafında mount syscall'ı çağrılmaz. Bunun yerine görünümün yol ve kimlik sözleşmesi çekirdekte zorunlu tutulur:

- Her görünümün kökü yalnızca `/data/adb/gki_linker/views/<view_id>` olabilir. Yol, görünüm kimliğinin ondalık biçimiyle tam olarak eşleşmeli ve alanın kalanı NUL olmalıdır. `.`, `..`, çift eğik çizgi, sondaki eğik çizgi veya başka bir dizin kabul edilmez.
- `/system`, `/vendor`, `/apex`, `/product`, `/odm`, `/data/data`, `/data/user`, `/data/adb/modules`, `/data/adb/ksu`, `/data/adb/magisk` gibi korumalı öneklerin altına görünüm kökü yerleştirilemez. Bu, sistem veya başka bir modülün yolunu gölgelemeyi/üzerine mount etmeyi engellemeyi amaçlar.
- Görünüm kaydı `root_dev` ve `root_ino` alanlarını taşır. Kullanıcı alanı kök dizinin gerçek dizin olduğunu, sembolik bağlantı olmadığını, kanonik yolunun sabit yolla aynı olduğunu ve izinlerinin `0700` olduğunu doğrular.
- Bağlama sırasında broker kökü yeniden inceler. `dev`/`ino` değişmişse bağlama reddedilir ve yeni bir görünüm nesli kaydedilmesi gerekir.
- Hedefler yalnızca uygulama UID aralığında (`uid >= 10000`) kabul edilir; root ve düşük UID'li sistem süreçleri hedef olamaz. Uygulama etiketi ASCII paket adı biçimindedir ve yol ayırıcısı içeremez.

Bu ilkeler Kasumi Next tarzı izole görünüm kurgusuyla uyumludur: sabit özel kök, kanonik yol, başka modülün alanına dokunmama ve nesil tutarlılığı. Bu depo Kasumi Next'in kendi çekirdek modülüne veya kullanıcı alanı dosyalarına bağlanmaz.

**Kapsam sınırı:** Gerçek mount namespace oluşturma, bind mount, `pivot_root` ve sembolik bağlantı yerleştirme işlemleri bu depoda yoktur. `FixedViewStore` yalnızca sabit kök dizinini hazırlar ve doğrular. Mount işlemini yapan katman, görünüm kökünü bu sözleşmeye göre doldurmalı ve ardından `register_view` / bağlama akışını çağırmalıdır.

## 4. Kullanıcı alanı aracısı: Tr1Hook

`Tr1Hook` üç katmandan oluşur:

- `protocol.rs`: çekirdek ABI'sinin birebir aynası, `ioctl` numaraları, yol/etiket politikası ve boyut testleri.
- `connector.rs`: `IoctlTransport`, `DeviceTransport`, tipli `Bridge`, `/proc` tabanlı `ProcfsProbe`, `FixedViewStore` ve yüksek seviyeli `Tr1Hook`.
- `lib.rs`: hata türü, `errno` sabitleri ve dışa aktarımlar.

### Akış

1. `Tr1Hook::open_device()` `/dev/gki_linker` düğümünü açar ve `GET_ABI` yanıtını doğrular. ABI sürümü, sihirli numara, sınırlar, cihaz adı, `kasumi-next-v1` profil adı ve yetenek maskesi eşleşmezse bağlantı reddedilir.
2. `register_view(view_id, generation)` sabit kökü hazırlar/inceler ve `(dev, ino, generation)` bilgisini çekirdeğe kaydeder.
3. `register_target(pid, selector, view_id)` şu alanları doğrular:
   - `/proc/<pid>/stat` alan 22: `start_time` (PID yeniden kullanımına karşı süreç kimliği),
   - `/proc/<pid>/status` `Uid:` satırının etkin UID'si,
   - `/proc/<pid>/cmdline` ilk argümanı: paket adı ya da `paket:özel_süreç` biçimi.
   Zombi/ölü süreçler, root/system UID'leri, etiketi veya UID'si uyuşmayan süreçler reddedilir.
4. `bind(target)` süreci yeniden inceler, görünüm kökünü yeniden doğrular ve `BIND` çağrısını kendi süreç kimliğiyle yapar. Süreç kimliği değişmişse eski hedef çekirdekten güvenle kaldırılır ve `Identity` hatası döndürülür.
5. `lookup(pid)` canlı sürecin güncel çekirdek kaydını döndürür; `binding` alanı yoksa hedef kayıtlı ama bağsızdır.
6. `unbind(binding)` yalnızca jeton eşleşiyorsa bağlamayı kaldırır. Jeton zaten yoksa veya eskimişse işlem başarılı sayılır; yeni bir bağlama zarar görmez.
7. `detach_target(target)`, `remove_view(view_id, generation, force)` ve `shutdown(force)` hata yollarında ve kapanışta güvenli temizlik sağlar.

### Örnek kullanım

```rust
use tr1hook::{AppSelector, Tr1Hook};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut linker = Tr1Hook::open_device()?;

    linker.register_view(7, 1)?;
    let selector = AppSelector::new("com.example.app", 10_123)?;
    let target = linker.register_target(4242, &selector, 7)?;
    let binding = linker.bind(&target)?;

    println!("binding_id={}", binding.binding_id);

    linker.unbind(&binding)?;
    linker.detach_target(&target)?;
    linker.remove_view(7, Some(1), false)?;
    Ok(())
}
```

`Tr1Hook<T, P, V>` taşıma, süreç probu ve görünüm deposu için takılabilir bileşenler alır. Birim testleri gerçek `/proc` veya `/dev` olmadan sahte çekirdek, prob ve görünüm deposuyla tüm yaşam döngüsünü çalıştırır.

## 5. Güven sınırı

- `/dev/gki_linker` yalnızca ayrıcalıklı broker tarafından erişilebilir olmalıdır (root sahipliği ve `0600` izin; SELinux politikasıyla ek sınırlama). Çekirdek modülü ayrıca yetki kontrolü yapmaz; erişim denetimi cihaz düğümü ve SELinux katmanına aittir.
- Broker, init PID ad alanında çalışmalıdır; aksi halde `current!().group_leader().pid()` ile `/proc` PID'i farklı olabilir.
- Çekirdek, yapısal değişmezleri ve nesil/jeton tutarlılığını zorunlu tutar. Canlı süreç doğrulaması ve gerçek mount bütünlüğü kullanıcı alanındaki broker'ın sorumluluğudur.
- `FixedViewStore`, `/data/adb/gki_linker/views` tabanının root tarafından kontrol edildiğini varsayar. Sabit önek dışında dizin oluşturmaz. Yerel dosya sistemi yarışlarına karşı tam koruma için çağıran ortamın bu tabanı güvenilir tutması gerekir.
- Çekirdek durumu modül kaldırılana kadar kalıcıdır. Broker çökerse yeni broker bilinen `view_id` için `remove_view(..., force=true)` veya `shutdown(true)` çağırarak temizlik yapabilir. Çekirdek, kayıtlı görünümleri listeleyen bir `ioctl` sunmaz.

## 6. Derleme ve doğrulama

### Çekirdek modülü

Önkoşullar: `CONFIG_RUST=y`, `CONFIG_RUST_INLINE_HELPERS=y` ve `kernel` crate meta verileri hazır, gerçek `android16-6.12` `arm64` GKI yapı ağacı; çekirdeği derleyenle uyumlu Android Rust `1.82.0.p2`, LLVM/Clang 19 uyumlu GKI toolchain'i ve `bindgen`. GKI derleme ortamınızın araç zinciri değişkenlerini kullanın.

```sh
cd kernel_lkm
make KDIR=/path/to/gki/kernel/build
# Sonuç: kernel_lkm.ko
make KDIR=/path/to/gki/kernel/build clean
```

Kbuild `kernel_lkm-y := src/lib.o` ile `src/lib.rs` dosyasını Rust kurallarıyla derler ve bileşik modülü `kernel_lkm.ko` olarak bağlar. Rastgele bir ana hattı çekirdeğiyle denemeyin; KMI ve Rust ABI'si cihaz çekirdeğiyle eşleşmelidir.

### KMI whitelist denetimi

`make` sonunda `kernel_lkm/check_kmi_whitelist.py` çalışır. Modülün tanımsız sembollerini (`nm -u kernel_lkm.ko`) hedef GKI KMI whitelist'i ile karşılaştırır. Whitelist şu sırayla bulunur:

1. `KMI_WHITELIST=/path/to/abi_symbollist.raw` (açıkça verilirse),
2. `$(KDIR)/abi_symbollist.raw`,
3. `$(KDIR)/gki/<arch>/symbols/*` dosyalarının birleşimi (`arm64` için `aarch64`).

Whitelist dışında içe aktarılan semboller listelenir ve derleme hata ile biter; böylece stok GKI'de imzasız modülün neden `-EACCES` (`Protected symbol`) aldığı daha modül yüklenmeden görülür. Örnek çıktı:

```text
kernel_lkm: ERROR: 14 of 26 imported symbol(s) are outside the target GKI KMI whitelist:
  _RNvMs1_NtCsdfZWD8DztAw_6kernel4taskNtB5_4Task7current
  ...
  _copy_from_user
  _copy_to_user
kernel_lkm: an unsigned external module cannot import these symbols on stock GKI; the loader rejects them with -EACCES ("Protected symbol") ...
```

Denetimi yalnızca uyarı olarak çalıştırmak için `KMI_WHITELIST_WARN_ONLY=1` kullanın. Whitelist dosyası yoksa denetim hata verir; dış ağaç `KDIR` kullanıyorsanız `KMI_WHITELIST` ile yolunu verin.

### Cihaz duman testi örneği

`tr1hook/examples/device_smoke.rs` gerçek `/dev/gki_linker` üzerinden 7 adımlı yaşam döngüsünü çalıştırır: ABI okuma, görünüm kaydı, hedef kaydı, bağlama, lookup doğrulaması, iki kez unbind, hedef ayırma ve görünüm kaldırma. Hedef süreç uygulama UID'sinde (`>= 10000`) olmalı ve `/proc/<pid>/cmdline` ilk argümanı paket adı (`com.example.app` veya `com.example.app:process`) biçiminde olmalıdır.

```sh
# Statik musl örneği (Android NDK bağlayıcısı veya uyumlu bir aarch64 linker ile):
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-ld \
  cargo build --release --example device_smoke --target aarch64-unknown-linux-musl

# Cihazda root olarak, /dev/gki_linker yüklüyken:
./device_smoke --pid <uygulama-pid> [--view-id 7] [--generation 1]
# Başarılı çıktının sonu: "SMOKE OK" ve çıkış kodu 0.
```

Hata durumunda örnek `shutdown(true)` çağırarak bu çalışmadan kalan çekirdek durumunu temizler. `FixedViewStore` nedeniyle `/data/adb/gki_linker/views/<view_id>` dizini oluşturulabilir olmalıdır.

### Kullanıcı alanı

```sh
cargo test -p tr1hook
cargo check --target aarch64-linux-android -p tr1hook
```

`aarch64-linux-android` için gerçek bir ikili üretmek isterseniz Android NDK bağlayıcısını (ör. `CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER`) ayarlayın; bu depoda `cargo check` ve statik musl `device_smoke` derlemesi yapılmıştır.

### Sürekli entegrasyon

`.github/workflows/ci.yml` her push ve pull request'te şunları çalıştırır:

- `cargo test --workspace --locked`
- `cargo check --workspace --all-targets --locked`
- `kernel_lkm/check_kmi_whitelist.py` küçük bir ELF fixture ve geçici KMI whitelist'i ile; kabul ve ret yolları doğrulanır (barındırılan runner'da tam GKI `KDIR` yoktur).

### Bu çalışma alanında görülen sonuçlar

- `cargo test --workspace`: **14 test geçti, 0 başarısız**.
- `cargo check --workspace --examples`: **başarılı**.
- `cargo check --target aarch64-linux-android -p tr1hook`: **başarılı**.
- `device_smoke` statik `aarch64-unknown-linux-musl` örneği **derlendi** (686K, statik ELF).
- `kernel_lkm.ko` gerçek `android16-6.12` GKI KDIR'ı ile **derlendi** (501K, `modinfo` vermagic: `6.12.97-android16-7-g68cbc68b62af-ab17208047-4k SMP preempt mod_unload modversions aarch64`; modpost tüm sembolleri çözdü).
- KMI whitelist denetimi bu modül için **26 içe aktarılan sembolden 14'ünü** whitelist dışında raporlar (Rust `kernel`/`core` sembolleri ile `_copy_from_user`/`_copy_to_user`); bu, stok GKI'deki `Protected symbol` reddiyle eşleşir.

### GKI yükleme sınırı ve QEMU doğrulaması

Resmi GKI `Image-17208047` QEMU'da boot ettirildi; `insmod kernel_lkm.ko` stok imajda `Permission denied` (`insmod_rc=13`) verdi. Dmesg nedeni: `kernel_lkm: Protected symbol: ... (err -13)`. Stok GKI'de `CONFIG_TRIM_UNUSED_KSYMS=y` ve `CONFIG_MODULE_SIG_PROTECT=y` açıktır; imzasız dış modül, KMI whitelist'i dışındaki vmlinux sembollerini (Rust `kernel`/`core` crate sembolleri ve `_copy_from_user` dahil) içe aktaramaz. Bu nedenle bu `kernel_lkm.ko` stok GKI Image'da imzasız modül olarak yüklenemez. Gerçek cihazda GKI imza anahtarıyla imzalanması veya GKI derlemesine dahil edilmesi/sembollerin whitelist'e eklenmesi gerekir; bu ortamda özel GKI imza anahtarı ve fiziksel Android cihaz yoktur.

Uçtan uca `ioctl` akışı, aynı gerçek `android16-6.12` kaynak ağacından (`/tmp/gki/common`) QEMU için yerel olarak derlenen test çekirdeğiyle doğrulandı: `6.12.97-gki-smoke`, `CONFIG_RUST=y`, `CONFIG_RUST_INLINE_HELPERS=y`, `CONFIG_TRIM_UNUSED_KSYMS=n`, `CONFIG_MODULE_SIG=n`, `CONFIG_MODVERSIONS=n` (arm64 defconfig tabanlı). Modül aynı kaynaktan aynı KDIR ile ayrıca derlendi (36K, vermagic `6.12.97-gki-smoke SMP preempt mod_unload aarch64`). QEMU `-M virt -cpu cortex-a72` ile:

- `insmod_rc=0`; dmesg: `kernel_lkm: gki_linker: policy bridge ready (ABI 1)`;
- misc cihazı: `/dev/gki_linker` (`10:257`);
- hedef: `pid=62`, `uid=10123`, `cmdline=com.example.gki_smoke`;
- `device_smoke`: ABI `1`, `magic=0xec`, `profile=kasumi-next-v1`; 7 adımın tamamı geçti, `SMOKE OK`, `device_smoke_rc=0`;
- dmesg: view registered, target registered, bound, unbound, target removed, view removed satırları görüldü.

**Sınır:** Bu doğrulama resmi stok GKI imajı veya fiziksel Android cihazı üzerinde değil, aynı `android16-6.12` kaynağından test yapılandırmasıyla derlenmiş QEMU ARM64 çekirdeği üzerindedir. Stok GKI'de imzasız yükleme ve gerçek cihaz davranışı doğrulanmadı; stok GKI testi için modülün GKI imzası/KMI whitelist'i gerekir.

Cihazda ilk kontrol için (GKI imzalı uygun `.ko` ile):

```sh
insmod kernel_lkm.ko
dmesg | grep gki_linker
# Beklenen: "gki_linker: policy bridge ready (ABI 1)"
ls -l /dev/gki_linker
```

## 7. Lisans

Bu depo, GNU Genel Kamu Lisansı sürüm 2.0 yalnızca (`GPL-2.0-only`) ile
lisanslanmıştır. Bkz. [LICENSE](LICENSE).

Rust ve çekirdek kaynakları `GPL-2.0-only` SPDX tanımlayıcısını taşır.
`prototypes/task_work_inject/build/kernelsu/lkmloader/` altındaki vendored
`lkmloader` kopyası bunun istisnasıdır: MIT Lisansı altında kalır (bkz. kendi
`LICENSE` dosyası) ve KernelSU modül ZIP'i bu bildirimi `LICENSE.lkmloader`
olarak paketler.

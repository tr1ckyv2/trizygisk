# SPDX-License-Identifier: GPL-2.0-only
# Sourced by the KernelSU/KazeSU module installer after extraction.

tr1inj_release="$(uname -r 2>/dev/null)"
tr1inj_version="${tr1inj_release%%-*}"
tr1inj_major_minor="$(printf '%s' "$tr1inj_version" | awk -F. '{ if (NF >= 3) print $1 "." $2 }')"
tr1inj_android="$(printf '%s' "$tr1inj_release" | sed -n 's/^[^-]*-android\([0-9][0-9]*\)-.*/\1/p')"
if [ -z "$tr1inj_major_minor" ] || [ -z "$tr1inj_android" ]; then
    abort "tr1inj_proto: cekirdek KMI'si belirlenemedi (uname -r: $tr1inj_release). Desteklenen KMI: @KMIS@."
fi
tr1inj_kmi="android${tr1inj_android}-${tr1inj_major_minor}"
case "$tr1inj_kmi" in
@KMI_CASES@
    *)
        abort "tr1inj_proto: bu ZIP bu cekirdek icin degil (uname -r: $tr1inj_release, KMI: $tr1inj_kmi). Desteklenen KMI: @KMIS@."
        ;;
esac

tr1inj_src="$MODPATH/ko/$tr1inj_kmi/tr1inj_proto.ko"
if [ ! -f "$tr1inj_src" ]; then
    abort "tr1inj_proto: $tr1inj_kmi icin modul ZIP icinde yok."
fi

mkdir -p "$MODPATH/preinit/kmod" || abort "tr1inj_proto: preinit dizini olusturulamadi."
cp -f "$tr1inj_src" "$MODPATH/preinit/kmod/tr1inj_proto.ko" \
    || abort "tr1inj_proto: modul preinit icin kopyalanamadi."
chmod 0644 "$MODPATH/preinit/kmod/tr1inj_proto.ko"

tr1inj_loader="$MODPATH/preinit/bin/lkmloader"
if [ ! -f "$tr1inj_loader" ]; then
    abort "tr1inj_proto: preinit/bin/lkmloader ZIP icinde yok."
fi
chmod 0755 "$tr1inj_loader" || abort "tr1inj_proto: lkmloader calistirilamadi."

tr1inj_zygisk="$MODPATH/zygisk/arm64-v8a.so"
if [ ! -f "$tr1inj_zygisk" ]; then
    abort "tr1inj_proto: zygisk/arm64-v8a.so ZIP icinde yok."
fi
chmod 0644 "$tr1inj_zygisk" 2>/dev/null || true

if [ -r /sys/module/module/parameters/sig_enforce ] \
    && [ "$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null)" = "Y" ]; then
    ui_print "! tr1inj_proto: sig_enforce=Y; imzasiz modul cekirdek tarafindan reddedilebilir."
fi

# WebUI test binaries must be executable. KernelSU sets webroot permissions
# itself; only the executable bit on webroot/bin/* is adjusted here.
if [ -d "$MODPATH/webroot/bin" ]; then
    for tr1inj_bin in "$MODPATH/webroot/bin/"*; do
        [ -f "$tr1inj_bin" ] && chmod 0755 "$tr1inj_bin" 2>/dev/null || true
    done
fi

ui_print "- tr1inj_proto: $tr1inj_kmi modulu lkmloader ile preinit icin hazirlandi (sonraki acilista yuklenir)."
ui_print "- tr1inj_proto: Zygisk API v5 modulu (zygisk/arm64-v8a.so) kuruldu; simdilik etkisiz iskelet."
ui_print "- tr1inj_proto: WebUI hazir; KernelSU/KazeSU modul kartindan 'WebUI' ile acin."
ui_print "- Not: Bu modul tek basina enjeksiyon yapmaz; ZIP icindeki README.md dosyasini okuyun."

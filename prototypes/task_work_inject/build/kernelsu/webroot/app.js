/* tr1inj_proto KernelSU WebUI - offline diagnostics and safe device tests.
 * No external resources, no bundler, no network access.
 */
(function () {
  "use strict";

  var root = typeof window !== "undefined" ? window : {};
  var META = root.TR1INJ_META || {
    id: "tr1inj_proto",
    version: "?",
    buildType: "prod",
    kernelSource: "?",
    kernelCommit: "?",
    moduleLayout: "-",
    loadMethod: "lkmloader",
    lkmloader: null,
    expectedConfig: {},
    kmis: []
  };

  var KEY_CONFIGS = [
    "CONFIG_MODVERSIONS",
    "CONFIG_GENDWARFKSYMS",
    "CONFIG_GENKSYMS",
    "CONFIG_EXTENDED_MODVERSIONS",
    "CONFIG_BASIC_MODVERSIONS",
    "CONFIG_MODULE_UNLOAD",
    "CONFIG_MODULE_FORCE_UNLOAD",
    "CONFIG_MODULE_SIG",
    "CONFIG_MODULE_SIG_FORCE",
    "CONFIG_MODULE_SIG_PROTECT",
    "CONFIG_MODULE_SIG_PROTECT_LIST",
    "CONFIG_MODULE_SIG_HASH",
    "CONFIG_MODULE_SCMVERSION",
    "CONFIG_MODULE_SRCVERSION_ALL",
    "CONFIG_MODULE_COMPRESS",
    "CONFIG_TRIM_UNUSED_KSYMS",
    "CONFIG_RUST",
    "CONFIG_LIVEPATCH",
    "CONFIG_KALLSYMS",
    "CONFIG_KALLSYMS_ALL",
    "CONFIG_KPROBES",
    "CONFIG_TRACEPOINTS",
    "CONFIG_EVENT_TRACING",
    "CONFIG_FTRACE",
    "CONFIG_TRACING",
    "CONFIG_FUNCTION_TRACER",
    "CONFIG_FTRACE_MCOUNT_RECORD",
    "CONFIG_DEBUG_INFO_BTF",
    "CONFIG_DEBUG_INFO_BTF_MODULES",
    "CONFIG_CFI_CLANG",
    "CONFIG_STACKTRACE_BUILD_ID",
    "CONFIG_ARCH_USES_CFI_TRAPS",
    "CONFIG_MODULE_FORCE_LOAD",
    "CONFIG_MODULE_ALLOW_MISSING_NAMESPACE_IMPORTS",
    "CONFIG_GENERIC_BUG",
    "CONFIG_SYSFS",
    "CONFIG_TREE_SRCU",
    "CONFIG_BPF_EVENTS",
    "CONFIG_JUMP_LABEL",
    "CONFIG_HAVE_STATIC_CALL_INLINE",
    "CONFIG_KUNIT",
    "CONFIG_PRINTK_INDEX",
    "CONFIG_CONSTRUCTORS",
    "CONFIG_FUNCTION_ERROR_INJECTION",
    "CONFIG_DYNAMIC_DEBUG_CORE"
  ];

  var moduleDir = "/data/adb/modules/tr1inj_proto";
  var ctx = {};
  var results = [];
  var extraResults = [];
  var running = false;
  var bridgeWarned = false;

  function $(id) { return document.getElementById(id); }

  function sq(value) {
    return "'" + String(value).replace(/'/g, "'\\''") + "'";
  }

  function hasBridge() {
    return typeof window.ksu !== "undefined" && window.ksu &&
      typeof window.ksu.exec === "function";
  }

  function ksuToast(message) {
    try {
      if (typeof window.ksu !== "undefined" && window.ksu &&
          typeof window.ksu.toast === "function") {
        window.ksu.toast(message);
      }
    } catch (err) { /* optional API */ }
  }

  function initModuleInfo() {
    if (!hasBridge()) return;
    try {
      if (typeof window.ksu.moduleInfo === "function") {
        var info = JSON.parse(window.ksu.moduleInfo());
        if (info && typeof info.moduleDir === "string" && info.moduleDir) {
          moduleDir = info.moduleDir;
        }
      }
    } catch (err) { /* keep default module dir */ }
  }

  function ksuExec(cmd, options) {
    return new Promise(function (resolve, reject) {
      if (!hasBridge()) {
        reject(new Error("KernelSU WebUI köprüsü (window.ksu) bulunamadı. Sayfayı KernelSU/KazeSU yöneticisinde modül kartından açın."));
        return;
      }
      var opts = options || {};
      var settled = false;
      var name = "__tr1inj_cb_" + Date.now() + "_" + Math.floor(Math.random() * 1000000);
      var timer = null;
      function cleanup() {
        try { delete window[name]; } catch (err) { /* ignore */ }
      }
      function finish(result) {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        cleanup();
        resolve(result);
      }
      function fail(err) {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        cleanup();
        reject(err instanceof Error ? err : new Error(String(err)));
      }
      timer = setTimeout(function () {
        fail(new Error("KernelSU komutu zaman aşımına uğradı (150 sn)"));
      }, 150000);
      window[name] = function (errno, stdout, stderr) {
        finish({
          errno: Number(errno) || 0,
          stdout: stdout === undefined || stdout === null ? "" : String(stdout),
          stderr: stderr === undefined || stderr === null ? "" : String(stderr)
        });
      };
      var ret;
      try {
        ret = window.ksu.exec(cmd, JSON.stringify(opts), name);
      } catch (err) {
        // Very old managers expose only the synchronous one-argument form.
        try {
          var syncOut = window.ksu.exec(cmd);
          if (typeof syncOut === "string") {
            finish({ errno: 0, stdout: syncOut, stderr: "" });
            return;
          }
        } catch (err2) { /* fall through to reject */ }
        fail(err);
        return;
      }
      if (typeof ret === "string") {
        finish({ errno: 0, stdout: ret, stderr: "" });
      }
    });
  }

  async function execCapture(cmd) {
    var wrapped = "( " + cmd + "\n) 2>&1\necho \"__TR1INJ_RC=$?\"";
    var r = await ksuExec(wrapped);
    var text = r.stdout || "";
    if (r.stderr && text.indexOf(r.stderr) === -1) {
      text += (text && text.slice(-1) !== "\n" ? "\n" : "") + r.stderr;
    }
    var match = text.match(/__TR1INJ_RC=(\d+)\s*$/);
    var rc = match ? parseInt(match[1], 10) : (r.errno ? Number(r.errno) : 0);
    if (match) text = text.slice(0, match.index);
    text = text.replace(/\s+$/, "");
    return { out: text, rc: rc };
  }

  function getSection(text, name) {
    var start = "=== " + name + " ===";
    var i = text.indexOf(start);
    if (i === -1) return "";
    var rest = text.slice(i + start.length);
    var next = rest.search(/\n=== [^\n]+ ===\n/);
    return (next === -1 ? rest : rest.slice(0, next)).trim();
  }

  function expectedReleases() {
    var list = [];
    (META.kmis || []).forEach(function (k) { if (k.release) list.push(k.release); });
    return list;
  }

  // Derive KMI from uname -r, e.g. 6.12.97-android16-7-g... -> android16-6.12.
  function deriveKmi(release) {
    var rel = String(release || "").trim();
    var android = rel.match(/^[^-]+-android([0-9]+)-/);
    var version = rel.match(/^([0-9]+\.[0-9]+)\.[0-9]+/);
    if (!android || !version) return "";
    return "android" + android[1] + "-" + version[1];
  }

  function expectedKmis() {
    var list = [];
    (META.kmis || []).forEach(function (k) {
      var name = k && k.kmi ? String(k.kmi) : deriveKmi(k && k.release);
      if (name && list.indexOf(name) === -1) list.push(name);
    });
    return list;
  }

  function releaseMatchesKmi(release, kmis) {
    var actualKmi = deriveKmi(release);
    return !!actualKmi && (kmis || []).indexOf(actualKmi) !== -1;
  }

  function expectedLayout() {
    return typeof META.moduleLayout === "string" && META.moduleLayout !== "-" &&
      META.moduleLayout !== "" ? META.moduleLayout.toLowerCase() : "";
  }

  function loaderPath() {
    return META.lkmloader && typeof META.lkmloader.path === "string" &&
      META.lkmloader.path ? META.lkmloader.path : "preinit/bin/lkmloader";
  }

  function loaderSha() {
    return META.lkmloader && typeof META.lkmloader.sha256 === "string" ?
      META.lkmloader.sha256.toLowerCase() : "";
  }

  function zygiskPath() {
    return META.zygisk && typeof META.zygisk.path === "string" &&
      META.zygisk.path ? META.zygisk.path : "zygisk/arm64-v8a.so";
  }

  function zygiskSha() {
    return META.zygisk && typeof META.zygisk.sha256 === "string" ?
      META.zygisk.sha256.toLowerCase() : "";
  }

  function renderMeta() {
    $("version-badge").textContent = "v" + (META.version || "?");
    $("m-loader").textContent = (META.loadMethod || "lkmloader") + " (" + loaderPath() + ")";
    $("m-kernel").textContent = ctx.release || "-";
    $("m-release").textContent = expectedReleases().join(" | ") || "-";
    $("m-module").textContent = ctx.loaded === undefined ? "-" :
      (ctx.loaded ? (ctx.hasDev ? "yüklü, /dev/tr1inj var" : "yüklü, /dev/tr1inj yok") : "yüklü değil");
    $("m-source").textContent = META.kernelSource || "-";
    $("m-commit").textContent = META.kernelCommit || "-";
    $("m-layout").textContent = expectedLayout() || "-";
    $("m-build").textContent = META.buildType === "testing" ? "testing (TR1INJ_TESTING=1)" : "prod";
    $("m-dir").textContent = moduleDir;
  }

  function statusLabel(status) {
    switch (status) {
      case "pass": return "GEÇTİ";
      case "fail": return "KALDI";
      case "warn": return "UYARI";
      case "skip": return "ATLANDI";
      case "info": return "BİLGİ";
      case "running": return "ÇALIŞIYOR";
      default: return String(status).toUpperCase();
    }
  }

  function renderResults() {
    var root = $("results");
    root.textContent = "";
    if (!results.length) {
      var empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "Henüz test çalışmadı.";
      root.appendChild(empty);
      return;
    }
    results.forEach(function (r) {
      var box = document.createElement("div");
      box.className = "result " + r.status;

      var head = document.createElement("div");
      head.className = "result-head";
      var tag = document.createElement("span");
      tag.className = "status-tag";
      tag.textContent = statusLabel(r.status);
      var title = document.createElement("span");
      title.className = "result-title";
      title.textContent = r.title;
      head.appendChild(tag);
      head.appendChild(title);
      box.appendChild(head);

      if (r.detail) {
        var detail = document.createElement("div");
        detail.className = "result-detail";
        detail.textContent = r.detail;
        box.appendChild(detail);
      }

      if (r.output) {
        var details = document.createElement("details");
        if (r.status === "fail") details.open = true;
        var summary = document.createElement("summary");
        summary.textContent = "Çıktıyı göster (" + r.output.length + " karakter)";
        var pre = document.createElement("pre");
        pre.className = "out";
        pre.textContent = r.output;
        details.appendChild(summary);
        details.appendChild(pre);
        box.appendChild(details);
      }
      root.appendChild(box);
    });
  }

  function updateSummary() {
    var el = $("summary");
    var text = $("summary-text");
    var fails = results.filter(function (r) { return r.status === "fail"; });
    var warns = results.filter(function (r) { return r.status === "warn"; });
    var passes = results.filter(function (r) { return r.status === "pass"; });
    var runningNow = results.some(function (r) { return r.status === "running"; });
    el.className = "summary";
    if (runningNow) {
      el.classList.add("loading");
      text.textContent = "Testler çalışıyor… (" + results.length + " adım)";
      return;
    }
    if (fails.length) {
      el.classList.add("err");
      text.textContent = fails.length + " test kaldı: " + (fails[0].detail || fails[0].title);
      return;
    }
    if (warns.length) {
      el.classList.add("warn");
      text.textContent = passes.length + " test geçti, " + warns.length + " uyarı var: " +
        (warns[0].detail || warns[0].title);
      return;
    }
    if (passes.length) {
      el.classList.add("ok");
      text.textContent = "Tüm testler geçti (" + passes.length + " adım).";
      return;
    }
    el.classList.add("loading");
    text.textContent = "Hazır.";
  }

  function buildLog() {
    var lines = [];
    lines.push("tr1inj_proto WebUI report");
    lines.push("generated=" + new Date().toISOString());
    lines.push("webui_version=" + (META.webuiVersion || 1));
    lines.push("module_version=" + (META.version || "?"));
    lines.push("build_type=" + (META.buildType || "prod"));
    lines.push("load_method=" + (META.loadMethod || "lkmloader"));
    lines.push("lkmloader_path=" + loaderPath());
    lines.push("lkmloader_sha256=" + (loaderSha() || "?"));
    lines.push("lkmloader_size=" + (META.lkmloader && META.lkmloader.size ? META.lkmloader.size : "?"));
    lines.push("zygisk_path=" + zygiskPath());
    lines.push("zygisk_sha256=" + (zygiskSha() || "?"));
    lines.push("zygisk_size=" + (META.zygisk && META.zygisk.size ? META.zygisk.size : "?"));
    lines.push("zygisk_target_conf=" + (ctx.zygiskTargetConf || "?"));
    lines.push("zygisk_hook_conf=" + (ctx.zygiskHookConf || "?"));
    lines.push("kernel_release=" + (ctx.release || "?"));
    lines.push("expected_release=" + (expectedReleases().join(",") || "?"));
    lines.push("kernel_source=" + (META.kernelSource || "?"));
    lines.push("kernel_commit=" + (META.kernelCommit || "?"));
    lines.push("expected_module_layout=" + (expectedLayout() || "?"));
    lines.push("module_dir=" + moduleDir);
    lines.push("module_loaded=" + (ctx.loaded === undefined ? "?" : (ctx.loaded ? "yes" : "no")));
    lines.push("device_has_dev_tr1inj=" + (ctx.hasDev === undefined ? "?" : (ctx.hasDev ? "yes" : "no")));
    lines.push("");
    lines.push("=== TEST RESULTS ===");
    results.forEach(function (r) {
      lines.push("[" + statusLabel(r.status) + "] " + r.title + " - " + (r.detail || ""));
    });
    lines.push("");
    lines.push("=== OUTPUTS ===");
    results.forEach(function (r) {
      lines.push("--- " + r.title + " [" + statusLabel(r.status) + "] ---");
      lines.push(r.output || "(çıktı yok)");
      lines.push("");
    });
    return lines.join("\n");
  }

  function renderLog() {
    var text = buildLog();
    var area = $("log-text");
    area.value = text;
    $("log-size").textContent = text.length + " karakter";
    var has = results.length > 0;
    $("btn-copy").disabled = !has;
    $("btn-save").disabled = !has;
  }

  function setNote(message, kind) {
    var note = $("action-note");
    note.textContent = message || "";
    note.className = "note" + (kind ? " " + kind : "");
  }

  async function runStep(id, title, fn) {
    var res = { id: id, title: title, status: "running", detail: "çalışıyor…", output: "" };
    results.push(res);
    updateSummary();
    renderResults();
    renderLog();
    try {
      var out = await fn(res);
      if (out) {
        res.status = out.status || "info";
        res.detail = out.detail || "";
        res.output = out.output || "";
      }
    } catch (err) {
      res.status = "fail";
      res.detail = "hata: " + (err && err.message ? err.message : String(err));
      res.output = "";
    }
    updateSummary();
    renderResults();
    renderLog();
    return res;
  }

  async function stepDevice() {
    var r = await execCapture(
      "uname -r; uname -a; echo '--- model ---'; " +
      "getprop ro.product.model 2>/dev/null; getprop ro.build.version.release 2>/dev/null; " +
      "echo '--- /proc/version ---'; cat /proc/version 2>/dev/null"
    );
    var lines = r.out.split("\n").map(function (l) { return l.trim(); }).filter(Boolean);
    ctx.release = lines[0] || "";
    renderMeta();
    if (!ctx.release) {
      return { status: "fail", detail: "uname -r okunamadı", output: r.out };
    }
    return { status: "info", detail: "kernel release: " + ctx.release, output: r.out };
  }

  async function stepRelease() {
    var expected = expectedKmis();
    var actual = ctx.release || "";
    var actualKmi = deriveKmi(actual);
    var ok = releaseMatchesKmi(actual, expected);
    renderMeta();
    if (!expected.length) {
      return { status: "skip", detail: "meta.js içinde beklenen KMI yok", output: "uname -r: " + actual };
    }
    if (!actualKmi) {
      return {
        status: "fail",
        detail: "çekirdek KMI'si belirlenemedi: cihaz " + actual + ", ZIP " + expected.join(" | "),
        output: "uname -r: " + actual + "\nbeklenen KMI: " + expected.join(" | ")
      };
    }
    if (ok) {
      return {
        status: "pass",
        detail: "çekirdek KMI uyuşuyor: cihaz " + actualKmi + " (release " + actual + "), ZIP " + expected.join(" | "),
        output: "uname -r: " + actual + "\nKMI: " + actualKmi + "\nbeklenen KMI: " + expected.join(" | ") +
          "\nZIP release: " + expectedReleases().join(" | ")
      };
    }
    return {
      status: "fail",
      detail: "çekirdek KMI uyuşmuyor: cihaz " + actual + " (KMI: " + actualKmi + "), ZIP " + expected.join(" | "),
      output: "uname -r: " + actual + "\nKMI: " + actualKmi + "\nbeklenen KMI: " + expected.join(" | ") +
        "\nZIP release: " + expectedReleases().join(" | ")
    };
  }

  async function stepModuleLoaded() {
    var cmd =
      "echo '=== proc_modules ==='\n" +
      "if [ -r /proc/modules ]; then grep -E '^tr1inj_proto([[:space:]]|$)' /proc/modules 2>/dev/null || echo '(tr1inj_proto yok)'; else echo '(okunamadi)'; fi\n" +
      "echo '=== lsmod ==='\n" +
      "if command -v lsmod >/dev/null 2>&1; then lsmod 2>/dev/null | grep -E '(^| )tr1inj_proto( |$)' || echo '(lsmod: yok)'; else echo '(lsmod komutu yok)'; fi\n" +
      "echo '=== sysfs ==='\n" +
      "if [ -d /sys/module/tr1inj_proto ]; then echo 'sysfs: var'; ls /sys/module/tr1inj_proto/parameters 2>/dev/null | sed 's/^/param: /'; else echo 'sysfs: yok'; fi\n" +
      "echo '=== dev ==='\n" +
      "ls -l /dev/tr1inj 2>&1 || true";
    var r = await execCapture(cmd);
    var mods = getSection(r.out, "proc_modules");
    var sysfs = getSection(r.out, "sysfs");
    var dev = getSection(r.out, "dev");
    ctx.loaded = /^tr1inj_proto\s/m.test(mods);
    ctx.hasDev = /\/dev\/tr1inj/.test(dev) && !/No such file|cannot access|not found/i.test(dev);
    renderMeta();
    var detail;
    var status;
    if (ctx.loaded && ctx.hasDev) {
      status = "pass";
      detail = "modül yüklü (/proc/modules) ve /dev/tr1inj var";
    } else if (ctx.loaded) {
      status = "warn";
      detail = "modül yüklü ama /dev/tr1inj yok (test öncesi mknod denenecek)";
    } else if (/sysfs: var/.test(sysfs)) {
      status = "fail";
      detail = "modül /proc/modules içinde yok (sysfs kalıntısı var)";
    } else {
      status = "fail";
      detail = "modül yüklü değil: /proc/modules içinde tr1inj_proto yok";
    }
    return { status: status, detail: detail, output: r.out };
  }

  async function stepModuleFiles() {
    var kmis = META.kmis || [];
    var actualKmi = deriveKmi(ctx.release);
    var kmi = null;
    for (var i = 0; i < kmis.length; i++) {
      if ((actualKmi && kmis[i].kmi === actualKmi) || kmis[i].release === ctx.release) {
        kmi = kmis[i];
        break;
      }
    }
    if (!kmi) kmi = kmis[0] || null;
    ctx.kmi = kmi || { kmi: "android16-6.12", sha256: "" };
    var kmiName = ctx.kmi.kmi;
    var koRel = "ko/" + kmiName + "/tr1inj_proto.ko";
    var lPath = loaderPath();
    var zPath = zygiskPath();
    var files = [
      "module.prop",
      "preinit/preinit.conf",
      lPath,
      zPath,
      "preinit/kmod/tr1inj_proto.ko",
      koRel,
      "webroot/index.html",
      "webroot/style.css",
      "webroot/app.js",
      "webroot/meta.js",
      "webroot/bin/tr1inj_runner",
      "webroot/bin/tr1inj_check"
    ];
    var cmd = "MODDIR=" + sq(moduleDir) + "\n" +
      "echo \"moduleDir=$MODDIR\"\n" +
      "for f in " + files.map(sq).join(" ") + "; do\n" +
      "  if [ -f \"$MODDIR/$f\" ]; then sz=$(wc -c < \"$MODDIR/$f\" 2>/dev/null | tr -d ' '); echo \"FILE $f size=$sz\"; else echo \"MISSING $f\"; fi\n" +
      "done\n" +
      "echo '--- module.prop ---'\n" +
      "cat \"$MODDIR/module.prop\" 2>/dev/null || true\n" +
      "echo '--- sha256 ---'\n" +
      "for f in " + sq("preinit/kmod/tr1inj_proto.ko") + " " + sq(koRel) + " " + sq(lPath) + " " + sq(zPath) + "; do\n" +
      "  if [ -f \"$MODDIR/$f\" ]; then\n" +
      "    if command -v sha256sum >/dev/null 2>&1; then echo \"SHA $f $(sha256sum \"$MODDIR/$f\" 2>/dev/null | awk '{print $1}')\"; else echo \"SHA_UNAVAILABLE $f\"; fi\n" +
      "  fi\n" +
      "done";
    var r = await execCapture(cmd);
    var missing = [];
    var hashes = {};
    var lines = r.out.split("\n");
    lines.forEach(function (line) {
      var m = line.match(/^MISSING (.+)$/);
      if (m) missing.push(m[1].trim());
      var s = line.match(/^SHA (\S+) ([0-9a-fA-F]{64})$/);
      if (s) hashes[s[1]] = s[2].toLowerCase();
    });
    var expectedSha = (kmi && kmi.sha256 ? String(kmi.sha256) : "").toLowerCase();
    var expectedLoaderSha = loaderSha();
    var expectedZygiskSha = zygiskSha();
    var coreMissing = missing.filter(function (f) {
      return f === "module.prop" || f === "preinit/kmod/tr1inj_proto.ko" || f === koRel ||
        f === lPath || f === zPath;
    });
    var webMissing = missing.filter(function (f) { return f.indexOf("webroot/") === 0; });
    var hashBad = [];
    ["preinit/kmod/tr1inj_proto.ko", koRel].forEach(function (f) {
      if (!hashes[f]) return;
      if (expectedSha && expectedSha !== "-" && hashes[f] !== expectedSha) {
        hashBad.push(f + ": beklenen " + expectedSha.slice(0, 12) + "…, cihaz " + hashes[f].slice(0, 12) + "…");
      }
    });
    if (hashes[lPath] && expectedLoaderSha && hashes[lPath] !== expectedLoaderSha) {
      hashBad.push(lPath + ": beklenen " + expectedLoaderSha.slice(0, 12) + "…, cihaz " + hashes[lPath].slice(0, 12) + "…");
    }
    if (hashes[zPath] && expectedZygiskSha && hashes[zPath] !== expectedZygiskSha) {
      hashBad.push(zPath + ": beklenen " + expectedZygiskSha.slice(0, 12) + "…, cihaz " + hashes[zPath].slice(0, 12) + "…");
    }
    ctx.zygiskPresent = missing.indexOf(zPath) === -1;
    ctx.zygiskActualSha = hashes[zPath] || "";
    ctx.zygiskHashOk = !!(hashes[zPath] && expectedZygiskSha && hashes[zPath] === expectedZygiskSha);
    var output = r.out;
    if (coreMissing.length || hashBad.length) {
      return {
        status: "fail",
        detail: (coreMissing.length ? "eksik modül dosyası: " + coreMissing.join(", ") : "") +
          (coreMissing.length && hashBad.length ? "; " : "") +
          (hashBad.length ? "SHA-256 farkı: " + hashBad.join("; ") : ""),
        output: output
      };
    }
    if (webMissing.length) {
      return {
        status: "warn",
        detail: "modül dosyaları var, SHA-256 eşleşiyor; eksik webroot dosyası: " + webMissing.join(", "),
        output: output
      };
    }
    return {
      status: "pass",
      detail: "modül dosyaları var, SHA-256 eşleşiyor (KMI: " + kmiName +
        ", lkmloader: " + String(hashes[lPath] || "?").slice(0, 12) +
        "…, zygisk: " + String(hashes[zPath] || "?").slice(0, 12) + "…)",
      output: output
    };
  }

  function parseZygiskNames(text) {
    return text.split("\n").map(function (line) { return line.trim(); })
      .filter(function (line) { return line && line.charAt(0) !== "#"; });
  }

  async function stepZygisk() {
    var zPath = zygiskPath();
    var targetRel = "zygisk/target.conf";
    var hookRel = "zygisk/hook.conf";
    var cmd = "MODDIR=" + sq(moduleDir) + "\n" +
      "echo '=== target ==='\n" +
      "if [ -f \"$MODDIR/" + targetRel + "\" ]; then echo 'PRESENT'; sed -n '1,40p' \"$MODDIR/" + targetRel + "\" 2>&1; else echo 'ABSENT'; fi\n" +
      "echo '=== hook ==='\n" +
      "if [ -f \"$MODDIR/" + hookRel + "\" ]; then echo 'PRESENT'; sed -n '1,20p' \"$MODDIR/" + hookRel + "\" 2>&1; else echo 'ABSENT'; fi\n" +
      "echo '=== logcat ==='\n" +
      "if command -v logcat >/dev/null 2>&1; then\n" +
      "  LOG=$(logcat -d -t 200 2>/dev/null | grep 'tr1inj_zygisk' | tail -n 20)\n" +
      "  if [ -n \"$LOG\" ]; then echo 'LOGCAT=ok'; printf '%s\\n' \"$LOG\"; else echo 'LOGCAT=empty'; fi\n" +
      "else echo 'LOGCAT=unavailable'; fi";
    var r = await execCapture(cmd);
    var targetBlock = getSection(r.out, "target");
    var hookBlock = getSection(r.out, "hook");
    var logBlock = getSection(r.out, "logcat");
    var targetPresent = targetBlock.split("\n")[0].trim() === "PRESENT";
    var hookPresent = hookBlock.split("\n")[0].trim() === "PRESENT";
    var targets = targetPresent ? parseZygiskNames(targetBlock.split("\n").slice(1).join("\n")) : [];
    var logStateMatch = logBlock.match(/^LOGCAT=(\w+)$/m);
    var logState = logStateMatch ? logStateMatch[1] : "unavailable";
    var logLines = logBlock.split("\n").filter(function (line) {
      return line.indexOf("tr1inj_zygisk") !== -1;
    });
    ctx.zygiskTargetConf = targetPresent ? "present" : "absent";
    ctx.zygiskHookConf = hookPresent ? "present" : "absent";

    var parts = [];
    if (!ctx.zygiskPresent) {
      parts.push(zPath + " yok (dosya kontrolü module_files adımında)");
    } else if (!ctx.zygiskHashOk) {
      parts.push(zPath + " SHA-256 eşleşmiyor (module_files adımına bakın)");
    } else {
      parts.push(zPath + " SHA-256 eşleşiyor (" + ctx.zygiskActualSha.slice(0, 12) + "…)");
    }
    if (!targetPresent) {
      parts.push("target.conf yok: Zygisk etkisiz");
    } else if (!targets.length) {
      parts.push("target.conf var ama hedef yok: Zygisk etkisiz");
    } else {
      parts.push("target.conf hedefleri: " + targets.join(", "));
    }
    parts.push(hookPresent ? "hook.conf var" : "hook.conf yok");
    if (logState === "unavailable") {
      parts.push("logcat kullanılamıyor");
    } else if (logState === "empty") {
      parts.push("son tr1inj_zygisk logu yok");
    } else {
      parts.push("son tr1inj_zygisk logu: " + logLines.length + " satır");
    }
    var status = "info";
    if (targetPresent && targets.length && logState === "unavailable") status = "warn";
    return { status: status, detail: parts.join("; "), output: r.out };
  }

  async function stepPreinit() {
    var cmd = "cat " + sq(moduleDir + "/preinit/preinit.conf") + " 2>&1";
    var r = await execCapture(cmd);
    var content = r.out.trim();
    if (r.rc === 0) {
      var loaderLine = (content.match(/^\s*exec\??\s+.*\bbin\/lkmloader\b.*$/m) || [""])[0].trim();
      if (loaderLine && content.indexOf("kmod/tr1inj_proto.ko") !== -1) {
        return {
          status: "pass",
          detail: "preinit.conf: " + (META.loadMethod || "lkmloader") + " yükleme satırı: " + loaderLine,
          output: content
        };
      }
      if (content.indexOf("insmod") !== -1) {
        return {
          status: "warn",
          detail: "preinit.conf eski insmod satırı içeriyor; lkmloader satırı yok",
          output: content
        };
      }
    }
    return { status: "fail", detail: "preinit.conf okunamadı veya lkmloader yükleme satırı yok", output: content };
  }

  async function stepDmesg() {
    var r = await execCapture("dmesg 2>&1");
    if (r.rc !== 0 && !r.out) {
      return { status: "warn", detail: "dmesg okunamadı (rc=" + r.rc + ")", output: r.out };
    }
    var all = r.out.split("\n");
    var trLines = all.filter(function (l) { return /tr1inj_proto/i.test(l) && !/loading out-of-tree/i.test(l); });
    var loaderLines = all.filter(function (l) { return /lkmloader|ksu_preinit.*\[tr1inj_proto\]|loader:/i.test(l); });
    var loaderRetry = loaderLines.filter(function (l) { return /retrying with kernel-required vermagic/i.test(l); });
    var loaderFail = loaderLines.filter(function (l) {
      if (/retrying with kernel-required vermagic/i.test(l)) return false;
      if (/ksu_preinit.*\[tr1inj_proto\].*\bexec\b.*\bok\b/i.test(l) || /ksu_preinit.*\[tr1inj_proto\]:\s*(start|done)\s*$/i.test(l)) return false;
      return /unresolved symbol|loader:\s*(open|read|cannot|invalid|memfd|seal|reopen|finit_module|init_module|ELF|symbol|unsupported|ENOEXEC|vermagic|error|failed|denied|not permitted)|exec\s+bin\/lkmloader\s+exited with [1-9]|exited with [1-9]|killed by signal|timed out|abort module|syntax error|too long|loader:.*Operation not permitted/i.test(l);
    });
    var errRe = /disagrees about version|version magic|Unknown symbol|module verification|no symbol version|no extended symbol version|invalid module format|Exec format error|Protected symbol|insmod.*failed/i;
    var errLines = all.filter(function (l) { return errRe.test(l) && /tr1inj|module_layout/i.test(l); });
    var bugLines = all.filter(function (l) {
      return /\bBUG:|\bBUG at\b|\bKernel panic\b|\bOops\b|\bUnable to handle kernel\b/i.test(l);
    });
    var critical = all.filter(function (l) {
      if (/ksu_preinit.*\[tr1inj_proto\]/i.test(l)) {
        if (/retrying with kernel-required vermagic/i.test(l)) return false;
        if (/loader:\s*module_layout CRC set to 0x[0-9a-f]+ from device module/i.test(l)) return false;
        return /loader:|exited with [1-9]|timed out|timeout|failed|error|abort|killed by signal/i.test(l);
      }
      return (/tr1inj_proto/i.test(l) &&
        /(disagrees about version|Unknown symbol|version magic|module verification failed|no symbol version|invalid module format|Exec format error|Protected symbol|insmod.*failed)/i.test(l)) ||
        /tr1inj_proto:.*failed/i.test(l);
    });
    var layoutDisagree = all.filter(function (l) { return /disagrees about version of symbol module_layout/i.test(l); });
    var ready = all.some(function (l) { return /tr1inj_proto: ready/.test(l); });
    var noExt = all.filter(function (l) { return /no extended symbol version for module_layout/i.test(l); });
    var matched = [];
    var seen = {};
    [trLines, loaderLines, loaderFail, loaderRetry, errLines, critical, layoutDisagree, noExt, bugLines].forEach(function (list) {
      list.forEach(function (l) { if (!seen[l]) { seen[l] = true; matched.push(l); } });
    });
    var shown = matched.slice(0, 300);
    var outLines = [];
    outLines.push("dmesg_satir_sayisi=" + all.length);
    outLines.push("tr1inj_satirlari=" + trLines.length);
    outLines.push("lkmloader_satirlari=" + loaderLines.length);
    outLines.push("lkmloader_hata_satirlari=" + loaderFail.length);
    outLines.push("lkmloader_vermagic_retry=" + (loaderRetry.length ? "yes" : "no"));
    outLines.push("kritik_hata_satirlari=" + critical.length);
    outLines.push("bug_satirlari=" + bugLines.length);
    outLines.push("tr1inj_ready=" + (ready ? "yes" : "no"));
    if (noExt.length) {
      outLines.push("not: 'no extended symbol version for module_layout' KernelSU'nun kendi modulunun yuklenmesinden gelir (check_version kabul eder); tr1inj_proto hatasi degildir.");
    }
    outLines.push("=== eslesen satirlar (" + matched.length + " / gosterilen " + shown.length + ") ===");
    outLines.push(shown.join("\n") || "(eşleşen satır yok)");
    if (bugLines.length) {
      outLines.push("=== cekirdek hata satirlari ===");
      outLines.push(bugLines.slice(0, 40).join("\n"));
    }
    var output = outLines.join("\n");
    var status;
    var detail;
    if (layoutDisagree.length) {
      status = "fail";
      detail = "module_layout CRC uyuşmuyor: çekirdek 'disagrees about version of symbol module_layout' diyor (lkmloader kullanılmamış olabilir)";
    } else if (loaderFail.length) {
      status = "fail";
      detail = "lkmloader hatası: " + loaderFail[0].trim().slice(0, 180);
    } else if (critical.length) {
      status = "fail";
      detail = "tr1inj_proto yükleme hatası: " + critical[0].trim().slice(0, 180);
    } else if (bugLines.length) {
      status = "fail";
      detail = "dmesg içinde çekirdek hata satırı var (" + bugLines.length + " satır): " + bugLines[0].trim().slice(0, 140);
    } else if (ctx.loaded && ready) {
      status = "pass";
      detail = "tr1inj_proto: ready görüldü; tr1inj_proto hata satırı yok" +
        (loaderRetry.length ? "; lkmloader vermagic'i düzelterek yükledi" : "");
    } else if (ctx.loaded) {
      status = "warn";
      detail = "modül yüklü; dmesg'de 'tr1inj_proto: ready' bulunamadı (log dönmüş olabilir)";
    } else {
      status = "warn";
      detail = "modül yüklü değil; dmesg'de tr1inj_proto yükleme satırı bulunamadı";
    }
    return { status: status, detail: detail, output: output };
  }

  async function stepConfig() {
    var regex = "^(CONFIG_(" + KEY_CONFIGS.map(function (k) { return k.replace(/^CONFIG_/, ""); }).join("|") + ")=|# CONFIG_(" +
      KEY_CONFIGS.map(function (k) { return k.replace(/^CONFIG_/, ""); }).join("|") + ") is not set)";
    var cmd =
      "CFG=''; SRC=''\n" +
      "if [ -r /proc/config.gz ]; then\n" +
      "  if command -v zcat >/dev/null 2>&1; then CFG=\"$(zcat /proc/config.gz 2>/dev/null)\"; SRC=/proc/config.gz; fi\n" +
      "  if [ -z \"$CFG\" ] && command -v gzip >/dev/null 2>&1; then CFG=\"$(gzip -dc /proc/config.gz 2>/dev/null)\"; SRC=/proc/config.gz; fi\n" +
      "elif [ -r /proc/config ]; then CFG=\"$(cat /proc/config 2>/dev/null)\"; SRC=/proc/config; fi\n" +
      "if [ -z \"$CFG\" ]; then echo CONFIG_UNAVAILABLE; exit 0; fi\n" +
      "echo \"CONFIG_SOURCE=$SRC\"\n" +
      "echo \"$CFG\" | grep -E " + sq(regex) + " || true";
    var r = await execCapture(cmd);
    if (/CONFIG_UNAVAILABLE/.test(r.out)) {
      return { status: "skip", detail: "cihaz /proc/config.gz sunmuyor; config karşılaştırması atlandı", output: r.out };
    }
    var actual = {};
    r.out.split("\n").forEach(function (line) {
      line = line.trim();
      var notSet = line.match(/^# (CONFIG_[A-Za-z0-9_]+) is not set$/);
      if (notSet) { actual[notSet[1]] = "n"; return; }
      if (line.indexOf("CONFIG_") !== 0) return;
      var eq = line.indexOf("=");
      if (eq === -1) return;
      actual[line.slice(0, eq)] = line.slice(eq + 1);
    });
    var expected = META.expectedConfig || {};
    var benignKeys = {
      "CONFIG_TRIM_UNUSED_KSYMS": "derleme ağacı tüm sembolleri dışa aktarır; cihazdaki TRIM_UNUSED_KSYMS=y iken de lkmloader sembolleri /proc/kallsyms adresleriyle bağlar",
      "CONFIG_MODULE_SIG_PROTECT_LIST": "derleme ağacında korumalı modül listesi boş; cihazdaki liste yalnızca stok imzalı modüller içindir, lkmloader ile yüklenen modülü engellemez"
    };
    var mismatches = [];
    var benign = [];
    var missing = 0;
    Object.keys(expected).forEach(function (key) {
      if (actual[key] === undefined) { missing++; return; }
      if (actual[key] !== expected[key]) {
        var diffLine = key + ": ZIP beklenen " + expected[key] + ", cihaz " + actual[key];
        if (benignKeys[key]) benign.push(diffLine + " (" + benignKeys[key] + ")");
        else mismatches.push(diffLine);
      }
    });
    var outLines = [];
    outLines.push("config_source=" + (/CONFIG_SOURCE=(\S+)/.exec(r.out) || [])[1]);
    outLines.push("karsilastirilan_anahtar=" + Object.keys(expected).length + ", fark=" + mismatches.length + ", bilinen_fark=" + benign.length + ", okunamayan=" + missing);
    if (mismatches.length) {
      outLines.push("=== config farklari ===");
      outLines.push(mismatches.join("\n"));
    }
    if (benign.length) {
      outLines.push("=== bilinen config farklari ===");
      outLines.push(benign.join("\n"));
    }
    outLines.push("=== cihaz config (secili) ===");
    outLines.push(r.out);
    var output = outLines.join("\n");
    if (mismatches.length) {
      return { status: "fail", detail: "çekirdek config farkı (" + mismatches.length + "): " + mismatches[0], output: output };
    }
    if (benign.length) {
      return { status: "warn", detail: "bilinen " + benign.length + " config farkı (lkmloader kapsamında engel değil): " + benign[0], output: output };
    }
    if (missing > 0) {
      return { status: "warn", detail: "config okunamadı: " + missing + " anahtar bulunamadı", output: output };
    }
    return {
      status: "pass",
      detail: Object.keys(expected).length + " yapılandırma anahtarı ZIP'teki beklenen değerlerle uyumlu",
      output: output
    };
  }

  async function stepParams() {
    if (!ctx.loaded) {
      return { status: "skip", detail: "modül yüklü değil; parametreler okunamadı", output: "" };
    }
    var cmd =
      "echo '--- parameters ---'\n" +
      "ls -1 /sys/module/tr1inj_proto/parameters 2>&1 || true\n" +
      "echo '--- values ---'\n" +
      "for p in debug hide_lost; do if [ -r /sys/module/tr1inj_proto/parameters/$p ]; then echo \"$p=$(cat /sys/module/tr1inj_proto/parameters/$p 2>/dev/null)\"; fi; done\n" +
      "echo '--- test params ---'\n" +
      "for p in force_tw_fail pre_lock_delay_ms lock_hold_ms post_unlock_delay_ms; do [ -e /sys/module/tr1inj_proto/parameters/$p ] && echo \"TEST_PARAM $p\"; done\n" +
      "echo '--- end ---'";
    var r = await execCapture(cmd);
    var testParams = r.out.split("\n").filter(function (l) { return l.indexOf("TEST_PARAM ") === 0; });
    ctx.testBuild = testParams.length > 0;
    if (ctx.testBuild) {
      return {
        status: "warn",
        detail: "test build (TR1INJ_TESTING=1): test parametreleri var (" + testParams.map(function (l) { return l.slice(11); }).join(", ") + ")",
        output: r.out
      };
    }
    return {
      status: "info",
      detail: "prod build: test parametreleri (force_tw_fail, pre_lock_delay_ms, lock_hold_ms, post_unlock_delay_ms) yok",
      output: r.out
    };
  }

  async function stepDeviceLayout() {
    var expected = expectedLayout();
    if (!expected) {
      return { status: "skip", detail: "meta.js içinde module_layout CRC yok", output: "" };
    }
    var bin = moduleDir + "/webroot/bin/tr1inj_check";
    var cmd =
      "BIN=" + sq(bin) + "\n" +
      "if [ ! -f \"$BIN\" ]; then echo 'BIN_MISSING'; exit 0; fi\n" +
      "KO=''\n" +
      "for d in /vendor/lib/modules /vendor_dlkm/lib/modules /system/lib/modules /odm/lib/modules /vendor/lib/modules/6.12; do\n" +
      "  [ -d \"$d\" ] || continue\n" +
      "  for f in \"$d\"/*.ko; do [ -f \"$f\" ] && { KO=\"$f\"; break; }; done\n" +
      "  [ -n \"$KO\" ] && break\n" +
      "done\n" +
      "if [ -z \"$KO\" ]; then KO=\"$(find /vendor/lib/modules /vendor_dlkm/lib/modules /system/lib/modules /odm/lib/modules -name '*.ko' -type f 2>/dev/null | head -n 1)\"; fi\n" +
      "if [ -z \"$KO\" ]; then echo 'STOCK_KO_NONE'; exit 0; fi\n" +
      "echo \"STOCK_KO=$KO\"\n" +
      "chmod 0755 \"$BIN\" 2>/dev/null || true\n" +
      "OUT=\"$(\"$BIN\" layout \"$KO\" 2>&1)\"; rc=$?\n" +
      "if [ \"$rc\" != 0 ]; then\n" +
      "  cp -f \"$BIN\" /data/local/tmp/tr1inj_check 2>/dev/null && chmod 0755 /data/local/tmp/tr1inj_check 2>/dev/null && OUT=\"$(/data/local/tmp/tr1inj_check layout \"$KO\" 2>&1)\"; rc=$?\n" +
      "fi\n" +
      "echo \"$OUT\"\n" +
      "echo \"LAYOUT_RC=$rc\"";
    var r = await execCapture(cmd);
    if (/BIN_MISSING/.test(r.out)) {
      return { status: "skip", detail: "webroot/bin/tr1inj_check yok; stok .ko CRC'si okunamadı", output: r.out };
    }
    if (/STOCK_KO_NONE/.test(r.out)) {
      return { status: "skip", detail: "cihazda okunabilir stok kernel modülü (.ko) bulunamadı", output: r.out };
    }
    var m = r.out.match(/module_layout=(0x[0-9a-fA-F]{8})/);
    if (!m) {
      return { status: "warn", detail: "stok .ko'nun module_layout CRC'si okunamadı", output: r.out };
    }
    var deviceLayout = m[1].toLowerCase();
    var koPath = (r.out.match(/STOCK_KO=(.+)/) || [])[1] || "";
    if (deviceLayout === expected) {
      return {
        status: "pass",
        detail: "cihazdaki stok .ko module_layout=" + deviceLayout + " (ZIP ile aynı)",
        output: koPath + "\n" + r.out
      };
    }
    return {
      status: "warn",
      detail: "cihazdaki stok .ko module_layout=" + deviceLayout + ", ZIP'teki .ko=" + expected +
        "; lkmloader cihazdaki CRC'yi module kayıtlarına yazıp yükler",
      output: koPath + "\n" + r.out
    };
  }

  async function stepFunctional() {
    if (!ctx.loaded) {
      return { status: "skip", detail: "modül yüklü değil; fonksiyonel testler çalıştırılamaz", output: "" };
    }
    var kmiName = (ctx.kmi && ctx.kmi.kmi) ? ctx.kmi.kmi : "android16-6.12";
    var runner = moduleDir + "/webroot/bin/tr1inj_runner";
    var koPath = moduleDir + "/preinit/kmod/tr1inj_proto.ko";
    var cmd =
      "BIN=" + sq(runner) + "\n" +
      "KO=" + sq(moduleDir + "/preinit/kmod/tr1inj_proto.ko") + "\n" +
      "if [ ! -f \"$KO\" ]; then KO=" + sq(moduleDir + "/ko/" + kmiName + "/tr1inj_proto.ko") + "; fi\n" +
      "if [ ! -f \"$BIN\" ]; then echo 'BIN_MISSING'; exit 127; fi\n" +
      "if [ -f \"$KO\" ]; then export TR1INJ_MODULE_PATH=\"$KO\"; fi\n" +
      "chmod 0755 \"$BIN\" 2>/dev/null || true\n" +
      "run_it() { if command -v timeout >/dev/null 2>&1; then timeout 120 \"$1\" device-smoke; else \"$1\" device-smoke; fi; }\n" +
      "run_it \"$BIN\"; rc=$?\n" +
      "if [ \"$rc\" = 126 ] || [ \"$rc\" = 127 ]; then\n" +
      "  echo 'fallback: /data/local/tmp'\n" +
      "  cp -f \"$BIN\" /data/local/tmp/tr1inj_runner 2>/dev/null && chmod 0755 /data/local/tmp/tr1inj_runner 2>/dev/null\n" +
      "  DIR=\"$(dirname \"$BIN\")\"\n" +
      "  if [ -f \"$DIR/tr1inj_check\" ]; then cp -f \"$DIR/tr1inj_check\" /data/local/tmp/tr1inj_check 2>/dev/null && chmod 0755 /data/local/tmp/tr1inj_check 2>/dev/null; fi\n" +
      "  if [ -x /data/local/tmp/tr1inj_runner ]; then run_it /data/local/tmp/tr1inj_runner; rc=$?; fi\n" +
      "fi\n" +
      "exit $rc";
    var r = await execCapture(cmd);
    if (/BIN_MISSING/.test(r.out)) {
      return { status: "skip", detail: "webroot/bin/tr1inj_runner yok (ZIP eski olabilir); fonksiyonel test çalıştırılamadı", output: r.out };
    }
    if (r.rc === 0) {
      return {
        status: "pass",
        detail: "device-smoke geçti: Normal, ProcPaths, ProcPaths2 (prod build)" +
          (META.buildType === "testing" ? "; test-only senaryolar çalıştırılmadı" : ""),
        output: r.out
      };
    }
    var fails = r.out.split("\n").filter(function (l) { return /^FAIL /.test(l.trim()); });
    return {
      status: "fail",
      detail: "device-smoke rc=" + r.rc + (fails.length ? ": " + fails[0].trim().slice(0, 180) : ""),
      output: r.out
    };
  }

  async function stepScope() {
    var testOnly = "TR1INJ_TESTING=1 gerektiren senaryolar (force_tw_fail, execrace-stale, execrace-cb, hold/unmap/exec) bu ZIP'te çalıştırılmaz. " +
      "WebUI'deki fonksiyonel test prod build ile uyumlu Normal/ProcPaths/ProcPaths2 akışını dener.";
    if (ctx.testBuild) {
      testOnly += " Bu modül test build'i olarak algılandı; yine de WebUI güvenli prod akışını çalıştırır.";
    }
    if (META.buildType === "testing") {
      testOnly += " ZIP meta bilgisi buildType=testing.";
    }
    return { status: "info", detail: testOnly, output: "" };
  }

  async function runAll() {
    if (running) return;
    if (!hasBridge()) {
      showBridgeMissing();
      return;
    }
    running = true;
    setButtonsDisabled(true);
    setNote("Testler çalışıyor…", "");
    results = extraResults.slice();
    ctx = {};
    renderMeta();
    renderResults();
    renderLog();
    updateSummary();

    await runStep("device", "Cihaz ve çekirdek bilgisi", stepDevice);
    await runStep("release", "Çekirdek release karşılaştırması", stepRelease);
    await runStep("module_loaded", "Modül yüklü mü? (/proc/modules, /dev/tr1inj, lsmod)", stepModuleLoaded);
    await runStep("module_files", "Modül dosyaları, lkmloader, webroot ve SHA-256", stepModuleFiles);
    await runStep("zygisk", "Zygisk teşhisi (target.conf, hook.conf, logcat)", stepZygisk);
    await runStep("preinit", "preinit.conf ve lkmloader yükleme yolu", stepPreinit);
    await runStep("dmesg", "dmesg: tr1inj_proto, lkmloader ve yükleme hataları", stepDmesg);
    await runStep("config", "Çekirdek config karşılaştırması (/proc/config.gz)", stepConfig);
    await runStep("params", "Modül parametreleri ve build türü", stepParams);
    await runStep("device_layout", "Cihazdaki stok .ko module_layout CRC'si", stepDeviceLayout);
    await runStep("functional", "Fonksiyonel testler (tr1inj_runner device-smoke)", stepFunctional);
    await runStep("scope", "Test kapsamı ve TR1INJ_TESTING sınırı", stepScope);

    running = false;
    setButtonsDisabled(false);
    renderMeta();
    var failCount = results.filter(function (r) { return r.status === "fail"; }).length;
    setNote(failCount ? "Testler tamamlandı; " + failCount + " adım kaldı. Log'u kopyalayıp paylaşın." :
      "Testler tamamlandı. Log'u kopyalayıp paylaşın.", failCount ? "err" : "ok");
    renderLog();
  }

  function setButtonsDisabled(disabled) {
    $("btn-run").disabled = disabled;
    $("btn-load").disabled = disabled || (ctx.loaded === true);
  }

  async function tryLoader() {
    if (running) return;
    if (!hasBridge()) { showBridgeMissing(); return; }
    running = true;
    setButtonsDisabled(true);
    setNote("lkmloader deneniyor…", "");
    var kmiName = (ctx.kmi && ctx.kmi.kmi) ? ctx.kmi.kmi :
      ((META.kmis && META.kmis[0] && META.kmis[0].kmi) || "android16-6.12");
    var cmd =
      "MODDIR=" + sq(moduleDir) + "\n" +
      "KO=\"$MODDIR/preinit/kmod/tr1inj_proto.ko\"\n" +
      "if [ ! -f \"$KO\" ]; then KO=\"$MODDIR/ko/" + kmiName + "/tr1inj_proto.ko\"; fi\n" +
      "LOADER=\"$MODDIR/" + loaderPath() + "\"\n" +
      "if [ ! -f \"$KO\" ]; then echo 'KO_MISSING'; exit 127; fi\n" +
      "if [ ! -f \"$LOADER\" ]; then echo 'LOADER_MISSING'; exit 127; fi\n" +
      "echo \"lkmloader $KO\"\n" +
      "chmod 0755 \"$LOADER\" 2>/dev/null || true\n" +
      "\"$LOADER\" \"$KO\" 2>&1; lrc=$?\n" +
      "if [ \"$lrc\" = 126 ] || [ \"$lrc\" = 127 ]; then\n" +
      "  echo 'fallback: /data/local/tmp'\n" +
      "  cp -f \"$LOADER\" /data/local/tmp/tr1inj_lkmloader 2>/dev/null && chmod 0755 /data/local/tmp/tr1inj_lkmloader 2>/dev/null\n" +
      "  if [ -x /data/local/tmp/tr1inj_lkmloader ]; then /data/local/tmp/tr1inj_lkmloader \"$KO\" 2>&1; lrc=$?; fi\n" +
      "fi\n" +
      "echo \"lkmloader_rc=$lrc\"\n" +
      "dmesg 2>/dev/null | tail -n 100 | grep -E 'tr1inj_proto|lkmloader|loader:|module_layout|version magic|Unknown symbol|module verification' || true\n" +
      "exit $lrc";
    var r = await execCapture(cmd);
    var m = r.out.match(/lkmloader_rc=(\d+)/);
    var lrc = m ? parseInt(m[1], 10) : r.rc;
    var missing = /LOADER_MISSING/.test(r.out) ? "lkmloader dosyası yok" :
      (/KO_MISSING/.test(r.out) ? ".ko dosyası yok" : "");
    var res = {
      id: "manual_lkmloader",
      title: "Manuel lkmloader denemesi",
      status: lrc === 0 ? "pass" : "fail",
      detail: lrc === 0 ? "lkmloader başarılı; modül yüklendi" :
        (missing ? missing + " (rc=" + lrc + ")" : "lkmloader başarısız (rc=" + lrc + "); dmesg çıktısına bakın"),
      output: r.out
    };
    extraResults = [res];
    running = false;
    setNote(lrc === 0 ? "lkmloader başarılı; teşhis testleri yeniden çalıştırılıyor…" : "lkmloader başarısız; teşhis testleri yeniden çalıştırılıyor…", lrc === 0 ? "ok" : "err");
    await runAll();
  }

  async function copyLog() {
    var text = buildLog();
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
        setNote("Log panoya kopyalandı.", "ok");
        ksuToast("Log kopyalandı");
        return;
      }
      throw new Error("clipboard API yok");
    } catch (err) {
      try {
        var area = $("log-text");
        area.focus();
        area.select();
        area.setSelectionRange(0, area.value.length);
        var ok = document.execCommand("copy");
        if (ok) {
          setNote("Log panoya kopyalandı.", "ok");
          ksuToast("Log kopyalandı");
        } else {
          setNote("Otomatik kopyalama başarısız; log alanını uzun basıp kopyalayın.", "err");
        }
      } catch (err2) {
        setNote("Otomatik kopyalama başarısız; log alanını uzun basıp kopyalayın.", "err");
      }
    }
  }

  function b64EncodeUtf8(text) {
    var bytes = new TextEncoder().encode(text);
    var binary = "";
    var chunk = 0x8000;
    for (var i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  async function saveLog() {
    var text = buildLog();
    var path = moduleDir + "/last-report.log";
    var saved = false;
    if (hasBridge()) {
      try {
        var b64 = b64EncodeUtf8(text);
        var cmd = "OUT=" + sq(path) + "\n" +
          "printf '%s' '" + b64 + "' | base64 -d > \"$OUT\" 2>/dev/null || printf '%s' '" + b64 + "' | toybox base64 -d > \"$OUT\" 2>/dev/null\n" +
          "if [ -f \"$OUT\" ]; then echo \"SAVED $OUT $(wc -c < \"$OUT\" | tr -d ' ')\"; else echo SAVE_FAILED; fi";
        var r = await execCapture(cmd);
        if (/SAVED /.test(r.out)) {
          saved = true;
          setNote("Log cihaza kaydedildi: " + path + ". Dosyayı paylaşmak için bu yolu kullanabilirsiniz.", "ok");
        } else {
          setNote("Cihaz dosyasına kaydetme başarısız: " + r.out.slice(0, 120), "err");
        }
      } catch (err) {
        setNote("Cihaz dosyasına kaydetme hatası: " + err.message, "err");
      }
    }
    try {
      var blob = new Blob([text], { type: "text/plain;charset=utf-8" });
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = "tr1inj_proto-webui-report.txt";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
      if (!saved) setNote("Log indirme başlatıldı: tr1inj_proto-webui-report.txt", "ok");
    } catch (err3) {
      if (!saved) setNote("İndirme başlatılamadı: " + err3.message, "err");
    }
  }

  function showBridgeMissing() {
    if (!bridgeWarned) {
      bridgeWarned = true;
      var res = {
        id: "bridge",
        title: "KernelSU WebUI köprüsü",
        status: "fail",
        detail: "window.ksu bulunamadı. Bu sayfa yalnızca KernelSU/KazeSU yöneticisindeki tr1inj_proto modül kartından 'WebUI' ile açılmalıdır.",
        output: ""
      };
      results = [res];
      updateSummary();
      renderResults();
      renderLog();
      setNote("KernelSU köprüsü yok. Sayfayı modül kartından açın.", "err");
    }
  }

  function init() {
    initModuleInfo();
    renderMeta();
    $("btn-run").addEventListener("click", function () { runAll(); });
    $("btn-load").addEventListener("click", function () { tryLoader(); });
    $("btn-copy").addEventListener("click", function () { copyLog(); });
    $("btn-save").addEventListener("click", function () { saveLog(); });
    renderResults();
    updateSummary();
    renderLog();
    if (!hasBridge()) {
      showBridgeMissing();
    } else {
      runAll();
    }
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      deriveKmi: deriveKmi,
      expectedKmis: expectedKmis,
      releaseMatchesKmi: releaseMatchesKmi
    };
    return;
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();

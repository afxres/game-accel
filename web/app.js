/* GA Observer web UI.  Vanilla JS, no build step, no external assets. */
(function () {
  "use strict";

  const core = window.GAObserverCore;
  if (!core) {
    throw new Error("GAObserverCore missing: /core.js must load before /app.js");
  }
  const {
    fmtRateMbps,
    fmtBps,
    fmtPct,
    fmtMs,
    fmtMs2,
    fmtBytes,
    fmtCpu,
    fmtUptime,
    formatChartTime,
    formatChartValue,
    nearestPointIndex,
    formatLogTime,
    compileLogFilter,
    interpolate,
    pickMessage,
    glossarySearchText,
    formatDetailValue,
    upsertChartPoint,
    bootChanged,
    pointFromSnapshot,
  } = core;

  const TOKEN = new URLSearchParams(window.location.search).get("token") || "";
  const GLOSSARY_GROUPS = ["ui", "carrier", "link", "tcp", "relay", "fec", "other"];

  const state = {
    build: "",
    proto: 0,
    boot: 0,
    historyS: 600,
    logLines: 2000,
    instances: [],
    selectedId: null,
    selectedWorker: 0,
    snap: null,
    snapJson: "",
    status: {},
    history: [], // array of {worker, points:[[...]]}
    windowS: 300,
    paused: false,
    logs: [],
    logSeq: 0,
    logPaused: false,
    logFilter: "",
    logRegex: false,
    pendingLogs: [],
    logFlushScheduled: false,
    snapScheduled: false,
    detailKey: "",
    detailNodes: new Map(),
    instancesSig: "",
    snapSource: null,
    logSource: null,
    refreshTimer: null,
    historyRetryTimer: null,
    assetError: "",
    i18n: {
      locales: ["zh-CN", "en"],
      defaultLocale: "en",
      messages: {},
    },
    glossary: {
      version: 0,
      terms: {},
    },
    locale: "en",
    settings: {
      theme: "auto",
      language: "auto",
      timeFormat: "auto",
      font: "mono",
      fontCustom: "",
      fontSize: 14,
    },
    chartDefs: [
      {
        key: "link",
        titleKey: "chart.link.title",
        unit: "Mbps",
        series: [
          { term: "link_rate_bps", idx: 1, color: "--series-1" },
          { term: "tx_mbps", idx: 4, color: "--series-4" },
          { term: "rx_mbps", idx: 5, color: "--series-2" },
        ],
      },
      {
        key: "budgets",
        titleKey: "chart.budgets.title",
        unit: "Mbps",
        series: [
          { term: "link_rate_bps", idx: 1, color: "--series-1" },
          { term: "tcp_budget_bps", idx: 2, color: "--series-3" },
          { term: "udp_cap_bps", idx: 3, color: "--series-2" },
        ],
      },
      {
        key: "loss",
        titleKey: "chart.loss.title",
        unit: "%",
        series: [
          { term: "ploss_pct", idx: 9, color: "--series-3" },
          { term: "closs_pct", idx: 10, color: "--series-1" },
          { term: "hbloss_pct", idx: 11, color: "--series-2" },
        ],
      },
      {
        key: "rtt",
        titleKey: "chart.rtt.title",
        unit: "ms",
        series: [
          { term: "rtt_ms", idx: 6, color: "--series-3" },
          { term: "rtt_thr_ms", idx: 8, color: "--series-4" },
          { term: "rtt_base_ms", idx: 7, color: "--series-1" },
        ],
      },
    ],
    hiddenSeries: {},
    chartHover: null,
    chartModalKey: null,
  };

  const $ = (id) => document.getElementById(id);

  let tipTarget = null;
  let tipPinned = false;

  function apiUrl(path) {
    if (!TOKEN) {
      return path;
    }
    return path + (path.indexOf("?") >= 0 ? "&" : "?") + "token=" + encodeURIComponent(TOKEN);
  }

  function fetchJson(path) {
    return fetch(apiUrl(path), {
      headers: TOKEN ? { "X-Ga-Token": TOKEN } : {},
      cache: "no-store",
    }).then((resp) => {
      if (!resp.ok) {
        return resp.text().then((txt) => {
          let msg = txt;
          try {
            msg = JSON.parse(txt).error || txt;
          } catch (_) {}
          throw new Error("HTTP " + resp.status + ": " + msg);
        });
      }
      return resp.json();
    });
  }

  function escapeHtml(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  function localeOrder() {
    return [state.locale, state.i18n.defaultLocale, "en", "zh-CN"];
  }

  function lookupMessage(key) {
    return pickMessage(state.i18n.messages || {}, localeOrder(), key);
  }

  function t(key, vars, fallback) {
    let msg = lookupMessage(key);
    if (msg === null) {
      msg = fallback !== undefined ? fallback : key;
    }
    return interpolate(msg, vars);
  }

  function resolveLocale() {
    const pref = state.settings.language || "auto";
    const nav = String((navigator.languages && navigator.languages[0]) || navigator.language || "");
    const messages = state.i18n.messages || {};
    return core.resolveLocale(
      pref,
      nav,
      state.i18n.locales,
      state.i18n.defaultLocale,
      Object.keys(messages).length > 0
    );
  }

  function applyStaticI18n() {
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const msg = lookupMessage(el.getAttribute("data-i18n"));
      if (msg !== null) {
        el.textContent = msg;
      }
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const msg = lookupMessage(el.getAttribute("data-i18n-placeholder"));
      if (msg !== null) {
        el.setAttribute("placeholder", msg);
      }
    });
  }

  function termEntry(key) {
    const terms = state.glossary.terms || {};
    return terms[key] || null;
  }

  function termName(key) {
    return core.termName(key, termEntry(key), localeOrder());
  }

  function termAbbr(key) {
    return core.termAbbr(key, termEntry(key), localeOrder());
  }

  function termFull(key) {
    return core.termFull(key, termEntry(key), localeOrder());
  }

  function termHelp(key) {
    return core.termHelp(key, termEntry(key), localeOrder());
  }

  function termData(key) {
    if (!termEntry(key)) return "";
    return ' data-term="' + escapeHtml(key) + '" tabindex="0"';
  }

  function statusText(v) {
    const raw = v || "unknown";
    const key = "value." + raw;
    return lookupMessage(key) !== null ? t(key) : raw;
  }

  function roleText(v) {
    if (v === "client" || v === "server") return t("value.role." + v);
    return v || t("value.unknown");
  }

  function nowMs() {
    return Date.now();
  }

  function loadSettings() {
    try {
      const raw = window.localStorage.getItem("ga-observer-settings");
      if (raw) {
        const parsed = JSON.parse(raw);
        Object.assign(state.settings, parsed || {});
      }
    } catch (_) {}
    if (["auto", "light", "dark"].indexOf(state.settings.theme) < 0) {
      state.settings.theme = "auto";
    }
    if (["auto", "zh-CN", "en"].indexOf(state.settings.language) < 0) {
      state.settings.language = "auto";
    }
    if (["auto", "24h", "12h"].indexOf(state.settings.timeFormat) < 0) {
      state.settings.timeFormat = "auto";
    }
    if (["mono", "system", "serif", "custom"].indexOf(state.settings.font) < 0) {
      state.settings.font = "mono";
    }
    const size = Number(state.settings.fontSize);
    state.settings.fontSize = isFinite(size) ? Math.min(20, Math.max(11, Math.round(size))) : 14;
    const qTheme = new URLSearchParams(window.location.search).get("theme");
    if (qTheme === "light" || qTheme === "dark" || qTheme === "auto") {
      state.settings.theme = qTheme;
    }
    applyTheme();
    applyFont();
    syncSettingsControls();
  }

  function saveSettings() {
    try {
      window.localStorage.setItem("ga-observer-settings", JSON.stringify(state.settings));
    } catch (_) {}
  }

  function applyTheme() {
    const mode = state.settings.theme;
    let resolved = mode;
    if (mode === "auto") {
      resolved = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    }
    document.documentElement.setAttribute("data-theme", resolved);
    const modeFb = mode.charAt(0).toUpperCase() + mode.slice(1);
    const modeLabel = t("theme." + mode, null, modeFb);
    $("theme-toggle").textContent = t("theme.button", { mode: modeLabel }, "Theme: " + modeFb);
  }

  function applyFont() {
    const fonts = {
      mono: 'ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace',
      system: 'system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif',
      serif: 'Georgia, "Times New Roman", "Noto Serif", serif',
    };
    let family = fonts.mono;
    if (state.settings.font === "system") family = fonts.system;
    else if (state.settings.font === "serif") family = fonts.serif;
    else if (state.settings.font === "custom" && state.settings.fontCustom.trim()) {
      family = state.settings.fontCustom.trim();
    }
    document.documentElement.style.setProperty("--font-ui", family);
    document.documentElement.style.setProperty("--font-size", state.settings.fontSize + "px");
    $("font-size-value").textContent = state.settings.fontSize + "px";
  }

  function applySettings() {
    applyTheme();
    applyFont();
    // Canvas colors depend on theme tokens.
    window.requestAnimationFrame(() => renderAllCharts());
  }

  function applyLanguage() {
    state.locale = resolveLocale();
    document.documentElement.setAttribute("lang", state.locale);
    hideTip();
    clearChartHover();
    applyStaticI18n();
    applyTheme();
    applyFont();
    syncSettingsControls();
    buildChartCards();
    if (state.chartModalKey) {
      renderChartModalChrome();
    }
    $("log-pause").textContent = t(state.logPaused ? "logs.resume" : "logs.pause");
    $("log-pause").classList.toggle("active", state.logPaused);
    if (!$("glossary-overlay").classList.contains("hidden")) {
      renderGlossary();
    }
    renderInstanceList();
    renderSummary();
    renderFocus();
    renderWorkerTabs();
    renderDetail(true);
    renderLogs();
    renderAllCharts();
  }

  function syncSettingsControls() {
    $("setting-theme").value = state.settings.theme;
    $("setting-language").value = state.settings.language;
    $("setting-time-format").value = state.settings.timeFormat;
    $("setting-font").value = state.settings.font;
    $("setting-font-custom").value = state.settings.fontCustom || "";
    $("setting-font-size").value = String(state.settings.fontSize);
    $("custom-font-wrap").classList.toggle("hidden", state.settings.font !== "custom");
    $("font-size-value").textContent = state.settings.fontSize + "px";
    $("chart-window").value = String(state.windowS);
    $("setting-window").value = String(state.windowS);
  }

  function bindSettings() {
    $("theme-toggle").addEventListener("click", () => {
      const order = ["auto", "light", "dark"];
      const idx = order.indexOf(state.settings.theme);
      state.settings.theme = order[(idx + 1) % order.length];
      syncSettingsControls();
      saveSettings();
      applySettings();
    });
    $("settings-toggle").addEventListener("click", () => {
      $("settings-panel").classList.toggle("hidden");
    });
    $("setting-theme").addEventListener("change", (e) => {
      state.settings.theme = e.target.value;
      syncSettingsControls();
      saveSettings();
      applySettings();
    });
    $("setting-language").addEventListener("change", (e) => {
      state.settings.language = e.target.value;
      saveSettings();
      applyLanguage();
    });
    $("setting-time-format").addEventListener("change", (e) => {
      state.settings.timeFormat = e.target.value;
      saveSettings();
      renderLogs();
    });
    $("setting-font").addEventListener("change", (e) => {
      state.settings.font = e.target.value;
      syncSettingsControls();
      saveSettings();
      applySettings();
    });
    $("setting-font-custom").addEventListener("input", (e) => {
      state.settings.fontCustom = e.target.value;
      saveSettings();
      applyFont();
    });
    $("setting-font-size").addEventListener("input", (e) => {
      state.settings.fontSize = Number(e.target.value) || 14;
      $("font-size-value").textContent = state.settings.fontSize + "px";
      saveSettings();
      applyFont();
    });
    const onWindowChange = (e) => {
      state.windowS = Number(e.target.value) || 300;
      syncSettingsControls();
      loadHistory();
    };
    $("chart-window").addEventListener("change", onWindowChange);
    $("setting-window").addEventListener("change", onWindowChange);
    if (window.matchMedia) {
      const mq = window.matchMedia("(prefers-color-scheme: dark)");
      if (mq.addEventListener) {
        mq.addEventListener("change", () => {
          if (state.settings.theme === "auto") applyTheme();
        });
      }
    }
    window.addEventListener("languagechange", () => {
      if (state.settings.language === "auto") applyLanguage();
    });
  }

  function selectedInstance() {
    return state.instances.find((i) => i.id === state.selectedId) || null;
  }

  function statusClass(status) {
    if (status === "online") return "online";
    if (status === "error") return "error";
    if (status === "disabled" || status === "offline") return "disabled";
    return "";
  }

  function renderInstanceList() {
    const list = $("instance-list");
    $("instance-count").textContent = t("nav.count", { n: state.instances.length });
    if (!state.instances.length) {
      list.innerHTML = '<li class="empty-state">' + escapeHtml(t("nav.empty")) + "</li>";
      return;
    }
    const items = state.instances.map((inst) => {
      const selected = inst.id === state.selectedId ? " selected" : "";
      const role = inst.role || "unknown";
      const badges = [];
      if (inst.remote) {
        badges.push('<span class="badge remote">' + escapeHtml(t("badge.remote")) + "</span>");
      }
      if (role === "server") {
        badges.push('<span class="badge server">' + escapeHtml(t("badge.server")) + "</span>");
      }
      const sub = [];
      if (inst.remote && inst.via) sub.push(t("instance.via", { via: inst.via }));
      if (inst.pid) sub.push("pid " + inst.pid);
      if (inst.error) sub.push(inst.error);
      return (
        '<li class="instance-item' +
        selected +
        '" data-id="' +
        escapeHtml(inst.id) +
        '">' +
        '<div class="instance-row">' +
        '<span class="status-dot ' +
        statusClass(inst.status) +
        '" title="' +
        escapeHtml(statusText(inst.status)) +
        '"></span>' +
        '<span class="instance-name">' +
        escapeHtml(inst.name || inst.id) +
        "</span>" +
        badges.join("") +
        "</div>" +
        '<div class="instance-sub">' +
        escapeHtml(sub.join(" · ")) +
        "</div>" +
        "</li>"
      );
    });
    list.innerHTML = items.join("");
    list.querySelectorAll(".instance-item").forEach((el) => {
      el.addEventListener("click", () => selectInstance(el.getAttribute("data-id")));
    });
    const sel = selectedInstance();
    if (sel) {
      const meta = [];
      meta.push(t("meta.id", { v: sel.id }));
      meta.push(t("meta.role", { v: roleText(sel.role) }));
      meta.push(t("meta.status", { v: statusText(sel.status) }));
      if (sel.pid) meta.push(t("meta.pid", { v: sel.pid }));
      if (sel.build) meta.push(t("meta.build", { v: sel.build }));
      if (sel.sample_ms) meta.push(t("meta.sample", { v: sel.sample_ms }));
      if (sel.tcp !== undefined) meta.push(t("meta.tcp", { v: t(sel.tcp ? "meta.on" : "meta.off") }));
      if (sel.socks5_port) meta.push(t("meta.socks5", { v: (sel.socks5_bind || "?") + ":" + sel.socks5_port }));
      if (sel.peer) meta.push(t("meta.peer", { v: sel.peer }));
      if (sel.log_source) meta.push(t("meta.log_source", { v: sel.log_source }));
      if (sel.error) meta.push(t("meta.error", { v: sel.error }));
      $("instance-meta").textContent = meta.join("\n");
    } else {
      $("instance-meta").textContent = "";
    }
  }

  function showBanner(msg) {
    const el = $("banner");
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.classList.remove("hidden");
    el.textContent = msg;
  }

  function resetLogCursor() {
    state.logs = [];
    state.pendingLogs = [];
    state.logSeq = 0;
  }

  function refreshInstances() {
    return fetchJson("/api/instances")
      .then((data) => {
        state.build = data.build || "";
        state.proto = data.proto || 0;
        state.historyS = data.history_s || 600;
        state.logLines = data.log_lines || 2000;
        const boot = Number(data.boot || 0);
        if (bootChanged(state.boot, boot)) {
          resetLogCursor();
          renderLogs();
        }
        if (boot) {
          state.boot = boot;
        }
        $("build-info").textContent = t("build.info", { build: state.build, proto: state.proto });
        state.instances = data.instances || [];
        if (!state.selectedId || !state.instances.some((i) => i.id === state.selectedId)) {
          const preferred =
            state.instances.find((i) => !i.remote && i.online) ||
            state.instances.find((i) => i.online) ||
            state.instances[0] ||
            null;
          if (preferred && preferred.id !== state.selectedId) {
            selectInstance(preferred.id);
          }
        }
        const sig = JSON.stringify(
          state.instances.map((i) => [
            i.id,
            i.name,
            i.role,
            i.remote,
            i.via,
            i.status,
            i.online,
            i.error,
            i.pid,
            i.build,
            i.sample_ms,
            i.workers,
            i.tcp,
            i.socks5_bind,
            i.socks5_port,
            i.peer,
            i.listen_port,
            i.log_source,
            i.log_error,
          ])
        );
        if (sig !== state.instancesSig) {
          state.instancesSig = sig;
          renderInstanceList();
          renderSummary();
          renderFocus();
        }
        if (state.assetError) {
          showBanner(t("banner.data_error", { err: state.assetError }, "Failed to load UI data: " + state.assetError));
        } else {
          showBanner("");
        }
      })
      .catch((err) => {
        showBanner(t("banner.cannot_reach", { err: err.message }, "Cannot reach observer: " + err.message));
      });
  }

  function closeStreams() {
    if (state.snapSource) {
      state.snapSource.close();
      state.snapSource = null;
    }
    if (state.logSource) {
      state.logSource.close();
      state.logSource = null;
    }
    if (state.historyRetryTimer) {
      window.clearTimeout(state.historyRetryTimer);
      state.historyRetryTimer = null;
    }
  }

  function selectInstance(id) {
    if (!id) return;
    if (state.selectedId === id) return;
    hideTip();
    clearChartHover();
    hideChartTooltip();
    state.selectedId = id;
    state.selectedWorker = 0;
    state.snap = null;
    state.snapJson = "";
    state.history = [];
    state.logs = [];
    state.pendingLogs = [];
    state.logSeq = 0;
    state.logPaused = false;
    state.detailKey = "";
    state.detailNodes.clear();
    $("log-pause").textContent = t("logs.pause");
    $("log-pause").classList.remove("active");
    closeStreams();
    renderInstanceList();
    renderSummary();
    renderFocus();
    renderWorkerTabs();
    renderDetail(true);
    renderLogs();
    renderAllCharts();
    loadHistory();
    openStreams();
  }

  function appendLivePoint(snap) {
    if (!snap || !snap.header || !Array.isArray(snap.slots)) return;
    const n = snap.slots.length;
    while (state.history.length < n) {
      state.history.push({ worker: state.history.length, points: [] });
    }
    while (state.history.length > n) {
      state.history.pop();
    }
    const keepMs = state.historyS * 1000;
    for (let w = 0; w < n; w += 1) {
      const slot = snap.slots[w];
      if (!slot || !slot.active) continue;
      const p = pointFromSnapshot(snap.header, slot, nowMs());
      upsertChartPoint(state.history[w].points, p, keepMs, 7200);
    }
  }

  function loadHistory() {
    const id = state.selectedId;
    if (!id) return;
    if (state.historyRetryTimer) {
      window.clearTimeout(state.historyRetryTimer);
      state.historyRetryTimer = null;
    }
    fetchJson("/api/instances/" + encodeURIComponent(id) + "/history?window=" + state.windowS)
      .then((data) => {
        if (state.selectedId !== id) return;
        state.history = data.workers || [];
        // Seed live chart from current snapshot as well if history is empty.
        if (state.snap && state.snap.header && state.snap.header.instance && state.history.length === 0) {
          appendLivePoint(state.snap);
        }
        const inst = state.instances.find((x) => x.id === id);
        if (inst && inst.remote && data.seeded === false) {
          state.historyRetryTimer = window.setTimeout(loadHistory, 1000);
        }
        renderWorkerTabs();
        renderAllCharts();
      })
      .catch(() => {
        state.historyRetryTimer = window.setTimeout(loadHistory, 2000);
      });
  }

  function openStreams() {
    const id = state.selectedId;
    if (!id) return;
    const base = "/api/instances/" + encodeURIComponent(id);
    const es = new EventSource(apiUrl(base + "/stream"));
    state.snapSource = es;
    es.addEventListener("snapshot", (ev) => {
      if (state.selectedId !== id) return;
      try {
        const raw = JSON.parse(ev.data);
        // monitor JSON is flat (header fields at top level); normalize to the
        // { header, slots } shape used by the render helpers.
        const snap = {
          header: raw,
          slots: Array.isArray(raw.slots) ? raw.slots : [],
        };
        state.snap = snap;
        state.snapJson = ev.data;
        if (snap.slots.length && state.selectedWorker >= snap.slots.length) {
          state.selectedWorker = 0;
        }
        appendLivePoint(snap);
        scheduleSnapshotRender();
        if (state.history.length === 0) {
          loadHistory();
        }
      } catch (_) {}
    });
    es.addEventListener("status", (ev) => {
      if (state.selectedId !== id) return;
      try {
        const st = JSON.parse(ev.data);
        const inst = state.instances.find((x) => x.id === id);
        if (inst) {
          inst.status = st.status;
          inst.error = st.error || "";
          renderInstanceList();
          renderSummary();
          renderFocus();
        }
      } catch (_) {}
    });
    es.onerror = () => {
      // EventSource reconnects automatically.
    };

    const les = new EventSource(apiUrl(base + "/logs/stream?after=0"));
    state.logSource = les;
    les.addEventListener("log", (ev) => {
      if (state.selectedId !== id) return;
      try {
        const item = JSON.parse(ev.data);
        if (item.boot && bootChanged(state.boot, item.boot)) {
          resetLogCursor();
          renderLogs();
        }
        if (item.boot) state.boot = item.boot;
        if (item.seq && item.seq <= state.logSeq) return;
        if (item.seq) state.logSeq = item.seq;
        state.logs.push(item);
        while (state.logs.length > state.logLines) state.logs.shift();
        if (!state.logPaused) {
          state.pendingLogs.push(item);
          while (state.pendingLogs.length > state.logLines) state.pendingLogs.shift();
          scheduleLogFlush();
        }
      } catch (_) {}
    });
  }

  function scheduleSnapshotRender() {
    if (state.snapScheduled) return;
    state.snapScheduled = true;
    window.requestAnimationFrame(() => {
      state.snapScheduled = false;
      renderSummary();
      renderFocus();
      renderWorkerTabs();
      renderDetail(false);
      renderAllCharts();
    });
  }

  function scheduleLogFlush() {
    if (state.logFlushScheduled) return;
    state.logFlushScheduled = true;
    window.requestAnimationFrame(() => flushPendingLogs());
  }

  function currentSlot() {
    if (!state.snap || !state.snap.slots || !state.snap.slots.length) return null;
    const w = Math.min(state.selectedWorker, state.snap.slots.length - 1);
    return state.snap.slots[w] || null;
  }

  function metricLabel(termKey, text, extraClass) {
    const entry = termEntry(termKey);
    const label = text !== undefined ? text : termAbbr(termKey);
    return (
      '<span class="metric-label' +
      (extraClass ? " " + extraClass : "") +
      (entry ? " term-help" : "") +
      '"' +
      termData(termKey) +
      ">" +
      escapeHtml(label) +
      "</span>"
    );
  }

  function statBlock(termKey, value, sub) {
    return (
      '<div class="stat-block">' +
      metricLabel(termKey, termAbbr(termKey), "stat-label") +
      '<span class="stat-value">' +
      escapeHtml(value) +
      '</span><span class="stat-sub">' +
      escapeHtml(sub || "") +
      "</span></div>"
    );
  }

  function miniStat(termKey, value) {
    return (
      '<div class="mini-stat">' +
      metricLabel(termKey, termAbbr(termKey), "mini-label") +
      '<strong class="mini-value">' +
      escapeHtml(value) +
      "</strong></div>"
    );
  }

  function renderSummary() {
    const el = $("summary");
    const inst = selectedInstance();
    const snap = state.snap;
    if (!inst) {
      el.innerHTML = '<div class="overview-panel empty-state">' + escapeHtml(t("summary.select_instance")) + "</div>";
      return;
    }
    const h = snap && snap.header ? snap.header : null;
    const s = h ? currentSlot() || {} : {};
    const statusRaw = inst.status || "unknown";
    const statusCls = statusClass(statusRaw);
    const statusLabel = statusRaw === "online" ? t("summary.live") : statusText(statusRaw);
    const role = h ? h.role : inst.role;
    const badges = ['<span class="badge role">' + escapeHtml(roleText(role)) + "</span>"];
    if (inst.remote) {
      badges.push('<span class="badge remote">' + escapeHtml(t("badge.remote")) + "</span>");
    }
    if (role === "server") {
      badges.push('<span class="badge server">' + escapeHtml(t("badge.server")) + "</span>");
    }
    const pid = h ? h.pid : inst.pid;
    const build = h ? h.build : inst.build;
    const subParts = [
      inst.remote ? t("summary.remote_via", { via: inst.via || "" }) : t("summary.local"),
      t("summary.pid_build", { pid: pid || 0, build: build || "" }),
    ];
    const metaParts = [];
    if (inst.peer) metaParts.push(t("meta.peer", { v: inst.peer }));
    if (inst.socks5_port) {
      metaParts.push(t("meta.socks5", { v: (inst.socks5_bind || "?") + ":" + inst.socks5_port }));
    }
    if (inst.log_source) metaParts.push(t("meta.log_source", { v: inst.log_source }));
    const identity =
      '<div class="overview-identity">' +
      '<div class="overview-title-row">' +
      '<span class="status-pill ' +
      statusCls +
      '"><span class="status-dot ' +
      statusCls +
      '"></span>' +
      escapeHtml(statusLabel) +
      "</span>" +
      '<h2 class="overview-name">' +
      escapeHtml(inst.name || inst.id) +
      "</h2>" +
      badges.join("") +
      "</div>" +
      '<div class="overview-sub">' +
      escapeHtml(subParts.join(" · ")) +
      "</div>" +
      (metaParts.length
        ? '<div class="overview-meta muted small">' + escapeHtml(metaParts.join(" · ")) + "</div>"
        : "") +
      (inst.error ? '<div class="overview-error">' + escapeHtml(inst.error) + "</div>" : "") +
      "</div>";
    let stats = "";
    if (h) {
      stats =
        '<div class="overview-stats">' +
        statBlock(
          "uptime",
          fmtUptime(((h.sampled_ns || 0) - (h.start_ns || 0)) / 1e6),
          t("summary.sample", { ms: h.sample_ms || 0, n: (snap.slots || []).length })
        ) +
        statBlock("cpu_pct", fmtCpu(h.cpu_pct), t("summary.log_avg", { v: fmtCpu(h.cpu_log_avg_pct) })) +
        statBlock(
          "rss_bytes",
          h.rss_bytes ? fmtBytes(h.rss_bytes) : "-",
          t("summary.log_avg", { v: h.rss_log_avg_bytes ? fmtBytes(h.rss_log_avg_bytes) : "-" })
        ) +
        statBlock("tcp_flows", (s.tcp_active || 0) + "/" + (s.tcp_max || 0), t("summary.flow_ratio")) +
        statBlock("udp_flows", (s.relay_flows || 0) + "/" + (s.relay_max || 0), t("summary.flow_ratio")) +
        "</div>";
    }
    el.innerHTML = '<div class="overview-panel' + (stats ? "" : " single") + '">' + identity + stats + "</div>";
  }

  function renderFocus() {
    const el = $("focus");
    const snap = state.snap;
    if (!instHasData()) {
      el.innerHTML = "";
      return;
    }
    const h = snap.header;
    const s = currentSlot() || {};
    const link = s.link_rate_bps || 0;
    const pct = (bps) => (link > 0 ? (bps / link) * 100 : 0);
    const isClient = h.role === "client";
    const tcpUp = (isClient ? s.tcp_tx_mbps : s.tcp_rx_mbps) || 0;
    const tcpDown = (isClient ? s.tcp_rx_mbps : s.tcp_tx_mbps) || 0;
    const udpUp = (isClient ? s.udp_tx_mbps : s.udp_rx_mbps) || 0;
    const udpDown = (isClient ? s.udp_rx_mbps : s.udp_tx_mbps) || 0;
    const dirPanel = (classKey, termKey, totalMbps, avgMbps, tcpTerm, udpTerm, tcpMbps, udpMbps) => {
      const partTotal = tcpMbps + udpMbps;
      const tcpPct = partTotal > 0 ? (tcpMbps / partTotal) * 100 : 0;
      const udpPct = partTotal > 0 ? (udpMbps / partTotal) * 100 : 0;
      const seg = (proto, term, label, value) =>
        '<span class="seg-legend-item"><span class="proto-dot ' +
        proto +
        '"></span>' +
        metricLabel(term, label) +
        "<b>" +
        escapeHtml(fmtRateMbps(value)) +
        "</b></span>";
      return (
        '<div class="dir-panel ' +
        classKey +
        '">' +
        '<div class="dir-head">' +
        metricLabel(termKey, termAbbr(termKey), "dir-label") +
        '<span class="dir-avg">' +
        escapeHtml(t("common.avg", { v: fmtRateMbps(avgMbps) })) +
        "</span></div>" +
        '<div class="dir-value">' +
        escapeHtml(fmtRateMbps(totalMbps)) +
        "</div>" +
        '<div class="seg-bar" aria-hidden="true"><span class="seg tcp" style="width:' +
        tcpPct.toFixed(1) +
        '%"></span><span class="seg udp" style="width:' +
        udpPct.toFixed(1) +
        '%"></span></div>' +
        '<div class="seg-legend">' +
        seg("tcp", tcpTerm, "TCP", tcpMbps) +
        seg("udp", udpTerm, "UDP", udpMbps) +
        "</div></div>"
      );
    };
    const traffic =
      '<article class="focus-card traffic-card"><div class="card-head"><h3>' +
      escapeHtml(t("focus.traffic")) +
      '</h3></div><div class="traffic-dirs">' +
      dirPanel("tx", "tx_mbps", s.tx_mbps || 0, s.tx_avg_mbps, "tcp_tx_mbps", "udp_tx_mbps", tcpUp, udpUp) +
      dirPanel("rx", "rx_mbps", s.rx_mbps || 0, s.rx_avg_mbps, "tcp_rx_mbps", "udp_rx_mbps", tcpDown, udpDown) +
      "</div></article>";

    const valid = (v) => typeof v === "number" && isFinite(v) && v >= 0;
    const baseOk = valid(s.rtt_base_ms);
    const thrOk = valid(s.rtt_thr_ms);
    const rttOk = valid(s.rtt_ms);
    const rttMax = Math.max(
      thrOk ? s.rtt_thr_ms * 1.15 : 0,
      baseOk ? s.rtt_base_ms * 1.5 : 0,
      rttOk ? s.rtt_ms * 1.1 : 0,
      1e-6
    );
    const posPct = (v) => Math.max(0, Math.min(100, (v / rttMax) * 100));
    const rttOver = rttOk && thrOk && s.rtt_ms > s.rtt_thr_ms;
    const rttPos = rttOk ? posPct(s.rtt_ms) : 0;
    const rttGauge =
      '<div class="rtt-gauge"><div class="rtt-head"><div class="rtt-main">' +
      metricLabel("rtt_ms", termAbbr("rtt_ms"), "rtt-label") +
      '<span class="rtt-value' +
      (rttOver ? " bad" : "") +
      '">' +
      escapeHtml(fmtMs(s.rtt_ms)) +
      '</span></div><span class="card-note">' +
      escapeHtml(t("summary.window_10s", { v: fmtMs(s.rtt_10s_ms) })) +
      '</span></div><div class="gauge-track">' +
      (rttOk ? '<div class="gauge-fill" style="width:' + rttPos.toFixed(1) + '%"></div>' : "") +
      (baseOk ? '<span class="gauge-tick base" style="left:' + posPct(s.rtt_base_ms).toFixed(1) + '%"></span>' : "") +
      (thrOk ? '<span class="gauge-tick thr" style="left:' + posPct(s.rtt_thr_ms).toFixed(1) + '%"></span>' : "") +
      (rttOk
        ? '<span class="gauge-marker' + (rttOver ? " bad" : "") + '" style="left:' + rttPos.toFixed(1) + '%"></span>'
        : "") +
      '</div><div class="gauge-labels"><span>' +
      metricLabel("rtt_base_ms", termAbbr("rtt_base_ms")) +
      " " +
      escapeHtml(fmtMs2(s.rtt_base_ms)) +
      "</span><span>" +
      metricLabel("rtt_thr_ms", termAbbr("rtt_thr_ms")) +
      " " +
      escapeHtml(fmtMs2(s.rtt_thr_ms)) +
      "</span></div></div>";
    const pairRow = (termA, termB, valueHtml) =>
      '<div class="health-pair"><span class="pair-label">' +
      metricLabel(termA, termAbbr(termA)) +
      " / " +
      metricLabel(termB, termAbbr(termB)) +
      '</span><span class="pair-val">' +
      valueHtml +
      "</span></div>";
    const health =
      '<article class="focus-card health-card"><div class="card-head"><h3>' +
      escapeHtml(t("focus.link_health")) +
      "</h3></div>" +
      rttGauge +
      '<div class="health-loss">' +
      miniStat("hbloss_pct", fmtPct(s.hbloss_pct)) +
      miniStat("ploss_pct", fmtPct(s.ploss_pct)) +
      miniStat("closs_pct", fmtPct(s.closs_pct)) +
      '</div><div class="health-pairs">' +
      pairRow(
        "rtt_jitter_ms",
        "rtt_long_sigma_ms",
        escapeHtml(fmtMs2(s.rtt_jitter_ms)) + " / " + escapeHtml(fmtMs2(s.rtt_long_sigma_ms))
      ) +
      pairRow("paused_ms", "cong_ms", escapeHtml((s.paused_ms || 0) + " ms / " + (s.cong_ms || 0) + " ms")) +
      "</div></article>";

    const linkMbps = (s.link_rate_bps || 0) / 1e6;
    const udpCap = (s.udp_cap_bps || 0) / 1e6;
    const tcpBud = (s.tcp_budget_bps || 0) / 1e6;
    const alloc = udpCap + tcpBud;
    const budgetScale = Math.max(linkMbps, alloc, 1e-9);
    const udpShare = Math.max(0, Math.min(100, (udpCap / budgetScale) * 100));
    const tcpShare = Math.max(0, Math.min(100, (tcpBud / budgetScale) * 100));
    const unusedShare = Math.max(0, 100 - udpShare - tcpShare);
    const unusedMbps = Math.max(0, linkMbps - alloc);
    const budgetBar =
      '<div class="budget-bar" aria-hidden="true"><span class="budget-seg udp" style="width:' +
      udpShare.toFixed(1) +
      '%"></span><span class="budget-seg tcp" style="width:' +
      tcpShare.toFixed(1) +
      '%"></span><span class="budget-seg unused" style="width:' +
      unusedShare.toFixed(1) +
      '%"></span></div>';
    const budgetLegend =
      '<div class="budget-legend">' +
      '<span class="budget-legend-item"><span class="budget-dot udp"></span>' +
      metricLabel("udp_cap_bps", termAbbr("udp_cap_bps")) +
      " <b>" +
      escapeHtml(fmtRateMbps(udpCap)) +
      "</b></span>" +
      '<span class="budget-legend-item"><span class="budget-dot tcp"></span>' +
      metricLabel("tcp_budget_bps", termAbbr("tcp_budget_bps")) +
      " <b>" +
      escapeHtml(fmtRateMbps(tcpBud)) +
      "</b></span>" +
      '<span class="budget-legend-item"><span class="budget-dot unused"></span>' +
      escapeHtml(t("focus.unallocated")) +
      " <b>" +
      escapeHtml(fmtRateMbps(unusedMbps)) +
      "</b></span></div>";
    const recentItems = [
      ["udp_recent_bps", s.udp_recent_bps],
      ["critical_recent_bps", s.critical_recent_bps],
      ["tcp_recent_bps", s.tcp_recent_bps],
      ["stream_demand_bps", s.stream_demand_bps],
    ];
    const recentHtml =
      '<div class="recent-section"><div class="section-label">' +
      escapeHtml(t("focus.recent")) +
      '</div><div class="recent-grid">' +
      recentItems
        .map(([key, bps]) => {
          const value = bps || 0;
          const width = Math.max(0, Math.min(100, pct(value)));
          return (
            '<div class="recent-item">' +
            metricLabel(key, undefined, "recent-label") +
            '<strong class="recent-value">' +
            escapeHtml(fmtRateMbps(value / 1e6)) +
            '</strong><div class="meter"><div class="meter-fill" style="width:' +
            width.toFixed(1) +
            '%"></div></div></div>'
          );
        })
        .join("") +
      "</div></div>";
    const budgetFoot =
      '<div class="budget-foot">' +
      metricLabel("floss_pct", termAbbr("floss_pct")) +
      " " +
      escapeHtml(fmtPct(s.floss_pct)) +
      " · " +
      metricLabel("floss_scale", termAbbr("floss_scale")) +
      " × " +
      escapeHtml(Number(s.floss_scale || 0).toFixed(2)) +
      "</div>";
    const budget =
      '<article class="focus-card budget-card"><div class="card-head"><h3>' +
      escapeHtml(t("focus.link_budget")) +
      '</h3></div><div class="budget-probe">' +
      metricLabel("link_rate_bps", termAbbr("link_rate_bps")) +
      '<strong class="budget-probe-value">' +
      escapeHtml(fmtRateMbps(linkMbps)) +
      "</strong></div>" +
      budgetBar +
      budgetLegend +
      recentHtml +
      budgetFoot +
      "</article>";
    el.innerHTML = traffic + health + budget;
  }

  function instHasData() {
    return !!(state.snap && state.snap.header && Array.isArray(state.snap.slots) && state.snap.slots.length);
  }

  function renderWorkerTabs() {
    const el = $("worker-tabs");
    const snap = state.snap;
    if (!snap || !Array.isArray(snap.slots) || snap.slots.length <= 1) {
      el.innerHTML = "";
      return;
    }
    let html = "";
    for (let i = 0; i < snap.slots.length; i += 1) {
      const slot = snap.slots[i];
      const active = slot && slot.active;
      html +=
        '<button type="button" class="worker-tab' +
        (i === state.selectedWorker ? " active" : "") +
        '" data-worker="' +
        i +
        '">' +
        escapeHtml(t(active ? "worker.tab" : "worker.tab_idle", { w: i })) +
        "</button>";
    }
    el.innerHTML = html;
    el.querySelectorAll(".worker-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedWorker = Number(btn.getAttribute("data-worker")) || 0;
        renderWorkerTabs();
        renderSummary();
        renderFocus();
        renderDetail(true);
        renderAllCharts();
      });
    });
  }

  function detailRow(key, valueText) {
    const hasTerm = !!termEntry(key);
    const keyHtml = hasTerm
      ? '<span class="kv-key term-help" data-term="' +
        escapeHtml(key) +
        '" tabindex="0">' +
        '<span class="kv-name">' +
        escapeHtml(termName(key)) +
        "</span>" +
        '<code class="kv-raw">' +
        escapeHtml(key) +
        "</code></span>"
      : '<span class="kv-key"><span class="kv-name">' + escapeHtml(key) + "</span></span>";
    return (
      '<div class="kv-row">' +
      keyHtml +
      '<span class="kv-val" data-field="' +
      escapeHtml(key) +
      '">' +
      escapeHtml(valueText) +
      "</span></div>"
    );
  }

  function renderDetail(force) {
    const el = $("detail");
    const snap = state.snap;
    if (!snap || !snap.header) {
      el.innerHTML = "";
      $("detail-title").textContent = "";
      state.detailKey = "";
      state.detailNodes.clear();
      return;
    }
    const w = Math.min(state.selectedWorker, Math.max(0, (snap.slots || []).length - 1));
    const slot = (snap.slots || [])[w];
    $("detail-title").textContent = t("detail.worker", {
      w: w,
      n: slot ? Object.keys(slot).length : 0,
    });
    if (!slot) {
      hideTip();
      el.innerHTML = '<div class="empty-state">' + escapeHtml(t("detail.no_worker")) + "</div>";
      state.detailKey = "";
      state.detailNodes.clear();
      return;
    }
    const key = state.selectedId + ":" + w;
    if (!force && state.detailKey === key && state.detailNodes.size) {
      for (const [k, node] of state.detailNodes) {
        if (k in slot) node.textContent = formatDetailValue(k, slot[k]);
      }
      return;
    }
    hideTip();
    const groups = [
      {
        titleKey: "group.carrier",
        keys: [
          "cable_kind",
          "rx_packets",
          "rx_frames",
          "tx_frames",
          "tx_failed",
          "rx_malformed",
          "rx_gro_split",
          "rx_truncated",
          "tx_ip_bytes",
          "rx_ip_bytes",
          "cable_tx_retx",
          "cable_tx_retx_bytes",
          "cable_rx_dups",
          "rtt_ms",
          "rtt_10s_ms",
          "rtt_mdev_ms",
          "rtt_mdev_avg_ms",
          "ploss_pct",
          "rloss_pct",
          "closs_pct",
          "hbloss_pct",
          "rx_outer_bad",
          "tx_outer_pad",
        ],
      },
      {
        titleKey: "group.link",
        keys: [
          "link_rate_bps",
          "udp_cap_bps",
          "tcp_budget_bps",
          "udp_recent_bps",
          "critical_recent_bps",
          "tcp_recent_bps",
          "stream_demand_bps",
          "rtt_base_ms",
          "rtt_thr_ms",
          "rtt_jitter_ms",
          "rtt_long_sigma_ms",
          "floss_pct",
          "floss_scale",
          "link_bo",
          "paused_ms",
          "cong_ms",
          "relay_pace_drop_stream",
          "relay_pace_drop_critical",
        ],
      },
      {
        titleKey: "group.tcp",
        keys: [
          "tcp_active",
          "tcp_max",
          "tcp_win",
          "tcp_bo",
          "tcp_accepted",
          "tcp_open",
          "tcp_fail",
          "tcp_timeout",
          "tcp_connfail",
          "tcp_resfail",
          "tcp_full",
          "tcp_idle",
          "tcp_tx",
          "tcp_rx",
          "tcp_retx_frames",
          "tcp_retx_bytes",
          "tcp_ack",
          "tcp_rst_sent",
          "tcp_rst_recv",
          "tcp_unk",
          "tcp_bad",
          "tcp_send_fail",
          "tcp_fd_err",
          "tcp_thr",
          "tcp_fast",
          "tcp_wlim",
          "tcp_ka_ok",
          "tcp_ka_fail",
        ],
      },
      {
        titleKey: "group.relay",
        keys: [
          "relay_flows",
          "relay_max",
          "relay_up",
          "relay_down",
          "relay_bad",
          "relay_trunc",
          "relay_unresolved",
          "relay_sendfail",
          "relay_bindfail",
          "relay_expired",
          "relay_evicted",
          "relay_dnsdrop",
          "relay_deliverfail",
          "relay_maps",
          "relay_unknown",
          "socks_assoc",
          "socks_conns",
          "socks_rejected",
          "socks_ctlbad",
          "socks_ka_ok",
          "socks_ka_fail",
          "tcp_forward_maps",
          "tcp_forward_accepted",
          "tcp_forward_acceptfail",
        ],
      },
      {
        titleKey: "group.fec",
        keys: [
          "fec_enabled",
          "fec_blocks",
          "fec_shards",
          "fec_fb",
          "fec_mchg_a",
          "fec_mchg_b",
          "fec_m",
          "fec_k",
          "fec_crit_m",
          "fec_crit_m_max",
          "fec_dlv_ok",
          "fec_dlv_blocks",
          "fec_blkmiss_pct",
          "fec_crit_ok",
          "fec_crit_total",
          "fec_hold_ms",
          "fec_gap_ms",
          "fec_loss_pct",
          "fec_amp",
          "fec_peer_m_stream",
          "fec_peer_m_crit",
          "fec_rx_blocks_ok",
          "fec_rx_blocks_lost",
          "fec_rx_auth_fail",
          "fec_drop_critical",
          "fec_pace_bo",
          "fec_config_clamped",
          "blk_tx",
          "blk_rx",
          "pace_mbps",
          "blk_queued",
          "blk_dropped",
          "rekey_a",
          "rekey_b",
          "rekey_c",
        ],
      },
    ];
    const known = new Set();
    let html = "";
    for (const g of groups) {
      const rows = [];
      for (const k of g.keys) {
        if (!(k in slot)) continue;
        known.add(k);
        rows.push(detailRow(k, formatDetailValue(k, slot[k])));
      }
      if (rows.length) {
        html +=
          '<div><div class="detail-group-title">' +
          escapeHtml(t(g.titleKey)) +
          '</div><div class="kv-table">' +
          rows.join("") +
          "</div></div>";
      }
    }
    const extraKeys = Object.keys(slot).filter(
      (k) => !known.has(k) && k !== "active" && k !== "seq" && k !== "sampled_ns"
    );
    if (extraKeys.length) {
      const rows = extraKeys.map((k) => detailRow(k, formatDetailValue(k, slot[k])));
      html +=
        '<div><div class="detail-group-title">' +
        escapeHtml(t("group.other")) +
        '</div><div class="kv-table">' +
        rows.join("") +
        "</div></div>";
    }
    el.innerHTML = html || '<div class="empty-state">' + escapeHtml(t("detail.no_fields")) + "</div>";
    state.detailKey = key;
    state.detailNodes.clear();
    el.querySelectorAll(".kv-val[data-field]").forEach((node) => {
      state.detailNodes.set(node.getAttribute("data-field"), node);
    });
  }

  function logLineClass(line) {
    let cls = "log-line";
    if (/\b(error|fail|failed|timeout|reject)\b/i.test(line)) cls += " err";
    else if (/\b(warn|disabled|mismatch)\b/i.test(line)) cls += " warn";
    return cls;
  }

  function makeLogNode(item) {
    const line = String(item.line || "");
    const span = document.createElement("span");
    span.className = logLineClass(line);
    const ts = document.createElement("span");
    ts.className = "log-ts";
    ts.textContent = formatLogTime(item.t_ms, state.settings.timeFormat);
    span.appendChild(ts);
    span.appendChild(document.createTextNode(line));
    return span;
  }

  function currentLogFilter() {
    return compileLogFilter(state.logFilter, state.logRegex);
  }

  function updateLogNote() {
    const inst = selectedInstance();
    const parts = [];
    if (inst && inst.log_error) {
      parts.push(t("logs.source_error", { err: inst.log_error }));
    }
    const filter = currentLogFilter();
    if (filter.error) {
      parts.push(t("logs.regex_error", { err: filter.error }));
    }
    const el = $("log-source-note");
    el.textContent = parts.join(" · ");
    el.classList.toggle("error", !!filter.error);
  }

  function renderLogs() {
    const el = $("log-lines");
    state.pendingLogs = [];
    const filter = currentLogFilter();
    const items = filter.error
      ? []
      : filter.test
        ? state.logs.filter((item) => filter.test(String(item.line || "")))
        : state.logs;
    updateLogNote();
    const frag = document.createDocumentFragment();
    if (!items.length) {
      const span = document.createElement("span");
      span.className = "muted";
      span.textContent = state.logs.length ? t("logs.no_match") : t("logs.empty");
      frag.appendChild(span);
    } else {
      const start = Math.max(0, items.length - state.logLines);
      for (let i = start; i < items.length; i += 1) {
        frag.appendChild(makeLogNode(items[i]));
      }
    }
    el.replaceChildren(frag);
    if ($("log-auto-scroll").checked) {
      el.scrollTop = el.scrollHeight;
    }
  }

  function flushPendingLogs() {
    state.logFlushScheduled = false;
    const batch = state.pendingLogs;
    state.pendingLogs = [];
    if (!batch.length || state.logPaused) return;
    const el = $("log-lines");
    const filter = currentLogFilter();
    updateLogNote();
    if (filter.error) return;
    if (el.childElementCount === 1 && el.firstElementChild.classList.contains("muted")) {
      el.replaceChildren();
    }
    const frag = document.createDocumentFragment();
    for (const item of batch) {
      if (filter.test && !filter.test(String(item.line || ""))) continue;
      frag.appendChild(makeLogNode(item));
    }
    if (frag.childNodes.length) el.appendChild(frag);
    while (el.childElementCount > state.logLines) {
      el.removeChild(el.firstElementChild);
    }
    if ($("log-auto-scroll").checked) {
      el.scrollTop = el.scrollHeight;
    }
  }

  function themeColor(varName, fallback) {
    const v = getComputedStyle(document.documentElement).getPropertyValue(varName);
    return v && v.trim() ? v.trim() : fallback;
  }

  function chartByKey(key) {
    return state.chartDefs.find((d) => d.key === key) || null;
  }

  function legendHtml(def) {
    const hidden = state.hiddenSeries[def.key] || {};
    return def.series
      .map((s) => {
        const off = hidden[s.term] ? " off" : "";
        return (
          '<span class="legend-item term-help' +
          off +
          '" data-chart="' +
          def.key +
          '" data-series="' +
          escapeHtml(s.term) +
          '" data-term="' +
          escapeHtml(s.term) +
          '" tabindex="0">' +
          '<span class="legend-swatch" style="background:var(' +
          s.color +
          ')"></span>' +
          '<span class="legend-label">' +
          escapeHtml(termAbbr(s.term)) +
          '</span><span class="legend-value">-</span></span>'
        );
      })
      .join("");
  }

  function syncChartLegends(key) {
    const hidden = state.hiddenSeries[key] || {};
    document.querySelectorAll(".legend-item[data-chart]").forEach((el) => {
      if (el.getAttribute("data-chart") !== key) return;
      el.classList.toggle("off", !!hidden[el.getAttribute("data-series")]);
    });
  }

  function toggleSeries(el) {
    const key = el.getAttribute("data-chart");
    const term = el.getAttribute("data-series");
    const map = state.hiddenSeries[key] || (state.hiddenSeries[key] = {});
    map[term] = !map[term];
    syncChartLegends(key);
    renderAllCharts();
  }

  function bindLegendItems(container) {
    container.querySelectorAll(".legend-item").forEach((el) => {
      el.addEventListener("click", () => toggleSeries(el));
      el.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggleSeries(el);
        }
      });
    });
  }

  function bindChartCanvas(canvas) {
    canvas.addEventListener("mousemove", handleChartMouseMove);
    canvas.addEventListener("mouseleave", handleChartMouseLeave);
  }

  function buildChartCards() {
    const container = $("charts");
    container.innerHTML = state.chartDefs
      .map((def) => {
        return (
          '<div class="chart-card" data-chart="' +
          def.key +
          '">' +
          '<div class="chart-head"><div class="chart-title-row"><h3>' +
          escapeHtml(t(def.titleKey)) +
          '</h3><button type="button" class="btn small-btn chart-expand" data-chart="' +
          def.key +
          '" title="' +
          escapeHtml(t("chart.expand")) +
          '" aria-label="' +
          escapeHtml(t("chart.expand")) +
          '">⤢</button></div><div class="chart-legend">' +
          legendHtml(def) +
          "</div></div>" +
          '<div class="chart-canvas-wrap"><canvas data-chart="' +
          def.key +
          '"></canvas><div class="chart-empty">' +
          escapeHtml(t("charts.no_data")) +
          "</div></div>" +
          "</div>"
        );
      })
      .join("");
    container.querySelectorAll(".chart-legend").forEach(bindLegendItems);
    container.querySelectorAll(".chart-expand").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        openChartModal(btn.getAttribute("data-chart"));
      });
    });
    container.querySelectorAll(".chart-card").forEach((card) => {
      card.addEventListener("click", (e) => {
        if (e.target.closest && e.target.closest(".legend-item, .chart-expand, button")) return;
        openChartModal(card.getAttribute("data-chart"));
      });
    });
    container.querySelectorAll("canvas[data-chart]").forEach(bindChartCanvas);
  }

  function renderChartModalChrome() {
    const def = chartByKey(state.chartModalKey);
    if (!def) return;
    $("chart-modal-title").textContent = t(def.titleKey);
    $("chart-modal-empty").textContent = t("charts.no_data");
    $("chart-modal-canvas").setAttribute("data-chart", def.key);
    const legendEl = $("chart-modal-legend");
    legendEl.innerHTML = legendHtml(def);
    bindLegendItems(legendEl);
  }

  function openChartModal(key) {
    if (!chartByKey(key)) return;
    hideTip();
    clearChartHover();
    state.chartModalKey = key;
    $("chart-overlay").classList.remove("hidden");
    renderChartModalChrome();
    renderAllCharts();
    $("chart-modal-close").focus();
  }

  function closeChartModal() {
    if (!state.chartModalKey) return;
    const key = state.chartModalKey;
    clearChartHover();
    hideChartTooltip();
    state.chartModalKey = null;
    $("chart-overlay").classList.add("hidden");
    const modalCanvas = $("chart-modal-canvas");
    modalCanvas.setAttribute("data-chart", "");
    modalCanvas._gaChart = null;
    $("chart-modal-legend").innerHTML = "";
    $("chart-modal-title").textContent = "";
    $("chart-modal-empty").classList.add("hidden");
    renderAllCharts();
    const btn = document.querySelector('.chart-expand[data-chart="' + key + '"]');
    if (btn) btn.focus();
  }

  function handleChartMouseMove(ev) {
    const canvas = ev.currentTarget;
    if (!canvas._gaChart) return;
    state.chartHover = { canvas: canvas, clientX: ev.clientX, clientY: ev.clientY };
    const info = canvas._gaChart;
    const hover = drawChart(canvas, info.def, info.points, info.windowMs, info.now, info.hiddenMap);
    if (hover) {
      updateChartTooltip(info.def, info.points, hover);
    } else {
      hideChartTooltip();
    }
  }

  function handleChartMouseLeave(ev) {
    const canvas = ev.currentTarget;
    if (!state.chartHover || state.chartHover.canvas !== canvas) return;
    state.chartHover = null;
    hideChartTooltip();
    const info = canvas._gaChart;
    if (info) {
      drawChart(canvas, info.def, info.points, info.windowMs, info.now, info.hiddenMap);
    }
  }

  function clearChartHover() {
    const hover = state.chartHover;
    state.chartHover = null;
    hideChartTooltip();
    if (hover && hover.canvas && hover.canvas._gaChart) {
      const info = hover.canvas._gaChart;
      drawChart(hover.canvas, info.def, info.points, info.windowMs, info.now, info.hiddenMap);
    }
  }

  function positionChartTooltip() {
    const tip = $("chart-tooltip");
    if (tip.classList.contains("hidden") || !state.chartHover) return;
    const rect = tip.getBoundingClientRect();
    const pad = 14;
    let left = state.chartHover.clientX + pad;
    let top = state.chartHover.clientY + pad;
    if (left + rect.width > window.innerWidth - 8) {
      left = state.chartHover.clientX - rect.width - pad;
    }
    if (top + rect.height > window.innerHeight - 8) {
      top = state.chartHover.clientY - rect.height - pad;
    }
    left = Math.max(8, Math.min(left, window.innerWidth - rect.width - 8));
    top = Math.max(8, Math.min(top, window.innerHeight - rect.height - 8));
    tip.style.left = Math.round(left) + "px";
    tip.style.top = Math.round(top) + "px";
  }

  function updateChartTooltip(def, points, hover) {
    const tip = $("chart-tooltip");
    const point = hover && hover.point;
    if (!point) {
      tip.classList.add("hidden");
      return;
    }
    $("chart-tooltip-time").textContent = formatChartTime(point[0]);
    const hidden = state.hiddenSeries[def.key] || {};
    $("chart-tooltip-rows").innerHTML = def.series
      .map((s) => {
        const entry = termEntry(s.term);
        const keyHtml = entry ? '<code class="chart-tip-key">' + escapeHtml(s.term) + "</code>" : "";
        return (
          '<div class="chart-tip-row' +
          (hidden[s.term] ? " off" : "") +
          '">' +
          '<span class="legend-swatch" style="background:var(' +
          s.color +
          ')"></span>' +
          '<span class="chart-tip-label"><span class="chart-tip-name">' +
          escapeHtml(termName(s.term)) +
          "</span> " +
          keyHtml +
          "</span>" +
          '<span class="chart-tip-val">' +
          escapeHtml(formatChartValue(def.unit, point[s.idx])) +
          "</span></div>"
        );
      })
      .join("");
    tip.classList.remove("hidden");
    positionChartTooltip();
  }

  function hideChartTooltip() {
    const tip = $("chart-tooltip");
    if (tip) tip.classList.add("hidden");
  }

  function bindChartOverlay() {
    $("chart-modal-close").addEventListener("click", closeChartModal);
    $("chart-overlay").addEventListener("click", (e) => {
      if (e.target === $("chart-overlay")) closeChartModal();
    });
    bindChartCanvas($("chart-modal-canvas"));
    document.addEventListener(
      "scroll",
      () => {
        if (state.chartHover) clearChartHover();
      },
      true
    );
  }

  function updateLegendValues(container, def, visible) {
    container.querySelectorAll(".legend-item").forEach((li) => {
      const term = li.getAttribute("data-series");
      const series = def.series.find((s) => s.term === term);
      if (!series) return;
      const last = visible.length ? visible[visible.length - 1][series.idx] : null;
      let valTxt = "-";
      if (last !== null && last !== undefined && isFinite(last) && last >= 0) {
        const n = Number(last);
        valTxt = Math.abs(n) < 0.1 ? n.toFixed(3) : Math.abs(n) < 10 ? n.toFixed(2) : n.toFixed(1);
      }
      const valEl = li.querySelector(".legend-value");
      if (valEl) valEl.textContent = valTxt;
    });
  }

  function renderAllCharts() {
    const now = nowMs();
    const workers = state.history || [];
    const w = Math.min(state.selectedWorker, Math.max(0, workers.length - 1));
    const entry = workers[w] || { points: [] };
    const points = (entry.points || []).filter((p) => Array.isArray(p) && p.length >= 12);
    const windowMs = state.windowS * 1000;
    // Use the latest sample timestamp as the right edge instead of the browser
    // wall clock, so clock skew between browser and observers cannot drop data.
    let ref = points.length ? points[0][0] : now;
    for (const p of points) {
      if (p[0] > ref) ref = p[0];
    }
    const cutoff = ref - windowMs;
    const visible = points.filter((p) => p[0] >= cutoff);
    const hidden = state.hiddenSeries;

    const canvases = Array.from(document.querySelectorAll(".chart-card canvas[data-chart]"));
    if (state.chartModalKey) {
      const modalCanvas = $("chart-modal-canvas");
      if (modalCanvas) canvases.push(modalCanvas);
    }
    let hoverInfo = null;
    canvases.forEach((canvas) => {
      const key = canvas.getAttribute("data-chart");
      const def = chartByKey(key);
      if (!def) return;
      const wrap = canvas.parentElement;
      const emptyEl = wrap ? wrap.querySelector(".chart-empty") : null;
      const hover = drawChart(canvas, def, visible, windowMs, ref, hidden[key] || {});
      if (emptyEl) emptyEl.classList.toggle("hidden", visible.length > 0);
      if (hover) hoverInfo = { def: def, points: visible, hover: hover };
      // Update legend labels with current values.
      const card = canvas.closest(".chart-card");
      if (card) updateLegendValues(card, def, visible);
      if (canvas.id === "chart-modal-canvas") {
        const legend = $("chart-modal-legend");
        if (legend) updateLegendValues(legend, def, visible);
      }
    });
    if (hoverInfo && state.chartHover) {
      updateChartTooltip(hoverInfo.def, hoverInfo.points, hoverInfo.hover);
    } else {
      hideChartTooltip();
    }
  }

  function chartHoverAt(canvas, points, windowMs, now, padL, padT, plotW, plotH) {
    const hover = state.chartHover;
    if (!hover || hover.canvas !== canvas || !points.length) return null;
    const rect = canvas.getBoundingClientRect();
    const x = hover.clientX - rect.left;
    const y = hover.clientY - rect.top;
    if (x < padL || x > padL + plotW || y < padT || y > padT + plotH) return null;
    const ratio = Math.max(0, Math.min(1, (x - padL) / plotW));
    const time = now - windowMs + ratio * windowMs;
    const index = nearestPointIndex(points, time);
    if (index < 0) return null;
    return { index: index, point: points[index] };
  }

  function drawChart(canvas, def, points, windowMs, now, hiddenMap) {
    canvas._gaChart = { def: def, points: points, windowMs: windowMs, now: now, hiddenMap: hiddenMap };
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const width = Math.max(100, Math.floor(rect.width || canvas.clientWidth || 320));
    const height = Math.max(80, Math.floor(rect.height || canvas.clientHeight || 170));
    if (canvas.width !== Math.floor(width * dpr) || canvas.height !== Math.floor(height * dpr)) {
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
    }
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    const colText = themeColor("--muted", "#5b6775");
    const colGrid = themeColor("--grid", "#dde4eb");
    const colAxis = themeColor("--axis", "#8a98a8");
    const font = Math.max(10, state.settings.fontSize - 3) + "px " + getComputedStyle(document.body).fontFamily;

    ctx.fillStyle = themeColor("--surface", "#ffffff");
    ctx.fillRect(0, 0, width, height);
    const padL = 44;
    const padR = 8;
    const padT = 8;
    const padB = 20;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;
    const plotHover = chartHoverAt(canvas, points, windowMs, now, padL, padT, plotW, plotH);

    let minV = Infinity;
    let maxV = -Infinity;
    const activeSeries = def.series.filter((s) => !hiddenMap[s.term]);
    for (const p of points) {
      for (const s of activeSeries) {
        const v = p[s.idx];
        if (typeof v !== "number" || !isFinite(v) || v < 0) continue;
        if (v < minV) minV = v;
        if (v > maxV) maxV = v;
      }
    }
    if (!isFinite(minV) || !isFinite(maxV)) {
      minV = 0;
      maxV = 1;
    }
    if (maxV === minV) {
      maxV = minV + 1;
    }
    if (minV > 0 && minV < maxV * 0.5) {
      minV = 0;
    }
    const span = maxV - minV;
    maxV += span * 0.08;

    const xOf = (time) => padL + ((time - (now - windowMs)) / windowMs) * plotW;
    const yOf = (v) => padT + plotH - ((v - minV) / (maxV - minV)) * plotH;

    ctx.strokeStyle = colGrid;
    ctx.lineWidth = 1;
    ctx.font = font;
    ctx.fillStyle = colText;
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    for (let i = 0; i <= 4; i += 1) {
      const v = minV + ((maxV - minV) * i) / 4;
      const y = Math.round(yOf(v)) + 0.5;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(width - padR, y);
      ctx.stroke();
      ctx.fillText(v >= 100 ? v.toFixed(0) : v.toFixed(2), padL - 5, y);
    }
    // Time axis ticks: 4 divisions, relative labels.
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    for (let i = 0; i <= 4; i += 1) {
      const x = padL + (plotW * i) / 4;
      const label = i === 4 ? t("charts.now") : "-" + Math.round(((windowMs / 1000) * (4 - i)) / 4) + "s";
      ctx.fillStyle = colAxis;
      ctx.fillText(label, x, padT + plotH + 4);
    }
    const endX = width - padR;
    const startX = xOf(now - windowMs);

    for (const s of def.series) {
      if (hiddenMap[s.term]) continue;
      ctx.strokeStyle = themeColor(s.color, "#0b7a53");
      ctx.lineWidth = 1.6;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.beginPath();
      let started = false;
      let lastX = startX;
      let lastY = 0;
      for (const p of points) {
        const v = p[s.idx];
        if (typeof v !== "number" || !isFinite(v) || v < 0) {
          started = false;
          continue;
        }
        const x = Math.max(padL, Math.min(endX, xOf(p[0])));
        const y = Math.max(padT, Math.min(padT + plotH, yOf(v)));
        if (!started) {
          ctx.moveTo(x, y);
          started = true;
        } else {
          ctx.lineTo(x, y);
        }
        lastX = x;
        lastY = y;
      }
      ctx.stroke();
      if (started) {
        ctx.fillStyle = themeColor(s.color, "#0b7a53");
        ctx.beginPath();
        ctx.arc(lastX, lastY, 2, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    if (plotHover) {
      const hp = plotHover.point;
      const hx = Math.max(padL, Math.min(endX, xOf(hp[0])));
      ctx.strokeStyle = colAxis;
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(hx, padT);
      ctx.lineTo(hx, padT + plotH);
      ctx.stroke();
      ctx.setLineDash([]);
      for (const s of def.series) {
        if (hiddenMap[s.term]) continue;
        const v = hp[s.idx];
        if (typeof v !== "number" || !isFinite(v) || v < 0) continue;
        const py = Math.max(padT, Math.min(padT + plotH, yOf(v)));
        ctx.beginPath();
        ctx.arc(hx, py, 3, 0, Math.PI * 2);
        ctx.fillStyle = themeColor(s.color, "#0b7a53");
        ctx.fill();
        ctx.strokeStyle = themeColor("--surface", "#ffffff");
        ctx.lineWidth = 1;
        ctx.stroke();
      }
    }
    // Border.
    ctx.strokeStyle = colGrid;
    ctx.lineWidth = 1;
    ctx.strokeRect(padL + 0.5, padT + 0.5, plotW, plotH);
    return plotHover;
  }

  function glossaryGroupTitle(group) {
    const key = "group." + group;
    const msg = lookupMessage(key);
    return msg !== null ? msg : String(group || "other").toUpperCase();
  }

  function renderGlossary() {
    const list = $("glossary-list");
    const terms = state.glossary.terms || {};
    const keys = Object.keys(terms);
    const query = ($("glossary-search").value || "").trim().toLowerCase();
    const matched = keys.filter((key) => !query || glossarySearchText(key, terms[key]).indexOf(query) >= 0);
    const total = keys.length;
    $("glossary-count").textContent = t("glossary.count", {
      n: matched.length === total ? total : matched.length + "/" + total,
    });
    if (!matched.length) {
      list.innerHTML = '<div class="empty-state">' + escapeHtml(t("glossary.empty")) + "</div>";
      return;
    }
    const buckets = new Map();
    for (const key of matched) {
      let group = terms[key] && typeof terms[key].group === "string" ? terms[key].group : "other";
      if (GLOSSARY_GROUPS.indexOf(group) < 0) group = "other";
      if (!buckets.has(group)) buckets.set(group, []);
      buckets.get(group).push(key);
    }
    let html = "";
    for (const group of GLOSSARY_GROUPS) {
      const gkeys = buckets.get(group);
      if (!gkeys || !gkeys.length) continue;
      const items = gkeys
        .map((key) => {
          const entry = terms[key] || {};
          const abbr = entry.abbr || "";
          const name = termName(key);
          const full = termFull(key);
          const help = termHelp(key);
          const unit = entry.unit || "";
          const showFull = !!full && full !== name && full !== abbr;
          const summary =
            '<summary><span class="glossary-summary-main">' +
            '<span class="glossary-name">' +
            escapeHtml(name) +
            "</span>" +
            (abbr ? '<span class="term-abbr">' + escapeHtml(abbr) + "</span>" : "") +
            '<code class="glossary-key">' +
            escapeHtml(key) +
            "</code>" +
            "</span>" +
            (unit ? '<span class="glossary-unit">' + escapeHtml(unit) + "</span>" : "") +
            "</summary>";
          const body =
            '<div class="glossary-body">' +
            (showFull ? '<div class="glossary-full">' + escapeHtml(full) + "</div>" : "") +
            (help ? '<div class="glossary-help">' + escapeHtml(help) + "</div>" : "") +
            '<div class="glossary-meta">' +
            "<span>" +
            escapeHtml(t("glossary.abbr")) +
            ": " +
            escapeHtml(abbr || "-") +
            "</span>" +
            "<span>" +
            escapeHtml(t("glossary.unit")) +
            ": " +
            escapeHtml(unit || "-") +
            "</span>" +
            "<span>key: " +
            escapeHtml(key) +
            "</span>" +
            "</div></div>";
          return (
            '<details class="glossary-item" data-term-item="' + escapeHtml(key) + '">' + summary + body + "</details>"
          );
        })
        .join("");
      html +=
        '<div class="glossary-group"><div class="detail-group-title">' +
        escapeHtml(glossaryGroupTitle(group)) +
        '</div><div class="glossary-items">' +
        items +
        "</div></div>";
    }
    list.innerHTML = html;
  }

  function setGlossaryOpen(open) {
    const overlay = $("glossary-overlay");
    const isOpen = !overlay.classList.contains("hidden");
    if (open === isOpen) return;
    overlay.classList.toggle("hidden", !open);
    $("glossary-toggle").classList.toggle("active", open);
    hideTip();
    if (open) {
      renderGlossary();
      $("glossary-search").focus();
    } else {
      $("glossary-toggle").focus();
    }
  }

  function bindGlossary() {
    $("glossary-toggle").addEventListener("click", () => {
      setGlossaryOpen($("glossary-overlay").classList.contains("hidden"));
    });
    $("glossary-close").addEventListener("click", () => setGlossaryOpen(false));
    $("glossary-search").addEventListener("input", renderGlossary);
    $("glossary-overlay").addEventListener("click", (e) => {
      if (e.target === $("glossary-overlay")) setGlossaryOpen(false);
    });
  }

  function showTip(el, sticky) {
    const key = el.getAttribute("data-term");
    const entry = termEntry(key);
    if (!entry) return;
    const tip = $("term-tooltip");
    if (tipTarget && tipTarget !== el) {
      tipTarget.removeAttribute("aria-describedby");
    }
    if (tipTarget !== el) {
      tipPinned = false;
    }
    tipTarget = el;
    if (sticky) tipPinned = true;
    const abbr = entry.abbr || "";
    const name = termName(key);
    const full = termFull(key);
    const help = termHelp(key);
    const abbrEl = $("term-tooltip-abbr");
    abbrEl.textContent = abbr;
    abbrEl.classList.toggle("hidden", !abbr);
    $("term-tooltip-name").textContent = name;
    const fullEl = $("term-tooltip-full");
    const showFull = !!full && full !== name && full !== abbr;
    fullEl.textContent = full;
    fullEl.classList.toggle("hidden", !showFull);
    const helpEl = $("term-tooltip-help");
    helpEl.textContent = help;
    helpEl.classList.toggle("hidden", !help);
    tip.classList.remove("hidden");
    el.setAttribute("aria-describedby", "term-tooltip");
    positionTip(el);
  }

  function hideTip() {
    const tip = $("term-tooltip");
    if (!tip) return;
    tip.classList.add("hidden");
    if (tipTarget) {
      tipTarget.removeAttribute("aria-describedby");
    }
    tipTarget = null;
    tipPinned = false;
  }

  function positionTip(el) {
    const tip = $("term-tooltip");
    if (!el || !el.isConnected) {
      hideTip();
      return;
    }
    const r = el.getBoundingClientRect();
    const tr = tip.getBoundingClientRect();
    let left = r.left + Math.min(r.width / 2, 40);
    left = Math.max(8, Math.min(left, window.innerWidth - tr.width - 8));
    let top = r.bottom + 6;
    if (top + tr.height > window.innerHeight - 8 && r.top - tr.height - 6 >= 8) {
      top = r.top - tr.height - 6;
    }
    top = Math.max(8, Math.min(top, window.innerHeight - tr.height - 8));
    tip.style.left = Math.round(left) + "px";
    tip.style.top = Math.round(top) + "px";
  }

  function bindTermTooltip() {
    const tip = $("term-tooltip");
    document.addEventListener("mouseover", (e) => {
      const el = e.target.closest ? e.target.closest(".term-help") : null;
      if (!el) return;
      if (tipTarget === el) return;
      if (tipPinned && tipTarget && tip.contains(e.relatedTarget)) return;
      showTip(el, false);
    });
    document.addEventListener("mouseout", (e) => {
      if (!tipTarget) return;
      const el = e.target.closest ? e.target.closest(".term-help") : null;
      if (!el || el !== tipTarget) return;
      const to = e.relatedTarget;
      if (to && (el.contains(to) || tip.contains(to))) return;
      if (tipPinned) return;
      hideTip();
    });
    document.addEventListener("focusin", (e) => {
      const el = e.target.closest ? e.target.closest(".term-help") : null;
      if (!el) return;
      if (tipTarget === el) return;
      showTip(el, false);
    });
    document.addEventListener("focusout", (e) => {
      if (!tipTarget || tipPinned) return;
      const el = e.target.closest ? e.target.closest(".term-help") : null;
      if (el === tipTarget) hideTip();
    });
    document.addEventListener("click", (e) => {
      const trigger = e.target.closest ? e.target.closest(".term-help") : null;
      if (trigger) {
        if (trigger.classList.contains("legend-item")) return;
        if (tipTarget === trigger && tipPinned) {
          hideTip();
        } else {
          showTip(trigger, true);
        }
        return;
      }
      if (!tip.contains(e.target)) hideTip();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (!$("glossary-overlay").classList.contains("hidden")) {
          setGlossaryOpen(false);
        } else if (state.chartModalKey) {
          closeChartModal();
        } else {
          hideTip();
        }
        return;
      }
      if (e.key !== "Enter" && e.key !== " ") return;
      const el = e.target;
      if (!el || !el.classList || !el.classList.contains("term-help")) return;
      if (el.classList.contains("legend-item")) return;
      e.preventDefault();
      if (tipTarget === el && tipPinned) {
        hideTip();
      } else {
        showTip(el, true);
      }
    });
    window.addEventListener("resize", () => {
      if (tipTarget) positionTip(tipTarget);
    });
    document.addEventListener(
      "scroll",
      () => {
        if (!tipTarget) return;
        if (!tipTarget.isConnected) {
          hideTip();
          return;
        }
        const r = tipTarget.getBoundingClientRect();
        if (r.bottom < 0 || r.top > window.innerHeight) {
          hideTip();
        } else {
          positionTip(tipTarget);
        }
      },
      true
    );
  }

  function bindControls() {
    $("log-filter").addEventListener("input", (e) => {
      state.logFilter = e.target.value;
      renderLogs();
    });
    $("log-regex").addEventListener("change", (e) => {
      state.logRegex = e.target.checked;
      renderLogs();
    });
    $("log-pause").addEventListener("click", () => {
      state.logPaused = !state.logPaused;
      $("log-pause").textContent = t(state.logPaused ? "logs.resume" : "logs.pause");
      $("log-pause").classList.toggle("active", state.logPaused);
      if (!state.logPaused) renderLogs();
    });
    $("log-clear").addEventListener("click", () => {
      state.logs = [];
      state.pendingLogs = [];
      renderLogs();
    });
    window.addEventListener("resize", () => {
      window.requestAnimationFrame(() => renderAllCharts());
    });
  }

  function loadUiAssets() {
    const load = (path) =>
      fetch(path, { cache: "no-store" }).then((resp) => {
        if (!resp.ok) throw new Error(path + " HTTP " + resp.status);
        return resp.json();
      });
    const errors = [];
    const i18nLoad = load("/i18n.json")
      .then((data) => {
        if (!data || typeof data !== "object" || !data.messages || typeof data.messages !== "object") {
          throw new Error("/i18n.json missing messages");
        }
        const locales = Array.isArray(data.locales) && data.locales.length ? data.locales : Object.keys(data.messages);
        state.i18n = {
          locales: locales,
          defaultLocale: typeof data.default === "string" ? data.default : "en",
          messages: data.messages,
        };
      })
      .catch((err) => {
        errors.push(String(err && err.message ? err.message : err));
      });
    const glossaryLoad = load("/glossary.json")
      .then((data) => {
        if (!data || typeof data !== "object" || !data.terms || typeof data.terms !== "object") {
          throw new Error("/glossary.json missing terms");
        }
        state.glossary = { version: data.version || 0, terms: data.terms };
      })
      .catch((err) => {
        errors.push(String(err && err.message ? err.message : err));
      });
    return Promise.all([i18nLoad, glossaryLoad]).then(() => {
      state.assetError = errors.join("; ");
    });
  }

  function init() {
    loadSettings();
    bindSettings();
    bindControls();
    bindGlossary();
    bindChartOverlay();
    bindTermTooltip();
    loadUiAssets().then(() => {
      applyLanguage();
      refreshInstances();
      state.refreshTimer = window.setInterval(refreshInstances, 2500);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();

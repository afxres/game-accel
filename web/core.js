/* Pure GA Observer web helpers shared by the browser UI and Node unit tests. */
(function (root, factory) {
  "use strict";
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.GAObserverCore = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  function interpolate(template, vars) {
    if (typeof template !== "string") return "";
    if (!vars) return template;
    return template.replace(/\{(\w+)\}/g, (match, name) => (name in vars ? String(vars[name]) : match));
  }

  function pickMessage(messages, order, key) {
    const tables = messages || {};
    for (const loc of order || []) {
      const table = tables[loc];
      if (table && typeof table[key] === "string") {
        return table[key];
      }
    }
    return null;
  }

  function resolveLocale(pref, navLang, locales, defaultLocale, hasMessages) {
    if (!hasMessages) return "en";
    const list = Array.isArray(locales) && locales.length ? locales : ["zh-CN", "en"];
    if (pref !== "auto" && list.indexOf(pref) >= 0) return pref;
    const nav = String(navLang || "").toLowerCase();
    const base = nav.split("-")[0];
    if (base) {
      for (const loc of list) {
        const lower = String(loc).toLowerCase();
        if (lower === nav || lower.split("-")[0] === base) return loc;
      }
    }
    if (list.indexOf(defaultLocale) >= 0) return defaultLocale;
    return list.indexOf("en") >= 0 ? "en" : list[0];
  }

  function locText(obj, order) {
    if (!obj) return "";
    if (typeof obj === "string") return obj;
    for (const loc of order || []) {
      if (loc && typeof obj[loc] === "string" && obj[loc]) return obj[loc];
    }
    for (const loc of Object.keys(obj)) {
      if (typeof obj[loc] === "string" && obj[loc]) return obj[loc];
    }
    return "";
  }

  function termName(key, entry, order) {
    if (!entry) return key;
    return locText(entry.name, order) || entry.abbr || key;
  }

  function termAbbr(key, entry, order) {
    if (entry && entry.abbr) return entry.abbr;
    return termName(key, entry, order);
  }

  function termFull(key, entry, order) {
    if (!entry) return key;
    return locText(entry.full, order) || termName(key, entry, order);
  }

  function termHelp(key, entry, order) {
    return entry ? locText(entry.help, order) : "";
  }

  function escapeHtml(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function glossaryGroupIds(entry) {
    if (!entry) return [];
    if (Array.isArray(entry.groups)) {
      return entry.groups.filter((g) => typeof g === "string" && g);
    }
    if (typeof entry.group === "string" && entry.group) return [entry.group];
    return [];
  }

  function glossarySearchText(key, entry, extra) {
    const term = entry || {};
    const parts = [key, term.abbr || "", term.unit || "", extra || ""];
    for (const g of glossaryGroupIds(term)) parts.push(g);
    for (const field of ["name", "full", "help"]) {
      const obj = term[field];
      if (obj && typeof obj === "object") {
        for (const loc of Object.keys(obj)) {
          parts.push(String(obj[loc] || ""));
        }
      } else if (typeof obj === "string") {
        parts.push(obj);
      }
    }
    return parts.join(" ").trim().toLowerCase();
  }

  function localizedFieldText(obj, order) {
    if (!obj || typeof obj !== "object") return "";
    const parts = [];
    for (const loc of order || []) {
      if (typeof obj[loc] === "string" && obj[loc]) parts.push(obj[loc]);
    }
    for (const loc of Object.keys(obj)) {
      if (typeof obj[loc] === "string" && obj[loc] && parts.indexOf(obj[loc]) < 0) {
        parts.push(obj[loc]);
      }
    }
    return parts.join(" ");
  }

  function glossaryGroupTitle(groupId, glossary, order) {
    const group = glossary && glossary.groups ? glossary.groups[groupId] : null;
    return locText(group && group.title, order) || String(groupId || "other");
  }

  function glossaryGroupNotes(group, order) {
    return group && group.notes ? locText(group.notes, order) : "";
  }

  function glossaryScopeMatches(kind, scope) {
    if (!scope || scope === "all") return true;
    return (kind || "snapshot") === scope;
  }

  function buildGlossaryView(glossary, query, scope, order) {
    const terms = (glossary && glossary.terms) || {};
    const groups = (glossary && glossary.groups) || {};
    const ordered = Object.keys(groups)
      .map((id) => Object.assign({ id: id }, groups[id]))
      .sort((a, b) => {
        const delta = (Number(a.order) || 0) - (Number(b.order) || 0);
        return delta !== 0 ? delta : a.id.localeCompare(b.id);
      });
    const needle = String(query || "")
      .trim()
      .toLowerCase();
    const buckets = new Map();
    let matched = 0;
    let total = 0;
    for (const key of Object.keys(terms)) {
      const entry = terms[key] || {};
      const ids = glossaryGroupIds(entry).filter((id) => groups[id]);
      const allowed = ids.filter((id) => glossaryScopeMatches(groups[id].kind, scope));
      if (!allowed.length) continue;
      total += 1;
      if (needle) {
        const extras = [];
        for (const id of allowed) {
          const group = groups[id];
          extras.push(id, localizedFieldText(group.title, order), localizedFieldText(group.notes, order));
        }
        const text = glossarySearchText(key, entry, extras.join(" "));
        if (text.indexOf(needle) < 0) continue;
      }
      matched += 1;
      for (const id of allowed) {
        if (!buckets.has(id)) buckets.set(id, []);
        buckets.get(id).push(key);
      }
    }
    const view = [];
    for (const group of ordered) {
      const keys = buckets.get(group.id);
      if (!keys || !keys.length) continue;
      view.push({ id: group.id, group: group, keys: keys });
    }
    return { groups: view, matched: matched, total: total };
  }

  const FAVICON_EMOJIS = [
    "🚀",
    "🌊",
    "🔥",
    "⚡",
    "🌙",
    "🎯",
    "🎲",
    "🧭",
    "🛸",
    "🪐",
    "🔭",
    "🧪",
    "📦",
    "💡",
    "🧩",
    "🎮",
    "🎨",
    "🎧",
    "📊",
    "📈",
    "🌵",
    "🍀",
    "🍉",
    "☕",
    "🐙",
    "🦊",
    "🐳",
    "🐧",
    "🦄",
    "🌈",
    "🍕",
    "🌟",
  ];

  function pickFaviconEmoji(random) {
    const value = typeof random === "function" ? Number(random()) : Math.random();
    if (!isFinite(value)) return FAVICON_EMOJIS[0];
    const idx = Math.min(FAVICON_EMOJIS.length - 1, Math.max(0, Math.floor(value * FAVICON_EMOJIS.length)));
    return FAVICON_EMOJIS[idx];
  }

  function emojiFaviconHref(emoji) {
    const glyph = String(emoji || FAVICON_EMOJIS[0]);
    const svg =
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y=".9em" font-size="90">' +
      escapeHtml(glyph) +
      "</text></svg>";
    return "data:image/svg+xml," + encodeURIComponent(svg);
  }

  function applyRandomEmojiFavicon(doc, random) {
    const target = doc || (typeof document !== "undefined" ? document : null);
    if (!target || !target.head || typeof target.createElement !== "function") return "";
    const emoji = pickFaviconEmoji(random);
    const href = emojiFaviconHref(emoji);
    if (typeof target.querySelectorAll === "function") {
      const existing = target.querySelectorAll('link[rel~="icon"]');
      for (let i = 0; i < existing.length; i += 1) {
        const node = existing[i];
        if (node && node.parentNode && typeof node.parentNode.removeChild === "function") {
          node.parentNode.removeChild(node);
        }
      }
    }
    const link = target.createElement("link");
    link.setAttribute("rel", "icon");
    link.setAttribute("type", "image/svg+xml");
    link.setAttribute("href", href);
    target.head.appendChild(link);
    return emoji;
  }

  function resolveActiveWorker(slots, preferred) {
    const list = Array.isArray(slots) ? slots : [];
    if (!list.length) return 0;
    const pref = Number.isInteger(preferred) && preferred >= 0 ? preferred : -1;
    if (pref >= 0 && pref < list.length && list[pref] && list[pref].active) return pref;
    for (let i = 0; i < list.length; i += 1) {
      if (list[i] && list[i].active) return i;
    }
    return pref >= 0 && pref < list.length ? pref : 0;
  }

  function linkBudgetSegments(linkMbps, udpCapMbps, tcpBudgetMbps) {
    const clean = (v) => (typeof v === "number" && isFinite(v) && v > 0 ? v : 0);
    const link = clean(linkMbps);
    const udp = clean(udpCapMbps);
    const tcp = clean(tcpBudgetMbps);
    const capacity = link > 0 ? link : udp + tcp;
    if (capacity <= 0) {
      return {
        capacity: 0,
        udpOnlyMbps: 0,
        sharedMbps: 0,
        tcpOnlyMbps: 0,
        unusedMbps: 0,
        udpPct: 0,
        sharedPct: 0,
        tcpPct: 0,
        unusedPct: 100,
      };
    }
    const udpClamped = Math.min(udp, capacity);
    const tcpClamped = Math.min(tcp, capacity);
    const shared = Math.max(0, udpClamped + tcpClamped - capacity);
    const udpOnly = udpClamped - shared;
    const tcpOnly = tcpClamped - shared;
    const unused = Math.max(0, capacity - udpClamped - tcpClamped + shared);
    return {
      capacity: capacity,
      udpOnlyMbps: udpOnly,
      sharedMbps: shared,
      tcpOnlyMbps: tcpOnly,
      unusedMbps: unused,
      udpPct: (udpOnly / capacity) * 100,
      sharedPct: (shared / capacity) * 100,
      tcpPct: (tcpOnly / capacity) * 100,
      unusedPct: (unused / capacity) * 100,
    };
  }

  function fmtRateMbps(mbps) {
    if (mbps === null || mbps === undefined || !isFinite(mbps) || mbps < 0) {
      return "-";
    }
    if (mbps < 1) {
      return (mbps * 1000).toFixed(2) + " Kbps";
    }
    return mbps.toFixed(2) + " Mbps";
  }

  function fmtBps(bps) {
    if (!isFinite(bps) || bps < 0) {
      return "-";
    }
    return fmtRateMbps(bps / 1e6);
  }

  function fmtPct(v) {
    if (v === null || v === undefined || !isFinite(v) || v < 0) {
      return "-";
    }
    return v.toFixed(2) + "%";
  }

  function fmtMs(v) {
    if (v === null || v === undefined || !isFinite(v) || v < 0) {
      return "-";
    }
    return v.toFixed(1) + " ms";
  }

  function fmtMs2(v) {
    if (v === null || v === undefined || !isFinite(v) || v < 0) {
      return "-";
    }
    return v.toFixed(2) + " ms";
  }

  function fmtBytes(n) {
    if (!isFinite(n) || n < 0) {
      return "-";
    }
    const units = ["B", "KB", "MB", "GB", "TB", "PB"];
    let v = n;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i += 1;
    }
    return i === 0 ? Math.round(v) + " B" : v.toFixed(1) + " " + units[i];
  }

  function fmtCpu(v) {
    if (v === null || v === undefined || !isFinite(v) || v < 0) {
      return "-";
    }
    return v.toFixed(1) + "%";
  }

  function fmtUptime(ms) {
    if (!isFinite(ms) || ms < 0) {
      return "-";
    }
    const sec = Math.floor(ms / 1000);
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    if (d > 0) return d + "d " + h + "h " + m + "m";
    if (h > 0) return h + "h " + m + "m";
    if (m > 0) return m + "m " + s + "s";
    return s + "s";
  }

  function formatChartTime(ms) {
    if (!isFinite(ms)) return "-";
    const d = new Date(ms);
    const pad = (n) => String(n).padStart(2, "0");
    return (
      d.getFullYear() +
      "-" +
      pad(d.getMonth() + 1) +
      "-" +
      pad(d.getDate()) +
      " " +
      pad(d.getHours()) +
      ":" +
      pad(d.getMinutes()) +
      ":" +
      pad(d.getSeconds())
    );
  }

  function formatChartValue(unit, v) {
    if (v === null || v === undefined || !isFinite(v) || v < 0) return "-";
    const n = Number(v);
    const text = n > 0 && n < 0.1 ? n.toFixed(3) : n.toFixed(2);
    if (unit === "%") return text + "%";
    if (unit) return text + " " + unit;
    return text;
  }

  function nearestPointIndex(points, time) {
    if (!Array.isArray(points) || !points.length) return -1;
    let best = -1;
    let bestDist = Infinity;
    for (let i = 0; i < points.length; i += 1) {
      const dist = Math.abs(points[i][0] - time);
      if (dist < bestDist) {
        bestDist = dist;
        best = i;
      }
    }
    return best;
  }

  function formatLogTime(ms, format) {
    if (!ms) return "";
    const d = new Date(ms);
    if (format !== "24h" && format !== "12h") {
      return d.toLocaleTimeString();
    }
    const pad = (n) => String(n).padStart(2, "0");
    const h24 = d.getHours();
    const h = format === "12h" ? h24 % 12 || 12 : h24;
    const suffix = format === "12h" ? (h24 < 12 ? " AM" : " PM") : "";
    return pad(h) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds()) + suffix;
  }

  function compileLogFilter(query, useRegex) {
    const text = String(query || "").trim();
    if (!text) return { test: null, error: "" };
    if (!useRegex) {
      const needle = text.toLowerCase();
      return {
        test: (line) =>
          String(line || "")
            .toLowerCase()
            .indexOf(needle) >= 0,
        error: "",
      };
    }
    try {
      const re = new RegExp(text, "i");
      return {
        test: (line) => re.test(String(line || "")),
        error: "",
      };
    } catch (err) {
      return { test: null, error: String((err && err.message) || err) };
    }
  }

  function formatDetailValue(key, value) {
    if (value === null || value === undefined) return "-";
    if (typeof value === "number") {
      if (/_(mbps)$/.test(key)) return value.toFixed(2) + " Mbps";
      if (/_(bps)$/.test(key)) return fmtBps(value);
      if (/_(pct)$/.test(key)) return fmtPct(value);
      if (key === "rtt_ms" || key === "rtt_base_ms" || key === "rtt_thr_ms") return fmtMs2(value);
      if (key.indexOf("rtt_") === 0 && key.indexOf("mdev") >= 0) return fmtMs2(value);
      if (key === "rtt_jitter_ms" || key === "rtt_long_sigma_ms") return fmtMs2(value);
      if (key === "paused_ms" || key === "cong_ms" || key === "fec_hold_ms" || key === "fec_gap_ms") {
        return value.toFixed(2) + " ms";
      }
      if (/bytes$/.test(key) && key !== "rss_log_avg_bytes") return fmtBytes(value);
      if (Number.isInteger(value)) return String(value);
      return value.toFixed(3);
    }
    return String(value);
  }

  function upsertChartPoint(points, point, keepMs, maxPoints) {
    if (!Array.isArray(points) || !Array.isArray(point) || !point.length) return false;
    if (points.length) {
      const lastT = points[points.length - 1][0];
      if (point[0] + 2000 < lastT) return false;
      if (point[0] === lastT) {
        points[points.length - 1] = point;
        return true;
      }
    }
    points.push(point);
    if (keepMs > 0) {
      const cutoff = point[0] - keepMs;
      while (points.length && points[0][0] < cutoff) points.shift();
    }
    if (maxPoints > 0) {
      while (points.length > maxPoints) points.shift();
    }
    return true;
  }

  function bootChanged(prevBoot, nextBoot) {
    const prev = Number(prevBoot);
    const next = Number(nextBoot);
    return Number.isFinite(prev) && Number.isFinite(next) && prev > 0 && next > 0 && prev !== next;
  }

  function pointFromSnapshot(header, slot, fallbackMs) {
    const isClient = header.role === "client";
    return [
      header.sampled_wall_ms > 0 ? header.sampled_wall_ms : fallbackMs,
      (slot.link_rate_bps || 0) / 1e6,
      (slot.tcp_budget_bps || 0) / 1e6,
      (slot.udp_cap_bps || 0) / 1e6,
      isClient ? slot.tx_mbps || 0 : slot.rx_mbps || 0,
      isClient ? slot.rx_mbps || 0 : slot.tx_mbps || 0,
      slot.rtt_ms === undefined ? -1 : slot.rtt_ms,
      slot.rtt_base_ms === undefined ? -1 : slot.rtt_base_ms,
      slot.rtt_thr_ms === undefined ? -1 : slot.rtt_thr_ms,
      slot.ploss_pct === undefined ? -1 : slot.ploss_pct,
      slot.closs_pct === undefined ? -1 : slot.closs_pct,
      slot.hbloss_pct === undefined ? -1 : slot.hbloss_pct,
    ];
  }

  return {
    interpolate,
    pickMessage,
    resolveLocale,
    locText,
    escapeHtml,
    termName,
    termAbbr,
    termFull,
    termHelp,
    glossaryGroupIds,
    glossarySearchText,
    glossaryGroupTitle,
    glossaryGroupNotes,
    buildGlossaryView,
    pickFaviconEmoji,
    emojiFaviconHref,
    applyRandomEmojiFavicon,
    resolveActiveWorker,
    linkBudgetSegments,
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
    formatDetailValue,
    upsertChartPoint,
    bootChanged,
    pointFromSnapshot,
  };
});

"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const core = require("../core.js");

test("interpolate replaces placeholders and keeps unknown vars", () => {
  assert.equal(core.interpolate("Theme: {mode}", { mode: "Auto" }), "Theme: Auto");
  assert.equal(core.interpolate("{n} terms / {n}", { n: 145 }), "145 terms / 145");
  assert.equal(core.interpolate("keep {missing}", { other: 1 }), "keep {missing}");
  assert.equal(core.interpolate("plain", null), "plain");
  assert.equal(core.interpolate("plain", {}), "plain");
  assert.equal(core.interpolate(null, { a: 1 }), "");
});

test("pickMessage follows locale order and ignores non-string entries", () => {
  const messages = {
    "zh-CN": { greeting: "你好", broken: 42 },
    en: { greeting: "Hello", broken: "ok", onlyEn: "English" },
  };
  const order = ["zh-CN", "en"];
  assert.equal(core.pickMessage(messages, order, "greeting"), "你好");
  assert.equal(core.pickMessage(messages, order, "onlyEn"), "English");
  assert.equal(core.pickMessage(messages, order, "broken"), "ok");
  assert.equal(core.pickMessage(messages, order, "missing"), null);
  assert.equal(core.pickMessage(messages, ["fr", "en"], "onlyEn"), "English");
  assert.equal(core.pickMessage(null, order, "greeting"), null);
});

test("resolveLocale matches explicit preference, browser language and fallback", () => {
  const locales = ["zh-CN", "en"];
  assert.equal(core.resolveLocale("zh-CN", "en-US", locales, "en", true), "zh-CN");
  assert.equal(core.resolveLocale("en", "zh-CN", locales, "en", true), "en");
  assert.equal(core.resolveLocale("auto", "zh-CN", locales, "en", true), "zh-CN");
  assert.equal(core.resolveLocale("auto", "zh-TW", locales, "en", true), "zh-CN");
  assert.equal(core.resolveLocale("auto", "en-GB", locales, "en", true), "en");
  assert.equal(core.resolveLocale("auto", "ja-JP", locales, "en", true), "en");
  assert.equal(core.resolveLocale("auto", "", locales, "en", true), "en");
  assert.equal(core.resolveLocale("fr", "ja-JP", ["fr", "de"], "fr", true), "fr");
  assert.equal(core.resolveLocale("auto", "ja-JP", ["de"], "de", true), "de");
  assert.equal(core.resolveLocale("zh-CN", "zh-CN", locales, "en", false), "en");
  assert.equal(core.resolveLocale("auto", "en-US", [], "en", true), "en");
});

test("locText and glossary term helpers pick localized fields", () => {
  const order = ["zh-CN", "en"];
  const entry = {
    abbr: "CPU",
    name: { "zh-CN": "CPU 使用率", en: "CPU usage" },
    full: { "zh-CN": "进程 CPU 使用率", en: "Process CPU usage" },
    help: { "zh-CN": "说明", en: "Help text" },
  };
  assert.equal(core.locText({ "zh-CN": "中文", en: "English" }, order), "中文");
  assert.equal(core.locText({ "zh-CN": "", en: "English" }, order), "English");
  assert.equal(core.locText({ fr: "Français" }, order), "Français");
  assert.equal(core.locText("plain", order), "plain");
  assert.equal(core.locText(null, order), "");

  assert.equal(core.termName("cpu_pct", entry, order), "CPU 使用率");
  assert.equal(core.termName("cpu_pct", entry, ["en"]), "CPU usage");
  assert.equal(core.termAbbr("cpu_pct", entry, order), "CPU");
  assert.equal(core.termFull("cpu_pct", entry, order), "进程 CPU 使用率");
  assert.equal(core.termHelp("cpu_pct", entry, order), "说明");
  assert.equal(core.termName("missing", null, order), "missing");
  assert.equal(core.termAbbr("missing", null, order), "missing");
  assert.equal(core.termFull("missing", null, order), "missing");
  assert.equal(core.termHelp("missing", null, order), "");
  assert.equal(core.termAbbr("k", { name: { en: "Name" } }, order), "Name");
  assert.equal(core.termFull("k", { name: { en: "Name" } }, order), "Name");
});

test("glossarySearchText indexes key, metadata and all locales", () => {
  const entry = {
    groups: ["carrier", "log_loss"],
    abbr: "HBLOSS",
    unit: "%",
    name: { "zh-CN": "心跳丢包", en: "Heartbeat loss" },
    full: { "zh-CN": "心跳窗口丢包率", en: "Heartbeat-window packet loss rate" },
    help: { "zh-CN": "最近窗口内 PING/PONG 对账.", en: "PING/PONG accounting." },
  };
  const text = core.glossarySearchText("hbloss_pct", entry, "loss & latency");
  for (const needle of [
    "hbloss_pct",
    "hbloss",
    "carrier",
    "log_loss",
    "loss & latency",
    "%",
    "心跳丢包",
    "heartbeat-window",
    "pong",
  ]) {
    assert.ok(text.includes(needle), needle);
  }
  assert.equal(core.glossarySearchText("plain_key", null), "plain_key");
  const legacy = { group: "ui", name: "Name" };
  assert.ok(core.glossarySearchText("k", legacy).includes("ui"));
  assert.deepEqual(core.glossaryGroupIds(legacy), ["ui"]);
  assert.deepEqual(core.glossaryGroupIds(entry), ["carrier", "log_loss"]);
  assert.deepEqual(core.glossaryGroupIds(null), []);
});

test("buildGlossaryView orders groups, filters by scope/query and shares terms", () => {
  const glossary = {
    version: 2,
    groups: {
      log_loss: {
        kind: "log",
        order: 20,
        title: { "zh-CN": "丢包与延迟", en: "Loss & latency" },
        notes: { "zh-CN": "面板说明", en: "Panel notes" },
      },
      carrier: { kind: "snapshot", order: 10, title: { "zh-CN": "线缆与丢包", en: "Cable & loss" } },
      log_tools: { kind: "tools", order: 30, title: { "zh-CN": "离线工具", en: "Offline tools" } },
      log_cable: { kind: "log", order: 40, title: { "zh-CN": "线缆", en: "Cable" } },
    },
    terms: {
      rloss_pct: {
        groups: ["carrier", "log_loss"],
        abbr: "rloss",
        name: { "zh-CN": "片级丢失率", en: "Shard loss" },
        full: { "zh-CN": "片级丢失率", en: "Shard loss" },
        help: { "zh-CN": "原始丢包.", en: "Raw loss." },
      },
      log_tools_note: {
        groups: ["log_tools"],
        abbr: "note",
        name: { "zh-CN": "表尾备注", en: "Table note" },
        full: { "zh-CN": "表尾备注", en: "Table note" },
        help: { "zh-CN": "备注.", en: "Note." },
      },
      log_cable_rx: {
        groups: ["log_cable"],
        abbr: "rx",
        name: { "zh-CN": "收包", en: "RX" },
        full: { "zh-CN": "收包", en: "RX" },
        help: { "zh-CN": "收包数.", en: "Packets." },
      },
    },
  };
  const order = ["zh-CN", "en"];
  const all = core.buildGlossaryView(glossary, "", "all", order);
  assert.equal(all.matched, 3);
  assert.equal(all.total, 3);
  assert.deepEqual(
    all.groups.map((g) => g.id),
    ["carrier", "log_loss", "log_tools", "log_cable"]
  );
  assert.deepEqual(all.groups[0].keys, ["rloss_pct"]);
  assert.deepEqual(all.groups[1].keys, ["rloss_pct"]);

  const logOnly = core.buildGlossaryView(glossary, "", "log", order);
  assert.equal(logOnly.matched, 2);
  assert.equal(logOnly.total, 2);
  assert.deepEqual(
    logOnly.groups.map((g) => g.id),
    ["log_loss", "log_cable"]
  );

  const tools = core.buildGlossaryView(glossary, "note", "tools", order);
  assert.equal(tools.matched, 1);
  assert.equal(tools.total, 1);
  assert.deepEqual(
    tools.groups.map((g) => g.id),
    ["log_tools"]
  );

  const byNotes = core.buildGlossaryView(glossary, "panel notes", "log", order);
  assert.equal(byNotes.matched, 1);
  assert.deepEqual(
    byNotes.groups.map((g) => g.id),
    ["log_loss"]
  );

  assert.equal(core.glossaryGroupTitle("carrier", glossary, order), "线缆与丢包");
  assert.equal(core.glossaryGroupTitle("missing", glossary, order), "missing");
  assert.equal(core.glossaryGroupTitle("carrier", glossary, ["en"]), "Cable & loss");
  assert.equal(core.glossaryGroupNotes(glossary.groups.log_loss, order), "面板说明");
  assert.equal(core.glossaryGroupNotes(glossary.groups.carrier, order), "");
});

test("escapeHtml encodes markup-sensitive characters", () => {
  assert.equal(core.escapeHtml('<a href="x">&\'</a>'), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;");
  assert.equal(core.escapeHtml(null), "");
  assert.equal(core.escapeHtml(0), "0");
});

test("formatting helpers cover units, invalid values and durations", () => {
  assert.equal(core.fmtRateMbps(0.5), "500.00 Kbps");
  assert.equal(core.fmtRateMbps(1.234), "1.23 Mbps");
  assert.equal(core.fmtRateMbps(-1), "-");
  assert.equal(core.fmtRateMbps(null), "-");
  assert.equal(core.fmtRateMbps(Infinity), "-");

  assert.equal(core.fmtBps(500000), "500.00 Kbps");
  assert.equal(core.fmtBps(2000000), "2.00 Mbps");
  assert.equal(core.fmtBps(-1), "-");
  assert.equal(core.fmtBps(NaN), "-");

  assert.equal(core.fmtPct(12.3), "12.30%");
  assert.equal(core.fmtPct(-0.1), "-");
  assert.equal(core.fmtMs(1.234), "1.2 ms");
  assert.equal(core.fmtMs2(1.234), "1.23 ms");
  assert.equal(core.fmtMs(undefined), "-");

  assert.equal(core.fmtBytes(0), "0 B");
  assert.equal(core.fmtBytes(1024), "1.0 KB");
  assert.equal(core.fmtBytes(1536), "1.5 KB");
  assert.equal(core.fmtBytes(2 * 1024 * 1024), "2.0 MB");
  assert.equal(core.fmtBytes(-1), "-");

  assert.equal(core.fmtCpu(0.4), "0.4%");
  assert.equal(core.fmtCpu(-1), "-");
  assert.equal(core.fmtUptime(0), "0s");
  assert.equal(core.fmtUptime(59999), "59s");
  assert.equal(core.fmtUptime(60000), "1m 0s");
  assert.equal(core.fmtUptime(3600000), "1h 0m");
  assert.equal(core.fmtUptime(86400000), "1d 0h 0m");
  assert.equal(core.fmtUptime(-1), "-");
  assert.equal(core.fmtUptime(Infinity), "-");
});

test("emoji favicon helpers pick a glyph and build an SVG data URI", () => {
  const first = core.pickFaviconEmoji(() => 0);
  const last = core.pickFaviconEmoji(() => 1);
  assert.equal(typeof first, "string");
  assert.ok(first.length > 0);
  assert.ok(last.length > 0);
  assert.notEqual(first, last);
  assert.equal(
    core.pickFaviconEmoji(() => -1),
    first
  );
  assert.equal(
    core.pickFaviconEmoji(() => NaN),
    first
  );
  const href = core.emojiFaviconHref("🚀");
  assert.ok(href.startsWith("data:image/svg+xml,"));
  const svg = decodeURIComponent(href.slice("data:image/svg+xml,".length));
  assert.ok(svg.includes("<svg"));
  assert.ok(svg.includes("🚀"));

  const appended = [];
  const removed = [];
  const fakeDoc = {
    head: {
      appendChild: (node) => appended.push(node),
    },
    querySelectorAll: () => [{ parentNode: { removeChild: (node) => removed.push(node) } }],
    createElement: () => ({
      attrs: {},
      setAttribute(key, value) {
        this.attrs[key] = value;
      },
    }),
  };
  const picked = core.applyRandomEmojiFavicon(fakeDoc, () => 0);
  assert.equal(picked, first);
  assert.equal(removed.length, 1);
  assert.equal(appended.length, 1);
  assert.equal(appended[0].attrs.rel, "icon");
  assert.equal(appended[0].attrs.type, "image/svg+xml");
  assert.ok(appended[0].attrs.href.startsWith("data:image/svg+xml,"));
  assert.equal(core.applyRandomEmojiFavicon(null), "");
});

test("resolveActiveWorker keeps an active preference and falls back to another active slot", () => {
  const slots = [{ active: 0 }, { active: 0 }, { active: 1 }, { active: 0 }, { active: 1 }];
  assert.equal(core.resolveActiveWorker(slots, 4), 4);
  assert.equal(core.resolveActiveWorker(slots, 2), 2);
  assert.equal(core.resolveActiveWorker(slots, 0), 2);
  assert.equal(core.resolveActiveWorker(slots, 9), 2);
  assert.equal(core.resolveActiveWorker(slots, "3"), 2);
  assert.equal(core.resolveActiveWorker([{ active: 0 }, { active: 0 }], 1), 1);
  assert.equal(core.resolveActiveWorker([{ active: 0 }, { active: 0 }], 9), 0);
  assert.equal(core.resolveActiveWorker([{ active: 1 }], undefined), 0);
  assert.equal(core.resolveActiveWorker([], 3), 0);
  assert.equal(core.resolveActiveWorker(null, 2), 0);
});

test("linkBudgetSegments splits exclusive, shared overlap and unused capacity", () => {
  const overlap = core.linkBudgetSegments(500, 350, 450);
  assert.equal(overlap.capacity, 500);
  assert.equal(overlap.udpOnlyMbps, 50);
  assert.equal(overlap.sharedMbps, 300);
  assert.equal(overlap.tcpOnlyMbps, 150);
  assert.equal(overlap.unusedMbps, 0);
  assert.equal(overlap.udpPct, 10);
  assert.equal(overlap.sharedPct, 60);
  assert.equal(overlap.tcpPct, 30);
  assert.equal(overlap.unusedPct, 0);

  const split = core.linkBudgetSegments(500, 225, 225);
  assert.equal(split.sharedMbps, 0);
  assert.equal(split.udpOnlyMbps, 225);
  assert.equal(split.tcpOnlyMbps, 225);
  assert.equal(split.unusedMbps, 50);
  assert.equal(split.udpPct, 45);
  assert.equal(split.sharedPct, 0);
  assert.equal(split.tcpPct, 45);
  assert.equal(split.unusedPct, 10);

  const slack = core.linkBudgetSegments(100, 20, 30);
  assert.equal(slack.sharedMbps, 0);
  assert.equal(slack.unusedMbps, 50);
  assert.equal(slack.unusedPct, 50);

  const clamped = core.linkBudgetSegments(100, 200, 50);
  assert.equal(clamped.udpOnlyMbps, 50);
  assert.equal(clamped.sharedMbps, 50);
  assert.equal(clamped.tcpOnlyMbps, 0);
  assert.equal(clamped.unusedMbps, 0);

  const noLink = core.linkBudgetSegments(0, 20, 30);
  assert.equal(noLink.capacity, 50);
  assert.equal(noLink.sharedMbps, 0);
  assert.equal(noLink.udpPct, 40);
  assert.equal(noLink.tcpPct, 60);
  assert.equal(noLink.unusedPct, 0);

  const empty = core.linkBudgetSegments(0, -1, NaN);
  assert.equal(empty.capacity, 0);
  assert.equal(empty.unusedPct, 100);
  assert.equal(empty.sharedPct, 0);
});

test("chart helpers format time/value and pick nearest point", () => {
  const local = new Date(2026, 0, 2, 3, 4, 5).getTime();
  assert.equal(core.formatChartTime(local), "2026-01-02 03:04:05");
  assert.equal(core.formatChartTime(NaN), "-");
  assert.equal(core.formatChartValue("Mbps", 4), "4.00 Mbps");
  assert.equal(core.formatChartValue("Mbps", 0.021), "0.021 Mbps");
  assert.equal(core.formatChartValue("%", 0), "0.00%");
  assert.equal(core.formatChartValue("ms", 23.2), "23.20 ms");
  assert.equal(core.formatChartValue("ms", -1), "-");
  assert.equal(core.formatChartValue("ms", undefined), "-");
  assert.equal(core.formatChartValue("", 1.5), "1.50");

  const points = [
    [1000, 0],
    [2000, 0],
    [3000, 0],
  ];
  assert.equal(core.nearestPointIndex(points, 2100), 1);
  assert.equal(core.nearestPointIndex(points, 1500), 0);
  assert.equal(core.nearestPointIndex(points, 99999), 2);
  assert.equal(core.nearestPointIndex(points, 0), 0);
  assert.equal(core.nearestPointIndex([], 1000), -1);
  assert.equal(core.nearestPointIndex(null, 1000), -1);
});

test("log helpers format time and compile substring/regex filters", () => {
  const afternoon = new Date(2026, 0, 2, 15, 4, 5).getTime();
  const midnight = new Date(2026, 0, 2, 0, 0, 0).getTime();
  assert.equal(core.formatLogTime(0, "24h"), "");
  assert.equal(core.formatLogTime(afternoon, "24h"), "15:04:05");
  assert.equal(core.formatLogTime(afternoon, "12h"), "03:04:05 PM");
  assert.equal(core.formatLogTime(midnight, "12h"), "12:00:00 AM");
  assert.equal(core.formatLogTime(afternoon, "auto"), new Date(afternoon).toLocaleTimeString());

  const empty = core.compileLogFilter("", false);
  assert.equal(empty.test, null);
  assert.equal(empty.error, "");

  const plain = core.compileLogFilter("  Error ", false);
  assert.equal(plain.error, "");
  assert.equal(plain.test("some ERROR here"), true);
  assert.equal(plain.test("all good"), false);
  assert.equal(plain.test(null), false);

  const regex = core.compileLogFilter("err(or)?\\s+\\d+", true);
  assert.equal(regex.error, "");
  assert.equal(regex.test("an error 42 happened"), true);
  assert.equal(regex.test("ERR 7"), true);
  assert.equal(regex.test("no match"), false);

  const bad = core.compileLogFilter("[", true);
  assert.equal(bad.test, null);
  assert.notEqual(bad.error, "");
});

test("formatDetailValue formats fields by key suffix and type", () => {
  assert.equal(core.formatDetailValue("tx_mbps", 1.234), "1.23 Mbps");
  assert.equal(core.formatDetailValue("link_rate_bps", 500000), "500.00 Kbps");
  assert.equal(core.formatDetailValue("hbloss_pct", 12.3), "12.30%");
  assert.equal(core.formatDetailValue("rtt_ms", 1.234), "1.23 ms");
  assert.equal(core.formatDetailValue("rtt_base_ms", 1.234), "1.23 ms");
  assert.equal(core.formatDetailValue("rtt_thr_ms", 1.234), "1.23 ms");
  assert.equal(core.formatDetailValue("rtt_mdev_avg_ms", 1.234), "1.23 ms");
  assert.equal(core.formatDetailValue("rtt_jitter_ms", 1.234), "1.23 ms");
  assert.equal(core.formatDetailValue("rtt_long_sigma_ms", 1.234), "1.23 ms");
  assert.equal(core.formatDetailValue("paused_ms", 1.234), "1.23 ms");
  assert.equal(core.formatDetailValue("fec_hold_ms", 1.234), "1.23 ms");
  assert.equal(core.formatDetailValue("tx_ip_bytes", 1024), "1.0 KB");
  assert.equal(core.formatDetailValue("rss_log_avg_bytes", 1024), "1024");
  assert.equal(core.formatDetailValue("tcp_active", 42), "42");
  assert.equal(core.formatDetailValue("fec_amp", 1.23456), "1.235");
  assert.equal(core.formatDetailValue("cable_kind", "udp"), "udp");
  assert.equal(core.formatDetailValue("rtt_ms", null), "-");
  assert.equal(core.formatDetailValue("rtt_ms", undefined), "-");
});

test("upsertChartPoint dedups same timestamp and trims by window/cap", () => {
  const points = [];
  assert.equal(core.upsertChartPoint(points, [1000, 1], 10000, 3), true);
  assert.equal(core.upsertChartPoint(points, [1000, 2], 10000, 3), true);
  assert.deepEqual(points, [[1000, 2]]);

  assert.equal(core.upsertChartPoint(points, [5000, 5], 10000, 3), true);
  assert.equal(core.upsertChartPoint(points, [2000, 9], 10000, 3), false);
  assert.deepEqual(points, [
    [1000, 2],
    [5000, 5],
  ]);

  assert.equal(core.upsertChartPoint(points, [20000, 7], 10000, 3), true);
  assert.deepEqual(points, [[20000, 7]]);
  core.upsertChartPoint(points, [21000, 8], 10000, 2);
  core.upsertChartPoint(points, [22000, 9], 10000, 2);
  core.upsertChartPoint(points, [23000, 10], 10000, 2);
  assert.deepEqual(points, [
    [22000, 9],
    [23000, 10],
  ]);
  assert.equal(core.upsertChartPoint(null, [1, 2], 0, 0), false);
  assert.equal(core.upsertChartPoint(points, [], 0, 0), false);
});

test("bootChanged detects observer restart boot ids", () => {
  assert.equal(core.bootChanged(0, 123), false);
  assert.equal(core.bootChanged(123, 0), false);
  assert.equal(core.bootChanged(123, 123), false);
  assert.equal(core.bootChanged(123, 456), true);
  assert.equal(core.bootChanged("123", 456), true);
  assert.equal(core.bootChanged(undefined, 456), false);
});

test("pointFromSnapshot maps client and server slots to chart columns", () => {
  const slot = {
    link_rate_bps: 4000000,
    tcp_budget_bps: 1000000,
    udp_cap_bps: 3000000,
    tx_mbps: 5,
    rx_mbps: 6,
    rtt_ms: 1,
    rtt_base_ms: 0.5,
    rtt_thr_ms: 20,
    ploss_pct: 2,
    closs_pct: 1,
    hbloss_pct: 0.5,
  };
  const client = core.pointFromSnapshot({ role: "client", sampled_wall_ms: 1700000000000 }, slot, 999);
  assert.deepEqual(client, [1700000000000, 4, 1, 3, 5, 6, 1, 0.5, 20, 2, 1, 0.5]);
  const server = core.pointFromSnapshot({ role: "server", sampled_wall_ms: 1700000000000 }, slot, 999);
  assert.equal(server[4], 6);
  assert.equal(server[5], 5);
  const fallback = core.pointFromSnapshot({ role: "client", sampled_wall_ms: 0 }, {}, 999);
  assert.deepEqual(fallback, [999, 0, 0, 0, 0, 0, -1, -1, -1, -1, -1, -1]);
});

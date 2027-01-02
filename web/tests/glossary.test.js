"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const core = require("../core.js");

const webDir = path.resolve(__dirname, "..");
const glossary = JSON.parse(fs.readFileSync(path.join(webDir, "glossary.json"), "utf8"));
const i18n = JSON.parse(fs.readFileSync(path.join(webDir, "i18n.json"), "utf8"));

test("glossary.json v2 has ordered groups, bilingual entries and log coverage", () => {
  assert.equal(glossary.version, 2);
  assert.deepEqual(glossary.locales, ["zh-CN", "en"]);
  const groups = glossary.groups;
  const terms = glossary.terms;
  const kinds = new Set(["snapshot", "log", "tools"]);
  const orders = new Set();
  for (const [id, group] of Object.entries(groups)) {
    assert.ok(kinds.has(group.kind), id);
    assert.equal(typeof group.order, "number", id);
    assert.ok(!orders.has(group.order), id);
    orders.add(group.order);
    for (const field of ["title", "notes"]) {
      if (!(field in group)) continue;
      for (const loc of glossary.locales) {
        assert.ok(typeof group[field][loc] === "string" && group[field][loc].trim(), id + "." + field + "." + loc);
      }
    }
  }
  for (const [key, term] of Object.entries(terms)) {
    assert.equal("group" in term, false, key);
    assert.ok(Array.isArray(term.groups) && term.groups.length, key);
    assert.equal(new Set(term.groups).size, term.groups.length, key);
    for (const gid of term.groups) {
      assert.ok(groups[gid], key + " -> " + gid);
    }
    for (const field of ["name", "full", "help"]) {
      for (const loc of glossary.locales) {
        assert.ok(typeof term[field][loc] === "string" && term[field][loc].trim(), key + "." + field + "." + loc);
      }
    }
    for (const field of ["abbr", "unit"]) {
      if (field in term) assert.ok(typeof term[field] === "string" && term[field].trim(), key + "." + field);
    }
  }
  for (const gid of [
    "log_loss",
    "log_cable",
    "log_proc",
    "log_fec",
    "log_link",
    "log_entry",
    "log_relay",
    "log_tcp",
    "log_tools",
  ]) {
    assert.ok(groups[gid], gid);
    assert.ok(
      Object.values(terms).some((term) => term.groups.includes(gid)),
      gid + " has no terms"
    );
  }
  for (const kind of kinds) {
    assert.ok(
      Object.values(groups).some((group) => group.kind === kind),
      kind
    );
  }
});

test("shared terms dedupe snapshot and log meanings", () => {
  const terms = glossary.terms;
  assert.ok(terms.rloss_pct.groups.includes("carrier"));
  assert.ok(terms.rloss_pct.groups.includes("log_loss"));
  assert.ok(terms.floss_pct.groups.includes("log_loss"));
  assert.ok(terms.floss_pct.groups.includes("log_link"));
  assert.ok(terms.link_rate_bps.groups.includes("log_link"));
  assert.ok(terms.link_rate_bps.groups.includes("log_tcp"));
  assert.ok(terms.tcp_budget_bps.groups.includes("log_link"));
  assert.ok(terms.tcp_budget_bps.groups.includes("log_tcp"));
  assert.ok(terms.tcp_open.groups.includes("log_tcp"));
  assert.ok(terms.relay_flows.groups.includes("log_relay"));
  assert.ok(terms.relay_flows.groups.includes("log_entry"));
  assert.ok(terms.fec_amp.groups.includes("log_fec"));
  assert.ok(terms.fec_amp.groups.includes("log_tools"));
  assert.equal(core.glossaryGroupIds(terms.floss_pct).length >= 3, true);
});

test("mdev wording matches the code (standard deviation)", () => {
  assert.match(glossary.terms.rtt_mdev_ms.name.en, /standard deviation/i);
  assert.match(glossary.terms.rtt_mdev_ms.help.en, /standard deviation/i);
  assert.match(glossary.terms.rtt_mdev_ms.help["zh-CN"], /标准差/);
  assert.match(glossary.terms.rtt_mdev_avg_ms.help["zh-CN"], /标准差/);
});

test("glossary bundle embeds the same data and required UI strings", () => {
  const src = fs.readFileSync(path.join(webDir, "glossary-data.js"), "utf8");
  const match = src.match(/window\.GA_GLOSSARY_DATA = (\{[\s\S]*\});\s*$/);
  assert.ok(match, "bundle payload missing");
  const bundle = JSON.parse(match[1]);
  assert.deepEqual(bundle.glossary, glossary);
  assert.deepEqual(bundle.i18n.locales, i18n.locales);
  assert.equal(bundle.i18n.default, i18n.default);
  for (const loc of i18n.locales) {
    for (const key of [
      "glossary.title",
      "glossary.page_title",
      "glossary.search_placeholder",
      "glossary.count",
      "glossary.empty",
      "glossary.abbr",
      "glossary.unit",
      "glossary.scope.all",
      "glossary.scope.snapshot",
      "glossary.scope.log",
      "glossary.scope.tools",
      "glossary.language",
      "glossary.theme",
      "glossary.standalone",
      "theme.auto",
      "settings.language.auto",
    ]) {
      assert.equal(bundle.i18n.messages[loc][key], i18n.messages[loc][key], loc + " " + key);
    }
  }
});

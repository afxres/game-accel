/* Shared GA Observer glossary widget used by the modal and standalone page. */
(function () {
  "use strict";

  const core = window.GAObserverCore;
  if (!core) {
    throw new Error("GAObserverCore missing: /core.js must load before /glossary.js");
  }

  const SCOPES = ["all", "snapshot", "log", "tools"];

  function padScope(value) {
    return SCOPES.indexOf(value) >= 0 ? value : "all";
  }

  function make(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  }

  function fillSelect(select, items, value) {
    select.innerHTML = items
      .map((item) => '<option value="' + core.escapeHtml(item[0]) + '">' + core.escapeHtml(item[1]) + "</option>")
      .join("");
    select.value = value;
  }

  function mount(root, initialOptions) {
    let options = initialOptions || {};
    let query = typeof options.query === "string" ? options.query : "";
    let scope = padScope(options.scope);
    const mode = options.mode === "page" ? "page" : "modal";

    function t(key, vars, fallback) {
      if (typeof options.t === "function") return options.t(key, vars, fallback);
      return fallback !== undefined ? fallback : key;
    }

    function order() {
      return options.localeOrder || ["zh-CN", "en"];
    }

    function glossary() {
      return options.glossary || { version: 0, groups: {}, terms: {} };
    }

    const page = make("div", mode === "page" ? "glossary-page" : "glossary-modal-page");
    const panel = make("section", "panel glossary-panel" + (mode === "page" ? " glossary-page-panel" : ""));
    panel.setAttribute("role", mode === "page" ? "region" : "dialog");
    if (mode === "modal") panel.setAttribute("aria-modal", "true");
    panel.setAttribute("aria-labelledby", "glossary-heading");

    const head = make("div", "panel-head glossary-head");
    const titleRow = make("div", "glossary-title-row");
    const heading = make(mode === "page" ? "h1" : "h2", "glossary-heading");
    heading.id = "glossary-heading";
    const count = make("span", "muted small glossary-count");
    titleRow.appendChild(heading);
    titleRow.appendChild(count);

    const controls = make("div", "controls glossary-controls");
    const search = document.createElement("input");
    search.id = "glossary-search";
    search.type = "search";
    controls.appendChild(search);

    let scopeSelect = null;
    let scopeLabel = null;
    let languageSelect = null;
    let languageLabel = null;
    let themeSelect = null;
    let themeLabel = null;
    let closeButton = null;
    let standaloneLink = null;

    function addLabeledSelect(labelText, id) {
      const wrap = make("label", "inline glossary-control");
      const label = make("span", "glossary-control-label", labelText);
      const select = document.createElement("select");
      select.id = id;
      wrap.appendChild(label);
      wrap.appendChild(select);
      controls.appendChild(wrap);
      return [label, select];
    }

    if (mode === "page") {
      [scopeLabel, scopeSelect] = addLabeledSelect("", "glossary-scope");
      [languageLabel, languageSelect] = addLabeledSelect("", "glossary-language");
      [themeLabel, themeSelect] = addLabeledSelect("", "glossary-theme");
    } else {
      standaloneLink = make("a", "btn small-btn glossary-standalone-link");
      standaloneLink.id = "glossary-standalone";
      standaloneLink.href = options.standaloneHref || "glossary.html";
      standaloneLink.target = "_blank";
      standaloneLink.rel = "noopener";
      controls.appendChild(standaloneLink);
      closeButton = make("button", "btn small-btn");
      closeButton.id = "glossary-close";
      closeButton.type = "button";
      controls.appendChild(closeButton);
    }

    head.appendChild(titleRow);
    head.appendChild(controls);

    const list = make("div", "glossary-list");
    list.id = "glossary-list";

    panel.appendChild(head);
    panel.appendChild(list);
    page.appendChild(panel);
    root.innerHTML = "";
    root.appendChild(page);

    function renderItem(key) {
      const entry = (glossary().terms || {})[key] || {};
      const ord = order();
      const abbr = entry.abbr || "";
      const name = core.termName(key, entry, ord);
      const full = core.termFull(key, entry, ord);
      const help = core.termHelp(key, entry, ord);
      const unit = entry.unit || "";
      const showFull = !!full && full !== name && full !== abbr;
      const summary =
        '<summary><span class="glossary-summary-main">' +
        '<span class="glossary-name">' +
        core.escapeHtml(name) +
        "</span>" +
        (abbr ? '<span class="term-abbr">' + core.escapeHtml(abbr) + "</span>" : "") +
        '<code class="glossary-key">' +
        core.escapeHtml(key) +
        "</code>" +
        "</span>" +
        (unit ? '<span class="glossary-unit">' + core.escapeHtml(unit) + "</span>" : "") +
        "</summary>";
      const body =
        '<div class="glossary-body">' +
        (showFull ? '<div class="glossary-full">' + core.escapeHtml(full) + "</div>" : "") +
        (help ? '<div class="glossary-help">' + core.escapeHtml(help) + "</div>" : "") +
        '<div class="glossary-meta">' +
        "<span>" +
        core.escapeHtml(t("glossary.abbr")) +
        ": " +
        core.escapeHtml(abbr || "-") +
        "</span>" +
        "<span>" +
        core.escapeHtml(t("glossary.unit")) +
        ": " +
        core.escapeHtml(unit || "-") +
        "</span>" +
        "<span>key: " +
        core.escapeHtml(key) +
        "</span>" +
        "</div></div>";
      return (
        '<details class="glossary-item" data-term-item="' + core.escapeHtml(key) + '">' + summary + body + "</details>"
      );
    }

    function renderList() {
      const view = core.buildGlossaryView(glossary(), query, scope, order());
      const shown = view.matched === view.total ? view.total : view.matched + "/" + view.total;
      count.textContent = t("glossary.count", { n: shown });
      if (!view.groups.length) {
        list.innerHTML = '<div class="empty-state">' + core.escapeHtml(t("glossary.empty")) + "</div>";
        return;
      }
      let html = "";
      for (const entry of view.groups) {
        const group = entry.group;
        const title = core.locText(group.title, order()) || entry.id;
        const notes = core.glossaryGroupNotes(group, order());
        html +=
          '<div class="glossary-group" data-glossary-group="' +
          core.escapeHtml(entry.id) +
          '"><div class="detail-group-title">' +
          core.escapeHtml(title) +
          "</div>";
        if (notes) {
          const paragraphs = notes
            .split(/\n{2,}/)
            .map((p) => "<p>" + core.escapeHtml(p.trim()) + "</p>")
            .join("");
          html += '<div class="glossary-notes">' + paragraphs + "</div>";
        }
        html += '<div class="glossary-items">' + entry.keys.map((key) => renderItem(key)).join("") + "</div></div>";
      }
      list.innerHTML = html;
    }

    function renderChrome() {
      heading.textContent = t("glossary.title", null, "Glossary");
      search.placeholder = t("glossary.search_placeholder", null, "Filter terms");
      if (mode === "page") {
        scopeLabel.textContent = t("glossary.scope");
        languageLabel.textContent = t("glossary.language");
        themeLabel.textContent = t("glossary.theme");
        fillSelect(
          scopeSelect,
          [
            ["all", t("glossary.scope.all")],
            ["snapshot", t("glossary.scope.snapshot")],
            ["log", t("glossary.scope.log")],
            ["tools", t("glossary.scope.tools")],
          ],
          scope
        );
        scopeSelect.setAttribute("aria-label", t("glossary.scope"));
        fillSelect(
          languageSelect,
          [
            ["auto", t("settings.language.auto")],
            ["zh-CN", t("settings.language.zh-CN")],
            ["en", t("settings.language.en")],
          ],
          options.language || "auto"
        );
        languageSelect.setAttribute("aria-label", t("glossary.language"));
        fillSelect(
          themeSelect,
          [
            ["auto", t("theme.auto")],
            ["light", t("theme.light")],
            ["dark", t("theme.dark")],
          ],
          options.theme || "auto"
        );
        themeSelect.setAttribute("aria-label", t("glossary.theme"));
      } else {
        standaloneLink.textContent = t("glossary.standalone");
        closeButton.textContent = t("glossary.close");
      }
      search.value = query;
      search.setAttribute("aria-label", t("glossary.search_placeholder"));
    }

    search.addEventListener("input", () => {
      query = search.value || "";
      renderList();
    });
    if (mode === "page") {
      scopeSelect.addEventListener("change", () => {
        scope = padScope(scopeSelect.value);
        renderList();
      });
      languageSelect.addEventListener("change", () => {
        if (typeof options.onLanguageChange === "function") options.onLanguageChange(languageSelect.value);
      });
      themeSelect.addEventListener("change", () => {
        if (typeof options.onThemeChange === "function") options.onThemeChange(themeSelect.value);
      });
    } else {
      closeButton.addEventListener("click", () => {
        if (typeof options.onClose === "function") options.onClose();
      });
    }

    function update(nextOptions) {
      options = Object.assign({}, options, nextOptions || {});
      renderChrome();
      renderList();
    }

    renderChrome();
    renderList();

    return {
      update: update,
      focusSearch: function () {
        search.focus();
      },
      getQuery: function () {
        return query;
      },
      setQuery: function (value) {
        query = String(value || "");
        search.value = query;
        renderList();
      },
      getScope: function () {
        return scope;
      },
      setScope: function (value) {
        scope = padScope(value);
        if (scopeSelect) scopeSelect.value = scope;
        renderList();
      },
    };
  }

  window.GAGlossary = {
    mount: mount,
  };
})();

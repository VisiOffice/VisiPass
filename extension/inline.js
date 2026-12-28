// The inline menu: a VisiPass mark in a login field and a "Log in as…" list of
// the logins saved for this site. It shows titles and usernames only; values are
// fetched by the background worker when you pick one, after VisiPass approves the
// site, and filled into this frame only. On a new-password field it suggests a
// generated password instead; on a two-factor code field it fills the code.
//
// When a form with a password is submitted (by a real submit, Enter or click),
// the username and password go to the background worker, which asks VisiPass
// whether they are new or changed and has the top frame show a save card.
//
// Passkeys: in the top frame, passkey-page.js hands the page's WebAuthn
// requests here. Saving one, or signing in with one from a card, takes a real
// click on VisiPass's own card; a sign-in the page offers in autofill
// (conditional mediation) shows as passkey rows at the top of this menu.
//
// Everything is drawn in a closed shadow root, so the page cannot read the list.
// Only real input picks a login: events the page dispatches itself
// (isTrusted false) are ignored, and nothing is picked unless Chrome reports the
// menu as actually visible (IntersectionObserver v2), so a page cannot hide it
// under a decoy and collect the click, or wait for an Enter nobody meant for it.
(() => {
  if (window.__visipassInline) return;
  window.__visipassInline = true;

  const MARK =
    '<svg viewBox="0 0 512 512" aria-hidden="true"><path fill="currentColor" fill-rule="evenodd" d="M76,0 H436 A76,76 0 0 1 512,76 V436 A76,76 0 0 1 436,512 H76 A76,76 0 0 1 0,436 V76 A76,76 0 0 1 76,0 Z M228,400 H284 V287.2 A84,84 0 1 0 228,287.2 Z"/></svg>';

  // Shared by the menu and the save card. The theme's font is monospace, so it
  // only sets passwords and codes; text uses the system's interface font.
  const BASE = `
      .theme { all: initial; --bg:#1a1b26; --fg:#c0caf5; --accent:#7aa2f7; --muted:#9aa5ce; --danger:#f7768e;
        --font: ui-sans-serif, system-ui, -apple-system, "Segoe UI", "Noto Sans", "Helvetica Neue", Arial, sans-serif;
        --mono: ui-monospace, monospace;
        --surface: color-mix(in srgb, var(--fg) 6%, var(--bg)); --surface-2: color-mix(in srgb, var(--fg) 11%, var(--bg));
        --line: color-mix(in srgb, var(--fg) 14%, transparent); }
      @media (prefers-color-scheme: light) {
        .theme { --bg:#ffffff; --fg:#1f2328; --accent:#2f6fde; --muted:#5f6b7a; --danger:#c93c4a; }
      }
      * { box-sizing: border-box; }`;
  const KEY =
    '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3M17 6l3 3M14.5 8.5l2 2"/></svg>';
  const DOTS =
    '<svg viewBox="0 0 24 24" aria-hidden="true" fill="currentColor"><circle cx="12" cy="5" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="12" cy="19" r="1.8"/></svg>';
  const EYE_OFF =
    '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4M6.6 6.6A17 17 0 0 0 2 12s3.5 7 10 7a10 10 0 0 0 5.4-1.6"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>';
  const SEARCH =
    '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>';
  const PASSKEY =
    '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="8" r="4"/><path d="M2 21a7 7 0 0 1 11-5.7"/><circle cx="17" cy="14" r="2.5"/><path d="M17 16.5V22l1.5-1.2M17 19.5l1.5-1"/></svg>';
  const LOCK =
    '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>';

  // A stable colour per title, for letter avatars (as in the popup).
  function hue(text) {
    let h = 0;
    for (const c of text || "?") h = (h * 31 + c.codePointAt(0)) % 360;
    return h;
  }

  // The site's icon (from the background worker, out of Chrome's favicon
  // cache), else the title's first letter; or one of the menu's own glyphs.
  function avatar(title, src, glyph) {
    const box = el("div", "avatar");
    box.style.setProperty("--h", hue(title));
    if (glyph) {
      box.innerHTML = glyph;
      box.classList.add("glyph");
    }
    else if (src && /^data:image\//.test(src)) {
      const img = el("img");
      img.src = src;
      img.alt = "";
      box.append(img);
      box.classList.add("icon");
    } else box.textContent = (title || "?").trim().charAt(0).toUpperCase() || "?";
    return box;
  }

  const send = (message) =>
    chrome.runtime.sendMessage(message).then((reply) => {
      if (!reply || !reply.ok) throw new Error((reply && reply.error) || "VisiPass did not answer");
      return reply.result;
    });

  const { hintOf, scopeOf, isOtpField, isNewPassword, isLoginField, setValue, shown,
    composedParent, deepActiveElement, inputsIn } = globalThis.visipassFields;

  // The username that goes with a password field: the nearest textual field
  // before it that looks like one.
  function usernameFor(passwordField) {
    const inputs = inputsIn(scopeOf(passwordField)).filter(shown);
    const at = inputs.indexOf(passwordField);
    const before = (at < 0 ? inputs : inputs.slice(0, at)).reverse();
    const textual = (i) => ["text", "email", "tel", ""].includes(i.type) && i.value && !isOtpField(i);
    const field =
      before.find((i) => textual(i) && (i.type === "email" || /user|email|login|account/i.test(hintOf(i)))) ||
      before.find(textual);
    return field ? field.value.trim() : "";
  }

  let host = null;
  let root = null;
  let field = null;
  let logins = null;
  // The page's site (`regatlas.app`), and whether the menu shows the logins
  // saved for its other subdomains, which wait behind one row when any login
  // is saved for this exact host.
  let site = null;
  let expanded = false;
  let locked = false;
  let selected = 0;
  let menuOpen = false;
  let dismissed = new WeakSet();
  let menuVisible = false;
  let menuObserver;
  // "login", "new" (suggest a password) or "otp" (fill a two-factor code).
  let mode = "login";
  let suggestion = null;
  // The ⋮ menu is showing instead of the logins.
  let options = false;
  // This site asked not to open the menu by itself; the mark still shows.
  let quiet = false;

  function modalOf(element) {
    for (let el = element; el; el = composedParent(el)) {
      if (el.matches("dialog:modal")) return el;
    }
    return null;
  }

  function mount(element, modal) {
    const parent = modal || document.documentElement;
    const moved = element.parentNode !== parent;
    if (moved) parent.append(element);
    if (modal) {
      element.popover = "manual";
      if (!element.matches(":popover-open")) element.showPopover();
    } else {
      element.removeAttribute("popover");
    }
    return moved;
  }

  function observeVisibility(node, update) {
    const observer = new IntersectionObserver((entries) => {
      update(entries[entries.length - 1].isVisible === true);
    }, { trackVisibility: true, delay: 100 });
    observer.observe(node);
    return observer;
  }

  function ensureUi() {
    if (host) return;
    host = document.createElement("visipass-inline");
    host.style.cssText =
      "all: initial !important; position: fixed !important; top: 0 !important; left: 0 !important; z-index: 2147483647 !important;";
    root = host.attachShadow({ mode: "closed" });
    root.innerHTML = `<style>
      ${BASE}
      .mark { position: fixed; width: 22px; height: 22px; padding: 3px; border: 0; background: transparent; color: var(--accent); cursor: pointer; display: none; }
      .mark svg { width: 100%; height: 100%; display: block; }
      .mark .count { position: absolute; right: -5px; bottom: -5px; min-width: 15px; height: 15px; padding: 0 4px; border-radius: 8px;
        background: var(--accent); color: var(--bg); font: 700 9.5px/15px var(--font); text-align: center; box-shadow: 0 0 0 2px var(--bg); }
      .menu { position: fixed; width: 300px; max-height: 320px; overflow-y: auto; display: none; background: var(--bg); color: var(--fg);
        border: 1px solid var(--line); border-radius: 12px; box-shadow: 0 12px 32px rgba(0,0,0,.35), 0 2px 6px rgba(0,0,0,.2);
        font: 13px/1.4 var(--font); padding: 6px; scrollbar-width: thin; }
      .head { display: flex; align-items: center; gap: 7px; padding: 6px 8px 8px; color: var(--muted); font-size: 12px; font-weight: 600; }
      .head svg { width: 14px; height: 14px; color: var(--accent); }
      .item { display: flex; align-items: center; gap: 10px; padding: 7px 8px; cursor: pointer; border-radius: 9px; }
      .item:hover { background: var(--surface); }
      .item.selected { background: var(--surface-2); }
      .text { min-width: 0; flex: 1; }
      .title { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .sub { color: var(--muted); font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .status { padding: 6px 8px 4px; color: var(--muted); font-size: 12px; }
      .status.error { color: var(--danger); }
      .sub.secret { color: var(--accent); font: 13px/1.4 var(--mono); letter-spacing: .02em; }
      .avatar { --h: 200; width: 32px; height: 32px; border-radius: 8px; flex: none; display: grid; place-items: center; overflow: hidden;
        font-weight: 700; font-size: 14px; background: hsl(var(--h) 55% 50% / .18); color: color-mix(in srgb, hsl(var(--h) 60% 55%) 75%, var(--fg)); }
      .avatar.icon { background: #fff; }
      .avatar.glyph { background: var(--surface-2); color: var(--fg); }
      .avatar img { width: 20px; height: 20px; display: block; }
      .avatar svg { width: 17px; height: 17px; }
      .more { margin-left: auto; width: 24px; height: 24px; border: 0; border-radius: 7px; background: transparent; color: var(--muted);
        display: grid; place-items: center; cursor: pointer; padding: 0; }
      .more:hover, .more.on { background: var(--surface-2); color: var(--fg); }
      .more svg { width: 16px; height: 16px; color: currentColor; }
    </style>
    <div class="theme"><button class="mark" title="VisiPass">${MARK}<span class="count"></span></button>
    <div class="menu" role="listbox"></div></div>`;
    root.querySelector(".mark").addEventListener("mousedown", (e) => {
      if (!e.isTrusted) return;
      e.preventDefault(); // keep focus in the field
      menuOpen ? closeMenu() : openMenu();
    });
    applyTheme(root.querySelector(".theme"));
  }

  function applyTheme(target) {
    send({ kind: "theme" })
      .then((theme) => {
        for (const [key, value] of Object.entries(theme || {})) {
          if (!value) continue;
          const name = { background: "bg", foreground: "fg", font: "mono" }[key] || key;
          target.style.setProperty(`--${name}`, key === "font" ? `"${value}", ui-monospace, monospace` : value);
        }
      })
      .catch(() => {});
  }

  function place() {
    if (!field || !host) return;
    const r = field.getBoundingClientRect();
    if (r.width === 0 || !field.isConnected) return hide();
    const mark = root.querySelector(".mark");
    mark.style.left = `${r.right - 28}px`;
    mark.style.top = `${r.top + (r.height - 22) / 2}px`;
    // Hang the menu off the field's right edge, under the mark, so the field
    // and the ones below it stay visible and clickable; slide it left only as
    // far as the window needs.
    const menu = root.querySelector(".menu");
    const width = 272;
    menu.style.width = `${width}px`;
    menu.style.left = `${Math.max(4, Math.min(r.right - 40, innerWidth - width - 4))}px`;
    const below = r.bottom + 4;
    menu.style.top = below + 320 < innerHeight ? `${below}px` : `${Math.max(4, r.top - 4 - menu.offsetHeight)}px`;
  }

  function hide() {
    closeMenu();
    if (root) root.querySelector(".mark").style.display = "none";
    field = null;
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  function renderMenu(status, isError = false) {
    const menu = root.querySelector(".menu");
    const head = el("div", "head");
    head.innerHTML = MARK;
    head.append(
      locked ? "VisiPass is locked" : options ? "VisiPass" : mode === "new" ? "Password" : mode === "otp" ? "Fill the code from…" : "Log in as…",
    );
    if (!locked) {
      const more = el("button", `more${options ? " on" : ""}`);
      more.innerHTML = DOTS;
      more.title = options ? "Back" : "More";
      more.addEventListener("mousedown", (e) => {
        if (!e.isTrusted) return;
        e.preventDefault(); // keep focus in the field
        options = !options;
        selected = 0;
        renderMenu();
      });
      head.append(more);
    }
    if (locked) {
      const row = el("div", "item selected");
      row.setAttribute("role", "option");
      const text = el("div", "text");
      text.append(el("div", "title", "Unlock VisiPass"), el("div", "sub", "Then pick a login for this site"));
      row.append(avatar("VisiPass", null, LOCK), text);
      row.addEventListener("mousedown", (e) => {
        if (!e.isTrusted) return;
        e.preventDefault();
        unlock();
      });
      menu.replaceChildren(head, row);
      if (status) menu.append(el("div", `status${isError ? " error" : ""}`, status));
      return;
    }
    const rows = entries().map((entry, i) => {
      const row = el("div", `item${i === selected ? " selected" : ""}`);
      row.setAttribute("role", "option");
      const text = el("div", "text");
      if (entry.kind === "option") {
        text.append(el("div", "title", entry.title), el("div", "sub", entry.sub));
        row.append(avatar(entry.title, null, entry.glyph), text);
      } else if (entry.kind === "passkey") {
        const p = entry.passkey;
        text.append(el("div", "title", p.user_name || p.title), el("div", "sub", `Passkey · ${p.title}`));
        row.append(avatar(p.title, null, PASSKEY), text);
      } else if (entry.kind === "generate") {
        text.append(el("div", "title", "Use a strong password"), el("div", "sub secret", entry.password));
        row.append(avatar("password", null, KEY), text);
      } else if (entry.kind === "more") {
        const n = entry.count;
        text.append(
          el("div", "title", `${n} more on ${site || "this site"}`),
          el("div", "sub", n === 1 ? "Saved for another subdomain" : "Saved for other subdomains"),
        );
        row.append(avatar("more", null, DOTS), text);
      } else {
        const login = entry.login;
        text.append(el("div", "title", login.title), el("div", "sub", login.username || login.host || ""));
        row.append(avatar(login.title, login.icon), text);
      }
      row.addEventListener("mousedown", (e) => {
        if (!e.isTrusted) return;
        e.preventDefault();
        choose(i);
      });
      return row;
    });
    menu.replaceChildren(head, ...rows);
    if (status) menu.append(el("div", `status${isError ? " error" : ""}`, status));
    menu.querySelector(".selected")?.scrollIntoView({ block: "nearest" });
  }

  // What the menu lists: the suggested password on a new-password field, else
  // the logins for this site.
  function entries() {
    if (options) return optionEntries();
    if (mode === "new") return suggestion ? [{ kind: "generate", password: suggestion }] : [];
    return loginEntries();
  }

  // The passkeys and logins the menu lists for this page, with the row that
  // opens the rest of the site when it is folded away.
  function loginEntries() {
    const all = logins || [];
    const here = all.filter((login) => login.exact);
    const others = all.length - here.length;
    // Logins for this exact host first; the rest of the site behind one row.
    // With none saved for this host, the site's logins are the best guess.
    const listed = !expanded && here.length && others ? here : all;
    return [
      ...passkeyEntries(),
      ...listed.map((login) => ({ kind: "login", login })),
      ...(listed === here ? [{ kind: "more", count: others }] : []),
    ];
  }

  // The ⋮ menu. Each acts only from a real click or key on the visible menu,
  // like picking a login.
  function optionEntries() {
    return [
      {
        kind: "option",
        glyph: EYE_OFF,
        title: quiet ? "Open on this site again" : "Don't open on this site",
        sub: quiet ? "Show this menu when a login field is focused" : "Click the VisiPass mark to open it",
        act: async () => {
          await send({ kind: "page-quiet", quiet: !quiet });
          quiet = !quiet;
          options = false;
          selected = 0;
          if (quiet) {
            if (field) dismissed.add(field);
            renderMenu("Won't open by itself on this site. Click the mark to open it.");
          } else renderMenu();
        },
      },
      {
        kind: "option",
        glyph: SEARCH,
        title: "Search all logins",
        sub: "Opens VisiPass in the toolbar",
        act: async () => {
          await send({ kind: "page-search" });
          closeMenu();
        },
      },
      {
        kind: "option",
        glyph: MARK,
        title: "Open VisiPass",
        sub: "The desktop app",
        act: async () => {
          await send({ kind: "page-open-app" });
          closeMenu();
        },
      },
    ];
  }

  function openMenu() {
    options = false;
    if (!locked && !entries().length) return;
    menuOpen = true;
    root.querySelector(".menu").style.display = "block";
    renderMenu();
    place();
  }

  function closeMenu() {
    menuOpen = false;
    if (root) root.querySelector(".menu").style.display = "none";
  }

  async function unlock() {
    renderMenu("Unlock in the VisiPass window…");
    try {
      const result = await send({ kind: "page-logins", unlock: true });
      locked = Boolean(result.locked);
      logins = result.logins || [];
      site = result.site || null;
      expanded = false;
      selected = 0;
      await refreshPasskeys();
      if (!entries().length) return renderMenu("No saved logins for this site.");
      updateMark();
      renderMenu();
    } catch (error) {
      renderMenu(error.message, true);
    }
  }

  function updateMark() {
    const mark = root.querySelector(".mark");
    mark.style.display = "block";
    mark.title = locked ? "VisiPass is locked: click to unlock" : "VisiPass";
    mark.style.opacity = locked ? "0.55" : "1";
    const count = mark.querySelector(".count");
    // What the menu lists, whichever view (⋮ or logins) is showing.
    const n = loginEntries().filter((entry) => entry.kind !== "more").length;
    count.textContent = !locked && n > 1 ? String(n) : "";
    count.style.display = !locked && n > 1 ? "block" : "none";
  }

  async function choose(i) {
    if (!menuVisible || !shown(field)) {
      return renderMenu("VisiPass can't see this menu clearly on the page, so it won't fill here.", true);
    }
    if (locked) return unlock();
    const entry = entries()[i];
    if (!entry) return;
    selected = i;
    if (entry.kind === "option") {
      try {
        await entry.act();
      } catch (error) {
        renderMenu(error.message, true);
      }
      return;
    }
    if (entry.kind === "generate") return useSuggestion(entry.password);
    if (entry.kind === "more") {
      expanded = true;
      return renderMenu();
    }
    if (entry.kind === "passkey") return signConditional(entry.passkey);
    const login = entry.login;
    renderMenu("Filling…");
    try {
      const { filled, totp } = await send({ kind: "page-fill", login });
      if (mode === "otp" && !totp) {
        renderMenu("This login has no two-factor code saved. Add one from the VisiPass button in the toolbar.", true);
      } else if (filled === 0) renderMenu("No login fields found here.", true);
      else {
        if (field) dismissed.add(field);
        closeMenu();
      }
    } catch (error) {
      renderMenu(error.message, true);
    }
  }

  // Saves the suggested password first, so a failed sign-up or a closed tab
  // never loses it, then fills it into this field and the confirmation after it.
  async function useSuggestion(password) {
    renderMenu("Saving the new password in VisiPass…");
    try {
      const change = isChangeForm(field);
      const { vaultName, username, passwordLength, existing } = await send({
        kind: "page-use-generated",
        password,
        username: change ? "" : usernameFor(field),
      });
      const fields = inputsIn(scopeOf(field)).filter((i) => i.type === "password" && shown(i));
      for (const f of fields.slice(Math.max(0, fields.indexOf(field)))) setValue(f, password);
      dismissed.add(field);
      suggestion = null;
      closeMenu();
      renderCard({
        status: "saved",
        title: location.host.replace(/^www\./, ""),
        saved: vaultName,
        generated: true,
        username,
        passwordLength,
        existing: existing || [],
        // On a change-password form, updating the saved login is what's wanted.
        updating: change && existing?.length > 0,
      });
    } catch (error) {
      renderMenu(error.message, true);
    }
  }

  // A form that changes a password: a current password beside the new one.
  function isChangeForm(target) {
    const passwords = inputsIn(scopeOf(target)).filter((i) => i.type === "password" && shown(i));
    if (passwords.length >= 3 && passwords.indexOf(target) > 0) return true;
    return passwords.some(
      (i) => i !== target && (/current-password/.test(i.autocomplete) || /current|old|existing/i.test(hintOf(i))),
    );
  }

  async function show(target) {
    field = target;
    mode = isOtpField(target) ? "otp" : isNewPassword(target) ? "new" : "login";
    let result;
    try {
      result =
        mode === "new"
          ? { logins: [], locked: false, ...(await send({ kind: "page-generate" })) }
          : await send({ kind: "page-logins" });
    } catch (error) {
      // VisiPass not running: stay out of the way, but say why in the console.
      console.debug("VisiPass:", error.message);
      return;
    }
    if (field !== target) return;
    if (result.menu === false) {
      // Nothing of ours will show here: the page's passkey autofill is the browser's.
      if (conditional) settle(conditional.id, { fallback: true });
      return hide();
    }
    if (mode === "new" && result.suggest === false) return hide();
    if (mode === "login") await refreshPasskeys();
    if (field !== target) return;
    locked = Boolean(result.locked);
    logins = result.logins || [];
    site = result.site || null;
    expanded = false;
    suggestion = mode === "new" ? result.password : null;
    quiet = Boolean(result.quiet);
    if (!locked && !entries().length) return hide();
    ensureUi();
    if (mount(host, modalOf(target))) {
      menuVisible = false;
      menuObserver?.disconnect();
      menuObserver = observeVisibility(root.querySelector(".menu"), (visible) => { menuVisible = visible; });
    }
    selected = 0;
    updateMark();
    place();
    // Open on first focus, as other managers do; not again after Esc or a fill.
    // While locked only the mark shows: unlocking waits for a click.
    if (!locked && !quiet && !dismissed.has(target) && !(mode === "new" && target.value)) openMenu();
  }

  document.addEventListener(
    "focusin",
    (e) => {
      const target = e.composedPath()[0];
      if (host && e.composedPath().includes(host)) return;
      if ((isLoginField(target) || isOtpField(target)) && shown(target)) show(target);
      else hide();
    },
    true,
  );

  document.addEventListener(
    "keydown",
    (e) => {
      if (!e.isTrusted || !field || e.composedPath()[0] !== field) return;
      if (!menuOpen) {
        if (e.key === "ArrowDown" && (locked || entries().length)) {
          openMenu();
          e.preventDefault();
        }
        return;
      }
      if (locked && e.key !== "Enter" && e.key !== "Escape") return;
      if (e.key === "ArrowDown") selected = Math.min(selected + 1, entries().length - 1);
      else if (e.key === "ArrowUp") selected = Math.max(selected - 1, 0);
      else if (e.key === "Enter") choose(selected);
      else if (e.key === "Escape" && options) {
        options = false;
        selected = 0;
      } else if (e.key === "Escape") {
        dismissed.add(field);
        closeMenu();
      } else return;
      e.preventDefault();
      e.stopPropagation();
      if (menuOpen && e.key !== "Enter") renderMenu();
    },
    true,
  );

  document.addEventListener("mousedown", (e) => {
    if (host && e.composedPath().includes(host)) return;
    if (field && e.composedPath()[0] !== field) closeMenu();
  }, true);
  addEventListener("scroll", place, true);
  addEventListener("resize", place);

  // ---- Saving what was typed ----

  // A form with a password was submitted. Only real input counts: a page
  // cannot submit for you to get a card shown.
  let lastSent = "";
  function capture(inputs) {
    const passwords = inputs.filter((f) => f.type === "password" && f.value && shown(f));
    if (!passwords.length) {
      // The username step of a two-page login: remember it for the password page.
      const user = inputs.find(
        (i) => shown(i) && i.value && (i.type === "email" || /username|email/i.test(i.autocomplete)),
      );
      if (user) send({ kind: "page-username", username: user.value.trim() }).catch(() => {});
      return;
    }
    // A new password if the form says which; else the last one (new and
    // confirmation follow the current one); else the only one.
    const fresh = passwords.find((f) => /new-password/.test(f.autocomplete));
    const password = (fresh || passwords[passwords.length - 1]).value;
    const username = usernameFor(passwords[0]);
    const key = `${username}\n${password}`;
    if (key === lastSent) return;
    lastSent = key;
    setTimeout(() => {
      if (lastSent === key) lastSent = "";
    }, 5000);
    send({ kind: "page-submitted", username, password }).catch(() => {});
  }

  document.addEventListener("submit", (e) => e.isTrusted && capture(inputsIn(e.target)), true);
  document.addEventListener(
    "keydown",
    (e) => {
      if (!e.isTrusted || e.key !== "Enter" || menuOpen) return;
      const target = e.composedPath()[0];
      if (target instanceof HTMLInputElement && (target.type === "password" || isLoginField(target))) {
        capture(inputsIn(scopeOf(target)));
      }
    },
    true,
  );
  document.addEventListener(
    "click",
    (e) => {
      const path = e.composedPath();
      if (!e.isTrusted || (host && path.includes(host)) || (card && path.includes(card))) return;
      const button = path.find((n) => n instanceof Element && n.matches("button, input[type=submit], input[type=button], [role=button]"));
      if (!button) return;
      const inputs = inputsIn(scopeOf(button));
      if (inputs.some((i) => i.type === "password" || i.type === "email")) capture(inputs);
    },
    true,
  );

  // ---- The save card ----
  //
  // "Save login?", "Update password?", "Saved", or a new two-factor code, at the
  // top right of the page in its own closed shadow root. Its buttons act only on
  // real clicks while Chrome reports the card as visible.
  let card = null;
  let cardRoot = null;
  let cardVisible = false;
  let cardObserver;
  let cardTimer = null;

  function ensureCard() {
    if (card) return;
    card = document.createElement("visipass-card");
    card.style.cssText =
      "all: initial !important; position: fixed !important; top: 16px !important; right: 16px !important; z-index: 2147483647 !important;";
    cardRoot = card.attachShadow({ mode: "closed" });
    cardRoot.innerHTML = `<style>
      ${BASE}
      .card { width: 340px; background: var(--bg); color: var(--fg); font: 13px/1.45 var(--font); padding: 14px 16px 16px;
        border: 1px solid var(--line); border-radius: 14px; box-shadow: 0 12px 32px rgba(0,0,0,.35), 0 2px 6px rgba(0,0,0,.2); }
      .head { display: flex; align-items: center; gap: 10px; font-weight: 650; font-size: 14px; margin-bottom: 8px; }
      .head svg { width: 26px; height: 26px; color: var(--accent); flex: none; }
      .line { color: var(--muted); word-break: break-all; }
      .code { font: 26px/1.3 var(--mono); letter-spacing: .15em; color: var(--accent); margin: 8px 0; }
      .error { color: var(--danger); }
      select { width: 100%; height: 34px; margin-top: 10px; background: var(--surface); color: var(--fg); font: inherit; padding: 0 8px;
        border: 1px solid var(--line); border-radius: 8px; outline: none; }
      select:focus, input:focus { border-color: var(--accent); }
      .fields { display: flex; flex-direction: column; gap: 8px; margin-top: 10px; }
      .field { display: flex; flex-direction: column; gap: 3px; }
      .field .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }
      .field .value { word-break: break-all; }
      .field .secret { font-family: var(--mono); letter-spacing: .1em; }
      input { width: 100%; box-sizing: border-box; height: 32px; background: var(--surface); color: var(--fg); font: inherit; padding: 0 8px;
        border: 1px solid var(--line); border-radius: 8px; outline: none; }
      option { background: var(--bg); }
      .buttons { display: flex; gap: 8px; margin-top: 14px; flex-wrap: wrap; }
      button { font: 600 13px/1 var(--font); height: 32px; padding: 0 14px; cursor: pointer; background: var(--surface); color: var(--fg);
        border: 1px solid var(--line); border-radius: 999px; }
      button:hover { background: var(--surface-2); }
      button.primary { background: var(--accent); color: var(--bg); border-color: transparent; }
      button.primary:hover { filter: brightness(1.08); }
      .choices { display: flex; flex-direction: column; gap: 2px; margin-top: 8px; }
      button.choice { display: flex; align-items: center; gap: 10px; width: 100%; height: auto; padding: 7px 8px; border: 0; border-radius: 9px;
        background: transparent; text-align: left; font-weight: 400; }
      button.choice:hover { background: var(--surface); }
      .choice .text { min-width: 0; flex: 1; }
      .choice .title { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .choice .sub { color: var(--muted); font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .avatar { --h: 200; width: 32px; height: 32px; border-radius: 8px; flex: none; display: grid; place-items: center; overflow: hidden;
        font-weight: 700; font-size: 14px; background: hsl(var(--h) 55% 50% / .18); color: color-mix(in srgb, hsl(var(--h) 60% 55%) 75%, var(--fg)); }
      .avatar.glyph { background: var(--surface-2); color: var(--fg); }
      .avatar svg { width: 17px; height: 17px; }
    </style><div class="theme"><div class="card"></div></div>`;
    applyTheme(cardRoot.querySelector(".theme"));
  }

  function closeCard() {
    clearTimeout(cardTimer);
    cardObserver?.disconnect();
    card?.remove();
    card = cardRoot = null;
    cardVisible = false;
  }

  function button(label, primary, act) {
    const b = el("button", primary ? "primary" : "", label);
    b.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      if (!cardVisible) return;
      act();
    });
    return b;
  }

  function renderCard(c) {
    if (!c) return;
    // Another card takes the place of a passkey request's: the page hears "not allowed".
    if (pk && !String(c.status).startsWith("passkey")) settle(pk.request.id, { error: "NotAllowedError" });
    ensureCard();
    if (mount(card, modalOf(deepActiveElement()) || document.querySelector("dialog:modal"))) {
      cardVisible = false;
      cardObserver?.disconnect();
      cardObserver = observeVisibility(cardRoot.querySelector(".card"), (visible) => { cardVisible = visible; });
    }
    clearTimeout(cardTimer);
    const box = cardRoot.querySelector(".card");
    const head = el("div", "head");
    head.innerHTML = MARK;
    const lines = [];
    const buttons = el("div", "buttons");
    // What will be saved, so a username the page gave wrongly can be fixed:
    // the username (editable when `edit`), and the password as dots.
    const fields = (username, length, edit) => {
      const box = el("div", "fields");
      const user = el("div", "field");
      user.append(el("div", "label", "Username"));
      let input = null;
      if (edit) {
        input = el("input");
        input.value = username || "";
        input.placeholder = "No username";
        input.spellcheck = false;
        input.autocomplete = "off";
        user.append(input);
      } else user.append(el("div", "value", username || "No username"));
      const pass = el("div", "field");
      pass.append(el("div", "label", "Password"));
      pass.append(el("div", "value secret", length ? `${"•".repeat(Math.min(length, 16))}  ${length} characters` : "••••••••"));
      box.append(user, pass);
      lines.push(box);
      return input;
    };
    const answer = async (choice, vault, username) => {
      box.replaceChildren(head, el("div", "line", choice === "save" ? "Saving… approve in VisiPass if it asks." : ""));
      try {
        const result = await send({ kind: "page-offer-answer", choice, vault, username });
        if (choice === "save") renderCard({ status: "saved", title: result.title, saved: result.vaultName, username });
        else closeCard();
      } catch (error) {
        renderCard({ status: "error", error: error.message });
      }
    };
    if (c.status === "new") {
      head.append(`Save login for ${c.host}?`);
      const user = fields(c.username, c.passwordLength, true);
      const select = el("select");
      for (const v of c.vaults || []) {
        const option = el("option", "", v.name);
        option.value = v.id;
        option.selected = v.id === c.vault;
        select.append(option);
      }
      lines.push(select);
      buttons.append(
        button("Save", true, () => answer("save", select.value, user.value)),
        button("Not now", false, () => answer("dismiss")),
        button("Never for this site", false, () => answer("never")),
      );
    } else if (c.status === "changed") {
      head.append(`Update the password for ${c.title}?`);
      fields(c.username, c.passwordLength, false);
      buttons.append(button("Update", true, () => answer("save")), button("Not now", false, () => answer("dismiss")));
    } else if (c.status === "saved") {
      head.append(c.generated ? "New password saved in VisiPass" : "Saved in VisiPass");
      lines.push(el("div", "line", [c.title, c.saved].filter(Boolean).join(" · ")));
      // Moves the new login to the archive, for a password that won't be used.
      const discard = button("Discard", false, async () => {
        box.replaceChildren(head, el("div", "line", "Discarding…"));
        try {
          await send({ kind: "page-draft-discard" });
          closeCard();
        } catch (error) {
          renderCard({ status: "error", error: error.message });
        }
      });
      if (c.generated && c.updating) {
        // A password change: put the new password in the saved login instead.
        lines.push(el("div", "line", "Changing a saved login's password? Choose it to update it instead of keeping a new login."));
        const select = el("select");
        c.existing.forEach((login, i) => {
          const option = el("option", "", login.username ? `${login.title} — ${login.username}` : login.title);
          option.value = String(i);
          select.append(option);
        });
        lines.push(select);
        buttons.append(
          button("Update login", true, async () => {
            const login = c.existing[Number(select.value)];
            box.replaceChildren(head, el("div", "line", "Updating… approve in VisiPass."));
            try {
              const result = await send({ kind: "page-draft-update", login: { id: login.id, vault: login.vault } });
              renderCard({ status: "saved", title: result.title, saved: result.vaultName, username: result.username, passwordLength: c.passwordLength });
            } catch (error) {
              renderCard({ status: "error", error: error.message });
            }
          }),
          button("Keep new login", false, () => renderCard({ ...c, updating: false })),
          discard,
        );
      } else if (c.generated) {
        // Check the username now: change it here and VisiPass keeps the change
        // when the form is submitted.
        const user = fields(c.username, c.passwordLength, true);
        lines.push(el("div", "line", "Finish signing up. If the username is wrong, fix it here."));
        buttons.append(
          button("Save username", true, async () => {
            box.replaceChildren(head, el("div", "line", "Saving…"));
            try {
              const result = await send({ kind: "page-draft-username", username: user.value });
              renderCard({ status: "saved", title: result.title, saved: result.vaultName, username: result.username, passwordLength: c.passwordLength });
            } catch (error) {
              renderCard({ status: "error", error: error.message });
            }
          }),
          ...(c.existing?.length ? [button("Update a saved login", false, () => renderCard({ ...c, updating: true }))] : []),
          button("Done", false, closeCard),
          discard,
        );
      } else {
        fields(c.username, c.passwordLength, false);
        cardTimer = setTimeout(closeCard, 8000);
      }
    } else if (String(c.status).startsWith("passkey")) {
      passkeyCard(c, head, lines, buttons);
    } else if (c.status === "totp") {
      head.append(`Two-factor code added to ${c.title}`);
      lines.push(el("div", "code", c.code || ""), el("div", "line", "Enter this code on the page to finish turning on two-factor."));
      buttons.append(button("Done", false, closeCard));
      cardTimer = setTimeout(closeCard, 60_000);
    } else {
      head.append("VisiPass");
      lines.push(el("div", "line error", c.error || "Something went wrong"));
      buttons.append(button("Close", false, closeCard));
    }
    box.replaceChildren(head, ...lines, ...(buttons.children.length ? [buttons] : []));
  }

  // ---- Passkeys ----
  //
  // Requests arrive from passkey-page.js as JSON on a DOM event, which the page
  // can also send: all it can do with that is show this card, since saving and
  // signing need a real click on it. The page's origin comes from Chrome.
  const REQUEST = "visipass-passkey-request";
  const ANSWER = "visipass-passkey-answer";
  // The request on the card: { request, ... }.
  let pk = null;
  // The page's autofill sign-in request, and the passkeys it can offer.
  let conditional = null;
  let conditionalPasskeys = [];

  function settle(id, answer) {
    if (pk && pk.request.id === id) pk = null;
    if (conditional && conditional.id === id) {
      conditional = null;
      conditionalPasskeys = [];
    }
    document.dispatchEvent(new CustomEvent(ANSWER, { detail: JSON.stringify({ ...answer, id }) }));
  }

  function passkeyEntries() {
    if (!conditional || mode !== "login") return [];
    return conditionalPasskeys.map((passkey) => ({ kind: "passkey", passkey }));
  }

  // The passkeys for the page's autofill request; without any, the browser's own.
  async function refreshPasskeys() {
    const request = conditional;
    if (!request) return;
    let result;
    try {
      result = await send({ kind: "page-passkeys", rp_id: request.rp_id, allow: request.allow });
    } catch {
      return settle(request.id, { fallback: true });
    }
    if (conditional !== request || result.locked) return;
    if (!result.passkeys.length) return settle(request.id, { fallback: true });
    conditionalPasskeys = result.passkeys;
  }

  async function signConditional(passkey) {
    const request = conditional;
    if (!request) return;
    renderMenu("Signing in…");
    try {
      const result = await send({
        kind: "page-passkey-get",
        rp_id: request.rp_id,
        credential_id: passkey.credential_id,
        challenge: request.challenge,
      });
      settle(request.id, { result });
      if (field) dismissed.add(field);
      closeMenu();
    } catch (error) {
      renderMenu(error.message, true);
    }
  }

  // A sign-in the page asked for outright: a card with its passkeys.
  async function offerSignIn(request, unlock = false) {
    let result;
    try {
      result = await send({ kind: "page-passkeys", rp_id: request.rp_id, allow: request.allow, unlock });
    } catch (error) {
      if (unlock && pk?.request === request) return renderCard({ status: "passkey-error", error: error.message });
      return settle(request.id, { fallback: true });
    }
    if (pk && pk.request !== request) return;
    if (result.locked) {
      pk = { request };
      return renderCard({ status: "passkey-locked", rp_id: request.rp_id });
    }
    if (!result.passkeys.length) {
      if (pk) closeCard();
      return settle(request.id, { fallback: true });
    }
    pk = { request };
    renderCard({ status: "passkey-get", rp_id: request.rp_id, passkeys: result.passkeys });
  }

  // A site asking to make a passkey: a card to save it in VisiPass.
  async function offerSave(request, unlock = false) {
    let offer;
    try {
      offer = await send({ kind: "page-passkey-offer", rp_id: request.rp_id, user_name: request.user_name, unlock });
    } catch (error) {
      if (unlock && pk?.request === request) return renderCard({ status: "passkey-error", error: error.message });
      return settle(request.id, { fallback: true });
    }
    if (pk && pk.request !== request) return;
    if (!offer) {
      if (pk) closeCard();
      return settle(request.id, { fallback: true });
    }
    pk = { request, offer };
    renderCard({ status: offer.locked ? "passkey-locked" : "passkey-save", rp_id: request.rp_id, create: true });
  }

  async function savePasskey(vault) {
    const { request, offer } = pk;
    renderCard({ status: "passkey-working", line: "Saving the passkey in VisiPass…" });
    try {
      const result = await send({
        kind: "page-passkey-create",
        rp_id: request.rp_id,
        challenge: request.challenge,
        user_handle: request.user_handle,
        user_name: request.user_name,
        user_display_name: request.user_display_name,
        exclude: request.exclude,
        vault: offer.login ? offer.login.vault : vault,
        item: offer.login?.id,
      });
      if (result.excluded) {
        settle(request.id, { error: "InvalidStateError", message: "A passkey for this account is already saved." });
        return renderCard({ status: "passkey-done", title: "This passkey is already in VisiPass", line: request.user_name });
      }
      settle(request.id, { result });
      renderCard({ status: "passkey-done", title: "Passkey saved in VisiPass", line: [request.user_name, result.vault].filter(Boolean).join(" · ") });
    } catch (error) {
      settle(request.id, { error: "NotAllowedError" });
      renderCard({ status: "passkey-error", error: error.message });
    }
  }

  async function signIn(passkey) {
    const { request } = pk;
    renderCard({ status: "passkey-working", line: "Signing in…" });
    try {
      const result = await send({
        kind: "page-passkey-get",
        rp_id: request.rp_id,
        credential_id: passkey.credential_id,
        challenge: request.challenge,
      });
      settle(request.id, { result });
      closeCard();
    } catch (error) {
      settle(request.id, { error: "NotAllowedError" });
      renderCard({ status: "passkey-error", error: error.message });
    }
  }

  function passkeyCard(c, head, lines, buttons) {
    const request = pk?.request;
    const elsewhere = () => button("Use another device", false, () => {
      closeCard();
      settle(request.id, { fallback: true });
    });
    const cancel = () => button("Cancel", false, () => {
      closeCard();
      settle(request.id, { error: "NotAllowedError" });
    });
    if (c.status === "passkey-save") {
      const { offer } = pk;
      head.append(`Save a passkey for ${c.rp_id}?`);
      lines.push(el("div", "line", request.user_name || request.user_display_name || "No username"));
      let select = null;
      if (offer.login) lines.push(el("div", "line", `Adds it to your “${offer.login.title}” login`));
      else {
        select = el("select");
        for (const v of offer.vaults || []) {
          const option = el("option", "", v.name);
          option.value = v.id;
          option.selected = v.id === offer.vault;
          select.append(option);
        }
        lines.push(select);
      }
      buttons.append(button("Save passkey", true, () => savePasskey(select?.value)), elsewhere(), cancel());
    } else if (c.status === "passkey-locked") {
      head.append(c.create ? `Save a passkey for ${c.rp_id}?` : `Sign in to ${c.rp_id} with a passkey?`);
      lines.push(el("div", "line", "VisiPass is locked."));
      buttons.append(
        button("Unlock VisiPass", true, () => {
          renderCard({ status: "passkey-working", line: "Unlock in the VisiPass window…" });
          (c.create ? offerSave : offerSignIn)(request, true);
        }),
        elsewhere(),
        cancel(),
      );
    } else if (c.status === "passkey-get") {
      head.append(`Sign in to ${c.rp_id}`);
      const choices = el("div", "choices");
      for (const p of c.passkeys) {
        const row = button("", false, () => signIn(p));
        row.className = "choice";
        const text = el("div", "text");
        text.append(el("div", "title", p.user_name || p.title), el("div", "sub", `Passkey · ${p.title}`));
        row.append(avatar(p.title, null, PASSKEY), text);
        choices.append(row);
      }
      lines.push(choices);
      buttons.append(elsewhere(), cancel());
    } else if (c.status === "passkey-working") {
      lines.push(el("div", "line", c.line));
    } else if (c.status === "passkey-done") {
      head.append(c.title);
      if (c.line) lines.push(el("div", "line", c.line));
      cardTimer = setTimeout(closeCard, 6000);
    } else {
      head.append("VisiPass");
      lines.push(el("div", "line error", c.error || "Something went wrong"));
      buttons.append(button("Close", false, closeCard));
    }
  }

  if (window === window.top) {
    document.addEventListener(REQUEST, (e) => {
      let request;
      try {
        request = JSON.parse(e.detail);
      } catch {
        return;
      }
      if (!request || typeof request.id !== "string") return;
      if (request.kind === "cancel") {
        if (pk?.request.id === request.id) closeCard();
        if (pk?.request.id === request.id || conditional?.id === request.id) settle(request.id, {});
        return;
      }
      document.dispatchEvent(new CustomEvent(ANSWER, { detail: JSON.stringify({ id: request.id, ack: true }) }));
      // One request on the card at a time: a newer one replaces it.
      if ((request.kind === "create" || request.kind === "get") && pk) settle(pk.request.id, { error: "NotAllowedError" });
      if (request.kind === "create") offerSave(request);
      else if (request.kind === "get") offerSignIn(request);
      else if (request.kind === "conditional") {
        if (conditional) settle(conditional.id, { error: "AbortError" });
        conditional = request;
        conditionalPasskeys = [];
        refreshPasskeys().then(() => {
          if (field && conditional === request && mode === "login") show(field);
        });
      } else settle(request.id, { fallback: true });
    });
  }

  if (window === window.top) {
    // Lets the toolbar icon follow the browser's light or dark mode.
    const dark = matchMedia("(prefers-color-scheme: dark)");
    const report = () => send({ kind: "page-scheme", scheme: dark.matches ? "dark" : "light" }).catch(() => {});
    report();
    dark.addEventListener("change", report);
    chrome.runtime.onMessage.addListener((message) => {
      if (message && message.kind === "show-card") renderCard(message.card);
    });
    // A login submitted on the previous page of this tab.
    send({ kind: "page-offer" })
      .then((offer) => offer && renderCard(offer))
      .catch(() => {});
  }
})();

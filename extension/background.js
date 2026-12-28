import { siteIcon } from "./icons.js";
import { ask, fill } from "./native.js";
import { ensureMigrated, prefsFor, setSitePause } from "./prefs.js";

ensureMigrated().catch(() => {});

// Fills and saves run here, not in the popup: the popup closes as soon as the
// VisiPass approval window takes focus, and anything it was waiting on dies with it.

// Logins for a page, keyed by origin (scheme, host and port), kept briefly so focusing field after
// field does not ask VisiPass each time. Titles and usernames only, never values.
const matches = new Map();
const MATCH_TTL = 30_000;

// `unlock` only when the human asked (a click, Ctrl+Shift+L): a page load never
// opens an unlock prompt, and gets `locked: true` while VisiPass is locked.
async function matchFor(url, unlock = false) {
  const host = new URL(url).origin;
  const cached = matches.get(host);
  if (cached && Date.now() - cached.at < MATCH_TTL && !(unlock && cached.result.locked)) return cached.result;
  const result = await ask({ type: "match", url, unlock });
  if (result.locked) matches.delete(host);
  else matches.set(host, { at: Date.now(), result });
  return result;
}

let theme = null;

// ---- Saving logins ----
//
// A login submitted on a page waits here, per tab, for the human to answer the
// save card: in chrome.storage.session, which lives in memory only, survives
// this worker being stopped, and is closed to content scripts. Pages get the
// site, username and status to show, never the password back.
const OFFER_TTL = 5 * 60_000;
const offerKey = (tabId) => `offer:${tabId}`;

async function getOffer(tabId) {
  const key = offerKey(tabId);
  const offer = (await chrome.storage.session.get(key))[key];
  if (!offer) return null;
  if (Date.now() - offer.at > OFFER_TTL) {
    await chrome.storage.session.remove(key);
    return null;
  }
  return offer;
}

const setOffer = (tabId, offer) => chrome.storage.session.set({ [offerKey(tabId)]: { ...offer, at: Date.now() } });
const clearOffer = (tabId) => chrome.storage.session.remove(offerKey(tabId));
// The username from the first page of a two-page login, for the password page.
const userKey = (tabId) => `user:${tabId}`;
chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove([offerKey(tabId), userKey(tabId)]));

// The vault new logins go to: the last one chosen on a save card, else a
// personal vault, else the first.
async function saveVault() {
  const { vaults } = await ask({ type: "vaults" });
  const { saveVault: chosen } = await chrome.storage.local.get("saveVault");
  const vault =
    vaults.find((v) => v.id === chosen) || vaults.find((v) => /^(private|personal)$/i.test(v.name)) || vaults[0];
  if (!vault) throw new Error("VisiPass has no vault to save into");
  return { vault, vaults };
}

// What the save card shows: never the password, only how long it is.
const cardOf = (offer) =>
  offer && {
    host: offer.host,
    username: offer.username,
    passwordLength: (offer.password || offer.draft?.password || "").length,
    status: offer.status,
    title: offer.title,
    vaults: offer.vaults,
    vault: offer.vault,
    saved: offer.saved,
  };

function showCard(tabId, offer) {
  chrome.tabs.sendMessage(tabId, { kind: "show-card", card: cardOf(offer) }, { frameId: 0 }).catch(() => {});
}

// A form was submitted with a password. Decides whether to offer saving it.
async function submitted(tabId, url, username, password) {
  const origin = new URL(url).origin;
  if (!username) {
    const remembered = (await chrome.storage.session.get(userKey(tabId)))[userKey(tabId)];
    if (remembered && remembered.origin === origin && Date.now() - remembered.at < OFFER_TTL) username = remembered.username;
  }
  const offer = await getOffer(tabId);
  // The password VisiPass generated on this site: finish that login with the
  // username the form took. It was saved when it was generated.
  if (offer?.draft && offer.origin === origin && offer.draft.password === password) {
    // Already put in the saved login it changes.
    if (offer.draft.updated) return clearOffer(tabId);
    // A username the person corrected on the card wins over what the form took.
    if (offer.draft.fixed || !username) username = offer.draft.username || username;
    const result = await ask({ type: "save", url, username, password, item: offer.draft.id, vault: offer.draft.vault });
    matches.delete(origin);
    await clearOffer(tabId);
    showCard(tabId, { host: offer.host, username, status: "saved", title: result.title, saved: result.vaultName });
    return;
  }
  if (!(await prefsFor(origin)).save) return;
  const status = await ask({ type: "save", check: true, url, username, password });
  if (status.status === "same") return;
  const next = { url, origin, host: new URL(url).host.replace(/^www\./, ""), username, password, status: status.status };
  if (status.status === "changed") Object.assign(next, { id: status.id, vault: status.vault, title: status.title });
  else {
    const { vault, vaults } = await saveVault();
    Object.assign(next, { vault: vault.id, vaults });
  }
  await setOffer(tabId, next);
  showCard(tabId, next);
}

async function answer(tabId, choice, vault, username) {
  const offer = await getOffer(tabId);
  if (!offer || offer.draft) throw new Error("There is nothing to save");
  await clearOffer(tabId);
  if (choice === "never") {
    await setSitePause(offer.origin, "save", true);
    return {};
  }
  if (choice !== "save") return {};
  // The person may correct the username on the card before saving a new login.
  const name = offer.status !== "changed" && typeof username === "string" ? username.trim() : offer.username;
  const message = { type: "save", url: offer.url, username: name, password: offer.password };
  if (offer.status === "changed") Object.assign(message, { item: offer.id, vault: offer.vault });
  else {
    message.vault = vault || offer.vault;
    await chrome.storage.local.set({ saveVault: message.vault });
  }
  const result = await ask(message);
  matches.delete(offer.origin);
  return { title: result.title, vaultName: result.vaultName };
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  handle(message, sender).then(
    (result) => reply({ ok: true, result }),
    (error) => reply({ ok: false, error: error.message }),
  );
  return true;
});

async function handle(message, sender) {
  const fromPage = sender.tab && sender.id === chrome.runtime.id && sender.url && !sender.url.startsWith("chrome-extension:");
  const topFrame = fromPage && sender.frameId === 0;
  switch (message.kind) {
    // From the inline menu. The page's own URL comes from Chrome (sender.url), never
    // from the message, and the fill goes only into the document that asked: a
    // frame keeps its frameId when it navigates, its documentId does not.
    case "page-logins": {
      if (!fromPage) throw new Error("Not a page");
      const prefs = await prefsFor(sender.url);
      if (!prefs.menu) return { logins: [], locked: false, quiet: prefs.quiet, menu: false, suggest: prefs.suggest };
      const result = await matchFor(sender.url, Boolean(message.unlock));
      // Site icons come from Chrome's favicon cache, which pages cannot read.
      const logins = await Promise.all((result.logins || []).map(async (login) => ({ ...login, icon: await siteIcon(login.host) })));
      return { logins, site: result.site || null, locked: Boolean(result.locked), quiet: prefs.quiet, menu: true, suggest: prefs.suggest };
    }
    // From the inline menu's ⋮: don't open the menu by itself on this site.
    case "page-quiet": {
      if (!fromPage) throw new Error("Not a page");
      await setSitePause(sender.url, "menu", Boolean(message.quiet));
      return {};
    }
    case "page-search": {
      if (!fromPage) throw new Error("Not a page");
      try {
        await chrome.action.openPopup({ windowId: sender.tab.windowId });
      } catch {
        throw new Error("Click the VisiPass button in the toolbar to search all logins.");
      }
      return {};
    }
    case "page-open-app": {
      if (!fromPage) throw new Error("Not a page");
      return await ask({ type: "open-app" });
    }
    case "page-fill": {
      if (!fromPage) throw new Error("Not a page");
      const target = sender.documentId
        ? { tabId: sender.tab.id, documentIds: [sender.documentId] }
        : { tabId: sender.tab.id, frameIds: [sender.frameId] };
      return await fill({ id: sender.tab.id, url: sender.url }, message.login, false, target);
    }
    // A password to suggest on a sign-up form. Nothing is saved until it is used.
    case "page-generate": {
      if (!fromPage) throw new Error("Not a page");
      const prefs = await prefsFor(sender.url);
      if (!prefs.suggest) return { password: null, quiet: prefs.quiet, menu: prefs.menu, suggest: false };
      return { ...(await ask({ type: "generate" })), quiet: prefs.quiet, menu: prefs.menu, suggest: true };
    }
    // The suggested password was chosen: save it now, so a failed sign-up or a
    // closed tab never loses it, then let the page fill it.
    case "page-use-generated": {
      if (!fromPage || typeof message.password !== "string") throw new Error("Not a page");
      const { vault } = await saveVault();
      const result = await ask({
        type: "save",
        url: sender.url,
        username: String(message.username || ""),
        password: message.password,
        vault: vault.id,
      });
      const origin = new URL(sender.url).origin;
      matches.delete(origin);
      const username = String(message.username || "");
      await setOffer(sender.tab.id, {
        origin,
        host: new URL(sender.url).host.replace(/^www\./, ""),
        draft: { id: result.id, vault: result.vault, password: message.password, username },
      });
      // The site's other saved logins, for a password change: titles and usernames only.
      let existing = [];
      try {
        const found = await matchFor(sender.url);
        existing = (found.logins || [])
          .filter((login) => login.id !== result.id)
          .map(({ id, vault, title, username }) => ({ id, vault, title, username }));
      } catch {}
      return { vaultName: result.vaultName, username, passwordLength: message.password.length, existing };
    }
    // The generated password changes a saved login instead: that login takes it
    // (VisiPass asks, as for any change to a saved login), and the new one made
    // when it was generated goes to the archive.
    case "page-draft-update": {
      if (!topFrame || !message.login) throw new Error("Not the page");
      const offer = await getOffer(sender.tab.id);
      const origin = new URL(sender.url).origin;
      if (!offer?.draft || offer.origin !== origin || offer.draft.updated) throw new Error("There is nothing to change");
      // Only a login VisiPass lists for this site.
      const found = await matchFor(sender.url);
      const login = (found.logins || []).find((l) => l.id === message.login.id && l.vault === message.login.vault);
      if (!login || login.id === offer.draft.id) throw new Error("That login is not saved for this site");
      const result = await ask({ type: "save", url: sender.url, username: "", password: offer.draft.password, item: login.id, vault: login.vault });
      matches.delete(origin);
      await setOffer(sender.tab.id, { ...offer, draft: { ...offer.draft, updated: true } });
      await ask({ type: "archive", item: offer.draft.id, vault: offer.draft.vault });
      return { title: result.title, vaultName: result.vaultName, username: login.username || "" };
    }
    // The generated password won't be used: its new login goes to the archive.
    case "page-draft-discard": {
      if (!topFrame) throw new Error("Not the page");
      const offer = await getOffer(sender.tab.id);
      const origin = new URL(sender.url).origin;
      if (!offer?.draft || offer.origin !== origin || offer.draft.updated) throw new Error("There is nothing to discard");
      await clearOffer(sender.tab.id);
      matches.delete(origin);
      await ask({ type: "archive", item: offer.draft.id, vault: offer.draft.vault });
      return {};
    }
    // The username corrected on the card of a login saved from a generated
    // password: saved now, and kept when the form is submitted.
    case "page-draft-username": {
      if (!topFrame || typeof message.username !== "string") throw new Error("Not the page");
      const offer = await getOffer(sender.tab.id);
      const origin = new URL(sender.url).origin;
      if (!offer?.draft || offer.origin !== origin) throw new Error("There is nothing to change");
      const username = message.username.trim();
      const result = await ask({
        type: "save",
        url: sender.url,
        username,
        password: offer.draft.password,
        item: offer.draft.id,
        vault: offer.draft.vault,
      });
      matches.delete(origin);
      await setOffer(sender.tab.id, { ...offer, draft: { ...offer.draft, username, fixed: true } });
      return { title: result.title, vaultName: result.vaultName, username };
    }
    case "page-username": {
      if (!fromPage || typeof message.username !== "string") throw new Error("Not a page");
      const origin = new URL(sender.url).origin;
      await chrome.storage.session.set({ [userKey(sender.tab.id)]: { origin, username: message.username, at: Date.now() } });
      return {};
    }
    case "page-submitted": {
      if (!fromPage || typeof message.password !== "string" || !message.password) throw new Error("Not a page");
      await submitted(sender.tab.id, sender.url, String(message.username || ""), message.password);
      return {};
    }
    // The save card, shown in the tab's top frame only.
    case "page-offer": {
      if (!topFrame) return null;
      const offer = await getOffer(sender.tab.id);
      if (!offer || offer.draft) return null;
      if (!(await prefsFor(offer.origin)).save) return null;
      return cardOf(offer);
    }
    case "page-offer-answer": {
      if (!topFrame) throw new Error("Not the page");
      return await answer(sender.tab.id, message.choice, message.vault, message.username);
    }
    case "page-scheme": {
      if (topFrame) setScheme(message.scheme);
      return {};
    }
    // Passkeys, from the top frame's content script. The page's URL is Chrome's
    // (sender.url); visipassd checks the RP ID against it and builds what the
    // site verifies from it.
    case "page-passkeys": {
      if (!topFrame) throw new Error("Not the page");
      if (!(await prefsFor(sender.url)).passkeys) return { passkeys: [], locked: false };
      const result = await ask({
        type: "passkeys",
        url: sender.url,
        rp_id: String(message.rp_id || ""),
        allow: Array.isArray(message.allow) ? message.allow.map(String) : [],
        unlock: Boolean(message.unlock),
      });
      return { passkeys: result.passkeys || [], locked: Boolean(result.locked) };
    }
    // What the save card needs: where the passkey goes. A login already saved
    // for this site and username takes it; else the vault new logins go to.
    case "page-passkey-offer": {
      if (!topFrame) throw new Error("Not the page");
      if (!(await prefsFor(sender.url)).passkeys) return null;
      // Checks the RP ID before anything shows.
      const check = await ask({ type: "passkeys", url: sender.url, rp_id: String(message.rp_id || ""), unlock: Boolean(message.unlock) });
      if (check.locked) return { locked: true };
      const { logins } = await matchFor(sender.url, Boolean(message.unlock));
      const name = String(message.user_name || "").toLowerCase();
      const same = name
        ? (logins || []).filter((l) => l.exact && l.category === "LOGIN" && (l.username || "").toLowerCase() === name)
        : [];
      const login = same.length === 1 ? { id: same[0].id, vault: same[0].vault, title: same[0].title } : null;
      if (login) return { login };
      const { vault, vaults } = await saveVault();
      return { vault: vault.id, vaults };
    }
    case "page-passkey-create": {
      if (!topFrame) throw new Error("Not the page");
      if (!(await prefsFor(sender.url)).passkeys) throw new Error("Passkeys are turned off for this site");
      const result = await ask({
        type: "passkey-create",
        url: sender.url,
        rp_id: String(message.rp_id || ""),
        challenge: String(message.challenge || ""),
        user_handle: String(message.user_handle || ""),
        user_name: String(message.user_name || ""),
        user_display_name: String(message.user_display_name || ""),
        exclude: Array.isArray(message.exclude) ? message.exclude.map(String) : [],
        vault: String(message.vault || ""),
        ...(message.item ? { item: String(message.item) } : {}),
      });
      if (!message.item && message.vault) await chrome.storage.local.set({ saveVault: String(message.vault) });
      matches.delete(new URL(sender.url).origin);
      return result;
    }
    case "page-passkey-get": {
      if (!topFrame) throw new Error("Not the page");
      if (!(await prefsFor(sender.url)).passkeys) throw new Error("Passkeys are turned off for this site");
      return await ask({
        type: "passkey-get",
        url: sender.url,
        rp_id: String(message.rp_id || ""),
        credential_id: String(message.credential_id || ""),
        challenge: String(message.challenge || ""),
      });
    }
    case "theme":
      theme ??= await ask({ type: "theme" }).catch(() => ({}));
      return theme;
    // From the popup: fill the active tab, in every frame from the page's own origin.
    case "popup-fill": {
      if (sender.tab) throw new Error("Not the popup");
      const tab = await chrome.tabs.get(message.tabId);
      return await fill(tab, message.login, message.force);
    }
    // From the popup: a two-factor secret for a login, from a screenshot of the
    // page's QR code or a pasted setup key. The result shows on the page, since
    // the approval window closes the popup.
    case "popup-add-totp": {
      if (sender.tab) throw new Error("Not the popup");
      const tab = await chrome.tabs.get(message.tabId);
      const request = { type: "add-totp", url: tab.url, item: message.login.id, vault: message.login.vault };
      if (message.key) request.key = message.key;
      else request.image = message.image;
      try {
        const result = await ask(request);
        chrome.tabs
          .sendMessage(tab.id, { kind: "show-card", card: { status: "totp", title: result.title, code: result.code } }, { frameId: 0 })
          .catch(() => {});
        return result;
      } catch (error) {
        chrome.tabs
          .sendMessage(tab.id, { kind: "show-card", card: { status: "error", error: error.message } }, { frameId: 0 })
          .catch(() => {});
        throw error;
      }
    }
    default:
      throw new Error(`Unknown message "${message.kind}"`);
  }
}

// The toolbar icon is a light block, made for dark toolbars; pages report the
// browser's colour scheme (a service worker cannot see it) so a light toolbar
// gets the dark one.
let scheme = null; // unknown after the worker restarts, so the next report always applies
function setScheme(next) {
  if (next === scheme || !["dark", "light"].includes(next)) return;
  scheme = next;
  const name = next === "dark" ? "visipass" : "visipass-dark";
  chrome.action.setIcon({ path: { 16: `icons/${name}-16.png`, 32: `icons/${name}-32.png` } }).catch(() => {});
}

// Ctrl+Shift+L: fill the best login for this page (exact host first).
chrome.commands.onCommand.addListener(async (command, tab) => {
  if (command !== "fill-login" || !tab || !/^https?:/.test(tab.url || "")) return;
  try {
    const { logins } = await matchFor(tab.url, true);
    if (!logins.length) {
      chrome.action.setBadgeText({ tabId: tab.id, text: "0" });
      return;
    }
    await fill(tab, logins[0]);
  } catch (error) {
    chrome.action.setBadgeText({ tabId: tab.id, text: "!" });
    chrome.action.setTitle({ tabId: tab.id, title: `VisiPass: ${error.message}` });
  }
});

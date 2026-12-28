import assert from "node:assert/strict";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import { chromium } from "playwright-core";

test("unpacked VisiPass extension", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "visipass-browser-"));
  let context;
  t.after(async () => {
    try { await context?.close(); }
    finally { await rm(dir, { force: true, recursive: true }); }
  });
  const extension = join(dir, "extension");
  await cp(new URL("../extension/", import.meta.url), extension, { recursive: true });
  const manifestFile = join(extension, "manifest.json");
  const manifest = JSON.parse(await readFile(manifestFile));
  manifest.permissions = manifest.permissions.filter((p) => p !== "nativeMessaging");
  manifest.background.service_worker = "test-worker.js";
  await writeFile(manifestFile, JSON.stringify(manifest));
  await cp(new URL("fake-host.js", import.meta.url), join(extension, "fake-host.js"));
  await writeFile(join(extension, "test-worker.js"), 'import "./fake-host.js";\nimport "./background.js";\nimport { fill } from "./native.js";\nglobalThis.testFill = fill;\n');

  context = await chromium.launchPersistentContext(join(dir, "profile"), {
    channel: "chromium",
    executablePath: process.env.CHROMIUM,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  });
  const worker = context.serviceWorkers()[0] || await context.waitForEvent("serviceworker");
  const page = await context.newPage();
  const url = "http://localhost/fixture";
  let html = "";
  await page.route(url, (route) => route.fulfill({ contentType: "text/html", body: html }));
  async function fixture(body) {
    html = '<!doctype html><meta charset=utf-8>' + body;
    await page.goto(url);
  }

  // Inspect the shipped closed-root UI through the extension's isolated world.
  async function inspect(host, selector) {
    return worker.evaluate(async ({ host, selector, url }) => {
      const [tab] = await chrome.tabs.query({ url });
      const [{ result }] = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        args: [host, selector],
        func: async (name, selector) => {
          const el = document.querySelector(name);
          const node = el && chrome.dom.openOrClosedShadowRoot(el)?.querySelector(selector);
          if (!node) return null;
          const style = getComputedStyle(node);
          const r = node.getBoundingClientRect();
          const visible = await new Promise((resolve) => {
            const observer = new IntersectionObserver(([entry]) => {
              observer.disconnect();
              resolve(entry.isVisible);
            }, { trackVisibility: true, delay: 100 });
            observer.observe(node);
          });
          return { x: r.x + r.width / 2, y: r.y + r.height / 2, visible,
            bg: style.backgroundColor, fg: style.color };
        },
      });
      return result;
    }, { host, selector, url });
  }
  const menu = "visipass-inline";
  const card = "visipass-card";
  async function ready(host, selector) {
    const deadline = Date.now() + 5000;
    do {
      const box = await inspect(host, selector);
      if (box?.visible) return box;
      await delay(50);
    } while (Date.now() < deadline);
    assert.fail(`Timed out waiting for visible ${selector} in ${host}`);
  }
  async function click(host, selector) {
    const { x, y } = await ready(host, selector);
    await page.mouse.click(x, y);
  }
  async function theme(host, selector) {
    const before = await ready(host, selector);
    assert.equal(before.bg, "rgb(34, 51, 68)");
    await page.locator(host).evaluate((el) => {
      el.style.setProperty("--bg", "transparent");
      el.style.setProperty("--fg", "transparent");
    });
    const after = await inspect(host, selector);
    assert.equal(after.bg, before.bg);
    assert.equal(after.fg, before.fg);
  }

  const form = '<form><input name="username"><input type="password" autocomplete="current-password"></form>';
  const fillCount = () => worker.evaluate(() => requests.filter((r) => r === "fill").length);
  await t.test("trusted menu click fills only the focused form and keeps its theme", async () => {
    await fixture(form + form);
    await page.locator("input").last().focus();
    await theme(menu, ".menu");
    const count = await fillCount();
    await click(menu, ".item");
    await page.waitForFunction(() => document.forms[1].elements[1].value === "fixture-password");
    assert.equal(await fillCount(), count + 1);
    assert.deepEqual(await page.locator("input").evaluateAll((all) => all.map((i) => i.value)),
      ["", "", "tester", "fixture-password"]);
  });

  await t.test("visibility gates and Chromium blend-mode observation", async () => {
    await fixture(form);
    await page.locator("[type=password]").focus();
    const { x, y } = await ready(menu, ".item");
    const count = await fillCount();
    for (const [property, value] of [["opacity", "0.2"], ["filter", "blur(1px)"], ["mix-blend-mode", "multiply"]]) {
      const host = page.locator(menu);
      const actual = await host.evaluate((el, [p, v]) => {
        el.style.setProperty(p, v, "important");
        return getComputedStyle(el).getPropertyValue(p);
      }, [property, value]);
      assert.equal(actual, value);
      const { visible } = await inspect(menu, ".menu");
      if (property === "mix-blend-mode") {
        t.diagnostic(`Chromium ${context.browser().version()}: mix-blend-mode=multiply, menu isVisible=${visible}`);
      } else {
        assert.equal(visible, false);
      }
      if (!visible) {
        await delay(200); // Allow the extension's delayed observer to deliver the change.
        await page.mouse.click(x, y);
        await delay(150);
        assert.equal(await fillCount(), count);
      }
      await host.evaluate((el, p) => el.style.removeProperty(p), property);
      await ready(menu, ".menu");
    }
  });

  await t.test("bounded OTP detection", async () => {
    await fixture('<form><input name="hotpot_order"><input name="otp"></form>');
    await page.locator("[name=otp]").focus();
    await click(menu, ".item");
    await page.waitForFunction(() => document.querySelector("[name=otp]").value === "123456");
    assert.equal(await page.locator("[name=hotpot_order]").inputValue(), "");
  });

  await t.test("shadow form inside a modal and reopening after removal", async () => {
    await fixture(form + '<dialog><div id="component"></div></dialog>');
    await page.evaluate((form) => {
      document.querySelector("#component").attachShadow({ mode: "open" }).innerHTML = form;
      document.querySelector("dialog").showModal();
    }, form);
    const password = page.locator("dialog input[type=password]");
    await password.focus();
    await click(menu, ".item");
    await page.waitForFunction(() => document.querySelector("#component").shadowRoot.querySelector("[type=password]").value === "fixture-password");
    assert.equal(await page.locator("body > form [type=password]").inputValue(), "");
    await page.locator("dialog").evaluate((el) => el.remove());
    await page.locator("body > form [type=password]").focus();
    await click(menu, ".item");
    await page.waitForFunction(() => document.forms[0].elements[1].value === "fixture-password");
  });

  await t.test("visibility follows the shadow host during a fill", async () => {
    await fixture('<div id="component" style="opacity:0"></div><input type="password" autocomplete="current-password">');
    await page.evaluate(() => {
      document.querySelector("#component").attachShadow({ mode: "open" }).innerHTML =
        '<input type="password" autocomplete="current-password">';
    });
    const password = page.locator("body > input");
    await password.focus();
    await click(menu, ".item");
    await page.waitForFunction(() => document.querySelector("body > input").value === "fixture-password");
    assert.equal(await page.locator("#component input").inputValue(), "");
  });

  await t.test("toolbar fill from a search form finds a login below the fold", async () => {
    await fixture('<form><input type="search"></form><div style="height:150vh"></div>' + form);
    await page.locator("[type=search]").focus();
    assert.ok(await page.locator("[type=password]").evaluate((el) => el.getBoundingClientRect().top > innerHeight));
    const result = await worker.evaluate(async (url) => {
      const [tab] = await chrome.tabs.query({ url });
      return testFill(tab, { id: "test", vault: "fixture" });
    }, url);
    assert.equal(result.filled, 2);
    assert.deepEqual(await page.locator("input").evaluateAll((inputs) => inputs.map((i) => i.value)),
      ["", "tester", "fixture-password"]);
  });

  await t.test("sibling field components fill together and emit input to the form", async () => {
    await fixture(form + '<form id="components"><x-user></x-user><x-password></x-password></form>');
    await page.evaluate(() => {
      document.querySelector("x-user").attachShadow({ mode: "open" }).innerHTML = '<input type="email">';
      document.querySelector("x-password").attachShadow({ mode: "open" }).innerHTML = '<input type="password">';
      window.edited = [];
      document.querySelector("#components").addEventListener("input", (e) => window.edited.push(e.target.localName));
    });
    await page.locator("x-password input").focus();
    await click(menu, ".item");
    await page.waitForFunction(() => window.edited.length === 2);
    assert.equal(await page.locator("x-user input").inputValue(), "tester");
    assert.equal(await page.locator("x-password input").inputValue(), "fixture-password");
    assert.deepEqual(await page.evaluate(() => window.edited.sort()), ["x-password", "x-user"]);
    assert.equal(await page.locator("body > form").first().locator("[type=password]").inputValue(), "");
  });

  await t.test("explicit form ownership is preserved alongside shadow fields", async () => {
    await fixture('<input type="email" form="login"><form id="login">' +
      '<input type="email" form="other"><x-password></x-password></form><form id="other"></form>');
    await page.locator("x-password").evaluate((host) => {
      host.attachShadow({ mode: "open" }).innerHTML = '<input type="password">';
    });
    await page.locator("x-password input").focus();
    await click(menu, ".item");
    await page.waitForFunction(() => document.querySelector("x-password").shadowRoot.querySelector("input").value === "fixture-password");
    assert.equal(await page.locator("[form=login]").inputValue(), "tester");
    assert.equal(await page.locator("[form=other]").inputValue(), "");
  });

  await t.test("generation and submission use the whole scrollable form", async () => {
    await fixture('<form onsubmit="event.preventDefault()"><input name="username" value="initial-name">' +
      '<input autocomplete="new-password" type="password"><div style="height:150vh"></div>' +
      '<x-confirm></x-confirm><button>Submit</button></form>');
    await page.locator("x-confirm").evaluate((host) => {
      host.attachShadow({ mode: "open" }).innerHTML = '<input type="password" autocomplete="new-password">';
    });
    await page.locator("form > [type=password]").focus();
    await click(menu, ".item");
    await page.waitForFunction(() => document.querySelector("x-confirm").shadowRoot.querySelector("input").value === "fixture-generated");
    await page.locator("[name=username]").fill("submitted-name");
    await page.locator("button").click();
    assert.ok(await page.locator("[name=username]").evaluate((el) => el.getBoundingClientRect().bottom < 0));
    await ready(card, ".card");
    // The generated login is completed asynchronously on submit.
    const deadline = Date.now() + 5000;
    while (await worker.evaluate(() => globalThis.lastSavedUsername) !== "submitted-name") {
      assert.ok(Date.now() < deadline, "the save request should include the scrolled-away username");
      await delay(50);
    }
  });

  await t.test("the generated-password card shows the username, and a correction wins over the form", async () => {
    await fixture('<form onsubmit="event.preventDefault()"><input name="username" value="wrong-name">' +
      '<input autocomplete="new-password" type="password"><button>Submit</button></form>');
    await page.locator("[type=password]").focus();
    await click(menu, ".item");
    await page.waitForFunction(() => document.querySelector("[type=password]").value === "fixture-generated");
    await click(card, "input");
    await page.keyboard.press("ControlOrMeta+A");
    await page.keyboard.type("right-name");
    await click(card, ".buttons button.primary");
    const saved = async (name) => {
      const deadline = Date.now() + 5000;
      while (await worker.evaluate(() => globalThis.lastSavedUsername) !== name) {
        assert.ok(Date.now() < deadline, `expected the save to carry ${name}`);
        await delay(50);
      }
    };
    await saved("right-name");
    await page.locator("[name=username]").fill("still-wrong");
    await page.locator("button").click();
    await delay(300);
    await saved("right-name");
  });

  await t.test("on a change-password form the generated password updates the saved login, or is discarded", async () => {
    const changeForm = '<form onsubmit="event.preventDefault()"><input autocomplete="current-password" type="password" value="old">' +
      '<input id="new" autocomplete="new-password" type="password"><input id="again" autocomplete="new-password" type="password">' +
      '<button>Change</button></form>';
    const sent = (type) => worker.evaluate((type) => globalThis.messages.filter((m) => m.type === type), type);
    const until = async (check, what) => {
      const deadline = Date.now() + 5000;
      while (!(await check())) {
        assert.ok(Date.now() < deadline, what);
        await delay(50);
      }
    };
    await worker.evaluate(() => { globalThis.messages = []; });
    await fixture(changeForm);
    await page.locator("#new").focus();
    await click(menu, ".item");
    await page.waitForFunction(() => document.querySelector("#again").value === "fixture-generated");
    assert.equal(await page.locator("[autocomplete=current-password]").inputValue(), "old", "the current password stays");
    // The card offers the saved login; Update puts the password there and archives the new one.
    await click(card, ".buttons button.primary");
    await until(async () => (await sent("archive")).length === 1, "expected the new login to be archived");
    const update = (await sent("save")).find((m) => m.item === "test");
    assert.equal(update.password, "fixture-generated");
    assert.equal(update.username, "", "the saved login keeps its username");
    assert.deepEqual((await sent("archive")).map((m) => m.item), ["new"]);
    // Submitting the form afterwards saves nothing more.
    const saves = (await sent("save")).length;
    await page.locator("button").click();
    await delay(300);
    assert.equal((await sent("save")).length, saves);

    await worker.evaluate(() => { globalThis.messages = []; });
    await fixture(changeForm);
    await page.locator("#new").focus();
    await click(menu, ".item");
    await page.waitForFunction(() => document.querySelector("#again").value === "fixture-generated");
    await click(card, ".buttons button:last-child");
    await until(async () => (await sent("archive")).length === 1, "expected Discard to archive the new login");
    assert.deepEqual((await sent("archive")).map((m) => m.item), ["new"]);
    assert.ok(!(await sent("save")).some((m) => m.item === "test"), "Discard leaves the saved login alone");
  });

  await t.test("the popup copies a field from anywhere on its row, without showing it", async () => {
    const id = new URL(worker.url()).host;
    const popup = await context.newPage();
    try {
      // The popup talks to the host itself: give it the same fake.
      await popup.addInitScript({ path: new URL("fake-host.js", import.meta.url).pathname });
      await popup.addInitScript(() => {
        window.copied = [];
        navigator.clipboard.writeText = async (text) => { window.copied.push(text); };
      });
      await popup.goto(`chrome-extension://${id}/popup.html`);
      await popup.locator("#search").fill("fixture");
      const password = popup.locator(".field", { hasText: "Password" });
      await password.locator(".label").click();
      assert.deepEqual(await popup.evaluate(() => window.copied), ["fixture-password"]);
      assert.equal(await password.locator(".value").textContent(), "•".repeat(12));
      // Show reveals without copying; the username row copies its own value.
      await password.locator("button[title=Show]").click();
      await popup.locator(".field", { hasText: "Username" }).locator(".value").click();
      assert.deepEqual(await popup.evaluate(() => window.copied), ["fixture-password", "tester"]);
    } finally {
      await popup.close();
    }
  });

  await t.test("the popup's + menu makes a password to copy, with the options asked for", async () => {
    const id = new URL(worker.url()).host;
    const popup = await context.newPage();
    try {
      await popup.addInitScript({ path: new URL("fake-host.js", import.meta.url).pathname });
      await popup.addInitScript(() => {
        window.copied = [];
        window.closes = 0;
        navigator.clipboard.writeText = async (text) => { window.copied.push(text); };
        window.close = () => { window.closes += 1; };
      });
      await popup.goto(`chrome-extension://${id}/popup.html`);
      await popup.evaluate(() => chrome.storage.local.remove("generator"));
      await popup.locator("#new").click();
      await popup.locator("#new-password").click();
      const shown = popup.locator(".generated");
      await popup.waitForFunction(() => document.querySelector(".generated")?.textContent === "random-20-9!");
      assert.equal(await shown.locator(".digit").count(), 3, "digits are coloured");
      assert.equal(await shown.locator(".symbol").count(), 3, "symbols are coloured");
      await popup.locator(".option", { hasText: "Special characters" }).locator("input").click();
      await popup.waitForFunction(() => window.recipes.at(-1).symbols === false);
      await popup.locator(".option", { hasText: "Type" }).locator("select").selectOption("memorable");
      await popup.waitForFunction(() => document.querySelector(".generated")?.textContent === "memorable-5-9!");
      assert.deepEqual(await popup.evaluate(() => window.recipes.at(-1)), {
        kind: "memorable", words: 5, separator: "-", capitalize: true, number: true,
      });
      await popup.getByRole("button", { name: "Copy and close" }).click();
      await popup.waitForFunction(() => window.closes === 1);
      assert.deepEqual(await popup.evaluate(() => window.copied), ["memorable-5-9!"]);
      // The choices are remembered for next time.
      const saved = await popup.evaluate(() => chrome.storage.local.get("generator"));
      assert.equal(saved.generator.kind, "memorable");
      assert.equal(saved.generator.symbols, false);
    } finally {
      await popup.close();
    }
  });

  await t.test("passkey card accepts a trusted cancel in the active modal", async () => {
    await fixture('<dialog id="first"><button>First</button></dialog><dialog id="second"><button>Second</button></dialog>');
    await page.evaluate(() => {
      document.querySelector("#first").showModal();
      document.querySelector("#second").showModal();
      window.answer = navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32) } })
        .then(() => "signed", (error) => error.name);
    });
    await theme(card, ".card");
    assert.equal(await page.locator("#second > visipass-card").count(), 1);
    await click(card, ".buttons button:last-child");
    assert.equal(await page.evaluate(() => window.answer), "NotAllowedError");
  });
});

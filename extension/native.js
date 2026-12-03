// Talks to VisiPass through the native-messaging host (`vp`), which relays to visipassd.
export const HOST = "com.visioffice.visipass";

let counter = 0;

export function ask(message) {
  return new Promise((resolve, reject) => {
    // The message's own fields never override its id.
    chrome.runtime.sendNativeMessage(HOST, { ...message, id: ++counter }, (reply) => {
      if (chrome.runtime.lastError) {
        reject(new Error("VisiPass is not connected. Run `vp browser install`, then reload this extension."));
      } else if (!reply || !reply.ok) {
        reject(new Error((reply && reply.error) || "VisiPass did not answer"));
      } else {
        resolve(reply.result);
      }
    });
  });
}

// Runs inside the page, injected only when you ask to fill. Fills the visible
// username and password fields (or a one-time-code field on a 2FA step) with
// real input events, so frameworks notice. Does nothing in a frame from another
// origin than the one VisiPass approved: an ad iframe, or a frame that navigated
// away while the approval was open.
export function fillPage(origin, username, password, totp) {
  if (location.origin !== origin) return 0;
  const { shown, inputsIn, deepActiveElement, scopeOf, isLoginField, isOtpField, setValue } = globalThis.visipassFields;
  const active = deepActiveElement();
  const scope = isLoginField(active) || isOtpField(active) ? scopeOf(active) : document;
  let inputs = inputsIn(scope).filter(shown);
  const password_field = inputs.find((i) => i.type === "password");
  // When discovery starts at the document, pair the username with the form
  // containing the chosen password, even if another form precedes it.
  if (password_field && scope === document && scopeOf(password_field) !== document) {
    inputs = inputsIn(scopeOf(password_field)).filter(shown);
  }
  const textual = (i) => ["text", "email", "tel", ""].includes(i.type);
  let user_field = null;
  if (password_field) {
    const before = inputs.slice(0, inputs.indexOf(password_field)).reverse();
    user_field = before.find((i) => textual(i) && /user|email|login|name|account/i.test(i.name + i.id + i.autocomplete)) || before.find(textual);
  } else {
    user_field = inputs.find((i) => i.type === "email" || /user|email|login/i.test(i.name + i.id + i.autocomplete));
  }
  const otp_field = inputs.find(isOtpField);
  let filled = 0;
  if (password_field && password) { setValue(password_field, password); filled++; }
  if (user_field && username && user_field !== otp_field) { setValue(user_field, username); filled++; }
  if (!password_field && otp_field && totp) { setValue(otp_field, totp); filled++; }
  (password_field || user_field || otp_field)?.focus();
  return filled;
}

// Asks VisiPass for one login's values and fills them into the tab's frames
// from the page's own origin (or only `target`'s document). `tab.url` is the
// page VisiPass checks the login against.
export async function fill(tab, login, force = false, target = { tabId: tab.id, allFrames: true }) {
  const origin = new URL(tab.url).origin;
  const values = await ask({ type: "fill", url: tab.url, item: login.id, vault: login.vault, force });
  await chrome.scripting.executeScript({ target, files: ["fields.js"] });
  const results = await chrome.scripting.executeScript({
    target,
    func: fillPage,
    args: [origin, values.username || "", values.password || "", values.totp || ""],
  });
  return { filled: results.reduce((n, r) => n + (r.result || 0), 0), totp: Boolean(values.totp) };
}

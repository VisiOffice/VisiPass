(() => {
  if (globalThis.visipassFields) return;

  const hintOf = (el) =>
    `${el.autocomplete} ${el.name} ${el.id} ${el.getAttribute("aria-label") || ""} ${el.placeholder}`;
  const scopeOf = (el) => el.form || el.closest("form, dialog, [role=dialog], main") || el.getRootNode();

  // A two-factor code field.
  function isOtpField(el) {
    if (!(el instanceof HTMLInputElement) || el.disabled || el.readOnly) return false;
    if (!["text", "tel", "number", ""].includes(el.type)) return false;
    if (el.autocomplete === "one-time-code") return true;
    return /(^|[^a-z])(otp|totp|2fa|mfa)([^a-z]|$)|one.?time|verification.?code|auth(entication)?.?code|security.?code|two.?factor/i.test(
      hintOf(el),
    );
  }

  // A password field for a new password: sign-up, or the new one on a change form.
  function isNewPassword(el) {
    if (!(el instanceof HTMLInputElement) || el.type !== "password" || el.disabled || el.readOnly) return false;
    if (/new-password/.test(el.autocomplete)) return true;
    if (/current-password/.test(el.autocomplete)) return false;
    if (/new|create|confirm|repeat|sign.?up|register/i.test(hintOf(el))) return true;
    const fields = [...scopeOf(el).querySelectorAll("input[type=password]")];
    // Two: password and confirmation. Three: current, new, confirmation.
    if (fields.length === 2 || (fields.length >= 3 && fields.indexOf(el) > 0)) return true;
    return /sign.?up|register|create.{0,16}account|join/i.test(`${document.title} ${location.pathname}`);
  }

  // Sets a value the way typing does, so frameworks notice.
  function setValue(el, value) {
    const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), "value")?.set;
    if (setter) setter.call(el, value);
    else el.value = value;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // A field we offer to fill: a password, or a username/email next to one.
  function isLoginField(el) {
    if (!(el instanceof HTMLInputElement) || el.disabled || el.readOnly) return false;
    if (el.type === "password") return true;
    if (!["text", "email", "tel", ""].includes(el.type)) return false;
    const hint = hintOf(el);
    if (/search|query|coupon|promo|captcha|one-time-code|otp/i.test(hint)) return false;
    if (/username|email|e-mail/i.test(el.autocomplete)) return true;
    const scope = scopeOf(el);
    const hasPassword = scope.querySelector("input[type=password]");
    return Boolean(hasPassword) || (/user|login|email|account|sign.?in/i.test(hint) && el.type !== "tel");
  }

  function composedParent(el) {
    return el.assignedSlot || el.parentElement || el.getRootNode().host;
  }

  function shown(el) {
    if (!el?.isConnected || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 8 || r.height < 8 || r.right <= 0 || r.left >= innerWidth ||
        r.bottom <= 0 || r.top >= innerHeight) return false;
    for (let n = el; n; n = composedParent(n)) {
      const style = getComputedStyle(n);
      if (style.display === "none" || style.visibility !== "visible" || Number(style.opacity) < 0.5) return false;
    }
    return true;
  }

  function deepActiveElement() {
    let active = document.activeElement;
    while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
    return active;
  }

  function inputsIn(root) {
    const inputs = [];
    function visit(scope) {
      for (const el of scope.querySelectorAll("*")) {
        if (el instanceof HTMLInputElement) inputs.push(el);
        if (el.shadowRoot) visit(el.shadowRoot);
      }
    }
    visit(root);
    return inputs;
  }

  globalThis.visipassFields = { hintOf, scopeOf, isOtpField, isNewPassword, isLoginField,
    setValue, shown, composedParent, deepActiveElement, inputsIn };
})();

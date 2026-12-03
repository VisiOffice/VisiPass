(() => {
  if (globalThis.visipassFields) return;

  const hintOf = (el) =>
    `${el.autocomplete} ${el.name} ${el.id} ${el.getAttribute("aria-label") || ""} ${el.placeholder}`;
  function scopeOf(el) {
    if (el.form) return el.form;
    for (let node = el; node; node = composedParent(node)) {
      if (node.matches("form, dialog, [role=dialog], main")) return node;
    }
    return el.getRootNode();
  }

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
    const fields = inputsIn(scopeOf(el)).filter((i) => i.type === "password");
    // Two: password and confirmation. Three: current, new, confirmation.
    if (fields.length === 2 || (fields.length >= 3 && fields.indexOf(el) > 0)) return true;
    return /sign.?up|register|create.{0,16}account|join/i.test(`${document.title} ${location.pathname}`);
  }

  // Sets a value the way typing does, so frameworks notice.
  function setValue(el, value) {
    const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), "value")?.set;
    if (setter) setter.call(el, value);
    else el.value = value;
    el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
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
    const hasPassword = inputsIn(scope).some((i) => i.type === "password");
    return Boolean(hasPassword) || (/user|login|email|account|sign.?in/i.test(hint) && el.type !== "tel");
  }

  function composedParent(el) {
    return el.assignedSlot || el.parentElement || el.getRootNode().host;
  }

  function shown(el) {
    if (!el?.isConnected || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 8 || r.height < 8 || r.right <= 0 || r.left >= innerWidth ||
        r.top + scrollY < 0) return false;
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
    if (!(root instanceof HTMLFormElement)) return inputs;

    // Preserve field order for username matching, including form-associated
    // controls before and after the form and inputs inside open shadow roots.
    const before = [];
    const after = [];
    for (const el of root.elements) {
      if (!(el instanceof HTMLInputElement) || root.contains(el)) continue;
      const preceding = root.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_PRECEDING;
      (preceding ? before : after).push(el);
    }
    const owned = inputs.filter((el) => {
      if (el.form || el.hasAttribute("form")) return el.form === root;
      // Shadow-internal inputs have no native association with the outer form.
      for (let node = composedParent(el); node; node = composedParent(node)) {
        if (node instanceof HTMLFormElement) return node === root;
      }
      return false;
    });
    return [...before, ...owned, ...after];
  }

  globalThis.visipassFields = { hintOf, scopeOf, isOtpField, isNewPassword, isLoginField,
    setValue, shown, composedParent, deepActiveElement, inputsIn };
})();

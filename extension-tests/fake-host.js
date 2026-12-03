// Loaded by the test worker only. Its manifest omits nativeMessaging.
globalThis.requests = [];
chrome.runtime.sendNativeMessage = (_host, message, reply) => {
  requests.push(message.type);
  const login = { title: "Fixture", username: "tester", id: "test", vault: "fixture" };
  const responses = {
    match: { logins: [login] },
    theme: { background: "#223344", foreground: "#ddeeff" },
    fill: { username: "tester", password: "fixture-password", totp: "123456" },
    passkeys: { passkeys: [{ credential_id: "fixture", user_name: "tester" }] },
  };
  if (!Object.hasOwn(responses, message.type)) throw new Error("Unexpected fixture request: " + message.type);
  reply({ ok: true, result: responses[message.type] });
};

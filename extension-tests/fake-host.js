// Loaded by the test worker only. Its manifest omits nativeMessaging.
globalThis.requests = [];
chrome.runtime.sendNativeMessage = (_host, message, reply) => {
  requests.push(message.type);
  (globalThis.messages ||= []).push(message);
  if (message.type === "save") globalThis.lastSavedUsername = message.username;
  const recipe = message.recipe;
  if (recipe) (globalThis.recipes ||= []).push(recipe);
  const login = { title: "Fixture", username: "tester", id: "test", vault: "fixture" };
  const responses = {
    generate: { password: recipe ? `${recipe.kind}-${recipe.length ?? recipe.words}-9!` : "fixture-generated" },
    vaults: { vaults: [{ id: "fixture", name: "Fixture" }] },
    save: { id: message.item || "new", vault: "fixture", vaultName: "Fixture", title: "Fixture" },
    archive: { archived: message.item },
    match: { logins: [login] },
    search: { logins: [login] },
    item: {
      id: "test", title: "Fixture", category: "LOGIN", vault: { id: "fixture", name: "Fixture" },
      fields: [
        { id: "username", purpose: "USERNAME", value: "tester" },
        { id: "password", purpose: "PASSWORD", type: "CONCEALED", value: "fixture-password" },
      ],
    },
    theme: { background: "#223344", foreground: "#ddeeff" },
    fill: { username: "tester", password: "fixture-password", totp: "123456" },
    passkeys: { passkeys: [{ credential_id: "fixture", user_name: "tester" }] },
  };
  if (!Object.hasOwn(responses, message.type)) throw new Error("Unexpected fixture request: " + message.type);
  reply({ ok: true, result: responses[message.type] });
};

# VisiPass browser extension

Fills logins from VisiPass in Chrome, Chromium and Brave.

- Focus a login field: a VisiPass mark appears in it and a "Log in as…" menu lists the logins saved for this site: those saved for this exact host first, and the site's other subdomains behind one "N more on example.com" row. API keys and other items that are not logins are not listed. Click one, or use ↓/↑ and Enter; Esc dismisses it for that field.
- The inline menu fills the focused form, including forms in open shadow roots. In a modal login dialog, the menu and passkey card open inside the dialog. Their theme is applied inside their closed shadow roots.
- **⋮** in the menu: **Don't open on this site** (the mark stays; click it to open the menu, choose **Open on this site again**, or undo it in Settings), **Search all logins** (opens the toolbar popup) and **Open VisiPass** (the desktop app).
- Click the toolbar icon for the same list, or to search every login. Enter or a click fills.
- `Ctrl+Shift+L` on a login page fills the best match.
- Once VisiPass is unlocked, picking a login fills it with no further prompt, as in other password managers.
- A login only fills on its own site. Filling it elsewhere needs "Fill anyway" and your confirmation every time.
- On a sign-up or new-password field the menu suggests a strong password. Choosing it saves a new login for the site straight away (so a failed sign-up never loses it) and fills the password and its confirmation; its card shows the username VisiPass found and the password as dots, and you can correct the username there. When you submit the form, VisiPass adds the username the form took, unless you corrected it on the card. **Discard** moves that new login to the archive. On a change-password form (a current password beside the new one), the card offers the site's saved logins instead: **Update login** puts the new password in the one you choose (asking in the VisiPass window, as any change to a saved login does) and archives the new login; **Keep new login** keeps it. On a sign-up card, **Update a saved login** offers the same. The card for a login you typed and submitted shows the same, with the username editable before you save.
- When you submit a login form with a password VisiPass doesn't have, a card at the top right offers to save it (pick the vault, or "Never for this site", which you can undo in Settings). If the password differs from the saved one for that username, it offers to update it; updating asks in the VisiPass window every time. A two-page login (username, then password) is saved with the username from the first page.
- **Passkeys.** When a site offers to create a passkey, a VisiPass card asks to save it: into the login already saved for that site and username, or as a new login in the vault you pick. When a site asks you to sign in with a passkey, the card lists yours for that site; on sites that offer passkeys in autofill they appear at the top of the inline menu. Picking one signs in, with no further prompt, as filling that login does. **Use another device** hands the request to Chrome (security keys, phones). Passkeys live in VisiPass's own vault only and the private key never leaves `visipassd`. `vp import proton` brings your Proton Pass passkeys over; 1Password's cannot be exported, so add a new passkey on each site. Run only one password manager's passkey support at a time: two cannot both answer a site.
- On a two-factor code field the menu lists the site's logins and fills the current code.
- The toolbar popup lists logins on the left and shows the selected one's details on the right: username, password (Show, Copy; a click anywhere on a field copies it), the live two-factor code, other fields, websites and notes, with Fill and a favourite star. **Edit** changes any of them, adds websites and custom text or hidden fields, sets the two-factor secret (otpauth:// link or setup key), generates a password, or moves the login to the archive (restore it from the app). **+** in the header adds a new login for the current site, or opens the password generator: a random or memorable password (length, numbers and special characters, or words), regenerated as you change it, with Copy and close and Save as login. The generator remembers your choices; nothing is saved unless you save it. Like the desktop app, the popup shows values and saves changes without asking: no website can reach it.
- To add a two-factor code from a site's setup page, open the login's details in the popup and choose **+ Add a two-factor code from this page**: VisiPass reads the QR code from a screenshot of the visible tab, asks before saving it, then shows the current code on the page so you can finish setup.
- Colours follow the Omarchy theme when there is one; otherwise the popup, menu and cards follow the system's light or dark mode, and the toolbar icon switches with it.
- Site icons come from Chrome's own favicon cache (the `favicon` permission), so no request leaves the browser to fetch them; a site Chrome has no icon for shows its first letter. The background worker reads them and hands them to the inline menu, since pages cannot.
- To draw the inline menu the extension runs on every http(s) page (the same access other password managers' extensions have). The menu lives in a closed shadow root, so the page cannot read it, and it holds titles and usernames only. Values are fetched when you pick a login, after VisiPass approves the site, and filled only into the frame you picked it in.
- Fills run in the background worker, so approving in the VisiPass window (which closes the toolbar popup) still completes the fill.

## Settings

Click the gear button in the popup header (or open the extension's options page in your browser) to configure:

- **Autofill & saving**: global switches (all on by default) for the inline menu, saving and updating logins, password suggestions, and passkeys. Turning the inline menu off hides the field mark too; the toolbar popup and keyboard shortcut still work. Turning passkeys off hands WebAuthn requests straight to your browser.
- **Use VisiPass instead of your browser's password manager**: off by default. Requests the optional `privacy` permission to turn off your browser's built-in password saving prompts, and restores your browser's setting when switched off.
- **Paused sites**: turn off Menu, Save, Suggest, or Passkeys per site, add sites by URL or host, or undo **Don't open on this site** and **Never for this site**.
- **Keyboard shortcuts**: lists your current shortcuts (filling a login and opening VisiPass) and opens your browser's shortcuts page to change them.

## Load it unpacked

1. `vp browser install` (registers the native-messaging host and prints this folder's path).
2. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked**, and choose this folder.

The extension ID is fixed by the public key in `manifest.json`: `pmfmecknoobmojibgpbkpeckpdnmhnpm`.

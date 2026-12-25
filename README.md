# BW Lite

[![CI](https://github.com/yowmamasita/bw-lite/actions/workflows/ci.yml/badge.svg)](https://github.com/yowmamasita/bw-lite/actions/workflows/ci.yml)

A tiny Chrome and Firefox extension for Bitwarden and Vaultwarden. Around 2,600 lines of plain JavaScript with no dependencies, no build step and no framework.

<p>
  <img src="screenshots/popup.png" width="300" alt="Popup with logins for github.com from two vaults">
  <img src="screenshots/menu.png" width="300" alt="Login menu under the username field on github.com">
</p>

It searches your logins, fills them, shows TOTP codes, saves passkeys and signs in with them, and offers to save or update a login after you sign in. Add as many accounts as you like on bitwarden.com, bitwarden.eu or your own Vaultwarden and they show up as one list with a colored tag for each vault.

Click into a login field and the logins for that site show up right under it. Ctrl+Shift+L (Cmd+Shift+L on a Mac) fills the top one without opening the popup, and the login you used last stays on top. Logins inside iframes get filled too, but only when the frame's own address matches. Matching follows Bitwarden's match setting on each URL and its equivalent domains, so google.com and youtube.com count as one site. Logins set to re-prompt for the master password ask for it in the popup before they fill, copy, open or sign in with a passkey, and stay out of the shortcut and the in-page menu.

Passkeys are stored the same way Bitwarden stores them, so the official apps can use the ones you make here and the other way round. If you'd rather use your phone or a security key, one button hands the request back to the browser.

After a submitted login, a small page bar offers a Review save button. Review opens the extension's own confirmation window; the page never hosts the vault or the saved password.

<img src="screenshots/save.png" width="408" alt="Save prompt asking which vault to save a new login to">

Opening or unlocking the popup syncs any vault last synced more than 5 minutes ago, in the background, so changes from the other Bitwarden apps show up on their own. The sync button (Ctrl+S) does it right away.

## Install

- **Chrome, Edge, Brave:** [Chrome Web Store](https://chromewebstore.google.com/detail/dfjjkaikjkemjhjnpmbimmlbbccngmjb)
- **Firefox 140+:** [Firefox Add-ons](https://addons.mozilla.org/firefox/addon/bw-lite/)

Or load it unpacked in Chrome, for example to run `main`:

1. Download `bw-lite-<version>.zip` from [Releases](https://github.com/yowmamasita/bw-lite/releases) and unzip it somewhere permanent
2. Open `chrome://extensions` and turn on Developer mode
3. Click Load unpacked and pick the `bw-lite` folder

The unpacked extension's ID is always `edggmjogcnhnppgfidekhhdjpdjcpdmk`; the store versions have their own IDs and their own storage, so a vault added in one isn't in the other.

## Security

Your master password never leaves the popup. The vault key and the decrypted list live in the browser's memory-only session storage and are gone when you lock or quit the browser. Never lock keeps the key on disk instead, exactly like Bitwarden's own Never timeout. Cached vault contents on disk are encrypted; account metadata and login tokens are stored in the browser profile. Nothing gets filled without a click or the shortcut. This code hasn't had an independent security review. To report a vulnerability, see [SECURITY.md](SECURITY.md).

Secure notes, cards and identities aren't supported and stay hidden. Two-step login works with authenticator apps and with codes by email, as do Bitwarden's new device codes.

Accounts on Bitwarden's new V2 encryption work, which new accounts on bitwarden.com and on Vaultwarden 1.38 or later use. If another app upgrades your account to it, BW Lite asks you to log in again. Not yet: logins of an organization you joined with a post-quantum account key stay hidden, and accounts from the earliest V2 tests (XChaCha20) can't be opened.

## Development

```sh
node test.mjs
docker run -d --name bwlite-vw -p 127.0.0.1:8099:80 -e I_REALLY_WANT_VOLATILE_STORAGE=true \
  -e LOGIN_RATELIMIT_MAX_BURST=100 -e LOGIN_RATELIMIT_SECONDS=1 vaultwarden/server
node test.mjs --integration
./pack.sh
```

`node test.mjs` runs the offline checks; the optional `--integration` checks use the disposable local Vaultwarden above. After `./pack.sh`, `CHROME=/path/to/chrome FIREFOX=/path/to/firefox node test-browser.mjs` drives the built extension in real browsers (either or both) against a fake vault server and fake sites: logging in, filling, saving, passkeys, editing, syncing, locking. With `V2=1` it does so with accounts on V2 encryption. It needs `openssl`. CI runs all of it on every push and pull request, and checks the packages with `node test.mjs --package`. None of it installs anything from npm.

`./pack.sh` builds `dist/bw-lite-<version>.zip` to load unpacked in Chrome, `dist/bw-lite-<version>-chrome.zip` for the Chrome Web Store and `dist/bw-lite-<version>-firefox.zip` for Firefox Add-ons (Firefox gets `background.scripts` instead of the service worker; `manifest.json` in the repo is the Chrome one). To release, bump `version` in `manifest.json`, commit, and push a matching annotated tag whose message is the release notes (`git tag -a v0.3.3 -m "notes" && git push origin v0.3.3`). The Release workflow runs the tests and publishes the zips and a source archive as a GitHub release. Not every release goes to the stores: for the ones that should, run the Stores workflow (Actions → Stores → Run workflow, or `gh workflow run store.yml -f tag=v0.4.2`); it runs `store.mjs`, which submits the Firefox zip with the source archive and the release notes to Firefox Add-ons and the Chrome zip to the Chrome Web Store, using the repository secrets `AMO_JWT_ISSUER`, `AMO_JWT_SECRET` ([API key page](https://addons.mozilla.org/developers/addon/api/key/)) and `CWS_CLIENT_ID`, `CWS_CLIENT_SECRET`, `CWS_REFRESH_TOKEN` ([how to get them](https://github.com/fregante/chrome-webstore-upload-keys)).

Not affiliated with Bitwarden, Inc. MIT licensed. The extension contains no third-party code: Argon2id is in `argon2.js`, checked against Node's own Argon2 in `test.mjs`, the V2 encryption format is in `cose.js`, checked against published test vectors and an account the official web vault made (`testdata/`), and the ciphers themselves are the browser's WebCrypto. The one thing it includes from elsewhere is data. `vendor/public_suffix_list.dat` and the generated `vendor/public_suffix_list.js` are the [Public Suffix List](https://publicsuffix.org/list/) from 2026-10-20, licensed under the [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/); keep both files together when updating the list, and regenerate the .js with `vendor/psl.sh <list date>`.

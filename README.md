# Slant race catalog

The race catalog the Slant app checks for updates, at most once a day. Served as a static site;
there is no server.

| File | What it is |
|---|---|
| `catalog.json` | The catalog: every race, its course, facts and typical race-day weather |
| `catalog.sig` | Ed25519 signature of `catalog.json`, base64. The app refuses a catalog that fails it |
| `version.json` | The catalog's version and the SHA-256 of `catalog.json` |

Nothing here is edited by hand. The files are built and signed on the owner's Mac by
`tools/catalog/build.ts` in the app's repository, then copied here and pushed. The signing key
lives only in the owner's Keychain and password manager.

Run `sh tools/install-hooks.sh` once per clone to turn on the commit checks.

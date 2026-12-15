# How this site is published

This repo is public, so nothing here is readable without the dashboard password:

- `index.html` is the encrypted dashboard (the page GitHub Pages serves).
- `data/bundle.enc` is the source data (ledger.csv, bills.json, notes.json), sealed with the public key in `data/key.json`.
- `data/key.json` holds that public key and the matching private key, which is itself encrypted with the dashboard password.

The password lives only in the Actions secret `DASHBOARD_PASSWORD`.

## Updating the dashboard

1. Keep the plaintext `ledger.csv` (UTF-8 BOM), `bills.json` and optional `notes.json` somewhere private (never in this repo).
2. Seal them (no password needed):

   ```
   pip install cryptography
   python3 tools/dashcrypt.py seal data/key.json PRIVATE_DIR data/bundle.enc
   ```

3. Commit and push `data/bundle.enc`. The **Publish dashboard** workflow checks the secret against the current page, opens the bundle, rebuilds and encrypts `index.html`, and pushes it. Pages then serves the new page.

Never commit plaintext data, and never put full card or account numbers anywhere.

## Changing the password

The workflow refuses to run if the secret does not unlock the current page, so a typo in the secret can never replace the site. To change the password on purpose: update the secret, delete `data/key.json` and `data/bundle.enc`, and replace `index.html` with a page encrypted with the new password; then push a newly sealed bundle (the workflow creates a new key on its first run).

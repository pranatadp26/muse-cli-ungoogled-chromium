# TESTING.md — muse-cli fork with Ungoogled Chromium support on Linux

Unofficial fork of [nikships/muse-cli](https://github.com/nikships/muse-cli)
v0.3.16 (commit `2ff43b4`, MIT). The only functional change is in
`auth export`: on Linux it can now read the muse.ai login directly from
Ungoogled Chromium, Chromium, Chrome and Brave. Nothing is published to
PyPI and nothing here has been tested on the user's own laptop — all tests
below ran on the build machine with synthetic (dummy) cookies.

## Install from this folder (on the Linux laptop)

The laptop already needs `uv` (see the earlier `uv` install step) or `pipx`.
From this folder:

```bash
# recommended (uv)
uv tool install --from /path/to/muse-cli-ungoogled-chromium muse-cli

# or (pipx)
pipx install /path/to/muse-cli-ungoogled-chromium

# or inside a venv
python3 -m venv ~/.venvs/muse-cli
~/.venvs/muse-cli/bin/pip install /path/to/muse-cli-ungoogled-chromium
```

Check it: `muse-cli --version` prints `0.3.16`, and
`muse-cli auth export --help` lists
`--browser {auto,firefox,chrome,brave,arc,edge,chromium,ungoogled-chromium,ungoogled,agent-browser}`.

To go back to upstream later: `uv tool uninstall muse-cli`
(or `pipx uninstall muse-cli`) and install upstream `muse-cli` again.

## Use it

1. Log in at https://muse.ai/ in Ungoogled Chromium.
2. Run one of:
   ```bash
   muse-cli auth export --browser ungoogled-chromium
   muse-cli auth export        # auto: Linux Chromium first, then Firefox
   ```
3. Success looks like:
   `saved N muse.ai cookies to ~/.config/muse-cli/cookies.txt (from ungoogled-chromium (Default))`
4. Then `muse-cli status` should print your VM id, sessions, unread and identity.

If it fails, the command prints the reason plus fallbacks (Firefox,
agent-browser, or copying the cookies by hand). See the README section
"Ungoogled Chromium, Chromium, Chrome or Brave on Linux" for the `v11`
keyring cases.

## How it works

- Profile search: `~/.config/chromium`, `~/.config/ungoogled-chromium`,
  `~/snap/chromium/common/chromium`,
  `~/.var/app/org.chromium.Chromium/config/chromium` (plus
  `~/.config/google-chrome` and `~/.config/BraveSoftware/Brave-Browser`),
  every `Default` / `Profile N`, `Network/Cookies` then `Cookies`.
  The cookie DB is copied to a temp dir before reading, so the browser
  can stay open.
- Plaintext rows are used as-is. `v10` rows are decrypted with the key
  derived from the hard-coded password `peanuts`
  (PBKDF2-HMAC-SHA1, salt `saltysalt`, 1 round, AES-128-CBC, IV 16 spaces)
  — the key Chromium uses with `--password-store=basic` or no keyring.
- `v11` rows are decrypted with a key derived the same way from the
  browser's Safe Storage secret in the system keyring, read with
  `secret-tool lookup application chromium` (or the
  `MUSE_CLI_KEYRING_SECRET` env var). A profile whose `v11` cookies cannot
  be decrypted is skipped when another profile works.
- Decryption uses the system libcrypto through `ctypes` (like the macOS
  CommonCrypto path) — no new Python dependency, and the key never appears
  in a child process's argv.
- `auto` order on Linux is now: Linux Chromium browsers → Firefox →
  agent-browser (only if installed). macOS and Firefox behaviour is unchanged.

## Known limitations

- `v11` cookies need a working Secret Service keyring and `secret-tool`
  (`libsecret-tools`). If the keyring is KWallet without Secret Service, or
  the secret cannot be found, export fails for that profile with a message
  explaining the options (install `libsecret-tools`, set
  `MUSE_CLI_KEYRING_SECRET`, or relaunch the browser with
  `--password-store=basic`).
- Profiles copied from another machine cannot be decrypted: the `v11`
  secret lives in that machine's keyring.
- Windows Chromium (app-bound encryption) is still not supported; use
  Firefox or agent-browser there.
- This fork is not published anywhere. Upstream releases will not include
  this change unless it is submitted as a PR.

## Test results (build machine, 2026-11-28)

### Unit tests — full suite

```bash
python -m unittest discover -s tests
# Ran 213 tests in 5.220s — OK (skipped=2, the macOS-only CommonCrypto tests)
```

`tests/test_browsers.py` alone: 42 tests, OK (skipped=2). The 11 new
`LinuxChromiumTest` tests cover: plaintext rows from
`~/.config/ungoogled-chromium`, the `chromium` / `ungoogled` aliases,
`auto` preferring Linux Chromium over Firefox, `auto` falling back to
Firefox, real `v10` decryption with the `peanuts` key (AES via libcrypto),
real `v11` decryption with a keyring secret (mocked `secret-tool`) and via
`MUSE_CLI_KEYRING_SECRET`, an undecryptable `v11` profile not hiding a
working `v10` profile, and the clear `secret-tool`-missing error.
One pre-existing test was updated to the new behaviour:
`test_refuses_chromium_off_macos` → `test_refuses_chromium_off_macos_and_linux`
(direct Chromium read is now allowed on Linux; only other systems refuse it).

Help checks from AGENTS.md all pass:
`muse-cli --version`, `--help`, `chat --help`, `tui --help`.

### End-to-end — synthetic Ungoogled Chromium profile

A fake profile was built at `/tmp/fakehome/.config/chromium/Default/Network/Cookies`
with two genuinely `v10`-encrypted muse.ai cookies (`hatch_sess` and
`hatch_native_auth_device`, dummy values) plus one non-muse.ai cookie,
using the script `/tmp/make_fake_profile.py` (not part of this repo).
Installed the fork editable into a venv and ran:

```bash
HOME=/tmp/fakehome muse-cli auth export --browser ungoogled-chromium
# saved 2 muse.ai cookies to /tmp/fakehome/.config/muse-cli/cookies.txt
# (from ungoogled-chromium (Default))   — exit 0

HOME=/tmp/fakehome muse-cli auth export
# saved 2 muse.ai cookies to ... (from chromium (Default))   — exit 0 (auto)

HOME=/tmp/emptyhome muse-cli auth export --browser ungoogled-chromium
# cookie export failed: no ungoogled-chromium profile found on Linux
# + fallbacks (Firefox / agent-browser / hand copy)   — exit 1
```

`cookies.txt` was created mode `0600`, Netscape format, with both dummy
values correctly decrypted (the `.example.com` cookie was excluded).

`muse-cli status` with those dummy cookies was **not** a pass: it fails
with `curl_cffi ... ConnectionError: Failed to perform, curl: (7) CONNECT
tunnel failed, response 403` — this build machine's network egress is
proxied and cannot reach muse.ai, and the cookies are dummies anyway.
That only proves the export path; a real login on the user's laptop still
needs `muse-cli status` to succeed there.

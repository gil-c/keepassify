# keepassify

A small, generic **KeePassXC Browser Integration** bridge for Python. It lets
a script or app fetch secrets stored in your KeePassXC database over the
same encrypted local socket protocol used by browser extensions — no
credentials in `.env` files, no plaintext secrets on disk.

`keepassify` is deliberately unopinionated: it doesn't know about your
project's URLs, entry names, or environment variables. You tell it which
KeePassXC entry URLs to look up, and it hands you back whatever it finds.

## Why "keepassify" and not "keepassecrets" / a module named `secrets`?

Python has a standard-library module called
[`secrets`](https://docs.python.org/3/library/secrets.html). Naming this
package (or its top-level module) `secrets` causes real, recurring pain:
absolute imports of `secrets` inside a project that also has a top-level
`secrets` package become ambiguous, and tooling (linters, IDEs) gets
confused about which one you mean. `keepassify` sidesteps that entirely.

## Requirements

- macOS (KeePassXC's browser-integration socket is currently only wired up
  for macOS in this package; the client protocol itself is
  platform-agnostic and Linux/Windows socket paths can be added later
  without breaking the public API).
- [KeePassXC](https://keepassxc.org/) with **Browser Integration** enabled
  in Settings.
- Python 3.10+.

## Install

As a git dependency, pinned to a tag:

```toml
# pyproject.toml
[project]
dependencies = [
  "keepassify @ git+https://github.com/gil-c/keepassify.git@v0.1.0",
]
```

or directly with pip:

```sh
pip install "keepassify @ git+https://github.com/gil-c/keepassify.git@v0.1.0"
```

## One-time setup: pairing with KeePassXC

Before you can fetch secrets, this machine needs to be paired
("associated") with your KeePassXC database, the same way a browser
extension would be. Run:

```sh
python -m keepassify associate
```

This opens a connection to KeePassXC and waits for you to approve it in
the KeePassXC GUI (you'll be prompted to give the connection a name).
Once approved, the resulting **association file** — a small JSON document
identifying this client to KeePassXC — is written to disk (permissions
restricted to `0o600`) and the id is printed:

```
Associated as 'my-app'; saved to /Users/you/.config/keepassxc-secrets/association.json
```

You only need to do this once per machine (or whenever you want to revoke
and re-pair).

You can sanity-check a pairing without touching `os.environ` using the
`list` subcommand, which prints matching entry names and value lengths
(never the values themselves):

```sh
python -m keepassify list --url https://myproject.local
```

## Usage

```python
from keepassify import SecretStore

store = SecretStore(urls=["https://myproject.local"])

# Fetch everything KeePassXC has for these URLs, as a dict:
secrets = store.fetch()  # {"API_KEY": "...", "DB_PASSWORD": "..."}

# Or inject selected values into os.environ, without overwriting
# anything already set (e.g. by a real .env or CI secret):
added = store.inject(names=["API_KEY", "DB_PASSWORD"])
print(f"set {added} env vars from KeePassXC")
```

`SecretStore` caches fetched values per instance, so repeated calls to
`fetch()`/`inject()` on the same store don't re-open a connection to
KeePassXC.

### `SecretStore` options

```python
SecretStore(
    urls,                     # required: KeePassXC entry URLs to query
    timeout=60.0,             # seconds to wait for KeePassXC to respond
    association_path=None,    # see "Association file location" below
    skip_in_ci=True,          # short-circuit fetch()/inject() in CI
)
```

- `skip_in_ci`: when true (the default), `fetch()` and `inject()` return
  immediately (an empty dict / `0`) if the `CI` or `GITHUB_ACTIONS`
  environment variables are set, since KeePassXC obviously isn't running
  in a CI runner. Pass `skip_in_ci=False` if you want that check disabled.

## Association file location

The association file written by `python -m keepassify associate` (and read
by `SecretStore`) is resolved with the following precedence:

1. An explicit path — the `--path` CLI flag, or the `association_path`
   constructor argument.
2. `$KEEPASSIFY_ASSOCIATION_PATH` — a full file path override.
3. `$KEEPASSXC_SECRETS_HOME` — a directory override; the file is always
   named `association.json` inside it.
4. Default: `$XDG_CONFIG_HOME/keepassxc-secrets/association.json`, falling
   back to `~/.config/keepassxc-secrets/association.json` if
   `XDG_CONFIG_HOME` isn't set.

The file itself is a small JSON object:

```json
{
  "id": "my-app",
  "key": "base64-encoded-public-key"
}
```

- `id` is the human-readable name you (or the pairing prompt) gave the
  connection when approving it in KeePassXC.
- `key` is the base64-encoded public half of a keypair generated locally
  during pairing; KeePassXC stores the matching identity so it can
  recognize this client on future requests. It is not a secret by itself
  — losing it just means you'd need to re-pair.

## Error handling

All failures — KeePassXC not running, browser integration disabled, a
locked database that never gets unlocked in time, a missing or invalid
association file, an unsupported platform — raise
`keepassify.KeePassXCError`, a `RuntimeError` subclass, so you can catch
one exception type regardless of the failure mode:

```python
from keepassify import KeePassXCError, SecretStore

try:
    SecretStore(urls=["https://myproject.local"]).inject()
except KeePassXCError as exc:
    print(f"couldn't load secrets from KeePassXC: {exc}")
```

## Development

```sh
pip install -e ".[dev]"
pytest
```

Tests run against a fake in-process KeePassXC server that speaks the same
NaCl-encrypted protocol, so no real KeePassXC installation or macOS is
required to run the test suite.

# Tidemark

A private, gentle diary of what happens and how it feels. Write a sentence when something happens, then watch the tides over weeks, months and years.

- **"What happened?"**: the app opens on one box. Type a sentence and save; that's a complete entry. A day holds as many events as you like, each with its time and, if you want, good/mixed/bad, feelings and activities. **Just journal** is for an ordinary day, and **I feel…** for an emotion without an event.
- **Nothing is required**: an overall mood for the day (rough, low, okay, good, great) is one optional tap, and sleep, gratitude and tags for the whole day are tucked under *Day details*. Days from before events keep their 1–10 scales, highlight and journal text, which stay readable and editable.
- **Insights**: how many events were good, mixed or bad, mood over time, a calendar ("year in pixels"), mood mix, which activities and feelings line up with better or harder days, weekday patterns, streaks and moments worth remembering. Views cover a week, a month, 90 days or a year.
- **Passkeys or single sign-on**: no passwords. Add one passkey per device, or a hardware security key, and optionally sign in through any OpenID Connect provider (Pocket ID, Authelia, Keycloak, …).
- **Your own key**: every user's entries are sealed with their own key, which only their passkey (via the WebAuthn PRF extension), a passphrase or a recovery code can unlock. A stolen disk or backup is unreadable, and a copy of the database alone can't even be attacked by guessing passphrases. After a restart, each user unlocks once and it stays unlocked until the next restart.
- **AI-ready**: an MCP server and REST API with scoped API keys let an assistant like Claude analyse your entries and support you.
- **SQLite by default, Postgres optional**: one small static binary, and a multi-arch (amd64/arm64) Docker image.
- Responsive on phone and desktop, with light and dark themes that follow the device or your choice in Settings.

## Quick start (Docker)

```sh
mkdir tidemark && cd tidemark
curl -O https://raw.githubusercontent.com/Moudoux/tidemark/main/compose.yaml
mkdir -p secrets data

# Create the server key once and back it up: without it no diary can be
# unlocked, not even with a recovery code. Each user's diary also has its own key.
docker run --rm -v "$PWD/secrets:/out" --user "$(id -u):$(id -g)" \
  ghcr.io/moudoux/tidemark:latest gen-key /out/tidemark.key

# Edit compose.yaml: set TIDEMARK_RP_ORIGIN to the URL you'll open (e.g. https://mood.example.com)
docker compose up -d
```

Open the URL and create your passkey. Right after signing in for the first time, each user chooses how to unlock their diary: a passkey, or a passphrase for browsers and password managers whose passkeys can't (see below). The first visitor becomes the owner, and after that registration closes (unless you turn on single sign-on auto-registration, below). To protect the window before you set it up, set `TIDEMARK_SETUP_TOKEN` (or `_FILE`).

Passkeys need HTTPS (or `http://localhost`), so put Tidemark behind a TLS reverse proxy such as Caddy, Traefik or nginx.

If single sign-on is configured (see below), the first visitor can create the owner through the provider instead of a passkey, behind the same setup token.

> **Rootless Docker / Podman:** UID 0 in the container *is* your host user, so set `user: "0:0"` in `compose.yaml` instead of your UID.

## Configuration

Secrets (`ENCRYPTION_KEY`, `DATABASE_URL`, `SETUP_TOKEN`, `OIDC_CLIENT_SECRET`) also accept a `_FILE` variant for Docker secrets.

| Variable | Default | Purpose |
|---|---|---|
| `TIDEMARK_RP_ORIGIN` | `http://localhost:8080` | Exact URL users open. Passkeys are bound to it. |
| `TIDEMARK_RP_ID` | host of the origin | WebAuthn relying-party ID (e.g. `example.com` to share passkeys across subdomains) |
| `TIDEMARK_EXTRA_ORIGINS` | — | Comma-separated extra allowed origins |
| `TIDEMARK_ENCRYPTION_KEY` / `_FILE` | **required** | 32-byte key, base64 or hex. Create with `tidemark gen-key <path>`. |
| `TIDEMARK_DATABASE_URL` / `_FILE` | `sqlite://data/tidemark.db` (`/data/…` in Docker) | `sqlite://…` or `postgres://user:pass@host/db` |
| `TIDEMARK_BIND` | `0.0.0.0:8080` | Listen address |
| `TIDEMARK_SETUP_TOKEN` / `_FILE` | — | Required to create the first account, if set |
| `TIDEMARK_SESSION_DAYS` | `30` | Login session lifetime |
| `TIDEMARK_COOKIE_SECURE` | `true` when origin is https | Secure flag on the session cookie |
| `TIDEMARK_PASSKEY_LOGIN` | `true` | Offer passkey sign-in. `false` leaves only single sign-on on the login page (needs `TIDEMARK_OIDC_ISSUER`). Adding passkeys in Settings still works. |
| `TIDEMARK_OIDC_ISSUER` | — | OpenID Connect issuer URL, exactly as the provider spells it (e.g. `https://auth.example.com`). Single sign-on is off unless this is set. |
| `TIDEMARK_OIDC_CLIENT_ID` | — | Client ID (required with an issuer) |
| `TIDEMARK_OIDC_CLIENT_SECRET` / `_FILE` | — | Client secret (required with an issuer; Tidemark is a confidential client) |
| `TIDEMARK_OIDC_SCOPES` | `openid profile email` | Space- or comma-separated scopes. `openid` is always included. |
| `TIDEMARK_OIDC_PROVIDER_NAME` | `SSO` | Name on the buttons: "Sign in with *name*" |
| `TIDEMARK_OIDC_CA_FILE` | — | PEM file with extra CA certificates to trust, *in addition to* the system's roots, when talking to the issuer (for a private CA) |
| `TIDEMARK_OIDC_AUTO_REGISTER` | `false` | `true`: a sign-in by an identity nobody has linked yet creates a new account for it, with its own empty diary. Never creates the first account. |
| `TIDEMARK_OIDC_ALLOWED_GROUPS` | — | Comma-separated group names. If set, every single sign-on (sign-in, linking, setup, auto-registration) needs at least one of them in the ID token's `groups` claim, and the `groups` scope is requested. |
| `TIDEMARK_ATTENTION_AUDIENCE` | — | The API (resource) the provider issues access tokens for, exactly as their `aud` says (e.g. `https://devops.lan/attention`). Turns on [`GET /api/attention`](#attention-for-another-sites-banner) together with `TIDEMARK_ATTENTION_ORIGIN`: set both or neither, and only with `TIDEMARK_OIDC_ISSUER`, or Tidemark refuses to start. |
| `TIDEMARK_ATTENTION_ORIGIN` | — | The one origin (`https://devops.lan`, no path) whose pages may read `GET /api/attention` (CORS) |
| `TIDEMARK_STATIC_DIR` | `./static` (`/app/static` in Docker) | Built frontend |
| `TIDEMARK_TRUSTED_PROXIES` | — | Comma-separated IPs or CIDRs (`10.0.0.0/8`, `::1`) of reverse proxies whose `X-Forwarded-For` names the client, for throttling wrong API keys. Empty: the TCP peer is the client. Behind a proxy, list the proxy's address here (on the Pi, nginx's), or every client shares the proxy's limit. |
| `TZ` | UTC | Timezone the MCP tools use for "today" |

## Single sign-on (OpenID Connect)

Tidemark works with any OpenID Connect provider. It uses the authorization code flow with PKCE (S256), `state` and `nonce`, as a confidential client, discovers the endpoints from `<issuer>/.well-known/openid-configuration`, and checks the ID token's signature against the provider's keys (fetched again when a token names a key it doesn't know, so key rotation just works), its algorithm (one the provider announces: RS256/384/512, PS256/384/512, ES256/384, EdDSA, or HS256/384/512 with the client secret), and `iss`, `aud`, `exp`, `nbf`, `iat`, `nonce` and `at_hash`.

1. In the provider, create a client (confidential, with a secret) with this callback URL:
   `https://<your Tidemark origin>/api/auth/oidc/callback`, and allow the scopes `openid profile email`.
2. Set `TIDEMARK_OIDC_ISSUER`, `TIDEMARK_OIDC_CLIENT_ID`, `TIDEMARK_OIDC_CLIENT_SECRET_FILE` and, if you like, `TIDEMARK_OIDC_PROVIDER_NAME`. If the provider's certificate comes from a private CA, point `TIDEMARK_OIDC_CA_FILE` at that CA's PEM.
3. Restart, sign in with a passkey, and in **Settings → Single sign-on** choose **Link single sign-on**. After that, "Sign in with *name*" works on the login page.

An identity is matched by issuer and subject (`sub`), never by email, and it only signs in to the account it was linked to. Any other account at the provider gets "isn't linked" and no session. On a fresh install, first-run setup can create the owner through the provider instead.

### Accounts for everyone the provider lets in

By default only linked identities can sign in. Set `TIDEMARK_OIDC_AUTO_REGISTER=true` to let anyone the provider authenticates sign in: an identity nobody has linked gets a new account on the spot, with its own empty diary. Decide who that is at the provider (for Pocket ID, the client's allowed groups), or in Tidemark with `TIDEMARK_OIDC_ALLOWED_GROUPS`.

- The username comes from `preferred_username`, then the email's local part, then `sub`, lowercased to `a-z 0-9 . _ -`. On a collision it gets a suffix (`bob-2`).
- Matching stays by issuer and `sub`. A matching email or username never signs anyone in to an existing account; it just gets the next free username.
- The first account still comes from first-run setup and its setup token. Auto-registration only starts once there is an owner.
- Every account is an ordinary, separate diary. The owner has no extra powers in the app: no account can see or change another's entries, API keys, passkeys or sessions, and API keys and MCP only reach their own account. The only thing that defaults to the owner is `tidemark login-link` without a username.

Once single sign-on works, you can set `TIDEMARK_PASSKEY_LOGIN=false` to show only the single sign-on button. Your passkeys stay stored, so setting it back to `true` brings them back.

### Attention, for another site's banner

With `TIDEMARK_ATTENTION_AUDIENCE` and `TIDEMARK_ATTENTION_ORIGIN` set, a page on that origin (a landing page that signs in to the same provider as a public client) can ask whether your diary needs unlocking:

```http
GET /api/attention
Authorization: Bearer <access token>
```

```json
{"actions": [{"id": "vault_locked", "title": "Unlock your diary", "detail": "Entries can't be read or saved until you do", "path": "/"}]}
```

- Only an RFC 9068 access token from the provider counts (`typ` `at+jwt`), signed with one of its keys and an algorithm it announces, from its issuer, for exactly `TIDEMARK_ATTENTION_AUDIENCE` (a string or a list of one), unexpired, with `sub` and the permission `attention.read` in `scope` or `scp`. Session cookies and API keys are ignored here, and the token is refused everywhere else (it is no API key).
- A locked diary gives one `vault_locked` action. Unlocked, not set up yet, or an identity nobody has linked (matched by issuer and `sub`) give `[]`. Nobody is created.
- `401` for a missing or bad token, without saying which check failed; `503` when the provider's keys can't be fetched; `404` when the settings aren't set. A token naming a key Tidemark doesn't know fetches the provider's keys again at most once a minute.
- CORS for `TIDEMARK_ATTENTION_ORIGIN` only, on every answer of this route (`OPTIONS` preflight included, which needs no token); never `*` or credentials, and no other route has CORS. Answers are `no-store` and count as no activity: nothing is recorded or extended.

In Pocket ID: an API with that identifier and the permission `attention.read`, and the landing page's public client given access to it.

### Locked out?

If the provider is gone, or you've lost every passkey, print a one-time sign-in link on the server:

```sh
docker exec -it tidemark /app/tidemark login-link   # or: tidemark login-link [username]
```

The link is valid for 15 minutes and works once. The command only runs in a terminal, so the link never lands in logs, and it keeps the token in the URL fragment, which isn't sent to your proxy. After signing in, add a passkey or link the provider again in Settings.

## Connecting an AI (MCP)

In **Settings → AI companions**, create an API key. The key is shown once. Each key has its own limits, which you can change later:

- **Access**: **read only** (the default) or **read & write**, which also lets the assistant log entries when you ask it to.
- **What it can see**: leave out any of 1–10 scales, sleep, feelings, activities, events, gratitude and journal. Your mood is always included. Leaving out *events* also hides old highlights and whether things were good or bad; leaving out *feelings* hides "I feel…" notes and the feelings on everything else; leaving out *journal* hides journal notes and text written with a feeling. A left-out field looks empty to the key, and the key can't change it: setting it is refused, and replacing an entry keeps what's stored there. A key that can't see every field can't delete entries or events.
- **How far back**: everything, or only the last 7, 30, 90 or 365 days, counted from the server's today. Older days look as if nothing was logged, and the key can't change them.
- **Expiry**: every new key expires, between an hour and a year out, and can't be extended. Expired keys stop working at once and are deleted 30 days later. Keys made before this existed keep their access and don't expire.

Making a key, or giving one more than it had, needs your diary unlocked. Narrowing, renaming and revoking don't. A user has at most 20 keys.

**Activity**: each key keeps a log of what it did, under the activity button next to it, and the key list shows its calls over the last 7 days. Every MCP tool call and every REST call made with the key is logged (your own browser isn't): when, which tool or route (`GET /api/entries`), and whether it worked. The details — the dates or period asked for, how many entries came back, for writes the date and the names of the fields given (never their values), or the error — are encrypted with your diary's key, so only you can read them, and only while your diary is unlocked. A call made while it's locked keeps no details. Entries are kept for 90 days, and go when you revoke the key. The log is also at `GET /api/keys/{id}/activity?before=&limit=` (browser sign-in, diary unlocked, 50 a page, newest first; pass the reply's `next` as `before` for the page after).

**Claude Code**

```sh
claude mcp add --transport http tidemark https://mood.example.com/mcp \
  --header "Authorization: Bearer tdm_…"
```

**Claude Desktop** (via [`mcp-remote`](https://www.npmjs.com/package/mcp-remote)):

```json
{
  "mcpServers": {
    "tidemark": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://mood.example.com/mcp", "--header", "Authorization:${AUTH_HEADER}"],
      "env": { "AUTH_HEADER": "Bearer tdm_…" }
    }
  }
}
```

**Tools**: `get_context`, `list_entries`, `get_entry` and `mood_summary`; read & write keys also get `add_event` (an event, journal note or feeling), `log_entry` (the mood and other fields of a day as a whole; fields left out stay as they are) and `add_journal_note`, each without what the key can't see. Events can only be added over MCP; change or delete them in the app. The server's instructions and `get_context` tell the assistant what its key can't see, so it doesn't read empty fields as "nothing happened". `/mcp` refuses requests with a foreign `Origin` (MCP's DNS-rebinding rule). The server log gets each tool call's user, key and tool, never arguments or results; the details go only to the key's encrypted activity log.
**Prompts**: `weekly_reflection`, `monthly_review` and `cheer_me_up`.

The server tells the model to be warm and practical, and to gently point you toward real support if your entries suggest you're struggling.

### REST API

The same keys, with the same limits, work as `Authorization: Bearer tdm_…` on:

- `GET /api/entries?from=YYYY-MM-DD&to=YYYY-MM-DD`
- `GET|PUT|PATCH|DELETE /api/entries/{date}` (writes need a read & write key; deleting, one that sees every field). `PUT` replaces the day's own fields, `PATCH` changes only those given and `null` clears one. Neither touches the day's events.
- `POST /api/entries/{date}/events` and `PUT|DELETE /api/entries/{date}/events/{id}`: `{"kind": "event" | "journal" | "feeling", "text", "time": "HH:MM", "emotions", "activities", "sentiment": "good" | "bad" | "mixed"}`, all optional except `text` (a feeling may have just emotions)
- `GET /api/summary?from=…&to=…`
- `GET /api/days`

Managing passkeys, single sign-on, keys and encryption, and exporting data, always require a browser sign-in (passkey or single sign-on), not an API key.

While the owner of a key hasn't unlocked their diary since the server started, the API and MCP answer that it's locked (HTTP 423 with `"code": "vault_locked"`). Sign in to the web app once to unlock it.

## Unlocking your diary

Signing in and unlocking are separate. Signing in (passkey, single sign-on or a sign-in link) proves who you are; unlocking gives the server your diary's key, which it keeps in memory until it restarts or you choose **Lock now**. Each user unlocks only their own diary.

- **Passkey (recommended)**: uses the WebAuthn PRF extension, so the passkey itself derives your key after a touch, PIN or biometric check. Works with platform passkeys in Chrome, Edge and Safari, Google Password Manager, and YubiKey 5 / Bio security keys. Firefox and some password managers (e.g. Bitwarden as the passkey provider) don't support it yet. Security keys only enable it on passkeys created by this version or later.
- **Passphrase**: works everywhere. It's stretched with Argon2id, but anyone with your disk can guess offline, so use four or more random words.
- **Recovery code**: shown once at setup. If you lose every passkey and your passphrase, it's the only way back in. Nobody, including the server's owner, can recover a diary without one of these.

Every one of them also needs the server key file (`TIDEMARK_ENCRYPTION_KEY_FILE`), so **back that file up**, apart from your database backups.

Manage them in **Settings → Encryption & unlocking**. The full design, threat model and porting notes are in [docs/encryption-design.md](docs/encryption-design.md).

**Upgrading**: existing entries stay sealed with the server key until each user signs in and sets up unlocking. Their entries are then re-encrypted with their own key. Keep `TIDEMARK_ENCRYPTION_KEY` either way.

The first start of a version that seals the data keys with the server key as well (database migration 6) upgrades existing diaries by itself. After that, the server key file is needed for every unlock, and **older versions can't unlock diaries any more**: they start, but call every passphrase wrong. Copy the database and back up the key file before upgrading.

**Days with several events** need no database migration: they're stored inside each day's encrypted entry, and older days are read as they are. Going back to an older version works for reading, with two catches: it shows days without a mood as "Rough", and **saving a day there deletes its events**. So before upgrading, take a `snapshot` (see [Backups](#backups)), or stop Tidemark and copy all of `data/` (the `-wal` file next to the database can hold recent entries).

## Security model

- **Login**: WebAuthn discoverable credentials, with user verification required, via [webauthn-rs](https://github.com/kanidm/webauthn-rs). Challenges never leave the server.
- **Single sign-on**: OpenID Connect with a small client of its own (`backend/src/oidc/client.rs`) on reqwest, verifying ID tokens with [jsonwebtoken](https://github.com/Keats/jsonwebtoken). Redirects are never followed, so the client secret and codes only go to the discovered endpoints. State, nonce and the PKCE verifier travel in a short-lived (10 minute) `HttpOnly`, `SameSite=Lax` cookie, sealed with the server key and scoped to the callback path. It's `Lax` so it survives the redirect back from the provider. Identities are keyed by (issuer, `sub`) and must be linked explicitly, unless auto-registration is on, in which case an unknown identity gets a *new* account and never an existing one. `TIDEMARK_OIDC_ALLOWED_GROUPS` can require group membership for every single sign-on. How you sign in never affects encryption.
- **Accounts**: each account's entries, passkeys, API keys, sessions and SSO links are scoped to it in every query, and each entry is also encrypted with its user and date as associated data, so rows can't be moved between accounts.
- **Sessions**: a random 256-bit token in an `HttpOnly`, `SameSite=Strict` cookie, stored server-side only as a SHA-256 hash. State-changing requests with a foreign `Origin` are rejected.
- **API keys**: `tdm_` plus 256 random bits, stored only as a SHA-256 hash, expiring, revocable, and limited per key (read or read & write, fields, history window). The limits are enforced where entries are read and written, so REST and MCP can't differ, and stored limits that can't be read mean no access.
- **Wrong API keys**: failed bearer checks on `/api` and `/mcp` are throttled per client (IPv4 address or IPv6 /64): a burst of 10, then 10 a minute. Once a client has used them up, every request of its carrying a key gets 429 with `Retry-After` before any key is checked, so keys can't be found by guessing. Behind a reverse proxy, set `TIDEMARK_TRUSTED_PROXIES` so the client is read from `X-Forwarded-For` (the right-most address that isn't a trusted proxy).
- **Key activity**: what each key did is logged for 90 days. The key, time, tool and outcome are stored in the clear; the details are sealed with the user's own data key and bound to their row, like entries, so they can't be read without the user's unlock or moved between rows. A call made while the diary is locked keeps no details, and resetting a diary drops them.
- **Diary encryption**: each user's entries are sealed with XChaCha20-Poly1305 under that user's own random data key. The data key is stored only wrapped by keys derived from a passkey's PRF output (HKDF), a passphrase (Argon2id, 64 MiB) or a recovery code (160 bits), and sealed again with the server key. It is held in memory only while unlocked. Each ciphertext is bound to its row (user and date) as associated data, so blobs can't be swapped between rows. Failed unlocks are rate-limited per user. See [docs/encryption-design.md](docs/encryption-design.md).
- **Server key**: stored passkeys, linked accounts' emails, the single sign-on flow cookie and the outer layer of every wrapped data key are sealed with the server key from `TIDEMARK_ENCRYPTION_KEY`. At startup Tidemark refuses to run with the wrong key, and warns if other users can read the key file.
- **What stays in the clear**: user IDs, your display name, the *dates* you wrote something (not how many events, or when in the day), timestamps, passkey names, API-key names/prefixes, which tool or route each key called and when, and the issuer and subject ID of a linked single sign-on account.
- **TLS** (to the OpenID provider and Postgres): rustls with the aws-lc-rs provider, which offers the post-quantum hybrid key exchange X25519MLKEM768 first. No OpenSSL or ring is built in.
- **Threat model**: a stolen disk, database or backup can't reveal mood scores, tags or any text, even together with the server key (though with it, weak passphrases can be guessed offline). Someone who controls the *running* server while you're unlocked can, because the server has to decrypt entries to show them to you and to the MCP tools. On a small server, use zram or no swap so keys in memory can't be paged to disk; the process already refuses core dumps.

## Backups

A backup is the database **and** the server key file, kept apart (together they're the same as a stolen disk). Make sure every user has kept their recovery code too.

Take the database copy with `snapshot` while Tidemark runs. Stopping it would lock every diary until its user unlocks again. It copies the SQLite database with `VACUUM INTO` into one consistent file, entries still in the `-wal` file included, and writes `OUT_FILE.tmp` (mode 0600) first, then renames it, so a half copy never has the final name. Run it in the server's container, so it finds the same database (`TIDEMARK_DATABASE_URL`):

```sh
docker exec tidemark /app/tidemark snapshot /data/backup.db   # then back up data/backup.db, not tidemark.db
```

It needs nothing but write access to the folder of `OUT_FILE` (the image's root filesystem can be read only). For Postgres, it refuses: use `pg_dump`.

Before trusting a copy, or after restoring one, check it against the server key:

```sh
TIDEMARK_ENCRYPTION_KEY_FILE=secrets/tidemark.key tidemark check-backup backup.db
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/backup.db:/b/backup.db:ro" \
  -v "$PWD/secrets/tidemark.key:/b/key:ro" -e TIDEMARK_ENCRYPTION_KEY_FILE=/b/key \
  ghcr.io/moudoux/tidemark:latest check-backup /b/backup.db
```

It opens the copy read only and checks SQLite's `integrity_check` and `foreign_key_check`, that its schema is this version's or older, and that the key is the database's (the check the server makes at startup). It prints counts only (users, diaries with a vault, days), never names or entries. To restore, stop Tidemark, put the copy in place of `data/tidemark.db` (and remove its old `-wal` and `-shm` files), and start it with the same key. Each user then unlocks as after any restart.

Copying all of `data/` with Tidemark stopped works too.

## Development

Requires Rust (the version in `rust-toolchain.toml`, which rustup installs by itself) with a C compiler for AWS-LC, Node 26+ and pnpm, plus optionally `just`, `watchexec` and `cargo-audit`.

```sh
cp .env.example .env
just dev      # backend on :8080 + Vite on :5173 with proxy; open http://localhost:5173
just check    # fmt, clippy, tests, lint, build
just audit    # cargo audit against the RustSec advisory database
just image    # multi-arch Docker build
```

Tests use SQLite. To run them on Postgres instead, set `TIDEMARK_TEST_POSTGRES=postgres://user:password@host:port` to a throwaway server; each test creates its own database there.

Layout:

```
backend/    Rust (axum, sqlx Any: SQLite/Postgres, webauthn-rs, XChaCha20-Poly1305)
  src/auth.rs     passkeys, sessions, sign-in links, API-key sign-in
  src/keys.rs     API keys and what each may see and do
  src/oidc.rs     single sign-on (OpenID Connect): flows, linking, accounts
  src/oidc/client.rs  discovery, keys, token exchange, ID token checks
  src/day.rs      calendar days, formatted as stored
  src/vault.rs    per-user data keys: unlock with passkey PRF, passphrase or recovery code
  src/entries.rs  days and their events: CRUD + encryption, applying each key's limits
  src/stats.rs    insights & streaks
  src/mcp.rs      MCP server (Streamable HTTP, JSON responses)
  src/backup.rs   snapshot and check-backup: copying the live database, checking a copy
frontend/   React + Vite + TypeScript, recharts
Dockerfile  cross-compiled static musl binary on distroless (amd64, arm64)
```

CI (`.github/workflows/`) runs lint and tests on every push to `main`, `v*` tag and PR. It builds the multi-arch image and, once they pass, publishes it to `ghcr.io/moudoux/tidemark` on `main` (tag `latest`) and on `v*` tags (semver tags).

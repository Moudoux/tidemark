# Tidemark

A private, gentle mood diary. Check in each day through a short wizard that cheers you on, then watch the tides of your mood over weeks, months and years.

- **Daily check-in wizard**: overall mood, then optional happiness, stress, energy, anxiety, sleep, feelings, activities, "did anything happen?", gratitude and a free-form journal. Each step responds to what you share with an encouraging message.
- **Insights**: mood over time, how you felt on each scale, a calendar ("year in pixels"), mood mix, which activities and feelings line up with better or harder days, weekday patterns, streaks and moments worth remembering. Views cover a week, a month, 90 days or a year.
- **Passkey-only login**: no passwords. Add one passkey per device, or a hardware security key.
- **Encrypted at rest**: every entry is sealed with XChaCha20-Poly1305 before it reaches the database.
- **AI-ready**: an MCP server and REST API with scoped API keys let an assistant like Claude analyse your entries and support you.
- **SQLite by default, Postgres optional**: one small static binary, and a multi-arch (amd64/arm64) Docker image.
- Responsive on phone and desktop, with light and dark themes.

## Quick start (Docker)

```sh
mkdir tidemark && cd tidemark
curl -O https://raw.githubusercontent.com/Moudoux/tidemark/main/compose.yaml
mkdir -p secrets data

# Create the encryption key once. Back it up: without it your diary can't be decrypted.
docker run --rm -v "$PWD/secrets:/out" --user "$(id -u):$(id -g)" \
  ghcr.io/moudoux/tidemark:latest gen-key /out/tidemark.key

# Edit compose.yaml: set TIDEMARK_RP_ORIGIN to the URL you'll open (e.g. https://mood.example.com)
docker compose up -d
```

Open the URL and create your passkey. The first visitor becomes the owner, and after that registration closes. To protect the window before you set it up, set `TIDEMARK_SETUP_TOKEN` (or `_FILE`).

Passkeys need HTTPS (or `http://localhost`), so put Tidemark behind a TLS reverse proxy such as Caddy, Traefik or nginx.

> **Rootless Docker / Podman:** UID 0 in the container *is* your host user, so set `user: "0:0"` in `compose.yaml` instead of your UID.

## Configuration

Secrets (`ENCRYPTION_KEY`, `DATABASE_URL`, `SETUP_TOKEN`) also accept a `_FILE` variant for Docker secrets.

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
| `TIDEMARK_STATIC_DIR` | `./static` (`/app/static` in Docker) | Built frontend |
| `TZ` | UTC | Timezone the MCP tools use for "today" |

## Connecting an AI (MCP)

In **Settings → AI companions**, create an API key. **Read only** is the safe default; **read & write** also lets the assistant log entries when you ask it to. The key is shown once.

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

**Tools**: `get_context`, `list_entries`, `get_entry` and `mood_summary`; read & write keys also get `log_entry` and `add_journal_note`.
**Prompts**: `weekly_reflection`, `monthly_review` and `cheer_me_up`.

The server tells the model to be warm and practical, and to gently point you toward real support if your entries suggest you're struggling.

### REST API

The same keys work as `Authorization: Bearer tdm_…` on:

- `GET /api/entries?from=YYYY-MM-DD&to=YYYY-MM-DD`
- `GET|PUT|DELETE /api/entries/{date}` (writes need a read & write key)
- `GET /api/summary?from=…&to=…`
- `GET /api/days`

Managing passkeys and keys, and exporting data, always require a passkey login.

## Security model

- **Login**: WebAuthn discoverable credentials only, with user verification required, via [webauthn-rs](https://github.com/kanidm/webauthn-rs). Challenges never leave the server.
- **Sessions**: a random 256-bit token in an `HttpOnly`, `SameSite=Strict` cookie, stored server-side only as a SHA-256 hash. State-changing requests with a foreign `Origin` are rejected.
- **API keys**: `tdm_` plus 256 random bits, stored only as a SHA-256 hash, scoped to read or read & write, and revocable.
- **Encryption at rest**: each entry and each stored passkey is sealed with XChaCha20-Poly1305 under a master key that never touches the database. Each ciphertext is bound to its row (user and date) as associated data, so blobs can't be swapped between rows. At startup Tidemark refuses to run with the wrong key.
- **What stays in the clear**: user IDs, your display name, the *dates* you checked in, timestamps, passkey names and API-key names/prefixes. Mood scores, tags and all text are encrypted.
- **Threat model**: this protects you if the database file, a backup or a Postgres server leaks. It does not protect against someone who controls the running server *and* the key, because the server has to decrypt data to show it to you and to the MCP tools.

**Back up both** `data/` (or your Postgres database) **and** the key file, separately.

## Development

Requires Rust (stable), Node 24+ and pnpm, plus optionally `just` and `watchexec`.

```sh
cp .env.example .env
just dev      # backend on :8080 + Vite on :5173 with proxy; open http://localhost:5173
just check    # fmt, clippy, tests, lint, build
just image    # multi-arch Docker build
```

Layout:

```
backend/    Rust (axum, sqlx Any: SQLite/Postgres, webauthn-rs, XChaCha20-Poly1305)
  src/auth.rs     passkeys, sessions, API keys
  src/entries.rs  diary CRUD + encryption
  src/stats.rs    insights & streaks
  src/mcp.rs      MCP server (Streamable HTTP, JSON responses)
frontend/   React + Vite + TypeScript, recharts
Dockerfile  cross-compiled static musl binary on distroless (amd64, arm64)
```

CI (`.github/workflows/`) runs lint and tests on every push and PR. It builds the multi-arch image and pushes it to `ghcr.io/moudoux/tidemark` on `main` (tag `latest`) and on `v*` tags (semver tags).

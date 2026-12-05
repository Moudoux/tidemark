# Per-user data keys unlocked by passkey PRF or passphrase

A design for self-hosted apps that keep private data per user, where the data
must stay unreadable to someone who steals the disk, the database or a backup,
while the app still works normally after the user signs in once.

Tidemark is the reference implementation (see the last section). Everything
before that section is written to be reused in other projects.

## Goal and threat model

**Protects against** an attacker who gets the data at rest: a stolen SSD or SD
card, a copied database file, a leaked Postgres dump, a backup. This includes
everything on the server's disk, including the server's own config and key files.

**Does not protect against**

- Someone who controls the running server (root, or the app's user) while a
  user's data is unlocked. The server has to decrypt data to serve it, so the key
  is in memory. This includes a malicious update to the app itself.
- Someone who knows a user's passphrase or recovery code, or holds one of their
  passkeys and can pass its user verification (PIN or biometrics).
- Weak passphrases. The passphrase is stretched with Argon2id, but an attacker
  with the disk can guess offline for as long as they like.
- Metadata that the app keeps in the clear (see "What stays readable").

**Non-goals**: end-to-end encryption. The server sees plaintext while unlocked
on purpose, so server-side features (statistics, an MCP server, API keys for an
assistant) keep working.

## The idea in one picture

```
             sign in (OIDC, passkey, ...)          unlock once per restart
 browser ──────────────────────────────────▶ server ◀───────────────────── browser
                                                │        PRF output, passphrase
                                                │        or recovery code
                                                ▼
                         KEK = derive(secret, unlocker.salt)
                         DEK = AEAD-open(KEK, unlocker.wrapped)
                                                │
                                                ▼
                        keyring[user_id] = DEK   (memory only, until restart)
                                                │
                                                ▼
                 entry ciphertext = AEAD(DEK, entry, aad = "entry:<user>:<day>")
```

- Every user has one random **data key (DEK)**. It encrypts all of that user's
  private data. It is never stored in the clear.
- The DEK is stored several times, each time **wrapped** (encrypted) by a
  **key-encryption key (KEK)** derived from something only the user has. Each
  wrapped copy is an **unlocker**.
- **Signing in and unlocking are separate.** Signing in proves who you are and
  can use anything (OIDC, a passkey, a one-time link). Unlocking produces the
  KEK. The identity provider never holds anything that can decrypt data.
- After an unlock, the DEK stays in a per-user in-memory **keyring** until the
  process restarts or the user presses "Lock now". API keys, the MCP server and
  other sessions for that user work while it's unlocked.
- Users are independent. One user unlocking puts only their DEK in memory.
  Everyone else's data stays sealed.

## Keys and terms

| Name | What it is | Where it lives |
| --- | --- | --- |
| DEK | 32 random bytes, one per user | Memory only (the keyring), and wrapped in each unlocker |
| KEK | 32 bytes derived per unlocker from the user's secret | Never stored; derived during an unlock, then dropped |
| Unlocker | `{kind, salt, params, wrapped = AEAD(KEK, DEK)}` | Database |
| Server key | The app's existing key file | Disk. Only protects metadata against leaks of the database alone (see below) |

AEAD everywhere is XChaCha20-Poly1305 with a random 24-byte nonce. The stored
format is `[version = 1][nonce: 24][ciphertext + 16-byte tag]`.

Wrapping uses associated data `dek:v1:<user_id>:<unlocker_id>`, so a wrapped DEK
can't be moved to another user or another unlocker row.

## Unlock methods

Every user has a recovery code plus at least one passkey or passphrase unlocker.
The app refuses to remove the last passkey or passphrase unlocker.

### 1. Passkey with the PRF extension (preferred)

WebAuthn's `prf` extension asks the authenticator for
`HMAC(credential-secret, SHA-256("WebAuthn PRF" || 0x00 || input))`. The output
is 32 bytes. It's deterministic for a given credential and input, and only
available after user verification. Security keys implement it as CTAP2
`hmac-secret`.

- `salt`: 32 random bytes per unlocker, used as the PRF input (`eval.first`).
- `KEK = HKDF-SHA256(ikm = prf_output, salt = salt, info = "tidemark/kek/v1/prf")`.

**Enrolment** (needs the DEK in memory, or creates it during setup):

1. The browser creates the passkey with `extensions: { prf: {} }`. This matters:
   a security key only enables `hmac-secret` on a credential when it's asked for
   at creation, so passkeys made before this feature may never support PRF.
   `getClientExtensionResults().prf.enabled` reports whether PRF is available
   (some browsers leave it unset, in which case just try).
2. The server starts a WebAuthn *authentication* for that one credential with
   `extensions.prf.eval.first = salt`. It keeps the salt with the challenge.
3. The browser returns the assertion and `prf.results.first` as base64url, sent
   separately from the credential.
4. The server verifies the assertion (signature, user verification, counter),
   derives the KEK, wraps the DEK and stores the unlocker linked to the passkey.

On a new passkey that's two touches: one to create it, one to evaluate PRF. Some
authenticators can return PRF results during creation, but not all do, so this
design always uses a separate authentication. That keeps one code path.

**Unlock**: the server starts an authentication listing only the user's passkeys
that have PRF unlockers, with `extensions.prf.evalByCredential = { <credential
id>: { first: <that unlocker's salt> } }`. It verifies the assertion, finds the
unlocker for the credential that answered, derives the KEK and opens the DEK.

**Always require user verification.** CTAP2 `hmac-secret` keeps two secrets per
credential, one used with user verification and one without, so the same salt
gives different outputs depending on whether the PIN or biometric was checked.
Tidemark's passkey ceremonies always set `userVerification: "required"`, so
enrolment and unlock agree.

**Why the PRF output can be trusted even though it isn't signed**: the assertion
signature doesn't cover client extension results, so a browser could lie about
the PRF output. A wrong output just fails the AEAD tag on the wrapped DEK. The
only way to get the right one is the authenticator. The assertion check is an
extra gate (a fresh challenge with user verification), not the security
boundary.

### 2. Passphrase (fallback)

For users whose passkey provider has no PRF support (for example Firefox, or
password managers acting as the passkey provider).

- `salt`: 16 random bytes. `params`: Argon2id `m=65536 KiB, t=3, p=1`, stored
  with the unlocker so it can be raised later without breaking old unlockers.
- `KEK = HKDF-SHA256(ikm = Argon2id(passphrase, salt, params), salt = salt,
  info = "tidemark/kek/v1/passphrase")`.
- At least 12 characters, enforced on the server. The UI suggests four or more
  random words.
- Argon2 runs on a blocking thread, one at a time server-wide, so a flood of
  attempts can't use up the server's memory. After 5 failed passphrase or
  recovery attempts, the user gets one attempt every 30 seconds until they
  succeed. These limits only slow down someone with a stolen session; offline
  guessing against a stolen disk is limited by Argon2 alone.

### 3. Recovery code (always present)

- 20 random bytes (160 bits) shown once as 32 Crockford base32 characters in
  groups of four: `7K3M-…`. On input, case, dashes and spaces are ignored, and
  `O`→`0` and `I`/`L`→`1`.
- Because it's high-entropy, no slow KDF:
  `KEK = HKDF-SHA256(ikm = code_bytes, salt = salt, info = "tidemark/kek/v1/recovery")`.
- Created together with the vault and shown once. The user must confirm they've
  saved it. "New recovery code" (while unlocked) replaces the old one.
- It unlocks like any other method. After using it, add a new passkey or
  passphrase.

## Lifecycle

**Setup (first sign-in, or the first sign-in after upgrading).** The user has no
vault, and every data endpoint answers "set up encryption first". The setup
screen asks for a passkey or a passphrase. Choosing one, in a single database
transaction:

1. A DEK and a recovery code are generated.
2. The vault row, the first unlocker and the recovery unlocker are inserted.
3. **Migration**: any of the user's data still sealed under the old server key
   is decrypted and re-encrypted under the DEK (same associated data, new key).
4. The DEK goes into the keyring, and the recovery code is returned once.

If any step fails, nothing changes. Two setups racing for one user collide on
the vault's primary key, and the loser gets a conflict error.

**Unlock** (after a restart, the vault exists but isn't in the keyring). The
user signs in as usual and gets the unlock screen. Any one method opens the DEK.

**Locked behaviour.** While a user is locked, their data endpoints and API/MCP
calls fail with a distinct error (HTTP 423, `code: "vault_locked"`) telling them
to sign in to the web app. Nothing else about the account changes: sessions,
settings, passkey and SSO management all work.

**Adding methods** needs the vault unlocked (the DEK must be in memory to wrap
it). **Removing** a method doesn't need the DEK, but the last passkey or
passphrase unlocker can't be removed. Deleting a passkey deletes its unlocker
too.

**Lock now** removes the user's DEK from the keyring. **Restart** empties the
keyring for everyone.

**Lost every method.** The data can't be recovered, by design. The unlock screen
offers "erase my diary and start over": after typing their username, the user's
encrypted data, unlockers and vault are deleted, and they go back to setup. No
admin tool can decrypt a user's data, and none should exist.

## Storage

```sql
CREATE TABLE vaults (
    user_id    TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    created_at BIGINT NOT NULL
);
CREATE TABLE unlockers (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL,            -- 'prf' | 'passphrase' | 'recovery'
    passkey_id   TEXT REFERENCES passkeys(id) ON DELETE CASCADE,  -- prf only
    salt         BLOB NOT NULL,
    params       TEXT,                     -- Argon2 parameters, passphrase only
    wrapped      BLOB NOT NULL,            -- AEAD(KEK, DEK)
    created_at   BIGINT NOT NULL,
    last_used_at BIGINT
);
```

None of this is secret on its own: a salt and a wrapped DEK are useless without
the authenticator, passphrase or code.

## What stays readable

With the disk *and* the server key, an attacker can read the metadata the app
seals with the server key, as well as everything it keeps in the clear. In
Tidemark that is: usernames and display names, the dates you checked in,
timestamps, passkey and API-key names, which tool or route each API key called
and when, passkey public keys, and linked SSO accounts (issuer, subject and
email). They can't read anything sealed with a user's DEK: moods, scales, tags
and all text, and the details of each API key call (dates asked for, entry
counts, names of fields written, errors), which are sealed with
`aad = "activity:<user>:<key>:<row id>"`. A call made while the user is locked
keeps no details, since there is no DEK to seal them with.

Why keep a server key at all? It still protects that metadata when only the
database leaks (a Postgres dump, a database backup stored without the key
file), and the sign-in flow needs some secrets before any user has unlocked
(the OIDC flow cookie, stored passkeys). Against a stolen disk it adds nothing;
the DEK is what protects the data.

## Operational notes

- **Swap**: memory can be paged out to disk. Use zram or no swap on the server,
  or a DEK could land on the very disk this design protects.
- **Core dumps**: the process marks itself non-dumpable (`prctl(PR_SET_DUMPABLE, 0)`),
  which also stops other processes of the same user from reading its memory
  through `/proc`.
- **Zeroisation**: DEKs and KEKs live in `Zeroizing` buffers and are wiped on
  drop. This is best effort: the AEAD library and allocator may leave copies.
- **Logs**: never log PRF outputs, passphrases, recovery codes or keys. Request
  bodies of the unlock endpoints must not reach access logs.
- **Restarts**: plan for them. Every user has to unlock again after an update or
  a power cut, and their API keys and MCP stop working until they do.
- **Backups**: back up the database as before. A backup is now safe to store
  anywhere, as long as users keep their recovery codes.

## Running in a container

A container can't keep its memory away from the host. Root on the host, or the
user who runs rootless Docker, can always read it. What a container *can* do is
keep the keys off disk and give a compromised app as little as possible. These
Docker Compose settings were tested together under rootless Docker on cgroup v2
(Tidemark's [compose.yaml](../compose.yaml) uses them):

```yaml
services:
  app:
    # No swap: with memswap_limit equal to mem_limit the container gets zero
    # swap, so unlocked keys are never paged out to the disk this design
    # protects. Leave room for Argon2 (64 MiB per run, one at a time).
    mem_limit: 256m
    memswap_limit: 256m
    # No core dumps, as a second layer behind PR_SET_DUMPABLE in the app.
    ulimits:
      core: 0
    # A compromised app can't change its own files, gain capabilities or
    # escalate through setuid binaries, and can't fork-bomb the host.
    read_only: true        # write only to mounted volumes (or a tmpfs)
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    # Run as an unprivileged user that can read the server key file.
    user: "${UID:-1000}:${GID:-1000}"
```

Check that the settings actually apply:

- **Swap limits need cgroup v2 with memory and swap accounting.** If
  `docker info` warns `No swap limit support` (common on Raspberry Pi kernels,
  where the memory controller may be off by default), `memswap_limit` is
  silently ignored. Then turn off swap on the host, or use zram (compressed
  RAM, never on disk). On a single-purpose host, do that anyway.
- **Confirm on the running container** from the host:
  `P=$(docker inspect -f '{{.State.Pid}}' <container>)`, then read
  `/sys/fs/cgroup$(sed 's/^0:://' /proc/$P/cgroup)/memory.swap.max` (should
  be `0`), and check `CapEff` (all zeros) and `NoNewPrivs` (`1`) in
  `/proc/$P/status` and the core size in `/proc/$P/limits`.
- **`mem_limit` is a hard cap.** If the container runs out of memory, the
  kernel kills it, which locks every user (they unlock again after the
  restart). Size it with headroom for concurrent Argon2 runs.
- **Don't** use `mlockall` in the app as a substitute for no swap: rootless
  containers have a small `RLIMIT_MEMLOCK`, and `MCL_FUTURE` then makes later
  allocations fail. Disabling swap is simpler and covers the whole process.
- **Restart policy** (`restart: unless-stopped`) brings the app back after a
  crash or reboot, locked. That's the intended behaviour, but tell users that
  a restart means unlocking again.
- **Health checks** must use an endpoint that works while users are locked
  (Tidemark's `/api/health` doesn't touch any user's data).

## Browser and authenticator support (PRF)

As of late 2026; check current release notes before relying on it.

- Chrome, Edge and Brave: PRF with platform passkeys, Google Password Manager,
  and security keys (YubiKey 5 / Bio).
- Safari (macOS and iOS 18+): PRF with iCloud Keychain passkeys. There have been
  WebKit bugs where Safari returns different PRF values from Chrome for USB
  security keys. If so, a key enrolled in one browser can't unlock in the other,
  which the user sees as "this passkey didn't produce the right key".
- Firefox: PRF had not shipped as of the last check.
- Password managers acting as the passkey provider (Bitwarden, 1Password, …):
  varies by product and version. Treat it as unsupported unless tested.

The UI should never assume PRF works. Try it, then fall back to the passphrase
with a clear message.

## Porting checklist

1. Pick the per-user data that the DEK protects. Keep sign-in material
   (passkeys, sessions, OIDC state) outside it, or nobody can sign in while
   locked.
2. Add the `vaults` and `unlockers` tables and an in-memory keyring keyed by
   user id. Never persist it.
3. Make every read/write of protected data go through `keyring.get(user_id)`,
   returning a distinct "locked" or "setup required" error.
4. Put `extensions: { prf: {} }` on passkey creation.
5. Implement the three unlockers with the exact derivations above, using a
   distinct HKDF `info` string per app (e.g. `myapp/kek/v1/prf`).
6. Bind every wrapped DEK to `(user_id, unlocker_id)` with associated data, and
   every data row to its owner and key fields.
7. Make setup atomic, including migration of old data.
8. Gate the UI: signed in plus locked shows the unlock screen; signed in plus no
   vault shows setup; recovery codes are shown once and must be acknowledged.
9. Throttle passphrase and recovery attempts, and limit concurrent Argon2 runs.
10. Turn off core dumps and document the swap advice. In a container, apply the
    settings in "Running in a container".

## In Tidemark

- `backend/src/vault.rs`: the keyring, the unlockers, the vault endpoints and
  attempt throttling.
- `backend/src/crypto.rs`: `Cipher` (AEAD), HKDF/Argon2 KEK derivation and
  recovery-code encoding.
- `backend/src/db.rs`: migration 3 (`vaults`, `unlockers`) and the atomic
  `create_vault` with re-encryption of existing entries.
- `backend/src/entries.rs`: entries use the user's DEK from the keyring.
- `frontend/src/pages/Vault.tsx`: the setup and unlock screens.
  `frontend/src/lib/webauthn.ts`: PRF on create and get.
  Settings → "Encryption & unlocking" manages methods.

HTTP API (all need a browser session, not an API key):

| Method and path | Purpose |
| --- | --- |
| `GET /api/vault` | State (`setup`, `locked` or `unlocked`), unlockers, passkeys that could become unlockers |
| `POST /api/vault/passkey/start` `{passkey_id?}` | With `passkey_id`: enrol that passkey. Without: unlock with any PRF passkey |
| `POST /api/vault/passkey/finish` `{challenge_id, credential, prf}` | Finish either of the above. Setup returns `recovery_code` |
| `POST /api/vault/passphrase` `{passphrase}` | Set up with, add, or replace the passphrase |
| `POST /api/vault/unlock/passphrase` `{passphrase}` | Unlock |
| `POST /api/vault/unlock/recovery` `{code}` | Unlock |
| `POST /api/vault/recovery` | New recovery code (unlocked) |
| `DELETE /api/vault/unlockers/{id}` | Remove a passkey or passphrase unlocker |
| `POST /api/vault/lock` | Remove your key from memory |
| `POST /api/vault/reset` `{confirm: <username>}` | Erase your entries and start over |

`GET /api/auth/status` includes `vault: "setup" | "locked" | "unlocked"` for
browser sessions.

**Upgrading an existing install**: nothing changes until each user signs in.
Each user then sets up unlocking, and their entries are re-encrypted under their
own key during setup. Keep `TIDEMARK_ENCRYPTION_KEY` (it still seals metadata
and is needed to read entries that haven't been migrated yet).

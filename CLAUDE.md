# Tidemark

A private, encrypted diary of events and moods: Rust backend (axum, sqlx), React frontend, MCP server.
Features, settings, API and layout are in `README.md`; the encryption design is in `docs/encryption-design.md`.

## Commands

- `just check`: fmt, clippy (`-D warnings`), backend tests, oxlint, frontend build. Run it before calling work
  done. oxlint's `set-state-in-effect` warnings are known; don't add new kinds.
- `just dev`: backend on :8080 and Vite on :5173. `just audit` checks dependencies.
- One test: `cd backend && cargo test --locked <name>`.
- Pushing to `main` publishes the `latest` image once the tests pass, then deploys it to the Pi
  (`.github/workflows/docker.yml`).

## Private data

- Never open a real database, key file, `data/`, `secrets/` or `.env`, and never call the Tidemark MCP tools to
  read entries. Tests, fixtures and screenshots use made-up data in a throwaway database.
- Don't log, or put in an error or the activity log, anything from an entry. Names of fields are fine, values aren't.
- The frontend never puts entry text in browser storage, drafts included: it would lie there unencrypted.

## Data model

- One row per day in `entries`: a JSON `EntryData` (`backend/src/entries.rs`) sealed with the user's own key and
  bound to user and date. Everything new about a day goes inside that blob, not in columns: columns are readable
  without the key.
- `events` is the day's list: `event`, `journal` or `feeling`, with text, time, emotions, activities and
  good/bad/mixed. Events are added, changed and removed one at a time. Saving a day's own fields must never
  change them.
- Everything is optional, the mood too. Never treat a missing mood as a number, in Rust, SQL or the UI.
- The 1–10 scales, `highlight` and the day's `journal` text are from before events. Keep them readable and
  editable on days that have them, and don't offer them on others.
- Stored entries are never rewritten in bulk, so every old shape must keep loading: new fields need a serde
  default. Leave an absent mood out of the stored JSON instead of writing `null`, which older versions can't read.
- Reads followed by a write hold `state.keyring.transition(user)` from the read on, or two saves lose one.
- `compat_tests.rs` pins real formats. If it fails, the change breaks existing diaries: fix the change, never the
  constants. Never edit a released migration in `db.rs`; add one.

## API keys

- REST and MCP share the functions in `entries.rs`, which apply each key's limits (`keys.rs`). Put checks there,
  not in a handler.
- A new field isn't hidden from limited keys by itself. Add it to `Field::properties`, `is_set` and `copy_day`,
  or for events to `in_event` and `clear_events`, and test it like `events_tests.rs::hidden_fields_cover_events`.
- Don't add `Field` variants lightly: keys store them by name, and a version that doesn't know one gives the key
  no access.
- Read-only keys get no write tools, and `require_write` refuses them anyway. Keep both.
- When the model changes, update MCP's `INSTRUCTIONS`, tool descriptions and prompts, `README.md`, and the
  labels in `frontend/src/lib/keys.ts` and `components/KeyActivity.tsx`.

## Frontend

- `components/Composer.tsx` is the one box for adding and editing; `DayPanel.tsx` is a whole day, used by Home and
  the day page. Saving one sentence must stay enough, and good moments as quick to add as bad ones.
- Style is plain CSS in `index.css`, with variables for light and dark. Check changes at phone width too.

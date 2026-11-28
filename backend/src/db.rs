//! Storage layer. One code path for SQLite and Postgres via `sqlx::Any`.
//! Only opaque ids, dates and timestamps are stored in the clear; everything
//! sensitive arrives here already encrypted (see `crypto.rs`).

use std::path::Path;

use anyhow::{Context, Result};
use sqlx::{
    AnyPool, Executor, Row,
    any::{AnyPoolOptions, AnyRow},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

#[derive(Clone)]
pub struct Db {
    pub pool: AnyPool,
    pub backend: Backend,
}

/// (version, sql). Written for SQLite; `pg_sql` adapts it for Postgres.
/// Statements are separated by `;`. Never edit a released migration: add a new one.
const MIGRATIONS: &[(i64, &str)] = &[
    (
        1,
        r#"
    CREATE TABLE users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        created_at BIGINT NOT NULL
    );
    CREATE TABLE passkeys (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        data BLOB NOT NULL,
        created_at BIGINT NOT NULL,
        last_used_at BIGINT
    );
    CREATE INDEX passkeys_user ON passkeys(user_id);
    CREATE TABLE sessions (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at BIGINT NOT NULL,
        expires_at BIGINT NOT NULL
    );
    CREATE TABLE api_keys (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        prefix TEXT NOT NULL,
        key_hash TEXT NOT NULL UNIQUE,
        scope TEXT NOT NULL,
        created_at BIGINT NOT NULL,
        last_used_at BIGINT
    );
    CREATE TABLE entries (
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        day TEXT NOT NULL,
        data BLOB NOT NULL,
        created_at BIGINT NOT NULL,
        updated_at BIGINT NOT NULL,
        PRIMARY KEY (user_id, day)
    );
    CREATE TABLE meta (
        key TEXT PRIMARY KEY,
        value BLOB NOT NULL
    )
    "#,
    ),
    // Single sign-on. An identity is keyed by (issuer, subject), never by email,
    // and only signs in to the account it was explicitly linked to. `label`
    // (the email or username shown in Settings) is encrypted like everything else.
    // `login_tokens` are the one-time links from `tidemark login-link`.
    (
        2,
        r#"
    CREATE TABLE oidc_identities (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        issuer TEXT NOT NULL,
        subject TEXT NOT NULL,
        label BLOB NOT NULL,
        created_at BIGINT NOT NULL,
        last_used_at BIGINT,
        UNIQUE (issuer, subject),
        UNIQUE (user_id, issuer)
    );
    CREATE TABLE login_tokens (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at BIGINT NOT NULL,
        expires_at BIGINT NOT NULL
    )
    "#,
    ),
];

fn pg_sql(sqlite: &str) -> String {
    sqlite.replace("BLOB", "BYTEA")
}

impl Db {
    pub async fn connect(url: &str) -> Result<Self> {
        sqlx::any::install_default_drivers();
        let backend = if url.starts_with("postgres:") || url.starts_with("postgresql:") {
            Backend::Postgres
        } else if url.starts_with("sqlite:") {
            Backend::Sqlite
        } else {
            anyhow::bail!("unsupported database URL; use sqlite://... or postgres://...");
        };

        let mut url = url.to_string();
        if backend == Backend::Sqlite {
            // Make sure the directory exists and the file gets created.
            let path_part = url
                .trim_start_matches("sqlite://")
                .trim_start_matches("sqlite:")
                .split('?')
                .next()
                .unwrap_or_default()
                .to_string();
            if !path_part.is_empty()
                && path_part != ":memory:"
                && let Some(parent) = Path::new(&path_part).parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            if !url.contains("mode=") {
                url.push_str(if url.contains('?') {
                    "&mode=rwc"
                } else {
                    "?mode=rwc"
                });
            }
        }

        let pool = AnyPoolOptions::new()
            .max_connections(if backend == Backend::Sqlite { 4 } else { 10 })
            .after_connect(move |conn, _| {
                Box::pin(async move {
                    if backend == Backend::Sqlite {
                        conn.execute("PRAGMA foreign_keys = ON").await?;
                        conn.execute("PRAGMA journal_mode = WAL").await?;
                        conn.execute("PRAGMA busy_timeout = 5000").await?;
                        conn.execute("PRAGMA secure_delete = ON").await?;
                    }
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .context("connecting to database")?;

        let db = Self { pool, backend };
        db.migrate().await?;
        Ok(db)
    }

    async fn migrate(&self) -> Result<()> {
        self.pool
            .execute("CREATE TABLE IF NOT EXISTS schema_migrations (version BIGINT PRIMARY KEY, applied_at BIGINT NOT NULL)")
            .await?;
        for (version, sqlite) in MIGRATIONS {
            let done: Option<AnyRow> =
                sqlx::query("SELECT version FROM schema_migrations WHERE version = $1")
                    .bind(*version)
                    .fetch_optional(&self.pool)
                    .await?;
            if done.is_some() {
                continue;
            }
            let sql = match self.backend {
                Backend::Sqlite => sqlite.to_string(),
                Backend::Postgres => pg_sql(sqlite),
            };
            let mut tx = self.pool.begin().await?;
            for stmt in sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                tx.execute(stmt)
                    .await
                    .with_context(|| format!("migration {version}"))?;
            }
            sqlx::query("INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)")
                .bind(*version)
                .bind(now())
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            tracing::info!("applied migration {version}");
        }
        Ok(())
    }

    // ---- meta ----

    pub async fn get_meta(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let row = sqlx::query("SELECT value FROM meta WHERE key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| r.get::<Vec<u8>, _>(0)))
    }

    pub async fn set_meta(&self, key: &str, value: Vec<u8>) -> Result<()> {
        sqlx::query("INSERT INTO meta (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = excluded.value")
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ---- users ----

    pub async fn count_users(&self) -> Result<i64> {
        let row = sqlx::query("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get::<i64, _>(0))
    }

    pub async fn create_user(&self, id: &str, username: &str, display_name: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO users (id, username, display_name, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(id)
        .bind(username)
        .bind(display_name)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_user(&self, id: &str) -> Result<Option<User>> {
        let row = sqlx::query("SELECT id, username, display_name FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(user_row))
    }

    pub async fn set_display_name(&self, id: &str, display_name: &str) -> Result<()> {
        sqlx::query("UPDATE users SET display_name = $1 WHERE id = $2")
            .bind(display_name)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The owner: the first account created.
    pub async fn first_user(&self) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT id, username, display_name FROM users ORDER BY created_at, id LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(user_row))
    }

    pub async fn find_user_by_username(&self, username: &str) -> Result<Option<User>> {
        let row = sqlx::query("SELECT id, username, display_name FROM users WHERE username = $1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(user_row))
    }

    /// First-run setup through single sign-on: create the owner and link the
    /// identity in one transaction, only if there is still no account.
    /// Returns false if someone else finished setup first.
    pub async fn create_owner_with_identity(
        &self,
        user: &User,
        identity: &NewIdentity<'_>,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let users: i64 = sqlx::query("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *tx)
            .await?
            .get(0);
        if users > 0 {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO users (id, username, display_name, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(&user.id)
        .bind(&user.username)
        .bind(&user.display_name)
        .bind(now())
        .execute(&mut *tx)
        .await?;
        insert_identity(&mut *tx, &user.id, identity).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Auto-registration: create an ordinary account with a unique username
    /// (`base`, `base-2`, …) and link the identity, in one transaction.
    /// Returns `None` if there's no owner yet (first-run setup must come first).
    pub async fn create_member_with_identity(
        &self,
        user_id: &str,
        base_username: &str,
        display_name: &str,
        identity: &NewIdentity<'_>,
    ) -> Result<Option<User>> {
        let mut tx = self.pool.begin().await?;
        let users: i64 = sqlx::query("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *tx)
            .await?
            .get(0);
        if users == 0 {
            return Ok(None);
        }
        let mut username = base_username.to_string();
        let mut n = 1;
        while sqlx::query("SELECT 1 FROM users WHERE username = $1")
            .bind(&username)
            .fetch_optional(&mut *tx)
            .await?
            .is_some()
        {
            n += 1;
            anyhow::ensure!(n < 10_000, "no free username for {base_username}");
            username = format!("{base_username}-{n}");
        }
        sqlx::query(
            "INSERT INTO users (id, username, display_name, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(user_id)
        .bind(&username)
        .bind(display_name)
        .bind(now())
        .execute(&mut *tx)
        .await?;
        insert_identity(&mut *tx, user_id, identity).await?;
        tx.commit().await?;
        Ok(Some(User {
            id: user_id.to_string(),
            username,
            display_name: display_name.to_string(),
        }))
    }

    // ---- single sign-on identities ----

    pub async fn find_oidc_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<IdentityRow>> {
        let row = sqlx::query(
            "SELECT id, user_id, issuer, subject, label, created_at, last_used_at FROM oidc_identities WHERE issuer = $1 AND subject = $2",
        )
        .bind(issuer)
        .bind(subject)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(identity_row))
    }

    pub async fn list_oidc_identities(&self, user_id: &str) -> Result<Vec<IdentityRow>> {
        let rows = sqlx::query(
            "SELECT id, user_id, issuer, subject, label, created_at, last_used_at FROM oidc_identities WHERE user_id = $1 ORDER BY created_at",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(identity_row).collect())
    }

    pub async fn insert_oidc_identity(
        &self,
        user_id: &str,
        identity: &NewIdentity<'_>,
    ) -> Result<()> {
        insert_identity(&self.pool, user_id, identity).await
    }

    pub async fn touch_oidc_identity(&self, id: &str, label: Vec<u8>) -> Result<()> {
        sqlx::query("UPDATE oidc_identities SET last_used_at = $1, label = $2 WHERE id = $3")
            .bind(now())
            .bind(label)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_oidc_identity(&self, user_id: &str, id: &str) -> Result<bool> {
        let res = sqlx::query("DELETE FROM oidc_identities WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ---- one-time sign-in links ----

    pub async fn insert_login_token(
        &self,
        token_hash: &str,
        user_id: &str,
        expires_at: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO login_tokens (token_hash, user_id, created_at, expires_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(now())
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Redeem a sign-in link: returns its user once, then it's gone.
    pub async fn take_login_token(&self, token_hash: &str) -> Result<Option<String>> {
        let row = sqlx::query(
            "SELECT user_id FROM login_tokens WHERE token_hash = $1 AND expires_at > $2",
        )
        .bind(token_hash)
        .bind(now())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        // The DELETE decides who wins if the same link is opened twice at once.
        let res = sqlx::query("DELETE FROM login_tokens WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok((res.rows_affected() == 1).then(|| row.get(0)))
    }

    // ---- passkeys ----

    pub async fn insert_passkey(
        &self,
        id: &str,
        user_id: &str,
        name: &str,
        data: Vec<u8>,
    ) -> Result<()> {
        sqlx::query("INSERT INTO passkeys (id, user_id, name, data, created_at) VALUES ($1, $2, $3, $4, $5)")
            .bind(id)
            .bind(user_id)
            .bind(name)
            .bind(data)
            .bind(now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn get_passkey(&self, id: &str) -> Result<Option<PasskeyRow>> {
        let row = sqlx::query(
            "SELECT id, user_id, name, data, created_at, last_used_at FROM passkeys WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(passkey_row))
    }

    pub async fn list_passkeys(&self, user_id: &str) -> Result<Vec<PasskeyRow>> {
        let rows = sqlx::query(
            "SELECT id, user_id, name, data, created_at, last_used_at FROM passkeys WHERE user_id = $1 ORDER BY created_at",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(passkey_row).collect())
    }

    pub async fn update_passkey_data(&self, id: &str, data: Option<Vec<u8>>) -> Result<()> {
        match data {
            Some(d) => {
                sqlx::query("UPDATE passkeys SET data = $1, last_used_at = $2 WHERE id = $3")
                    .bind(d)
                    .bind(now())
                    .bind(id)
                    .execute(&self.pool)
                    .await?;
            }
            None => {
                sqlx::query("UPDATE passkeys SET last_used_at = $1 WHERE id = $2")
                    .bind(now())
                    .bind(id)
                    .execute(&self.pool)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn rename_passkey(&self, user_id: &str, id: &str, name: &str) -> Result<bool> {
        let res = sqlx::query("UPDATE passkeys SET name = $1 WHERE id = $2 AND user_id = $3")
            .bind(name)
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn delete_passkey(&self, user_id: &str, id: &str) -> Result<bool> {
        let res = sqlx::query("DELETE FROM passkeys WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ---- sessions ----

    pub async fn create_session(
        &self,
        token_hash: &str,
        user_id: &str,
        expires_at: i64,
    ) -> Result<()> {
        sqlx::query("INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES ($1, $2, $3, $4)")
            .bind(token_hash)
            .bind(user_id)
            .bind(now())
            .bind(expires_at)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn session_user(&self, token_hash: &str) -> Result<Option<String>> {
        let row =
            sqlx::query("SELECT user_id FROM sessions WHERE token_hash = $1 AND expires_at > $2")
                .bind(token_hash)
                .bind(now())
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|r| r.get(0)))
    }

    pub async fn delete_session(&self, token_hash: &str) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn purge_expired_sessions(&self) -> Result<u64> {
        let res = sqlx::query("DELETE FROM sessions WHERE expires_at <= $1")
            .bind(now())
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM login_tokens WHERE expires_at <= $1")
            .bind(now())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    // ---- api keys ----

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_api_key(
        &self,
        id: &str,
        user_id: &str,
        name: &str,
        prefix: &str,
        key_hash: &str,
        scope: &str,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO api_keys (id, user_id, name, prefix, key_hash, scope, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(user_id)
        .bind(name)
        .bind(prefix)
        .bind(key_hash)
        .bind(scope)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_api_keys(&self, user_id: &str) -> Result<Vec<ApiKeyRow>> {
        let rows = sqlx::query(
            "SELECT id, user_id, name, prefix, scope, created_at, last_used_at FROM api_keys WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(api_key_row).collect())
    }

    pub async fn find_api_key(&self, key_hash: &str) -> Result<Option<ApiKeyRow>> {
        let row = sqlx::query(
            "SELECT id, user_id, name, prefix, scope, created_at, last_used_at FROM api_keys WHERE key_hash = $1",
        )
        .bind(key_hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(api_key_row))
    }

    pub async fn touch_api_key(&self, id: &str) -> Result<()> {
        sqlx::query("UPDATE api_keys SET last_used_at = $1 WHERE id = $2")
            .bind(now())
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_api_key(&self, user_id: &str, id: &str) -> Result<bool> {
        let res = sqlx::query("DELETE FROM api_keys WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ---- entries ----

    pub async fn upsert_entry(&self, user_id: &str, day: &str, data: Vec<u8>) -> Result<()> {
        let t = now();
        sqlx::query(
            "INSERT INTO entries (user_id, day, data, created_at, updated_at) VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (user_id, day) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
        )
        .bind(user_id)
        .bind(day)
        .bind(data)
        .bind(t)
        .bind(t)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_entry(&self, user_id: &str, day: &str) -> Result<Option<EntryRow>> {
        let row = sqlx::query(
            "SELECT day, data, created_at, updated_at FROM entries WHERE user_id = $1 AND day = $2",
        )
        .bind(user_id)
        .bind(day)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(entry_row))
    }

    pub async fn list_entries(&self, user_id: &str, from: &str, to: &str) -> Result<Vec<EntryRow>> {
        let rows = sqlx::query(
            "SELECT day, data, created_at, updated_at FROM entries WHERE user_id = $1 AND day >= $2 AND day <= $3 ORDER BY day",
        )
        .bind(user_id)
        .bind(from)
        .bind(to)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(entry_row).collect())
    }

    /// Only the (plaintext) dates; used for streaks and calendars without decrypting.
    pub async fn entry_days(&self, user_id: &str) -> Result<Vec<String>> {
        let rows = sqlx::query("SELECT day FROM entries WHERE user_id = $1 ORDER BY day")
            .bind(user_id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }

    pub async fn delete_entry(&self, user_id: &str, day: &str) -> Result<bool> {
        let res = sqlx::query("DELETE FROM entries WHERE user_id = $1 AND day = $2")
            .bind(user_id)
            .bind(day)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct User {
    pub id: String,
    pub username: String,
    pub display_name: String,
}

fn user_row(r: AnyRow) -> User {
    User {
        id: r.get(0),
        username: r.get(1),
        display_name: r.get(2),
    }
}

/// A single sign-on identity about to be linked. `label` is already encrypted.
pub struct NewIdentity<'a> {
    pub id: &'a str,
    pub issuer: &'a str,
    pub subject: &'a str,
    pub label: Vec<u8>,
}

async fn insert_identity<'e, E>(exec: E, user_id: &str, identity: &NewIdentity<'_>) -> Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    sqlx::query(
        "INSERT INTO oidc_identities (id, user_id, issuer, subject, label, created_at, last_used_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(identity.id)
    .bind(user_id)
    .bind(identity.issuer)
    .bind(identity.subject)
    .bind(identity.label.clone())
    .bind(now())
    .bind(now())
    .execute(exec)
    .await?;
    Ok(())
}

pub struct IdentityRow {
    pub id: String,
    pub user_id: String,
    pub issuer: String,
    pub subject: String,
    pub label: Vec<u8>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

fn identity_row(r: AnyRow) -> IdentityRow {
    IdentityRow {
        id: r.get(0),
        user_id: r.get(1),
        issuer: r.get(2),
        subject: r.get(3),
        label: r.get(4),
        created_at: r.get(5),
        last_used_at: r.get(6),
    }
}

pub struct PasskeyRow {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub data: Vec<u8>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

fn passkey_row(r: AnyRow) -> PasskeyRow {
    PasskeyRow {
        id: r.get(0),
        user_id: r.get(1),
        name: r.get(2),
        data: r.get(3),
        created_at: r.get(4),
        last_used_at: r.get(5),
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct ApiKeyRow {
    pub id: String,
    #[serde(skip)]
    pub user_id: String,
    pub name: String,
    pub prefix: String,
    pub scope: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

fn api_key_row(r: AnyRow) -> ApiKeyRow {
    ApiKeyRow {
        id: r.get(0),
        user_id: r.get(1),
        name: r.get(2),
        prefix: r.get(3),
        scope: r.get(4),
        created_at: r.get(5),
        last_used_at: r.get(6),
    }
}

pub struct EntryRow {
    pub day: String,
    pub data: Vec<u8>,
    pub created_at: i64,
    pub updated_at: i64,
}

fn entry_row(r: AnyRow) -> EntryRow {
    EntryRow {
        day: r.get(0),
        data: r.get(1),
        created_at: r.get(2),
        updated_at: r.get(3),
    }
}

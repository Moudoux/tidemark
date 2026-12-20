//! Storage layer. One code path for SQLite and Postgres via `sqlx::Any`.
//! Only opaque ids, dates and timestamps are stored in the clear; everything
//! sensitive arrives here already encrypted (see `crypto.rs`).

use std::path::Path;

use anyhow::{Context, Result};
use sqlx::{
    AnyPool, AssertSqlSafe, Executor, Row,
    any::{AnyPoolOptions, AnyRow},
};

use crate::vault::KIND_RECOVERY;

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
    // Per-user data keys (docs/encryption-design.md). A user with a vault has
    // their entries sealed with their own key, which is only ever stored wrapped
    // by an unlocker: a passkey's PRF output, a passphrase or a recovery code.
    (
        3,
        r#"
    CREATE TABLE vaults (
        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        created_at BIGINT NOT NULL
    );
    CREATE TABLE unlockers (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        passkey_id TEXT REFERENCES passkeys(id) ON DELETE CASCADE,
        salt BLOB NOT NULL,
        params TEXT,
        wrapped BLOB NOT NULL,
        created_at BIGINT NOT NULL,
        last_used_at BIGINT
    );
    CREATE INDEX unlockers_user ON unlockers(user_id);
    CREATE UNIQUE INDEX unlockers_passkey ON unlockers(passkey_id)
    "#,
    ),
    // Fine-grained API keys (`keys.rs`): what each key may do, as JSON, and
    // when it expires. Existing keys keep their access and never expire;
    // `scope` stays filled for older builds.
    (
        4,
        r#"
    ALTER TABLE api_keys ADD COLUMN permissions TEXT NOT NULL DEFAULT '{"write":false}';
    ALTER TABLE api_keys ADD COLUMN expires_at BIGINT;
    UPDATE api_keys SET permissions = '{"write":true}' WHERE scope = 'readwrite'
    "#,
    ),
    // What each API key did (`activity.rs`): the key, time, tool and outcome
    // in the clear, the details sealed with the owner's data key (NULL when
    // the call was made while the diary was locked). Rows go with their key,
    // and after 90 days.
    (
        5,
        r#"
    CREATE TABLE key_activity (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key_id TEXT NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
        at BIGINT NOT NULL,
        tool TEXT NOT NULL,
        ok BIGINT NOT NULL,
        sealed BLOB
    );
    CREATE INDEX key_activity_key ON key_activity(key_id, id);
    CREATE INDEX key_activity_at ON key_activity(at)
    "#,
    ),
    // How `unlockers.wrapped` is sealed (`WRAP_KEK`, `WRAP_SERVER`). Rows from
    // before this column have one layer; `upgrade_unlockers` adds the second
    // at startup, once the server key has been checked.
    (
        6,
        r#"
    ALTER TABLE unlockers ADD COLUMN wrap_format BIGINT NOT NULL DEFAULT 1
    "#,
    ),
];

/// `unlockers.wrap_format`: the data key sealed with the key-encryption key.
pub const WRAP_KEK: i64 = 1;
/// `unlockers.wrap_format`: the same, sealed again with the server key.
pub const WRAP_SERVER: i64 = 2;

/// The newest migration this build knows.
pub fn latest_migration() -> i64 {
    MIGRATIONS.last().map_or(0, |m| m.0)
}

fn pg_sql(sqlite: &str) -> String {
    sqlite
        .replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
        .replace("BLOB", "BYTEA")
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

    /// A SQLite file opened read only and immutable, as found: nothing is
    /// migrated or written, not even a `-wal` or `-shm` file (`backup.rs`).
    pub async fn open_read_only(path: &Path) -> Result<Self, sqlx::Error> {
        use sqlx::ConnectOptions;
        sqlx::any::install_default_drivers();
        let opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(path)
            .read_only(true)
            .immutable(true);
        // The URL form, percent-encoded, is what the Any driver takes.
        let pool = AnyPoolOptions::new()
            .max_connections(1)
            .connect(opts.to_url_lossy().as_str())
            .await?;
        Ok(Self {
            pool,
            backend: Backend::Sqlite,
        })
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
            // Claimed first: another instance starting at the same time waits
            // here, then finds the migration done.
            let claimed = sqlx::query(
                "INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2) \
                 ON CONFLICT (version) DO NOTHING",
            )
            .bind(*version)
            .bind(now())
            .execute(&mut *tx)
            .await?;
            if claimed.rows_affected() == 0 {
                continue;
            }
            for stmt in sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                // Safe: our own migrations, nothing from outside.
                tx.execute(AssertSqlSafe(stmt))
                    .await
                    .with_context(|| format!("migration {version}"))?;
            }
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

    /// Store a value unless the key already has one (another instance may have
    /// just written it).
    pub async fn init_meta(&self, key: &str, value: Vec<u8>) -> Result<()> {
        sqlx::query("INSERT INTO meta (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING")
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Everything sealed with the server key, with its associated data: stored
    /// passkeys, single sign-on labels, the outer layer of wrapped data keys,
    /// and entries of users who have no vault yet.
    pub async fn server_sealed(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let mut out = Vec::new();
        for r in sqlx::query("SELECT id, data FROM passkeys")
            .fetch_all(&self.pool)
            .await?
        {
            out.push((crate::auth::passkey_aad(&r.get::<String, _>(0)), r.get(1)));
        }
        for r in sqlx::query("SELECT id, label FROM oidc_identities")
            .fetch_all(&self.pool)
            .await?
        {
            out.push((crate::oidc::label_aad(&r.get::<String, _>(0)), r.get(1)));
        }
        for r in sqlx::query("SELECT user_id, id, wrapped FROM unlockers WHERE wrap_format = $1")
            .bind(WRAP_SERVER)
            .fetch_all(&self.pool)
            .await?
        {
            let (user, id): (String, String) = (r.get(0), r.get(1));
            out.push((crate::vault::wrap_aad(&user, &id), r.get(2)));
        }
        for r in sqlx::query(
            "SELECT user_id, day, data FROM entries \
             WHERE user_id NOT IN (SELECT user_id FROM vaults)",
        )
        .fetch_all(&self.pool)
        .await?
        {
            let (user, day): (String, String) = (r.get(0), r.get(1));
            out.push((crate::entries::entry_aad(&user, &day), r.get(2)));
        }
        Ok(out)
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

    /// Unlink an identity, unless it's the user's only way to sign in.
    pub async fn remove_oidc_identity(
        &self,
        user_id: &str,
        id: &str,
        sign_in: SignIn<'_>,
    ) -> Result<Removal> {
        let mut tx = self.pool.begin().await?;
        lock_user(&mut tx, user_id).await?;
        let Some(row) =
            sqlx::query("SELECT issuer FROM oidc_identities WHERE id = $1 AND user_id = $2")
                .bind(id)
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?
        else {
            return Ok(Removal::NotFound);
        };
        let usable = sign_in.issuer == Some(row.get::<String, _>(0).as_str());
        let (passkeys, sso) = sign_in_methods(&mut tx, user_id, sign_in).await?;
        if usable && passkeys + sso <= 1 {
            return Ok(Removal::LastSignIn);
        }
        sqlx::query("DELETE FROM oidc_identities WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Removal::Removed)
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

    /// Delete a passkey, and its unlocker with it (ON DELETE CASCADE), unless
    /// it's the user's only way to sign in or the last passkey or passphrase
    /// that unlocks their diary.
    pub async fn remove_passkey(
        &self,
        user_id: &str,
        id: &str,
        sign_in: SignIn<'_>,
    ) -> Result<Removal> {
        let mut tx = self.pool.begin().await?;
        lock_user(&mut tx, user_id).await?;
        // Ownership first: another account's passkey is simply "not found".
        let owned = sqlx::query("SELECT 1 FROM passkeys WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
        if !owned {
            return Ok(Removal::NotFound);
        }
        // Removing a passkey only costs a sign-in method while passkey sign-in is on.
        let (passkeys, sso) = sign_in_methods(&mut tx, user_id, sign_in).await?;
        if passkeys + sso - passkeys.min(1) == 0 {
            return Ok(Removal::LastSignIn);
        }
        let unlocker =
            sqlx::query("SELECT id FROM unlockers WHERE passkey_id = $1 AND user_id = $2")
                .bind(id)
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(u) = unlocker
            && is_last_unlocker(&mut tx, user_id, u.get(0)).await?
        {
            return Ok(Removal::LastUnlocker);
        }
        sqlx::query("DELETE FROM passkeys WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Removal::Removed)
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
        sqlx::query("DELETE FROM api_keys WHERE expires_at <= $1")
            .bind(now() - crate::keys::EXPIRED_KEPT_SECS)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM key_activity WHERE at < $1")
            .bind(now() - crate::activity::KEPT_SECS)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    // ---- api keys ----

    pub async fn insert_api_key(&self, k: &NewApiKey<'_>) -> Result<()> {
        sqlx::query(
            "INSERT INTO api_keys (id, user_id, name, prefix, key_hash, scope, permissions, expires_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(k.id)
        .bind(k.user_id)
        .bind(k.name)
        .bind(k.prefix)
        .bind(k.key_hash)
        .bind(k.scope)
        .bind(k.permissions)
        .bind(k.expires_at)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn count_api_keys(&self, user_id: &str) -> Result<i64> {
        let row = sqlx::query("SELECT COUNT(*) FROM api_keys WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get(0))
    }

    pub async fn list_api_keys(&self, user_id: &str) -> Result<Vec<ApiKeyRow>> {
        let rows = sqlx::query(AssertSqlSafe(format!(
            "SELECT {API_KEY_COLS} FROM api_keys WHERE user_id = $1 ORDER BY created_at DESC"
        )))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(api_key_row).collect())
    }

    /// The key with this hash, unless it has expired.
    pub async fn find_api_key(&self, key_hash: &str) -> Result<Option<ApiKeyRow>> {
        let row = sqlx::query(AssertSqlSafe(format!(
            "SELECT {API_KEY_COLS} FROM api_keys WHERE key_hash = $1 AND (expires_at IS NULL OR expires_at > $2)"
        )))
        .bind(key_hash)
        .bind(now())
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

    pub async fn update_api_key(
        &self,
        user_id: &str,
        id: &str,
        name: &str,
        scope: &str,
        permissions: &str,
    ) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE api_keys SET name = $1, scope = $2, permissions = $3 WHERE id = $4 AND user_id = $5",
        )
        .bind(name)
        .bind(scope)
        .bind(permissions)
        .bind(id)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn delete_api_key(&self, user_id: &str, id: &str) -> Result<bool> {
        let res = sqlx::query("DELETE FROM api_keys WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ---- what API keys did ----

    /// Record a call made with a key. `seal(id)` gives the sealed details for
    /// the new row's id (they're bound to it), or `None` to keep none.
    pub async fn insert_activity(
        &self,
        key_id: &str,
        tool: &str,
        ok: bool,
        seal: impl FnOnce(i64) -> Result<Option<Vec<u8>>>,
    ) -> Result<i64> {
        let mut tx = self.pool.begin().await?;
        let id: i64 = sqlx::query(
            "INSERT INTO key_activity (key_id, at, tool, ok) VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(key_id)
        .bind(now())
        .bind(tool)
        .bind(i64::from(ok))
        .fetch_one(&mut *tx)
        .await?
        .get(0);
        if let Some(sealed) = seal(id)? {
            sqlx::query("UPDATE key_activity SET sealed = $1 WHERE id = $2")
                .bind(sealed)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(id)
    }

    /// Up to `limit` of a key's calls before row `before`, newest first;
    /// `None` if the user has no such key.
    pub async fn list_activity(
        &self,
        user_id: &str,
        key_id: &str,
        before: Option<i64>,
        limit: i64,
    ) -> Result<Option<Vec<ActivityRow>>> {
        let owned = sqlx::query("SELECT 1 FROM api_keys WHERE id = $1 AND user_id = $2")
            .bind(key_id)
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?
            .is_some();
        if !owned {
            return Ok(None);
        }
        let rows = sqlx::query(
            "SELECT id, at, tool, ok, sealed FROM key_activity WHERE key_id = $1 AND id < $2 \
             ORDER BY id DESC LIMIT $3",
        )
        .bind(key_id)
        .bind(before.unwrap_or(i64::MAX))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(Some(
            rows.into_iter()
                .map(|r| ActivityRow {
                    id: r.get(0),
                    at: r.get(1),
                    tool: r.get(2),
                    ok: r.get::<i64, _>(3) != 0,
                    sealed: r.get(4),
                })
                .collect(),
        ))
    }

    /// Calls per key of the user's since `since` (unix seconds).
    pub async fn activity_counts(
        &self,
        user_id: &str,
        since: i64,
    ) -> Result<std::collections::HashMap<String, i64>> {
        let rows = sqlx::query(
            "SELECT a.key_id, COUNT(*) FROM key_activity a JOIN api_keys k ON k.id = a.key_id \
             WHERE k.user_id = $1 AND a.at >= $2 GROUP BY a.key_id",
        )
        .bind(user_id)
        .bind(since)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| (r.get::<String, _>(0), r.get::<i64, _>(1)))
            .collect())
    }

    // ---- vaults and unlockers ----

    pub async fn has_vault(&self, user_id: &str) -> Result<bool> {
        Ok(sqlx::query("SELECT 1 FROM vaults WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?
            .is_some())
    }

    pub async fn count_entries(&self, user_id: &str) -> Result<i64> {
        let row = sqlx::query("SELECT COUNT(*) FROM entries WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get::<i64, _>(0))
    }

    /// Create a user's vault with its first unlockers, re-sealing every entry
    /// that's still under the server key with `reseal(day, sealed)`, all in one
    /// transaction. Returns false if the user already has a vault.
    pub async fn create_vault(
        &self,
        user_id: &str,
        unlockers: &[NewUnlocker],
        reseal: impl Fn(&str, &[u8]) -> Result<Vec<u8>>,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        lock_user(&mut tx, user_id).await?;
        let inserted = sqlx::query(
            "INSERT INTO vaults (user_id, created_at) VALUES ($1, $2) ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user_id)
        .bind(now())
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            return Ok(false);
        }
        let rows = sqlx::query("SELECT day, data FROM entries WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;
        for row in rows {
            let day: String = row.get(0);
            let data: Vec<u8> = row.get(1);
            let resealed = reseal(&day, &data)
                .with_context(|| format!("re-encrypting the entry for {day}"))?;
            sqlx::query("UPDATE entries SET data = $1 WHERE user_id = $2 AND day = $3")
                .bind(resealed)
                .bind(user_id)
                .bind(&day)
                .execute(&mut *tx)
                .await?;
        }
        for u in unlockers {
            insert_unlocker(&mut *tx, user_id, u).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn list_unlockers(&self, user_id: &str) -> Result<Vec<UnlockerRow>> {
        let rows = sqlx::query(
            "SELECT id, user_id, kind, passkey_id, salt, params, wrapped, created_at, last_used_at, \
             wrap_format FROM unlockers WHERE user_id = $1 ORDER BY created_at, id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(unlocker_row).collect())
    }

    /// Add an unlocker. Returns false if the user has no vault (any more).
    pub async fn insert_unlocker(&self, user_id: &str, u: &NewUnlocker) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        if !lock_vault(&mut tx, user_id).await? {
            return Ok(false);
        }
        insert_unlocker(&mut *tx, user_id, u).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Swap the user's unlockers of `kind` for `u` (a new passphrase or recovery
    /// code). Returns false if the user has no vault (any more).
    pub async fn replace_unlocker(&self, user_id: &str, u: &NewUnlocker) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        if !lock_vault(&mut tx, user_id).await? {
            return Ok(false);
        }
        sqlx::query("DELETE FROM unlockers WHERE user_id = $1 AND kind = $2")
            .bind(user_id)
            .bind(&u.kind)
            .execute(&mut *tx)
            .await?;
        insert_unlocker(&mut *tx, user_id, u).await?;
        tx.commit().await?;
        Ok(true)
    }

    pub async fn touch_unlocker(&self, id: &str) -> Result<()> {
        sqlx::query("UPDATE unlockers SET last_used_at = $1 WHERE id = $2")
            .bind(now())
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Remove an unlocker, unless it's the last passkey or passphrase.
    pub async fn remove_unlocker(&self, user_id: &str, id: &str) -> Result<Removal> {
        let mut tx = self.pool.begin().await?;
        lock_user(&mut tx, user_id).await?;
        let row = sqlx::query("SELECT kind FROM unlockers WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        match row.map(|r| r.get::<String, _>(0)) {
            None => return Ok(Removal::NotFound),
            Some(kind) if kind == KIND_RECOVERY => return Ok(Removal::RecoveryCode),
            Some(_) => {}
        }
        if is_last_unlocker(&mut tx, user_id, id).await? {
            return Ok(Removal::LastUnlocker);
        }
        sqlx::query("DELETE FROM unlockers WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Removal::Removed)
    }

    /// Seal every wrapped data key that only has the inner layer again with
    /// `seal`, all in one transaction. Each new value is read back and must
    /// `open` to the old one, or nothing changes. Returns how many there were.
    /// Safe to run again, and from two instances at once.
    pub async fn upgrade_unlockers(
        &self,
        seal: impl Fn(&UnlockerRow) -> Result<Vec<u8>>,
        open: impl Fn(&UnlockerRow) -> Result<crate::crypto::Plaintext>,
    ) -> Result<usize> {
        let mut tx = self.pool.begin().await?;
        // A write first, on a row that exists (the key check): a second
        // instance waits here and then finds nothing left to do.
        let locked = sqlx::query("UPDATE meta SET value = value WHERE key = 'key_check'")
            .execute(&mut *tx)
            .await?;
        anyhow::ensure!(
            locked.rows_affected() == 1,
            "the server key must be checked before unlockers are upgraded"
        );
        let old = unlockers_with_format(&mut tx, WRAP_KEK).await?;
        if old.is_empty() {
            return Ok(0);
        }
        for row in &old {
            let res = sqlx::query(
                "UPDATE unlockers SET wrapped = $1, wrap_format = $2 \
                 WHERE id = $3 AND wrap_format = $4",
            )
            .bind(seal(row)?)
            .bind(WRAP_SERVER)
            .bind(&row.id)
            .bind(WRAP_KEK)
            .execute(&mut *tx)
            .await?;
            anyhow::ensure!(
                res.rows_affected() == 1,
                "unlocker {} changed while it was being upgraded",
                row.id
            );
        }
        let new: std::collections::HashMap<String, UnlockerRow> =
            unlockers_with_format(&mut tx, WRAP_SERVER)
                .await?
                .into_iter()
                .map(|r| (r.id.clone(), r))
                .collect();
        for row in &old {
            let stored = new
                .get(&row.id)
                .with_context(|| format!("unlocker {} disappeared", row.id))?;
            anyhow::ensure!(
                *open(stored)? == row.wrapped,
                "unlocker {} didn't survive the upgrade",
                row.id
            );
        }
        tx.commit().await?;
        if self.backend == Backend::Sqlite {
            // Don't leave the old values behind in the write-ahead log. Best
            // effort: another connection may be reading.
            let _ = self.pool.execute("PRAGMA wal_checkpoint(TRUNCATE)").await;
        }
        Ok(old.len())
    }

    /// Forget a user's vault and everything sealed with it, in one transaction.
    pub async fn reset_vault(&self, user_id: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_user(&mut tx, user_id).await?;
        for sql in [
            // Sealed with the key being forgotten: keep only the plain columns.
            "UPDATE key_activity SET sealed = NULL WHERE key_id IN (SELECT id FROM api_keys WHERE user_id = $1)",
            "DELETE FROM entries WHERE user_id = $1",
            "DELETE FROM unlockers WHERE user_id = $1",
            "DELETE FROM vaults WHERE user_id = $1",
        ] {
            sqlx::query(sql).bind(user_id).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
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

type Tx = sqlx::Transaction<'static, sqlx::Any>;

/// Start a transaction's work on one user's unlockers, passkeys or sign-in
/// methods: a write that changes nothing takes the user's row lock (Postgres)
/// or the database's write lock (SQLite). Whatever is read next can't change
/// before the commit, as long as everyone who changes it starts here. It has
/// to come before any read: SQLite can't turn an outdated read into a write,
/// and Postgres sees what others committed only from the next statement on.
async fn lock_user(tx: &mut Tx, user_id: &str) -> Result<()> {
    sqlx::query("UPDATE users SET display_name = display_name WHERE id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// [`lock_user`], and whether they have a vault.
async fn lock_vault(tx: &mut Tx, user_id: &str) -> Result<bool> {
    lock_user(tx, user_id).await?;
    Ok(sqlx::query("SELECT 1 FROM vaults WHERE user_id = $1")
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await?
        .is_some())
}

async fn unlockers_with_format(tx: &mut Tx, format: i64) -> Result<Vec<UnlockerRow>> {
    let rows = sqlx::query(
        "SELECT id, user_id, kind, passkey_id, salt, params, wrapped, created_at, last_used_at, \
         wrap_format FROM unlockers WHERE wrap_format = $1",
    )
    .bind(format)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows.into_iter().map(unlocker_row).collect())
}

/// Whether the user has no passkey or passphrase unlocker besides `id`.
async fn is_last_unlocker(tx: &mut Tx, user_id: &str, id: &str) -> Result<bool> {
    let others: i64 = sqlx::query(
        "SELECT COUNT(*) FROM unlockers WHERE user_id = $1 AND kind <> $2 AND id <> $3",
    )
    .bind(user_id)
    .bind(KIND_RECOVERY)
    .bind(id)
    .fetch_one(&mut **tx)
    .await?
    .get(0);
    Ok(others == 0)
}

/// What counts as a way to sign in, from the server's configuration.
#[derive(Clone, Copy)]
pub struct SignIn<'a> {
    pub passkeys: bool,
    /// The configured single sign-on provider.
    pub issuer: Option<&'a str>,
}

/// The user's ways to sign in: (passkeys, single sign-on identities).
async fn sign_in_methods(tx: &mut Tx, user_id: &str, sign_in: SignIn<'_>) -> Result<(i64, i64)> {
    let passkeys = if sign_in.passkeys {
        sqlx::query("SELECT COUNT(*) FROM passkeys WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&mut **tx)
            .await?
            .get(0)
    } else {
        0
    };
    let sso = match sign_in.issuer {
        Some(issuer) => {
            sqlx::query("SELECT COUNT(*) FROM oidc_identities WHERE user_id = $1 AND issuer = $2")
                .bind(user_id)
                .bind(issuer)
                .fetch_one(&mut **tx)
                .await?
                .get(0)
        }
        None => 0,
    };
    Ok((passkeys, sso))
}

/// The answer to removing a passkey, an unlocker or a linked account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removal {
    Removed,
    NotFound,
    /// The recovery code can only be replaced.
    RecoveryCode,
    /// The last passkey or passphrase that unlocks the diary.
    LastUnlocker,
    /// The last way to sign in.
    LastSignIn,
}

pub fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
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

const API_KEY_COLS: &str =
    "id, user_id, name, prefix, permissions, created_at, expires_at, last_used_at";

#[derive(Clone, Debug)]
pub struct ApiKeyRow {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub prefix: String,
    /// JSON, read with `keys::Permissions::parse`.
    pub permissions: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
}

fn api_key_row(r: AnyRow) -> ApiKeyRow {
    ApiKeyRow {
        id: r.get(0),
        user_id: r.get(1),
        name: r.get(2),
        prefix: r.get(3),
        permissions: r.get(4),
        created_at: r.get(5),
        expires_at: r.get(6),
        last_used_at: r.get(7),
    }
}

pub struct NewApiKey<'a> {
    pub id: &'a str,
    pub user_id: &'a str,
    pub name: &'a str,
    pub prefix: &'a str,
    pub key_hash: &'a str,
    /// `read` or `readwrite`, for older builds.
    pub scope: &'a str,
    pub permissions: &'a str,
    pub expires_at: i64,
}

/// A wrapped copy of a user's data key. `wrapped` already has both layers
/// (`WRAP_SERVER`).
pub struct NewUnlocker {
    pub id: String,
    /// `prf`, `passphrase` or `recovery`.
    pub kind: String,
    pub passkey_id: Option<String>,
    pub salt: Vec<u8>,
    pub params: Option<String>,
    pub wrapped: Vec<u8>,
}

async fn insert_unlocker<'e, E>(exec: E, user_id: &str, u: &NewUnlocker) -> Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    sqlx::query(
        "INSERT INTO unlockers (id, user_id, kind, passkey_id, salt, params, wrapped, created_at, \
         wrap_format) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&u.id)
    .bind(user_id)
    .bind(&u.kind)
    .bind(u.passkey_id.clone())
    .bind(u.salt.clone())
    .bind(u.params.clone())
    .bind(u.wrapped.clone())
    .bind(now())
    .bind(WRAP_SERVER)
    .execute(exec)
    .await?;
    Ok(())
}

pub struct UnlockerRow {
    pub id: String,
    pub user_id: String,
    pub kind: String,
    pub passkey_id: Option<String>,
    pub salt: Vec<u8>,
    pub params: Option<String>,
    pub wrapped: Vec<u8>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    /// `WRAP_KEK` or `WRAP_SERVER`.
    pub wrap_format: i64,
}

fn unlocker_row(r: AnyRow) -> UnlockerRow {
    UnlockerRow {
        id: r.get(0),
        user_id: r.get(1),
        kind: r.get(2),
        passkey_id: r.get(3),
        salt: r.get(4),
        params: r.get(5),
        wrapped: r.get(6),
        created_at: r.get(7),
        last_used_at: r.get(8),
        wrap_format: r.get(9),
    }
}

/// One call made with an API key; `sealed` is `None` when no details were kept.
pub struct ActivityRow {
    pub id: i64,
    pub at: i64,
    pub tool: String,
    pub ok: bool,
    pub sealed: Option<Vec<u8>>,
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

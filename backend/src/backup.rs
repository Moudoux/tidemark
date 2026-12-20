//! Backups: `tidemark snapshot OUT_FILE` takes one while the server runs,
//! `tidemark check-backup DB_FILE` checks one before it's trusted.
//!
//! `snapshot` copies the live SQLite database with `VACUUM INTO`: one
//! consistent copy while the server writes, which a copy of the WAL database
//! and its `-wal` file is not, and without stopping the server (a restart
//! locks every diary until its user unlocks again). It writes `OUT_FILE.tmp`
//! (created fresh, mode 0600), syncs it and renames it, so a half copy never
//! has the final name. The image is distroless (no `sqlite3`) with a
//! read-only root, so it runs with `docker exec` and writes under `/data`;
//! nothing goes to a temporary directory. For Postgres, use `pg_dump`.
//!
//! A backup is two things: the database copy and the server key file, kept
//! apart. Entries are sealed with keys only their users' unlocks open, so
//! the check can't read them and doesn't try: it opens the copy read only and
//! says whether the server will start on it with that key. It prints counts
//! only, never a name, ID or byte of a sealed row.
//!
//! - SQLite's `integrity_check` and `foreign_key_check` pass.
//! - Its schema is this build's or older (a newer one needs a newer build;
//!   an older one is migrated at the first start).
//! - The server key (`TIDEMARK_ENCRYPTION_KEY_FILE`) is the database's, as
//!   the server checks at startup (`verify_key`).

use std::{
    fs,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use sqlx::{
    Row,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};

use crate::{config::Config, crypto::Cipher, db};

/// What a backup holds, in counts.
#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub schema: i64,
    pub users: i64,
    pub vaults: i64,
    pub entries: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("the database doesn't open: {0}")]
    Open(sqlx::Error),
    #[error("SQLite's integrity check failed: the copy is damaged")]
    Damaged,
    #[error("rows point at rows that aren't there (foreign_key_check)")]
    Dangling,
    #[error("its schema ({0}) is newer than this build's ({1}): restore with a newer build")]
    Newer(i64, i64),
    #[error(
        "the server key doesn't match this database: use the key it was made with \
         (a lost key can't be replaced)"
    )]
    WrongKey,
    #[error("{0}")]
    Unsupported(&'static str),
    #[error("{0}: {1}")]
    Io(&'static str, std::io::Error),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

fn no_such_file() -> BackupError {
    BackupError::Open(sqlx::Error::Configuration("no such file".into()))
}

pub async fn check(path: &Path, cipher: &Cipher) -> Result<Report, BackupError> {
    if !path.is_file() {
        return Err(no_such_file());
    }
    let db = db::Db::open_read_only(path)
        .await
        .map_err(BackupError::Open)?;
    let pool = &db.pool;
    let ok: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(pool)
        .await
        .map_err(BackupError::Open)?;
    if ok != "ok" {
        return Err(BackupError::Damaged);
    }
    if !sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(pool)
        .await?
        .is_empty()
    {
        return Err(BackupError::Dangling);
    }
    let schema: i64 = sqlx::query("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")
        .fetch_one(pool)
        .await?
        .get(0);
    let latest = db::latest_migration();
    if schema > latest {
        return Err(BackupError::Newer(schema, latest));
    }
    if !crate::key_matches(&db, cipher).await? {
        return Err(BackupError::WrongKey);
    }
    let count = async |table: &str| -> Result<i64, sqlx::Error> {
        // A table a later migration adds counts as empty.
        let exists =
            sqlx::query("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = $1")
                .bind(table)
                .fetch_one(pool)
                .await?
                .get::<i64, _>(0);
        if exists == 0 {
            return Ok(0);
        }
        // Our own table names, nothing from outside.
        let sql = format!("SELECT COUNT(*) FROM {table}");
        Ok(sqlx::query(sqlx::AssertSqlSafe(sql))
            .fetch_one(pool)
            .await?
            .get(0))
    };
    let report = Report {
        schema,
        users: count("users").await?,
        vaults: count("vaults").await?,
        entries: count("entries").await?,
    };
    db.pool.close().await;
    Ok(report)
}

/// The SQLite file a database URL names, as sqlx reads it; an error for
/// Postgres and in-memory databases, which have no file to copy.
pub fn sqlite_file(url: &str) -> Result<PathBuf, BackupError> {
    if url.starts_with("postgres:") || url.starts_with("postgresql:") {
        return Err(BackupError::Unsupported(
            "the database is Postgres: back it up with pg_dump (snapshot copies SQLite files)",
        ));
    }
    if !url.starts_with("sqlite:") {
        return Err(BackupError::Unsupported(
            "unsupported database URL; use sqlite://... or postgres://...",
        ));
    }
    let opts = SqliteConnectOptions::from_str(url).map_err(BackupError::Open)?;
    let file = opts.get_filename();
    if url.contains(":memory:") || file.as_os_str().is_empty() {
        return Err(BackupError::Unsupported(
            "the database is in memory: there is no file to copy",
        ));
    }
    Ok(file.to_path_buf())
}

/// Writes a consistent copy of the database at `db_file` to `out`, while
/// other connections (the server) read and write it.
pub async fn snapshot(db_file: &Path, out: &Path) -> Result<(), BackupError> {
    if !db_file.is_file() {
        return Err(no_such_file());
    }
    let mut tmp = out.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let name = tmp
        .to_str()
        .ok_or(BackupError::Unsupported("OUT_FILE must be valid UTF-8"))?
        .to_owned();

    // Fresh, and private from the first byte: VACUUM INTO fills an empty file.
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(BackupError::Io("removing an old OUT_FILE.tmp", e));
        }
        _ => {}
    }
    let mut new = fs::OpenOptions::new();
    new.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut new, 0o600);
    drop(
        new.open(&tmp)
            .map_err(|e| BackupError::Io("creating OUT_FILE.tmp", e))?,
    );

    let copied = copy_into(db_file, &name).await;
    let synced = copied.and_then(|()| {
        fs::File::open(&tmp)
            .and_then(|f| f.sync_all())
            .map_err(|e| BackupError::Io("syncing OUT_FILE.tmp", e))
    });
    if let Err(e) = synced {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, out) {
        let _ = fs::remove_file(&tmp);
        return Err(BackupError::Io("renaming OUT_FILE.tmp", e));
    }
    // The rename itself survives a power cut once the directory is synced.
    #[cfg(unix)]
    if let Some(dir) = out.parent() {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| BackupError::Io("syncing OUT_FILE's directory", e))?;
    }
    Ok(())
}

async fn copy_into(db_file: &Path, into: &str) -> Result<(), BackupError> {
    let opts = SqliteConnectOptions::new()
        .filename(db_file)
        .read_only(true)
        // The server's own transactions are short; wait for them.
        .busy_timeout(Duration::from_secs(30))
        // The root filesystem is read only: sort in memory, never in /tmp.
        .pragma("temp_store", "MEMORY");
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .map_err(BackupError::Open)?;
    let done = sqlx::query("VACUUM INTO ?").bind(into).execute(&pool).await;
    pool.close().await;
    done?;
    Ok(())
}

/// `snapshot`'s command: the database the server's configuration names.
pub async fn snapshot_command(out: &str) -> Result<()> {
    let db_file = sqlite_file(&Config::database_url()?)?;
    snapshot(&db_file, Path::new(out))
        .await
        .context("snapshot failed")?;
    eprintln!("wrote a snapshot of the database to {out}");
    Ok(())
}

/// `check-backup`'s command, with the server key from the environment
/// (`TIDEMARK_ENCRYPTION_KEY_FILE`): counts on stderr, or the reason it's
/// not usable, never anything read from a row.
pub async fn check_command(db_file: &str) -> Result<()> {
    let cipher = Cipher::from_encoded(&Config::encryption_key()?).context("the server key")?;
    match check(Path::new(db_file), &cipher).await {
        Ok(r) => {
            eprintln!(
                "backup ok: schema {}, {} users ({} with a vault), {} days of entries",
                r.schema, r.users, r.vaults, r.entries
            );
            Ok(())
        }
        Err(e) => bail!("backup not usable: {e}"),
    }
}

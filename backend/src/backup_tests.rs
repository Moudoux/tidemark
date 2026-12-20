//! The restore drill end to end: a `snapshot` taken while the server runs
//! (and while another connection writes) passes `check-backup` with the
//! server key and fails with another, a damaged or newer copy is refused,
//! and a server started on the copy unlocks the same diary with the same
//! entries. Always on SQLite: snapshot copies SQLite files.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
};

use axum::http::{StatusCode, header};
use serde_json::json;
use sqlx::Row;

use crate::{
    AppState,
    backup::{self, BackupError},
    crypto::Cipher,
    db::{self, Db},
    oidc_tests::{TEST_PASSPHRASE, get_with, harness, put_entry},
    vault::Keyring,
};

const DAY: &str = "2026-11-01";

/// The key `oidc_tests::harness` runs with.
fn key() -> Cipher {
    Cipher::from_key(&[7u8; 32]).unwrap()
}

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("tidemark-backup-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn url(path: &Path) -> String {
    format!("sqlite://{}", path.display())
}

/// A server's database at `path`, as `serve` opens it.
async fn serve_on(path: &Path, cipher: &Cipher) -> Db {
    let db = Db::connect(&url(path)).await.unwrap();
    crate::verify_key(&db, cipher).await.unwrap();
    db
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

#[tokio::test]
async fn a_backup_restores_and_unlocks() {
    // On a file in WAL mode, as the server runs.
    let dir = TempDir::new();
    let live_file = dir.0.join("tidemark.db");
    let mut h = harness().await;
    h.state.db = serve_on(&live_file, &key()).await;
    let user = h.make_user("ann").await;
    let session = h.session_for(&user).await;
    h.setup_vault(&session).await;
    let auth = (header::COOKIE.as_str(), session.as_str());
    assert_eq!(
        put_entry(&h, auth, DAY, "Kept in the backup").await,
        StatusCode::OK
    );
    // Still in the -wal file: a copy of the database file alone would miss it.
    assert!(dir.0.join("tidemark.db-wal").exists());

    // Taken while the server runs, the user unlocked, as the Pi's backup
    // takes it; over last night's copy and a stale .tmp.
    let out = dir.0.join("out");
    std::fs::create_dir(&out).unwrap();
    let copy = out.join("backup.db");
    std::fs::write(&copy, b"last night's").unwrap();
    std::fs::write(out.join("backup.db.tmp"), b"half a copy").unwrap();
    backup::snapshot(&live_file, &copy).await.unwrap();
    // Nothing else is left behind: no .tmp, -journal, -wal or -shm.
    assert_eq!(names(&out), ["backup.db"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(matches!(
        backup::snapshot(&dir.0.join("none.db"), &copy).await,
        Err(BackupError::Open(_))
    ));
    assert_eq!(names(&out), ["backup.db"]);

    // The check: counts with the right key, refused with another.
    let r = backup::check(&copy, &key()).await.unwrap();
    assert_eq!(
        r,
        backup::Report {
            schema: db::latest_migration(),
            users: 1,
            vaults: 1,
            entries: 1,
        }
    );
    let wrong = backup::check(&copy, &Cipher::from_key(&[8u8; 32]).unwrap()).await;
    assert!(matches!(wrong, Err(BackupError::WrongKey)), "{wrong:?}");
    // It wrote nothing: the copy's bytes are as taken, and no file appeared.
    let bytes = std::fs::read(&copy).unwrap();
    backup::check(&copy, &key()).await.unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), bytes);
    assert_eq!(names(&out), ["backup.db"]);

    // A copy cut short, garbage, a missing file and a newer schema.
    let cut = dir.0.join("cut.db");
    std::fs::write(&cut, &bytes[..bytes.len() / 2]).unwrap();
    assert!(backup::check(&cut, &key()).await.is_err());
    let junk = dir.0.join("junk.db");
    std::fs::write(&junk, b"not a database at all").unwrap();
    assert!(backup::check(&junk, &key()).await.is_err());
    assert!(matches!(
        backup::check(&dir.0.join("none.db"), &key()).await,
        Err(BackupError::Open(_))
    ));
    let newer = dir.0.join("newer.db");
    std::fs::copy(&copy, &newer).unwrap();
    {
        let db = Db::connect(&url(&newer)).await.unwrap();
        sqlx::query("INSERT INTO schema_migrations (version, applied_at) VALUES ($1, 0)")
            .bind(db::latest_migration() + 1)
            .execute(&db.pool)
            .await
            .unwrap();
        db.pool.close().await;
    }
    assert!(matches!(
        backup::check(&newer, &key()).await,
        Err(BackupError::Newer(..))
    ));

    // Restored: a server started on the copy, as `serve` starts. The session
    // came back with it; the diary is locked until the passphrase, since
    // keys live only in memory.
    let restored = dir.0.join("restored.db");
    std::fs::copy(&copy, &restored).unwrap();
    h.state = AppState {
        db: serve_on(&restored, &key()).await,
        keyring: Keyring::default(),
        ..h.state.clone()
    };
    let got = get_with(&h, auth, &format!("/api/entries/{DAY}")).await;
    assert_eq!(got.status, StatusCode::LOCKED);
    let r = h
        .post(
            "/api/vault/unlock/passphrase",
            json!({ "passphrase": TEST_PASSPHRASE }),
            Some(&session),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let got = get_with(&h, auth, &format!("/api/entries/{DAY}")).await;
    assert_eq!(got.body["journal"], "Kept in the backup");
}

/// Pairs written in one transaction each: a consistent copy has both of a
/// pair or neither.
async fn pairs(path: &Path) -> (i64, i64) {
    let db = Db::open_read_only(path).await.unwrap();
    let count = async |prefix: &str| -> i64 {
        sqlx::query("SELECT COUNT(*) FROM meta WHERE key LIKE $1")
            .bind(format!("{prefix}%"))
            .fetch_one(&db.pool)
            .await
            .unwrap()
            .get(0)
    };
    let both = (count("pair-a-").await, count("pair-b-").await);
    db.pool.close().await;
    both
}

#[tokio::test]
async fn snapshots_while_another_connection_writes() {
    let dir = TempDir::new();
    let live_file = dir.0.join("tidemark.db");
    drop(serve_on(&live_file, &key()).await);

    // The writer has its own runtime and pool, as the server is another
    // process to `docker exec tidemark snapshot`.
    let stop = Arc::new(AtomicBool::new(false));
    let written = Arc::new(AtomicI64::new(0));
    let writer = {
        let (stop, written, url) = (stop.clone(), written.clone(), url(&live_file));
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let db = Db::connect(&url).await.unwrap();
                let mut n = 0i64;
                while !stop.load(Ordering::Relaxed) {
                    let mut tx = db.pool.begin().await.unwrap();
                    for side in ["a", "b"] {
                        sqlx::query("INSERT INTO meta (key, value) VALUES ($1, $2)")
                            .bind(format!("pair-{side}-{n}"))
                            .bind(vec![0x5au8; 512])
                            .execute(&mut *tx)
                            .await
                            .unwrap();
                    }
                    tx.commit().await.unwrap();
                    n += 1;
                    written.store(n, Ordering::Relaxed);
                }
                db.pool.close().await;
            });
        })
    };
    while written.load(Ordering::Relaxed) < 20 {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    let copy = dir.0.join("backup.db");
    let mut last = 0;
    for _ in 0..5 {
        backup::snapshot(&live_file, &copy).await.unwrap();
        let r = backup::check(&copy, &key()).await.unwrap();
        assert_eq!(r.schema, db::latest_migration());
        let (a, b) = pairs(&copy).await;
        assert_eq!(a, b, "a pair was cut in half");
        assert!(a >= last && a >= 20, "{a} after {last}");
        last = a;
    }
    // The writes went on through every snapshot.
    let before_stop = written.load(Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    assert!(before_stop > last, "{before_stop} written, {last} copied");

    // With the server stopped (no -wal or -shm left), too.
    let (a, _) = pairs(&live_file).await;
    backup::snapshot(&live_file, &copy).await.unwrap();
    assert_eq!(pairs(&copy).await, (a, a));
}

#[test]
fn snapshot_finds_the_servers_file_and_refuses_postgres() {
    let file = |url: &str| backup::sqlite_file(url).map_err(|e| e.to_string());
    assert_eq!(
        file("sqlite:///data/tidemark.db").unwrap(),
        Path::new("/data/tidemark.db")
    );
    assert_eq!(
        file("sqlite://data/tidemark.db?mode=rwc").unwrap(),
        Path::new("data/tidemark.db")
    );
    assert!(
        file("postgres://u:p@db/tidemark")
            .unwrap_err()
            .contains("pg_dump")
    );
    assert!(
        file("postgresql://db/tidemark")
            .unwrap_err()
            .contains("pg_dump")
    );
    assert!(file("sqlite::memory:").is_err());
    assert!(file("mysql://db").is_err());
}

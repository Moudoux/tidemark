mod activity;
#[cfg(test)]
mod activity_tests;
mod attention;
mod auth;
mod backup;
#[cfg(test)]
mod backup_tests;
#[cfg(test)]
mod compat_tests;
mod config;
mod crypto;
mod day;
mod db;
mod entries;
mod error;
#[cfg(test)]
mod events_tests;
mod keys;
#[cfg(test)]
mod keys_tests;
mod mcp;
mod oidc;
#[cfg(test)]
mod oidc_tests;
#[cfg(test)]
mod soft_passkey;
mod stats;
mod throttle;
mod vault;
#[cfg(test)]
mod vault_tests;

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderValue, header},
    middleware::{self, Next},
    response::Response,
    routing::{delete, get, patch, post, put},
};
use serde_json::json;
use tower_http::{
    services::{ServeDir, ServeFile},
    set_header::SetResponseHeaderLayer,
    trace::TraceLayer,
};
use webauthn_rs::Webauthn;

use crate::{config::Config, crypto::Cipher, db::Db};

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    /// The server key: seals metadata (stored passkeys, SSO labels, the SSO
    /// flow cookie) and entries not yet moved to a user's own key.
    pub cipher: Cipher,
    /// Users' unlocked data keys, in memory only (see `vault.rs`).
    pub keyring: vault::Keyring,
    pub webauthn: Arc<Webauthn>,
    pub ceremonies: auth::Ceremonies,
    pub config: Arc<Config>,
    /// Single sign-on, when `TIDEMARK_OIDC_ISSUER` is set.
    pub oidc: Option<Arc<oidc::Provider>>,
    /// Failed API key checks per client (`throttle.rs`).
    pub bearer_failures: Arc<throttle::RateLimiter>,
}

const KEY_CHECK: &[u8] = b"tidemark-key-check-v1";

const WRONG_KEY: &str =
    "The encryption key doesn't match this database. Use the key the database was created with.";

/// Make sure the configured key is the one this database was created with,
/// instead of discovering it later as "decryption failed" on every request.
/// Nothing may be sealed with the key before this has passed.
async fn verify_key(db: &Db, cipher: &Cipher) -> Result<()> {
    if db.get_meta("key_check").await?.is_none() {
        if !opens_server_sealed(db, cipher).await? {
            bail!(WRONG_KEY);
        }
        db.init_meta("key_check", cipher.encrypt("meta:key_check", KEY_CHECK)?)
            .await?;
        tracing::info!("initialised encryption key check");
    }
    // Another instance may have been first: check what is stored.
    let sealed = db
        .get_meta("key_check")
        .await?
        .context("the key check wasn't stored")?;
    if !opens_key_check(cipher, &sealed) {
        bail!(WRONG_KEY);
    }
    Ok(())
}

/// [`verify_key`] without writing (a backup is opened read only): whether
/// `cipher` opens the key check, or, in a database that has none, what is
/// sealed with the server key.
pub(crate) async fn key_matches(db: &Db, cipher: &Cipher) -> Result<bool> {
    Ok(match db.get_meta("key_check").await? {
        Some(sealed) => opens_key_check(cipher, &sealed),
        None => opens_server_sealed(db, cipher).await?,
    })
}

fn opens_key_check(cipher: &Cipher, sealed: &[u8]) -> bool {
    cipher
        .decrypt("meta:key_check", sealed)
        .is_ok_and(|plain| *plain == KEY_CHECK)
}

/// A database that already holds data says which key is right (true when it
/// holds none). One value that opens is enough: a damaged row isn't a wrong key.
async fn opens_server_sealed(db: &Db, cipher: &Cipher) -> Result<bool> {
    let existing = db.server_sealed().await?;
    let opens = |(aad, sealed): &(String, Vec<u8>)| cipher.decrypt(aad, sealed).is_ok();
    Ok(existing.is_empty() || existing.iter().any(opens))
}

fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/health", get(|| async { Json(json!({ "ok": true })) }))
        .route("/auth/status", get(auth::status))
        .route("/auth/register/start", post(auth::register_start))
        .route("/auth/register/finish", post(auth::register_finish))
        .route("/auth/login/start", post(auth::login_start))
        .route("/auth/login/finish", post(auth::login_finish))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/login-link", post(auth::redeem_login_link))
        .route("/auth/oidc/start", post(oidc::start))
        .route("/auth/oidc/callback", get(oidc::callback))
        .route("/auth/oidc/identities", get(oidc::list_identities))
        .route("/auth/oidc/identities/{id}", delete(oidc::delete_identity))
        .route("/profile", put(auth::update_profile))
        .route("/passkeys", get(auth::list_passkeys))
        .route(
            "/passkeys/{id}",
            delete(auth::delete_passkey).patch(auth::rename_passkey),
        )
        .route("/keys", get(keys::list).post(keys::create))
        .route("/keys/{id}", patch(keys::update).delete(keys::delete))
        .route("/keys/{id}/activity", get(activity::list))
        .route("/vault", get(vault::info))
        .route("/vault/passkey/start", post(vault::passkey_start))
        .route("/vault/passkey/finish", post(vault::passkey_finish))
        .route("/vault/passphrase", post(vault::set_passphrase))
        .route("/vault/unlock/passphrase", post(vault::unlock_passphrase))
        .route("/vault/unlock/recovery", post(vault::unlock_recovery))
        .route("/vault/recovery", post(vault::new_recovery_code))
        .route("/vault/unlockers/{id}", delete(vault::delete_unlocker))
        .route("/vault/lock", post(vault::lock))
        .route("/vault/reset", post(vault::reset))
        .route("/entries", get(entries::list))
        .route(
            "/entries/{day}",
            get(entries::get)
                .put(entries::put)
                .patch(entries::patch)
                .delete(entries::delete),
        )
        .route("/entries/{day}/events", post(entries::post_event))
        .route(
            "/entries/{day}/events/{id}",
            put(entries::put_event).delete(entries::delete_event),
        )
        .route("/days", get(entries::days))
        .route("/summary", get(entries::summary))
        .route("/export", get(entries::export))
        // Route layers run for matched routes only, outermost last: check the
        // bearer key (and throttle failures), then log what a key did.
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            activity::rest,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            throttle::bearer,
        ))
        // After the route layers, so neither applies: its bearer token is an
        // access token from the OpenID provider, never an API key, and a call
        // isn't a key's activity (`attention.rs`).
        .route(
            "/attention",
            get(attention::get).options(attention::preflight).layer(
                middleware::from_fn_with_state(state.clone(), attention::headers),
            ),
        )
        .fallback(|| async { error::AppError::NotFound });
    let mcp =
        Router::new()
            .route("/mcp", post(mcp::handle))
            .route_layer(middleware::from_fn_with_state(
                state.clone(),
                throttle::bearer,
            ));

    let static_dir = state.config.static_dir.clone();
    let spa = ServeDir::new(&static_dir).fallback(ServeFile::new(static_dir.join("index.html")));

    Router::new()
        .nest("/api", api)
        .merge(mcp)
        // No SPA fallback under /assets: a missing chunk (an old build's) is a
        // 404, never an index.html cached for a year.
        .nest_service("/assets", ServeDir::new(static_dir.join("assets")))
        .fallback_service(spa)
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(middleware::from_fn(cache_policy))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; \
                 font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            ),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// How browsers may cache each response. Without a `Cache-Control`, browsers
/// cache index.html heuristically (from `Last-Modified`) and keep loading the
/// previous build's bundle for a while after a deploy.
async fn cache_policy(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let is_api = path.starts_with("/api/") || path == "/api" || path == "/mcp";
    let is_asset = path.starts_with("/assets/");
    let mut resp = next.run(req).await;
    let ok = resp.status().is_success();
    let value = if is_api {
        // Decrypted diary data: never kept on disk by the browser.
        "no-store"
    } else if is_asset && ok {
        // Vite puts a content hash in every file name under /assets/.
        "public, max-age=31536000, immutable"
    } else {
        // The SPA shell (index.html for every client route) and the icons:
        // always revalidate (a cheap 304 when unchanged), so a new build loads
        // on the next reload.
        "no-cache"
    };
    resp.headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static(value));
    resp
}

/// Users' data keys live in this process's memory: keep them out of core dumps
/// and stop other processes of the same user from reading it through /proc.
fn harden_process() {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl(PR_SET_DUMPABLE) only changes a flag on this process.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc != 0 {
            tracing::warn!(
                "couldn't disable core dumps: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

async fn serve() -> Result<()> {
    let config = Config::from_env()?;
    let cipher = Cipher::from_encoded(&Config::encryption_key()?)?;
    let db = Db::connect(&config.database_url).await?;
    verify_key(&db, &cipher).await?;
    vault::upgrade_unlockers(&db, &cipher).await?;
    let webauthn = Arc::new(auth::build_webauthn(&config)?);
    let oidc = config
        .oidc
        .as_ref()
        .map(|o| oidc::Provider::new(o, config.oidc_redirect_url()).map(Arc::new))
        .transpose()?;
    if let Some(o) = &config.oidc {
        tracing::info!(
            issuer = %o.issuer,
            redirect = %config.oidc_redirect_url(),
            passkey_login = config.passkey_login,
            "single sign-on enabled"
        );
    }

    tracing::info!(
        backend = ?db.backend,
        rp_id = %config.rp_id,
        origin = %config.rp_origin,
        "starting Tidemark"
    );

    let state = AppState {
        db: db.clone(),
        cipher,
        keyring: vault::Keyring::default(),
        webauthn,
        ceremonies: auth::Ceremonies::default(),
        config: Arc::new(config.clone()),
        oidc,
        bearer_failures: Arc::default(),
    };

    let failures = state.bearer_failures.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            failures.sweep(std::time::Instant::now());
        }
    });

    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            match db.purge_expired_sessions().await {
                Ok(n) if n > 0 => tracing::debug!("purged {n} expired sessions"),
                Err(e) => tracing::warn!("session purge failed: {e:#}"),
                _ => {}
            }
        }
    });

    let addr: SocketAddr = config
        .bind
        .parse()
        .context("TIDEMARK_BIND must be host:port")?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("listening on http://{addr}");
    if !config.trusted_proxies.is_empty() {
        tracing::info!("trusting X-Forwarded-For from TIDEMARK_TRUSTED_PROXIES");
    }
    // The peer address names the client for throttling (`throttle.rs`).
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    tracing::info!("shutting down");
}

/// Tiny HTTP probe for container health checks (the runtime image has no curl).
async fn healthcheck() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let bind = std::env::var("TIDEMARK_BIND").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let port = bind.rsplit(':').next().unwrap_or("8080");
    let mut s = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")),
    )
    .await??;
    s.write_all(b"GET /api/health HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut buf)).await??;
    if buf.starts_with(b"HTTP/1.0 200") || buf.starts_with(b"HTTP/1.1 200") {
        Ok(())
    } else {
        bail!("unhealthy")
    }
}

fn usage() {
    eprintln!(
        "Tidemark — a private mood diary\n\n\
         Usage:\n  tidemark [serve]           Run the server (configured via TIDEMARK_* env vars)\n  \
         tidemark gen-key <path>    Write a new random encryption key to <path> (mode 0400)\n  \
         tidemark login-link [user] Print a one-time sign-in link (terminal only)\n  \
         tidemark healthcheck       Exit 0 if the local server is healthy\n  \
         tidemark snapshot OUT_FILE Copy the database while the server runs (SQLite)\n  \
         tidemark check-backup DB   Check a copy against the server key (counts only)"
    );
}

/// rustls with aws-lc-rs, for every TLS connection (the OpenID provider,
/// Postgres): its defaults offer the post-quantum X25519MLKEM768 key exchange
/// first. Nothing else is compiled in, so nothing can pick ring or OpenSSL.
pub(crate) fn install_tls_provider() {
    // Err only if a provider is already installed, which is then this one.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

#[tokio::main]
async fn main() -> Result<()> {
    install_tls_provider();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "tidemark=info,tower_http=warn".into()),
        )
        .init();
    // Every command handles keys (the server key, a new one, users' data keys).
    harden_process();

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("serve") => serve().await,
        Some("gen-key") => {
            let path: PathBuf = args
                .get(1)
                .context("usage: tidemark gen-key <path>")?
                .into();
            crypto::generate_key_file(&path)?;
            eprintln!(
                "Wrote a new encryption key to {}. Back it up somewhere safe — without it no diary can be unlocked, not even with a recovery code.",
                path.display()
            );
            Ok(())
        }
        Some("healthcheck") => healthcheck().await,
        Some("snapshot") => {
            let (Some(out), None) = (args.get(1), args.get(2)) else {
                bail!("usage: tidemark snapshot OUT_FILE");
            };
            backup::snapshot_command(out).await
        }
        Some("check-backup") => {
            let (Some(file), None) = (args.get(1), args.get(2)) else {
                bail!("usage: TIDEMARK_ENCRYPTION_KEY_FILE=KEY tidemark check-backup DB_FILE");
            };
            backup::check_command(file).await
        }
        Some("login-link") => {
            // Before touching the database, so a piped run has no side effects.
            auth::require_terminal()?;
            let config = Config::from_env()?;
            let db = Db::connect(&config.database_url).await?;
            auth::login_link_command(&config, &db, args.get(1).map(String::as_str)).await
        }
        Some("-h" | "--help" | "help") => {
            usage();
            Ok(())
        }
        Some(other) => {
            usage();
            bail!(
                "unknown command {other}; use serve, gen-key PATH, login-link [USER], healthcheck, \
                 snapshot OUT_FILE or check-backup DB_FILE"
            )
        }
    }
}

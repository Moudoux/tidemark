use std::{env, fs, path::PathBuf};

use anyhow::{Context, Result, bail};
use url::Url;

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: String,
    pub database_url: String,
    pub rp_id: String,
    pub rp_name: String,
    pub rp_origin: Url,
    pub extra_origins: Vec<Url>,
    pub static_dir: PathBuf,
    pub setup_token: Option<String>,
    pub session_days: i64,
    pub cookie_secure: bool,
}

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// Read `NAME`, or the contents of the file named by `NAME_FILE` (Docker secrets).
fn var_or_file(name: &str) -> Result<Option<String>> {
    if let Some(v) = var(name) {
        return Ok(Some(v));
    }
    if let Some(path) = var(&format!("{name}_FILE")) {
        let v =
            fs::read_to_string(&path).with_context(|| format!("reading {name}_FILE ({path})"))?;
        return Ok(Some(v.trim().to_string()));
    }
    Ok(None)
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let rp_origin: Url = var("TIDEMARK_RP_ORIGIN")
            .unwrap_or_else(|| "http://localhost:8080".into())
            .parse()
            .context("TIDEMARK_RP_ORIGIN must be a URL such as https://mood.example.com")?;
        let rp_id = var("TIDEMARK_RP_ID")
            .or_else(|| rp_origin.host_str().map(str::to_string))
            .context("TIDEMARK_RP_ID could not be derived from TIDEMARK_RP_ORIGIN")?;

        let extra_origins = var("TIDEMARK_EXTRA_ORIGINS")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.parse::<Url>().with_context(|| format!("bad origin {s}")))
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?
            .unwrap_or_default();

        let cookie_secure = match var("TIDEMARK_COOKIE_SECURE").as_deref() {
            Some("true" | "1") => true,
            Some("false" | "0") => false,
            Some(other) => bail!("TIDEMARK_COOKIE_SECURE must be true/false, got {other}"),
            None => rp_origin.scheme() == "https",
        };

        Ok(Self {
            bind: var("TIDEMARK_BIND").unwrap_or_else(|| "0.0.0.0:8080".into()),
            database_url: var_or_file("TIDEMARK_DATABASE_URL")?
                .unwrap_or_else(|| "sqlite://data/tidemark.db".into()),
            rp_id,
            rp_name: var("TIDEMARK_RP_NAME").unwrap_or_else(|| "Tidemark".into()),
            rp_origin,
            extra_origins,
            static_dir: var("TIDEMARK_STATIC_DIR")
                .unwrap_or_else(|| "./static".into())
                .into(),
            setup_token: var_or_file("TIDEMARK_SETUP_TOKEN")?,
            session_days: var("TIDEMARK_SESSION_DAYS")
                .map(|s| s.parse())
                .transpose()
                .context("TIDEMARK_SESSION_DAYS must be a number")?
                .unwrap_or(30),
            cookie_secure,
        })
    }

    pub fn encryption_key() -> Result<String> {
        var_or_file("TIDEMARK_ENCRYPTION_KEY")?.context(
            "No encryption key configured. Set TIDEMARK_ENCRYPTION_KEY_FILE to a file containing a \
             32-byte base64 key (create one with `tidemark gen-key <path>`), or TIDEMARK_ENCRYPTION_KEY.",
        )
    }

    pub fn allowed_origins(&self) -> Vec<String> {
        std::iter::once(&self.rp_origin)
            .chain(self.extra_origins.iter())
            .map(|u| u.origin().ascii_serialization())
            .collect()
    }
}

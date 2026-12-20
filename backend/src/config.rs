use std::{env, fs, path::PathBuf};

use anyhow::{Context, Result, bail};
use url::Url;
use zeroize::Zeroizing;

use crate::throttle::TrustedProxies;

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
    /// Whether passkeys can be used to sign in. Adding passkeys while signed in always works.
    pub passkey_login: bool,
    pub oidc: Option<OidcConfig>,
    /// Reverse proxies whose `X-Forwarded-For` names the client, for
    /// throttling failed API key checks (`throttle.rs`). Empty: the TCP peer
    /// is the client.
    pub trusted_proxies: TrustedProxies,
    /// `GET /api/attention` for another site's banner (`attention.rs`). Off
    /// unless both of its settings are set.
    pub attention: Option<AttentionConfig>,
}

/// `TIDEMARK_ATTENTION_AUDIENCE` and `TIDEMARK_ATTENTION_ORIGIN`.
#[derive(Clone, Debug)]
pub struct AttentionConfig {
    /// The API the provider issues access tokens for: their `aud`, exactly.
    pub audience: String,
    /// The one origin whose pages may read the answer (CORS), as
    /// `scheme://host[:port]`.
    pub origin: String,
}

impl AttentionConfig {
    /// Both settings or neither; with them, single sign-on, whose provider
    /// issues the tokens.
    fn from_vars(
        audience: Option<String>,
        origin: Option<String>,
        oidc: bool,
    ) -> Result<Option<Self>> {
        let (audience, origin) = match (audience, origin) {
            (None, None) => return Ok(None),
            (Some(a), Some(o)) => (a.trim().to_string(), o.trim().to_string()),
            _ => bail!(
                "TIDEMARK_ATTENTION_AUDIENCE and TIDEMARK_ATTENTION_ORIGIN go together: \
                 set both, or neither"
            ),
        };
        if !oidc {
            bail!(
                "TIDEMARK_ATTENTION_AUDIENCE and TIDEMARK_ATTENTION_ORIGIN need single sign-on \
                 (TIDEMARK_OIDC_ISSUER): its provider issues the tokens they accept"
            );
        }
        let url: Url = origin.parse().with_context(|| {
            format!("TIDEMARK_ATTENTION_ORIGIN must be an origin such as https://example.com, got {origin}")
        })?;
        let serialized = url.origin().ascii_serialization();
        if !matches!(url.scheme(), "http" | "https") || serialized != origin.trim_end_matches('/') {
            bail!(
                "TIDEMARK_ATTENTION_ORIGIN must be an origin such as https://example.com \
                 (no path), got {origin}"
            );
        }
        Ok(Some(Self {
            audience,
            origin: serialized,
        }))
    }
}

/// Single sign-on through any OpenID Connect provider (authorization code flow
/// with PKCE, confidential client). Off unless `TIDEMARK_OIDC_ISSUER` is set.
#[derive(Clone)]
pub struct OidcConfig {
    /// Exactly as the provider spells it (`iss` must match it character for character).
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Scopes to request, `openid` included.
    pub scopes: Vec<String>,
    /// Shown on the login button: "Sign in with <provider_name>".
    pub provider_name: String,
    /// Extra PEM CA certificates trusted (in addition to the default roots)
    /// when talking to the issuer.
    pub ca_file: Option<PathBuf>,
    /// Create an account on the spot for an identity nobody has linked yet
    /// (never the first account: that stays with first-run setup).
    pub auto_register: bool,
    /// If not empty, every sign-in needs at least one of these in the ID token's `groups`.
    pub allowed_groups: Vec<String>,
}

// Never print the client secret, not even in a debug log of the config.
impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("scopes", &self.scopes)
            .field("provider_name", &self.provider_name)
            .field("ca_file", &self.ca_file)
            .field("auto_register", &self.auto_register)
            .field("allowed_groups", &self.allowed_groups)
            .finish()
    }
}

fn bool_var(name: &str, default: bool) -> Result<bool> {
    match var(name).as_deref() {
        Some("true" | "1") => Ok(true),
        Some("false" | "0") => Ok(false),
        Some(other) => bail!("{name} must be true/false, got {other}"),
        None => Ok(default),
    }
}

/// `openid profile email` by default; `openid` is always included.
fn parse_scopes(raw: Option<&str>) -> Vec<String> {
    let mut scopes = vec!["openid".to_string()];
    for s in raw
        .unwrap_or("openid profile email")
        .split([' ', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !scopes.iter().any(|x| x == s) {
            scopes.push(s.to_string());
        }
    }
    scopes
}

fn parse_groups(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Ask for group membership only when it's checked.
fn with_groups_scope(mut scopes: Vec<String>, allowed_groups: &[String]) -> Vec<String> {
    if !allowed_groups.is_empty() && !scopes.iter().any(|s| s == "groups") {
        scopes.push("groups".into());
    }
    scopes
}

impl OidcConfig {
    fn from_env() -> Result<Option<Self>> {
        let Some(issuer) = var("TIDEMARK_OIDC_ISSUER") else {
            return Ok(None);
        };
        let issuer = issuer.trim().to_string();
        let url: Url = issuer
            .parse()
            .context("TIDEMARK_OIDC_ISSUER must be a URL such as https://auth.example.com")?;
        if url.scheme() != "https" {
            tracing::warn!("TIDEMARK_OIDC_ISSUER is not https; only do this for local testing");
        }
        let allowed_groups = parse_groups(var("TIDEMARK_OIDC_ALLOWED_GROUPS").as_deref());
        let scopes = with_groups_scope(
            parse_scopes(var("TIDEMARK_OIDC_SCOPES").as_deref()),
            &allowed_groups,
        );
        Ok(Some(Self {
            issuer,
            client_id: var("TIDEMARK_OIDC_CLIENT_ID")
                .context("TIDEMARK_OIDC_ISSUER is set, so TIDEMARK_OIDC_CLIENT_ID is required")?,
            client_secret: var_or_file("TIDEMARK_OIDC_CLIENT_SECRET")?.context(
                "TIDEMARK_OIDC_ISSUER is set, so TIDEMARK_OIDC_CLIENT_SECRET (or _FILE) is required",
            )?,
            scopes,
            provider_name: var("TIDEMARK_OIDC_PROVIDER_NAME").unwrap_or_else(|| "SSO".into()),
            ca_file: var("TIDEMARK_OIDC_CA_FILE").map(PathBuf::from),
            auto_register: bool_var("TIDEMARK_OIDC_AUTO_REGISTER", false)?,
            allowed_groups,
        }))
    }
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

/// Whether the group or anyone else can read the file.
#[cfg(unix)]
fn readable_by_others(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
}

/// Only a warning: some setups mount secrets group-readable on purpose.
fn warn_if_shared(path: &str) {
    #[cfg(unix)]
    if readable_by_others(path) {
        tracing::warn!(
            "the server key file {path} is accessible by its group or other users; \
             restrict it to the user Tidemark runs as (chmod 400)"
        );
    }
    #[cfg(not(unix))]
    let _ = path;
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

        let cookie_secure = bool_var("TIDEMARK_COOKIE_SECURE", rp_origin.scheme() == "https")?;
        let passkey_login = bool_var("TIDEMARK_PASSKEY_LOGIN", true)?;
        let oidc = OidcConfig::from_env()?;
        let attention = AttentionConfig::from_vars(
            var("TIDEMARK_ATTENTION_AUDIENCE"),
            var("TIDEMARK_ATTENTION_ORIGIN"),
            oidc.is_some(),
        )?;
        if !passkey_login && oidc.is_none() {
            bail!(
                "TIDEMARK_PASSKEY_LOGIN=false needs single sign-on (TIDEMARK_OIDC_ISSUER), \
                 or nobody could sign in"
            );
        }

        Ok(Self {
            bind: var("TIDEMARK_BIND").unwrap_or_else(|| "0.0.0.0:8080".into()),
            database_url: Self::database_url()?,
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
            passkey_login,
            oidc,
            trusted_proxies: TrustedProxies::parse(
                &var("TIDEMARK_TRUSTED_PROXIES").unwrap_or_default(),
            )
            .map_err(|e| anyhow::anyhow!("TIDEMARK_TRUSTED_PROXIES: {e}"))?,
            attention,
        })
    }

    /// Where the OpenID provider sends the browser back. Register this URL with the provider.
    pub fn oidc_redirect_url(&self) -> String {
        format!(
            "{}/api/auth/oidc/callback",
            self.rp_origin.origin().ascii_serialization()
        )
    }

    /// `TIDEMARK_DATABASE_URL` (or `_FILE`), else `data/tidemark.db`. On its
    /// own so `snapshot` finds the server's database without the rest of the
    /// configuration.
    pub fn database_url() -> Result<String> {
        Ok(var_or_file("TIDEMARK_DATABASE_URL")?
            .unwrap_or_else(|| "sqlite://data/tidemark.db".into()))
    }

    pub fn encryption_key() -> Result<Zeroizing<String>> {
        if var("TIDEMARK_ENCRYPTION_KEY").is_none()
            && let Some(path) = var("TIDEMARK_ENCRYPTION_KEY_FILE")
        {
            warn_if_shared(&path);
        }
        var_or_file("TIDEMARK_ENCRYPTION_KEY")?.map(Zeroizing::new).context(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn notices_key_files_others_can_read() {
        use std::os::unix::fs::PermissionsExt;
        let path = env::temp_dir().join(format!("tidemark-mode-{}", uuid::Uuid::new_v4()));
        fs::write(&path, "x").unwrap();
        let p = path.to_str().unwrap();
        for (mode, shared) in [(0o400, false), (0o600, false), (0o440, true), (0o644, true)] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(readable_by_others(p), shared, "{mode:o}");
        }
        fs::remove_file(&path).unwrap();
        assert!(!readable_by_others(p));
    }

    #[test]
    fn attention_settings_go_together_and_need_single_sign_on() {
        let s = |v: &str| Some(v.to_string());
        let aud = "https://devops.lan/attention";
        assert!(
            AttentionConfig::from_vars(None, None, true)
                .unwrap()
                .is_none()
        );
        assert!(
            AttentionConfig::from_vars(None, None, false)
                .unwrap()
                .is_none()
        );
        let a = AttentionConfig::from_vars(s(aud), s("https://devops.lan"), true)
            .unwrap()
            .unwrap();
        assert_eq!(a.audience, aud);
        assert_eq!(a.origin, "https://devops.lan");
        // A trailing slash is still the origin; the port is kept.
        let a = AttentionConfig::from_vars(s(aud), s("http://localhost:8000/"), true)
            .unwrap()
            .unwrap();
        assert_eq!(a.origin, "http://localhost:8000");
        for (audience, origin, oidc, says) in [
            (s(aud), None, true, "go together"),
            (None, s("https://devops.lan"), true, "go together"),
            (
                s(aud),
                s("https://devops.lan"),
                false,
                "need single sign-on",
            ),
            (s(aud), s("https://devops.lan/page"), true, "no path"),
            (s(aud), s("devops.lan"), true, "must be an origin"),
            (s(aud), s("ftp://devops.lan"), true, "must be an origin"),
        ] {
            let e = AttentionConfig::from_vars(audience, origin.clone(), oidc).unwrap_err();
            assert!(format!("{e:#}").contains(says), "{origin:?}: {e:#}");
        }
    }

    #[test]
    fn scopes_default_and_always_openid() {
        assert_eq!(parse_scopes(None), ["openid", "profile", "email"]);
        assert_eq!(
            parse_scopes(Some("email, groups")),
            ["openid", "email", "groups"]
        );
        assert_eq!(
            parse_scopes(Some("openid email openid")),
            ["openid", "email"]
        );
    }

    #[test]
    fn groups_scope_only_when_groups_are_checked() {
        assert!(parse_groups(None).is_empty());
        let groups = parse_groups(Some(" tidemark, family ,,"));
        assert_eq!(groups, ["tidemark", "family"]);
        assert_eq!(
            with_groups_scope(parse_scopes(None), &[]),
            ["openid", "profile", "email"]
        );
        assert_eq!(
            with_groups_scope(parse_scopes(None), &groups),
            ["openid", "profile", "email", "groups"]
        );
        assert_eq!(
            with_groups_scope(parse_scopes(Some("openid groups")), &groups),
            ["openid", "groups"]
        );
    }
}

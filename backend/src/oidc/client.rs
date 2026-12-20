//! The OpenID Connect client: discovery, the provider's keys, the authorization
//! URL, the code exchange and every check on the ID token (OpenID Connect Core
//! 3.1.3.7). Written by hand on reqwest and `jsonwebtoken` (as in Switchboard,
//! CashPulse and Ferrofluid): the `openidconnect` crate needs an `rsa` with a
//! known timing weakness and the unmaintained `chrono`. `jsonwebtoken` uses
//! aws-lc-rs, like rustls, and only verifies here.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, anyhow, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jsonwebtoken::{
    Algorithm, AlgorithmFamily, DecodingKey, Header, Validation, decode, decode_header,
    errors::ErrorKind,
    jwk::{AlgorithmParameters, EllipticCurve, Jwk, KeyAlgorithm, PublicKeyUse},
};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio::sync::Mutex;
use url::{Url, form_urlencoded};

use crate::{config::OidcConfig, crypto::ct_eq};

/// `ensure!` for [`Client::verify`]: a refusal that isn't about the keys.
macro_rules! check {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err(Rejected::Other(anyhow!($($arg)+)));
        }
    };
}

/// How long the discovery document and the provider's keys are used before
/// they're fetched again. A token signed with a key that isn't among them
/// fetches them again at once (the provider rotated its keys).
const METADATA_TTL: Duration = Duration::from_secs(600);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// How far in the future `iat` may be: the provider's clock may run ahead.
const MAX_CLOCK_SKEW_SECS: i64 = 300;

/// The parts of the discovery document that are used.
#[derive(Debug, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
    jwks_uri: Url,
    /// Names, as a provider may list algorithms that aren't supported here.
    #[serde(default = "default_algorithms")]
    id_token_signing_alg_values_supported: Vec<String>,
    /// Absent means `client_secret_basic` (OpenID Connect Discovery 3).
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// What OpenID Connect uses unless something else was agreed on.
fn default_algorithms() -> Vec<String> {
    vec!["RS256".into()]
}

/// The provider's discovery document and keys.
struct Metadata {
    discovery: Discovery,
    keys: Vec<Jwk>,
}

/// The ID token's claims that are used. `iss`, `aud`, `exp` and `nbf` are
/// checked by `jsonwebtoken` too.
#[derive(Debug, Deserialize)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    aud: Audience,
    iat: i64,
    nonce: Option<String>,
    at_hash: Option<String>,
    pub preferred_username: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    /// Not a standard claim, but what Pocket ID, Authelia, Authentik, Keycloak
    /// and others send. Raw JSON, so that something other than a list of
    /// names doesn't break signing in.
    groups: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Claims {
    /// The group names: a list of strings, or a single string.
    pub fn groups(&self) -> Vec<String> {
        match &self.groups {
            Some(Value::Array(list)) => list
                .iter()
                .filter_map(|g| g.as_str().map(str::to_string))
                .collect(),
            Some(Value::String(g)) => vec![g.clone()],
            _ => Vec::new(),
        }
    }
}

/// Why an ID token was refused.
#[derive(Debug)]
enum Rejected {
    /// None of the provider's keys verify it: they may have been rotated.
    Key(anyhow::Error),
    Other(anyhow::Error),
}

impl From<anyhow::Error> for Rejected {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(e)
    }
}

impl Rejected {
    fn into_inner(self) -> anyhow::Error {
        match self {
            Self::Key(e) | Self::Other(e) => e,
        }
    }
}

pub struct Client {
    http: reqwest::Client,
    issuer: String,
    client_id: String,
    client_secret: String,
    scopes: Vec<String>,
    redirect_uri: String,
    metadata: Mutex<Option<(Instant, Arc<Metadata>)>>,
}

/// How often an access token naming a key that isn't known may fetch the
/// provider's keys again. Anyone can send such tokens to `/api/attention`, so
/// without this each one would make a request to the provider.
const ACCESS_TOKEN_REFETCH: Duration = Duration::from_secs(60);

/// The access token's claims that are used (RFC 9068). `iss`, `aud`, `exp` and
/// `nbf` are checked by `jsonwebtoken` too.
#[derive(Debug, Deserialize)]
pub struct AccessClaims {
    iss: String,
    pub sub: String,
    aud: Audience,
    scope: Option<Value>,
    scp: Option<Value>,
}

impl AccessClaims {
    /// Whether `scope` (space-separated, RFC 9068) or `scp` (a list, or a
    /// space-separated string) grants `wanted`.
    fn has_scope(&self, wanted: &str) -> bool {
        [&self.scope, &self.scp]
            .into_iter()
            .flatten()
            .any(|v| match v {
                Value::String(s) => s.split(' ').any(|s| s == wanted),
                Value::Array(list) => list.iter().any(|s| s.as_str() == Some(wanted)),
                _ => false,
            })
    }
}

/// Why an access token wasn't accepted.
#[derive(Debug)]
pub enum AccessRefused {
    /// A check failed. Only for the log: the caller isn't told which.
    Invalid(anyhow::Error),
    /// The provider's keys couldn't be fetched.
    Unavailable(anyhow::Error),
}

impl Client {
    pub fn new(cfg: &OidcConfig, redirect_uri: String) -> anyhow::Result<Self> {
        Url::parse(&cfg.issuer).with_context(|| format!("bad issuer URL {}", cfg.issuer))?;
        Url::parse(&redirect_uri).context("bad OpenID redirect URL")?;
        crate::install_tls_provider();
        let mut builder = reqwest::Client::builder()
            // Following redirects would open the client up to SSRF, and could
            // send the client secret or a code elsewhere.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("Tidemark/", env!("CARGO_PKG_VERSION")));
        if let Some(path) = &cfg.ca_file {
            let pem = std::fs::read(path)
                .with_context(|| format!("reading TIDEMARK_OIDC_CA_FILE ({})", path.display()))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .with_context(|| format!("parsing {} as PEM certificates", path.display()))?;
            if certs.is_empty() {
                bail!("{} contains no PEM certificates", path.display());
            }
            // Added to the system's roots, not instead of them.
            builder = builder.tls_certs_merge(certs);
        }
        Ok(Self {
            http: builder.build().context("building the OpenID HTTP client")?,
            issuer: cfg.issuer.clone(),
            client_id: cfg.client_id.clone(),
            client_secret: cfg.client_secret.clone(),
            scopes: cfg.scopes.clone(),
            redirect_uri,
            metadata: Mutex::new(None),
        })
    }

    /// The discovery document with the provider's keys; fetched again once
    /// it's old, or now with `refresh`. Fetched lazily, so Tidemark (and
    /// passkey sign-in) still starts when the provider is down.
    async fn metadata(&self, refresh: bool) -> anyhow::Result<Arc<Metadata>> {
        self.metadata_younger_than(if refresh { None } else { Some(METADATA_TTL) })
            .await
    }

    /// The cached discovery document and keys if they were fetched less than
    /// `max_age` ago, else (or with `None`) fetched now. Checked and fetched
    /// under one lock, so requests at once fetch them once.
    async fn metadata_younger_than(
        &self,
        max_age: Option<Duration>,
    ) -> anyhow::Result<Arc<Metadata>> {
        let mut cached = self.metadata.lock().await;
        if let Some(max_age) = max_age
            && let Some((at, md)) = cached.as_ref()
            && at.elapsed() < max_age
        {
            return Ok(md.clone());
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let discovery: Discovery = self.get_json("discovery", &url).await?;
        ensure!(
            discovery.issuer == self.issuer,
            "discovery: expected the issuer {}, but the document says {}",
            self.issuer,
            discovery.issuer
        );
        #[derive(Deserialize)]
        struct Jwks {
            keys: Vec<Value>,
        }
        let jwks: Jwks = self.get_json("keys", discovery.jwks_uri.as_str()).await?;
        let md = Arc::new(Metadata {
            discovery,
            // One by one, so that a kind of key that isn't known doesn't rule
            // out the others.
            keys: jwks
                .keys
                .into_iter()
                .filter_map(|k| serde_json::from_value(k).ok())
                .collect(),
        });
        *cached = Some((Instant::now(), md.clone()));
        Ok(md)
    }

    async fn get_json<T: DeserializeOwned>(&self, what: &str, url: &str) -> anyhow::Result<T> {
        let request = self.http.get(url).header(ACCEPT, "application/json");
        let (status, body) = send(request)
            .await
            .map_err(|e| anyhow!("{what} at {url}: {e:#}"))?;
        ensure!(status.is_success(), "{what} at {url}: HTTP {status}");
        serde_json::from_slice(&body).map_err(|e| anyhow!("{what} at {url}: {e}"))
    }

    /// Where to send the browser. Only the PKCE verifier's S256 challenge
    /// goes along.
    pub async fn authorize_url(
        &self,
        state: &str,
        nonce: &str,
        pkce_verifier: &str,
    ) -> anyhow::Result<String> {
        let md = self.metadata(false).await?;
        let scope = std::iter::once("openid")
            .chain(
                self.scopes
                    .iter()
                    .map(String::as_str)
                    .filter(|s| *s != "openid"),
            )
            .collect::<Vec<_>>()
            .join(" ");
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce_verifier.as_bytes()));
        let mut url = md.discovery.authorization_endpoint.clone();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", &scope)
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(url.into())
    }

    /// Swaps the code for tokens, with the PKCE verifier, and checks the ID
    /// token. A token no known key verifies fetches the keys again, once.
    pub async fn exchange(
        &self,
        code: &str,
        pkce_verifier: &str,
        nonce: &str,
    ) -> anyhow::Result<Claims> {
        #[derive(Deserialize)]
        struct Tokens {
            access_token: String,
            token_type: String,
            id_token: Option<String>,
        }
        #[derive(Default, Deserialize)]
        struct Refusal {
            error: Option<String>,
            error_description: Option<String>,
        }
        let md = self.metadata(false).await?;
        let in_body = self.secret_in_body(&md.discovery);
        // Built before any await: the serializer isn't `Send`.
        let form = {
            let mut form = form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code")
                .append_pair("code", code)
                .append_pair("code_verifier", pkce_verifier)
                .append_pair("redirect_uri", &self.redirect_uri);
            if in_body {
                form.append_pair("client_id", &self.client_id)
                    .append_pair("client_secret", &self.client_secret);
            }
            form.finish()
        };
        let mut request = self
            .http
            .post(md.discovery.token_endpoint.clone())
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        if !in_body {
            request = request.header(AUTHORIZATION, self.basic_auth());
        }
        let (status, body) = send(request.body(form))
            .await
            .map_err(|e| anyhow!("token request: {e:#}"))?;
        if !status.is_success() {
            // Only the standard error fields are logged, never the body itself.
            let refusal: Refusal = serde_json::from_slice(&body).unwrap_or_default();
            bail!(
                "token request: HTTP {status} {} {}",
                refusal.error.unwrap_or_default(),
                refusal.error_description.unwrap_or_default()
            );
        }
        // Without serde's message, which can quote a part of the body.
        let tokens: Tokens = serde_json::from_slice(&body)
            .map_err(|_| anyhow!("token request: the answer doesn't parse"))?;
        ensure!(
            tokens.token_type.eq_ignore_ascii_case("bearer"),
            "token request: unexpected token type"
        );
        let id_token = tokens
            .id_token
            .ok_or_else(|| anyhow!("the provider sent no ID token"))?;
        let verify = |md: &Metadata| self.verify(md, &id_token, &tokens.access_token, nonce);
        match verify(&md) {
            Ok(claims) => Ok(claims),
            Err(Rejected::Key(_)) => {
                let fresh = self.metadata(true).await?;
                verify(&fresh).map_err(|e| anyhow!("ID token: {:#}", e.into_inner()))
            }
            Err(e) => Err(anyhow!("ID token: {:#}", e.into_inner())),
        }
    }

    /// Checks an RFC 9068 access token for `audience` that grants `scope`:
    /// the provider's signature, type, issuer, audience (only that one),
    /// `exp`, `nbf` and `sub`. The ID token's own checks (nonce, `at_hash`,
    /// audience = client ID) stay in [`Self::verify`]. A token no known key
    /// verifies fetches the keys again, at most once a minute.
    pub async fn verify_access_token(
        &self,
        token: &str,
        audience: &str,
        scope: &str,
    ) -> Result<AccessClaims, AccessRefused> {
        let invalid = |e: anyhow::Error| AccessRefused::Invalid(e);
        // Before the provider is asked: a token that can't be one needs no keys.
        let header = decode_header(token).map_err(|e| invalid(anyhow!("{e}")))?;
        check_access_header(&header).map_err(invalid)?;
        let md = self
            .metadata(false)
            .await
            .map_err(AccessRefused::Unavailable)?;
        match self.verify_access(&md, token, audience, scope) {
            Ok(claims) => Ok(claims),
            Err(Rejected::Key(_)) => {
                let fresh = self
                    .metadata_younger_than(Some(ACCESS_TOKEN_REFETCH))
                    .await
                    .map_err(AccessRefused::Unavailable)?;
                self.verify_access(&fresh, token, audience, scope)
                    .map_err(|e| invalid(e.into_inner()))
            }
            Err(Rejected::Other(e)) => Err(invalid(e)),
        }
    }

    fn verify_access(
        &self,
        md: &Metadata,
        token: &str,
        audience: &str,
        scope: &str,
    ) -> Result<AccessClaims, Rejected> {
        let header = decode_header(token).map_err(|e| anyhow!("{e}"))?;
        check_access_header(&header)?;
        let alg = header.alg;
        check!(
            announced(md, alg),
            "the provider doesn't announce the algorithm {alg:?}"
        );
        // Only the provider's public keys: never a shared secret.
        check!(
            alg.family() != AlgorithmFamily::Hmac,
            "a shared-secret algorithm"
        );
        let key = provider_key(md, &header)?;

        let mut validation = Validation::new(alg);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[audience]);
        let claims = decode::<AccessClaims>(token, &key, &validation)
            .map_err(|e| match e.kind() {
                ErrorKind::InvalidSignature => Rejected::Key(anyhow!("bad signature")),
                _ => Rejected::Other(anyhow!("{e}")),
            })?
            .claims;

        check!(claims.iss == self.issuer, "wrong issuer");
        check!(!claims.sub.is_empty(), "the subject is empty");
        let only_this = match &claims.aud {
            Audience::One(aud) => aud == audience,
            Audience::Many(list) => list.len() == 1 && list[0] == audience,
        };
        check!(only_this, "not only for this audience");
        check!(claims.has_scope(scope), "the scope is missing");
        Ok(claims)
    }

    /// `client_secret_basic` is the default; `client_secret_post` only if
    /// that's all the provider offers.
    fn secret_in_body(&self, discovery: &Discovery) -> bool {
        discovery
            .token_endpoint_auth_methods_supported
            .as_ref()
            .is_some_and(|m| {
                !m.iter().any(|m| m == "client_secret_basic")
                    && m.iter().any(|m| m == "client_secret_post")
            })
    }

    /// HTTP Basic for the token endpoint. RFC 6749, 2.3.1 has the ID and
    /// secret form-encoded first, which ordinary Basic auth doesn't do.
    fn basic_auth(&self) -> String {
        let encode =
            |s: &str| -> String { form_urlencoded::byte_serialize(s.as_bytes()).collect() };
        let id = encode(&self.client_id);
        let secret = encode(&self.client_secret);
        format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
    }

    /// Checks an ID token as OpenID Connect Core 3.1.3.7 says.
    fn verify(
        &self,
        md: &Metadata,
        id_token: &str,
        access_token: &str,
        nonce: &str,
    ) -> Result<Claims, Rejected> {
        let header = decode_header(id_token).map_err(|e| anyhow!("{e}"))?;
        check!(
            header.typ.as_deref().is_none_or(|t| {
                t.eq_ignore_ascii_case("JWT") || t.eq_ignore_ascii_case("application/jwt")
            }),
            "unexpected type"
        );
        check!(header.cty.is_none(), "unexpected content type");
        check!(header.crit.is_none(), "unsupported critical header");

        // The header is the token's own word, so it only picks among the
        // algorithms the provider announced (and `none` is never one).
        let alg = header.alg;
        check!(
            announced(md, alg),
            "the provider doesn't announce the algorithm {alg:?}"
        );
        let key = if alg.family() == AlgorithmFamily::Hmac {
            // A shared secret is the client secret, never anything from the
            // public key set.
            DecodingKey::from_secret(self.client_secret.as_bytes()).map_err(|e| anyhow!("{e}"))?
        } else {
            provider_key(md, &header)?
        };

        let mut validation = Validation::new(alg);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.client_id]);
        let claims = decode::<Claims>(id_token, &key, &validation)
            .map_err(|e| match e.kind() {
                ErrorKind::InvalidSignature => Rejected::Key(anyhow!("bad signature")),
                _ => Rejected::Other(anyhow!("{e}")),
            })?
            .claims;

        check!(claims.iss == self.issuer, "wrong issuer");
        check!(!claims.sub.is_empty(), "the subject is empty");
        // `jsonwebtoken` accepts a token that is also for others; those aren't
        // trusted here.
        let only_us = match &claims.aud {
            Audience::One(aud) => *aud == self.client_id,
            Audience::Many(list) => {
                !list.is_empty() && list.iter().all(|aud| *aud == self.client_id)
            }
        };
        check!(only_us, "it's for another audience too");
        check!(
            claims.iat <= crate::db::now() + MAX_CLOCK_SKEW_SECS,
            "issued in the future"
        );
        check!(
            claims
                .nonce
                .as_ref()
                .is_some_and(|n| ct_eq(n.as_bytes(), nonce.as_bytes())),
            "wrong nonce"
        );
        if let Some(expected) = &claims.at_hash {
            check!(
                ct_eq(
                    expected.as_bytes(),
                    access_token_hash(alg, access_token)?.as_bytes()
                ),
                "the access token hash is wrong"
            );
        }
        Ok(claims)
    }
}

/// The header of an RFC 9068 access token: `typ` is `at+jwt` (or its media
/// type `application/at+jwt`, as the ID token check takes `application/jwt`),
/// so an ID token is never taken for one.
fn check_access_header(header: &Header) -> anyhow::Result<()> {
    ensure!(
        header.typ.as_deref().is_some_and(|t| {
            t.eq_ignore_ascii_case("at+jwt") || t.eq_ignore_ascii_case("application/at+jwt")
        }),
        "not an access token"
    );
    ensure!(header.cty.is_none(), "unexpected content type");
    ensure!(header.crit.is_none(), "unsupported critical header");
    Ok(())
}

/// Whether the provider announces `alg` for its tokens. Names that aren't
/// known here (`none` among them) never match.
fn announced(md: &Metadata, alg: Algorithm) -> bool {
    md.discovery
        .id_token_signing_alg_values_supported
        .iter()
        .any(|name| name.parse::<Algorithm>().is_ok_and(|a| a == alg))
}

/// The one key in the provider's set that checks this token's signature: the
/// one its `kid` names (any, without one) that fits its algorithm.
fn provider_key(md: &Metadata, header: &Header) -> Result<DecodingKey, Rejected> {
    let mut keys = md
        .keys
        .iter()
        .filter(|k| header.kid.is_none() || header.kid == k.common.key_id)
        .filter(|k| usable(k, header.alg));
    let key = keys
        .next()
        .ok_or_else(|| Rejected::Key(anyhow!("none of the provider's keys match")))?;
    check!(
        keys.next().is_none(),
        "several of the provider's keys match"
    );
    DecodingKey::from_jwk(key).map_err(|e| Rejected::Other(anyhow!("the provider's key: {e}")))
}

/// Whether a key from the provider's set is one to check `alg` signatures with.
fn usable(key: &Jwk, alg: Algorithm) -> bool {
    let for_signing =
        !matches!(&key.common.public_key_use, Some(u) if *u != PublicKeyUse::Signature);
    let for_alg = key
        .common
        .key_algorithm
        .is_none_or(|a| a == KeyAlgorithm::from(alg));
    let right_kind = match (&key.algorithm, alg) {
        (AlgorithmParameters::RSA(_), _) => alg.family() == AlgorithmFamily::Rsa,
        (AlgorithmParameters::EllipticCurve(p), Algorithm::ES256) => p.curve == EllipticCurve::P256,
        (AlgorithmParameters::EllipticCurve(p), Algorithm::ES384) => p.curve == EllipticCurve::P384,
        (AlgorithmParameters::OctetKeyPair(p), Algorithm::EdDSA) => {
            p.curve == EllipticCurve::Ed25519
        }
        _ => false,
    };
    for_signing && for_alg && right_kind
}

/// The `at_hash` for an access token: the left half of its hash, with the
/// signature's hash function (SHA-512 for Ed25519).
fn access_token_hash(alg: Algorithm, access_token: &str) -> anyhow::Result<String> {
    let token = access_token.as_bytes();
    let hash = match alg {
        Algorithm::HS256 | Algorithm::RS256 | Algorithm::PS256 | Algorithm::ES256 => {
            Sha256::digest(token).to_vec()
        }
        Algorithm::HS384 | Algorithm::RS384 | Algorithm::PS384 | Algorithm::ES384 => {
            Sha384::digest(token).to_vec()
        }
        Algorithm::HS512 | Algorithm::RS512 | Algorithm::PS512 | Algorithm::EdDSA => {
            Sha512::digest(token).to_vec()
        }
        #[allow(unreachable_patterns)]
        _ => bail!("no hash function is known for {alg:?}"),
    };
    Ok(URL_SAFE_NO_PAD.encode(&hash[..hash.len() / 2]))
}

/// Sends a request and reads the answer, up to `MAX_RESPONSE_BYTES`.
async fn send(request: reqwest::RequestBuilder) -> anyhow::Result<(reqwest::StatusCode, Vec<u8>)> {
    let mut response = request.send().await?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(
            body.len() + chunk.len() <= MAX_RESPONSE_BYTES,
            "the answer is over {MAX_RESPONSE_BYTES} bytes"
        );
        body.extend_from_slice(&chunk);
    }
    Ok((response.status(), body))
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;

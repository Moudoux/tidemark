//! Per-user data keys, unlocked by a passkey's PRF output, a passphrase or a
//! recovery code, and kept in memory until the server restarts.
//!
//! The full design, threat model and porting notes are in
//! `docs/encryption-design.md`. In short:
//!
//! - each user has one random data key (DEK) that seals their entries;
//! - the DEK is only ever stored wrapped (XChaCha20-Poly1305) by key-encryption
//!   keys derived from something the user has: an unlocker;
//! - signing in (OIDC, passkey, link) never unlocks anything by itself; after a
//!   restart the user unlocks once, and the DEK stays in the keyring below.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::{Path, State},
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use uuid::Uuid;
use webauthn_rs::prelude::*;
use zeroize::Zeroizing;

use crate::{
    AppState,
    auth::{self, AuthUser, Ceremony},
    crypto::{self, Cipher, KdfParams},
    db::{NewUnlocker, UnlockerRow},
    entries,
    error::{AppError, AppResult},
};

const INFO_PRF: &str = "tidemark/kek/v1/prf";
const INFO_PASSPHRASE: &str = "tidemark/kek/v1/passphrase";
const INFO_RECOVERY: &str = "tidemark/kek/v1/recovery";

pub const KIND_PRF: &str = "prf";
pub const KIND_PASSPHRASE: &str = "passphrase";
pub const KIND_RECOVERY: &str = "recovery";

const MIN_PASSPHRASE_CHARS: usize = 12;
const MAX_PASSPHRASE_BYTES: usize = 1024;
/// Wrong passphrases or recovery codes allowed before attempts are spaced out.
const FREE_ATTEMPTS: u32 = 5;
const ATTEMPT_SPACING: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultState {
    /// No vault yet: the user has to choose how to unlock before using the diary.
    Setup,
    /// A vault exists but its key isn't in memory (e.g. after a restart).
    Locked,
    Unlocked,
}

/// A user's data key, in memory only. Both copies are wiped when dropped.
pub struct UserKey {
    dek: Zeroizing<[u8; 32]>,
    pub cipher: Cipher,
}

impl UserKey {
    fn new(dek: Zeroizing<[u8; 32]>) -> AppResult<Self> {
        let cipher = Cipher::from_key(dek.as_ref())?;
        Ok(Self { dek, cipher })
    }
}

/// Unlocked data keys by user id, plus the state that guards unlocking.
#[derive(Clone)]
pub struct Keyring {
    keys: Arc<RwLock<HashMap<String, Arc<UserKey>>>>,
    /// Failed passphrase/recovery attempts per user: (count, last failure).
    attempts: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
    /// Argon2 uses 64 MiB per run: one at a time keeps a small server alive.
    argon: Arc<Semaphore>,
}

impl Default for Keyring {
    fn default() -> Self {
        Self {
            keys: Arc::default(),
            attempts: Arc::default(),
            argon: Arc::new(Semaphore::new(1)),
        }
    }
}

impl Keyring {
    /// The user's data key, if their diary is unlocked.
    pub(crate) fn get(&self, user_id: &str) -> Option<Arc<UserKey>> {
        self.keys.read().unwrap().get(user_id).cloned()
    }

    fn insert(&self, user_id: &str, key: UserKey) {
        self.keys
            .write()
            .unwrap()
            .insert(user_id.to_string(), Arc::new(key));
    }

    fn remove(&self, user_id: &str) {
        self.keys.write().unwrap().remove(user_id);
    }

    fn check_attempts(&self, user_id: &str) -> AppResult<()> {
        let map = self.attempts.lock().unwrap();
        match map.get(user_id) {
            Some((n, last)) if *n >= FREE_ATTEMPTS && last.elapsed() < ATTEMPT_SPACING => {
                Err(AppError::TooManyRequests(format!(
                    "Too many wrong attempts. Wait {} seconds and try again.",
                    (ATTEMPT_SPACING - last.elapsed()).as_secs().max(1)
                )))
            }
            _ => Ok(()),
        }
    }

    fn record_failure(&self, user_id: &str) {
        let mut map = self.attempts.lock().unwrap();
        let e = map
            .entry(user_id.to_string())
            .or_insert((0, Instant::now()));
        e.0 += 1;
        e.1 = Instant::now();
    }

    fn clear_failures(&self, user_id: &str) {
        self.attempts.lock().unwrap().remove(user_id);
    }

    /// Argon2id on a blocking thread, one run at a time server-wide.
    async fn argon2id(
        &self,
        passphrase: Zeroizing<String>,
        salt: Vec<u8>,
        params: KdfParams,
    ) -> AppResult<Zeroizing<[u8; 32]>> {
        let _permit = self
            .argon
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| AppError::Internal(e.into()))?;
        tokio::task::spawn_blocking(move || crypto::argon2id(passphrase.as_bytes(), &salt, params))
            .await
            .map_err(|e| AppError::Internal(e.into()))?
            .map_err(AppError::Internal)
    }
}

// ---------------------------------------------------------------------------
// Access for the rest of the app
// ---------------------------------------------------------------------------

pub async fn vault_state(state: &AppState, user_id: &str) -> AppResult<VaultState> {
    if state.keyring.get(user_id).is_some() {
        Ok(VaultState::Unlocked)
    } else if state.db.has_vault(user_id).await? {
        Ok(VaultState::Locked)
    } else {
        Ok(VaultState::Setup)
    }
}

/// The user's data key, or a "locked" / "set up first" error.
pub async fn key_for(state: &AppState, user_id: &str) -> AppResult<Arc<UserKey>> {
    match state.keyring.get(user_id) {
        Some(k) => Ok(k),
        None => Err(AppError::Locked(vault_state(state, user_id).await?)),
    }
}

/// Removing a passkey removes its unlocker too: refuse if that would leave only
/// the recovery code.
pub(crate) async fn check_passkey_removal(
    state: &AppState,
    user_id: &str,
    passkey_id: &str,
) -> AppResult<()> {
    let unlockers = state.db.list_unlockers(user_id).await?;
    if let Some(u) = unlockers
        .iter()
        .find(|u| u.passkey_id.as_deref() == Some(passkey_id))
    {
        ensure_not_last(&unlockers, &u.id)?;
    }
    Ok(())
}

fn ensure_not_last(unlockers: &[UnlockerRow], removing: &str) -> AppResult<()> {
    let left = unlockers
        .iter()
        .filter(|u| u.kind != KIND_RECOVERY && u.id != removing)
        .count();
    if left == 0 {
        return Err(AppError::BadRequest(
            "This is your only passkey or passphrase that unlocks your diary. Add another one first."
                .into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Wrapping
// ---------------------------------------------------------------------------

fn wrap_aad(user_id: &str, unlocker_id: &str) -> String {
    format!("dek:v1:{user_id}:{unlocker_id}")
}

fn new_unlocker(
    user_id: &str,
    kind: &str,
    kek: &[u8; 32],
    dek: &[u8; 32],
    salt: Vec<u8>,
    passkey_id: Option<String>,
    params: Option<String>,
) -> AppResult<NewUnlocker> {
    let id = Uuid::new_v4().to_string();
    let wrapped = Cipher::from_key(kek)?.encrypt(&wrap_aad(user_id, &id), dek)?;
    Ok(NewUnlocker {
        id,
        kind: kind.to_string(),
        passkey_id,
        salt,
        params,
        wrapped,
    })
}

/// Open an unlocker's wrapped key. `None` if the key-encryption key is wrong.
fn unwrap(row: &UnlockerRow, kek: &[u8; 32]) -> Option<UserKey> {
    let plain = Zeroizing::new(
        Cipher::from_key(kek)
            .ok()?
            .decrypt(&wrap_aad(&row.user_id, &row.id), &row.wrapped)
            .ok()?,
    );
    let dek: [u8; 32] = plain.as_slice().try_into().ok()?;
    UserKey::new(Zeroizing::new(dek)).ok()
}

fn recovery_unlocker(user_id: &str, dek: &[u8; 32]) -> AppResult<(NewUnlocker, String)> {
    let code = crypto::random_secret::<20>();
    let salt = crypto::random_secret::<16>().to_vec();
    let kek = crypto::hkdf_key(code.as_ref(), &salt, INFO_RECOVERY);
    let u = new_unlocker(user_id, KIND_RECOVERY, &kek, dek, salt, None, None)?;
    Ok((u, crypto::encode_recovery_code(&code)))
}

/// Create the user's vault: a new data key, `first` and a recovery code, with
/// any entries still under the server key re-sealed. Returns the recovery code.
async fn create_vault(
    state: &AppState,
    user_id: &str,
    first: impl FnOnce(&[u8; 32]) -> AppResult<NewUnlocker>,
) -> AppResult<String> {
    let key = UserKey::new(crypto::random_secret::<32>())?;
    let first = first(&key.dek)?;
    let (recovery, code) = recovery_unlocker(user_id, &key.dek)?;
    let server = &state.cipher;
    let created = state
        .db
        .create_vault(user_id, &[first, recovery], |day, sealed| {
            let aad = entries::entry_aad(user_id, day);
            let plain = Zeroizing::new(server.decrypt(&aad, sealed)?);
            key.cipher.encrypt(&aad, &plain)
        })
        .await?;
    if !created {
        return Err(AppError::Conflict(
            "Encryption is already set up for this account. Reload the page.".into(),
        ));
    }
    state.keyring.insert(user_id, key);
    tracing::info!(user = %user_id, "created vault");
    Ok(code)
}

/// Run `f` with the user's data key, creating the vault if there is none yet.
/// Returns the new recovery code when a vault was created.
async fn with_dek_or_create(
    state: &AppState,
    user_id: &str,
    make: impl FnOnce(&[u8; 32]) -> AppResult<NewUnlocker>,
    store: impl AsyncFnOnce(NewUnlocker) -> AppResult<()>,
) -> AppResult<Option<String>> {
    match vault_state(state, user_id).await? {
        VaultState::Setup => Ok(Some(create_vault(state, user_id, make).await?)),
        VaultState::Unlocked => {
            let key = key_for(state, user_id).await?;
            store(make(&key.dek)?).await?;
            Ok(None)
        }
        VaultState::Locked => Err(AppError::Locked(VaultState::Locked)),
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .ok()
}

fn clean_passphrase(p: String) -> AppResult<Zeroizing<String>> {
    let p = Zeroizing::new(p);
    if p.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(AppError::BadRequest(format!(
            "Use at least {MIN_PASSPHRASE_CHARS} characters. Four or more random words work well."
        )));
    }
    if p.len() > MAX_PASSPHRASE_BYTES {
        return Err(AppError::BadRequest("That passphrase is too long.".into()));
    }
    Ok(p)
}

// ---------------------------------------------------------------------------
// HTTP: overview, lock, reset
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct UnlockerInfo {
    id: String,
    kind: String,
    passkey_id: Option<String>,
    /// The passkey's name, for passkey unlockers.
    name: Option<String>,
    created_at: i64,
    last_used_at: Option<i64>,
}

/// `GET /api/vault`
pub async fn info(State(state): State<AppState>, auth: AuthUser) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let uid = &auth.user_id;
    let vstate = vault_state(&state, uid).await?;
    let passkeys = state.db.list_passkeys(uid).await?;
    let unlockers: Vec<UnlockerInfo> = state
        .db
        .list_unlockers(uid)
        .await?
        .into_iter()
        .map(|u| UnlockerInfo {
            name: u.passkey_id.as_ref().and_then(|pid| {
                passkeys
                    .iter()
                    .find(|p| &p.id == pid)
                    .map(|p| p.name.clone())
            }),
            id: u.id,
            kind: u.kind,
            passkey_id: u.passkey_id,
            created_at: u.created_at,
            last_used_at: u.last_used_at,
        })
        .collect();
    let passkeys: Vec<Value> = passkeys
        .iter()
        .map(|p| {
            let unlocks = unlockers
                .iter()
                .any(|u| u.passkey_id.as_deref() == Some(&p.id));
            json!({ "id": p.id, "name": p.name, "unlocks": unlocks })
        })
        .collect();
    let entries = match vstate {
        VaultState::Setup => state.db.count_entries(uid).await?,
        _ => 0,
    };
    Ok(Json(json!({
        "state": vstate,
        "unlockers": unlockers,
        "passkeys": passkeys,
        // Entries that will be re-encrypted during setup.
        "entries_to_migrate": entries,
        "min_passphrase_chars": MIN_PASSPHRASE_CHARS,
    })))
}

/// `POST /api/vault/lock`: forget the key until the next unlock.
pub async fn lock(State(state): State<AppState>, auth: AuthUser) -> AppResult<Json<Value>> {
    auth.require_session()?;
    state.keyring.remove(&auth.user_id);
    tracing::info!(user = %auth.user_id, "locked vault");
    Ok(Json(
        json!({ "state": vault_state(&state, &auth.user_id).await? }),
    ))
}

#[derive(Deserialize)]
pub struct ResetBody {
    confirm: String,
}

/// `POST /api/vault/reset`: when every way to unlock is lost, erase the
/// diary and start again. Needs the username typed as confirmation.
pub async fn reset(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<ResetBody>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let user = state
        .db
        .get_user(&auth.user_id)
        .await?
        .ok_or(AppError::Unauthorized)?;
    if body.confirm.trim() != user.username {
        return Err(AppError::BadRequest(
            "Type your username exactly to confirm.".into(),
        ));
    }
    state.keyring.remove(&user.id);
    state.db.reset_vault(&user.id).await?;
    tracing::warn!(user = %user.id, "erased diary and vault at the user's request");
    Ok(Json(json!({ "state": VaultState::Setup })))
}

/// `DELETE /api/vault/unlockers/{id}`
pub async fn delete_unlocker(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let unlockers = state.db.list_unlockers(&auth.user_id).await?;
    let u = unlockers
        .iter()
        .find(|u| u.id == id)
        .ok_or(AppError::NotFound)?;
    if u.kind == KIND_RECOVERY {
        return Err(AppError::BadRequest(
            "The recovery code can't be removed, only replaced with a new one.".into(),
        ));
    }
    ensure_not_last(&unlockers, &id)?;
    if !state.db.delete_unlocker(&auth.user_id, &id).await? {
        return Err(AppError::NotFound);
    }
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// HTTP: passphrase and recovery code
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct PassphraseBody {
    passphrase: String,
}

/// `POST /api/vault/passphrase`: set up with a passphrase, or add/replace it.
pub async fn set_passphrase(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PassphraseBody>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let uid = &auth.user_id;
    let passphrase = clean_passphrase(body.passphrase)?;
    // Argon2 runs before deciding (it's async), so derive the KEK up front.
    let salt = crypto::random_secret::<16>().to_vec();
    let params = KdfParams::DEFAULT;
    let stretched = state
        .keyring
        .argon2id(passphrase, salt.clone(), params)
        .await?;
    let kek = crypto::hkdf_key(stretched.as_ref(), &salt, INFO_PASSPHRASE);
    let make = |dek: &[u8; 32]| {
        new_unlocker(
            uid,
            KIND_PASSPHRASE,
            &kek,
            dek,
            salt,
            None,
            Some(params.encode()),
        )
    };
    let recovery_code = with_dek_or_create(&state, uid, make, async |u| {
        Ok(state.db.replace_unlocker(uid, &u).await?)
    })
    .await?;
    Ok(Json(
        json!({ "state": VaultState::Unlocked, "recovery_code": recovery_code }),
    ))
}

/// `POST /api/vault/unlock/passphrase`
pub async fn unlock_passphrase(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PassphraseBody>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let uid = &auth.user_id;
    let passphrase = Zeroizing::new(body.passphrase);
    state.keyring.check_attempts(uid)?;
    let unlockers = state.db.list_unlockers(uid).await?;
    let Some(row) = unlockers.iter().find(|u| u.kind == KIND_PASSPHRASE) else {
        return Err(AppError::BadRequest(
            "You haven't set a passphrase. Use your passkey or recovery code.".into(),
        ));
    };
    let params = KdfParams::decode(row.params.as_deref().unwrap_or_default())?;
    let stretched = state
        .keyring
        .argon2id(passphrase, row.salt.clone(), params)
        .await?;
    let kek = crypto::hkdf_key(stretched.as_ref(), &row.salt, INFO_PASSPHRASE);
    finish_unlock(&state, uid, row, &kek, "That passphrase isn't right.").await
}

#[derive(Deserialize)]
pub struct RecoveryBody {
    code: String,
}

/// `POST /api/vault/unlock/recovery`
pub async fn unlock_recovery(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<RecoveryBody>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let uid = &auth.user_id;
    let code = Zeroizing::new(body.code);
    let Some(bytes) = crypto::decode_recovery_code(&code) else {
        return Err(AppError::BadRequest(
            "That doesn't look like a recovery code: it has 32 letters and digits.".into(),
        ));
    };
    state.keyring.check_attempts(uid)?;
    let unlockers = state.db.list_unlockers(uid).await?;
    let Some(row) = unlockers.iter().find(|u| u.kind == KIND_RECOVERY) else {
        return Err(AppError::BadRequest(
            "There's no recovery code for this account.".into(),
        ));
    };
    let kek = crypto::hkdf_key(bytes.as_ref(), &row.salt, INFO_RECOVERY);
    finish_unlock(&state, uid, row, &kek, "That recovery code isn't right.").await
}

async fn finish_unlock(
    state: &AppState,
    uid: &str,
    row: &UnlockerRow,
    kek: &[u8; 32],
    wrong: &str,
) -> AppResult<Json<Value>> {
    let Some(key) = unwrap(row, kek) else {
        state.keyring.record_failure(uid);
        tracing::warn!(user = %uid, kind = %row.kind, "failed unlock attempt");
        return Err(AppError::BadRequest(wrong.into()));
    };
    state.keyring.clear_failures(uid);
    state.keyring.insert(uid, key);
    state.db.touch_unlocker(&row.id).await?;
    tracing::info!(user = %uid, kind = %row.kind, "unlocked vault");
    Ok(Json(json!({ "state": VaultState::Unlocked })))
}

/// `POST /api/vault/recovery`: replace the recovery code (needs the key in memory).
pub async fn new_recovery_code(
    State(state): State<AppState>,
    auth: AuthUser,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let key = key_for(&state, &auth.user_id).await?;
    let (u, code) = recovery_unlocker(&auth.user_id, &key.dek)?;
    state.db.replace_unlocker(&auth.user_id, &u).await?;
    Ok(Json(json!({ "recovery_code": code })))
}

// ---------------------------------------------------------------------------
// HTTP: passkeys with the PRF extension
// ---------------------------------------------------------------------------

/// What a passkey ceremony for the vault is doing.
pub enum PasskeyPurpose {
    /// Add this passkey as an unlocker, evaluating the PRF at `salt`.
    Enrol {
        passkey_id: String,
        salt: Vec<u8>,
    },
    Unlock,
}

#[derive(Deserialize)]
pub struct PasskeyStart {
    passkey_id: Option<String>,
}

/// `POST /api/vault/passkey/start`: with `passkey_id`, enrol that passkey;
/// without, unlock with any of the user's PRF passkeys.
pub async fn passkey_start(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PasskeyStart>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let uid = &auth.user_id;
    let passkeys = auth::decrypt_user_passkeys(&state, uid).await?;
    let unlockers = state.db.list_unlockers(uid).await?;

    let (purpose, allowed, prf) = match body.passkey_id {
        Some(pid) => {
            if vault_state(&state, uid).await? == VaultState::Locked {
                return Err(AppError::Locked(VaultState::Locked));
            }
            if unlockers
                .iter()
                .any(|u| u.passkey_id.as_deref() == Some(pid.as_str()))
            {
                return Err(AppError::Conflict(
                    "This passkey already unlocks your diary.".into(),
                ));
            }
            let pk = passkeys
                .iter()
                .find(|(r, _)| r.id == pid)
                .map(|(_, pk)| pk.clone())
                .ok_or(AppError::NotFound)?;
            let salt = crypto::random_secret::<32>().to_vec();
            let prf = json!({ "eval": { "first": b64(&salt) } });
            (
                PasskeyPurpose::Enrol {
                    passkey_id: pid,
                    salt,
                },
                vec![pk],
                prf,
            )
        }
        None => {
            let mut by_cred = serde_json::Map::new();
            let mut allowed = Vec::new();
            for u in unlockers.iter().filter(|u| u.kind == KIND_PRF) {
                if let Some((r, pk)) = passkeys
                    .iter()
                    .find(|(r, _)| Some(&r.id) == u.passkey_id.as_ref())
                {
                    by_cred.insert(r.id.clone(), json!({ "first": b64(&u.salt) }));
                    allowed.push(pk.clone());
                }
            }
            if allowed.is_empty() {
                return Err(AppError::BadRequest(
                    "None of your passkeys can unlock your diary. Use your passphrase or recovery code."
                        .into(),
                ));
            }
            (
                PasskeyPurpose::Unlock,
                allowed,
                json!({ "evalByCredential": by_cred }),
            )
        }
    };

    let (rcr, auth_state) = state
        .webauthn
        .start_passkey_authentication(&allowed)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("webauthn: {e}")))?;
    let mut options = serde_json::to_value(&rcr)?;
    options["publicKey"]["extensions"]["prf"] = prf;
    // Started from a button press, never from autofill.
    if let Some(o) = options.as_object_mut() {
        o.remove("mediation");
    }
    let challenge_id = state
        .ceremonies
        .put(Ceremony::Vault {
            user_id: uid.clone(),
            purpose,
            state: auth_state,
        })
        .await;
    Ok(Json(
        json!({ "challenge_id": challenge_id, "options": options }),
    ))
}

#[derive(Deserialize)]
pub struct PasskeyFinish {
    challenge_id: String,
    credential: PublicKeyCredential,
    /// `prf.results.first` from the browser, base64url. Missing if the
    /// passkey (or browser) doesn't support PRF.
    prf: Option<String>,
}

/// `POST /api/vault/passkey/finish`
pub async fn passkey_finish(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PasskeyFinish>,
) -> AppResult<Json<Value>> {
    auth.require_session()?;
    let uid = &auth.user_id;
    let Some(Ceremony::Vault {
        user_id,
        purpose,
        state: auth_state,
    }) = state.ceremonies.take(&body.challenge_id).await
    else {
        return Err(AppError::BadRequest(
            "That request expired. Please try again.".into(),
        ));
    };
    if &user_id != uid {
        return Err(AppError::Unauthorized);
    }

    let result = state
        .webauthn
        .finish_passkey_authentication(&body.credential, &auth_state)
        .map_err(|e| {
            tracing::warn!("vault passkey check failed: {e}");
            AppError::BadRequest("We couldn't verify that passkey.".into())
        })?;
    let cred_id = b64(result.cred_id().as_ref());
    auth::record_passkey_use(&state, &cred_id, &result).await?;

    let prf = Zeroizing::new(
        body.prf
            .as_deref()
            .and_then(unb64)
            .filter(|p| p.len() == 32)
            .ok_or_else(|| {
                AppError::BadRequest(
                    "This passkey or browser doesn't support the PRF extension, so it can't \
                     unlock your diary. Use a passphrase instead, or try another browser."
                        .into(),
                )
            })?,
    );

    match purpose {
        PasskeyPurpose::Enrol { passkey_id, salt } => {
            if cred_id != passkey_id {
                return Err(AppError::BadRequest(
                    "A different passkey answered. Please try again.".into(),
                ));
            }
            let kek = crypto::hkdf_key(&prf, &salt, INFO_PRF);
            let make = |dek: &[u8; 32]| {
                new_unlocker(uid, KIND_PRF, &kek, dek, salt, Some(passkey_id), None)
            };
            let recovery_code = with_dek_or_create(&state, uid, make, async |u| {
                Ok(state.db.insert_unlocker(uid, &u).await?)
            })
            .await?;
            tracing::info!(user = %uid, "added passkey unlocker");
            Ok(Json(
                json!({ "state": VaultState::Unlocked, "recovery_code": recovery_code }),
            ))
        }
        PasskeyPurpose::Unlock => {
            let unlockers = state.db.list_unlockers(uid).await?;
            let row = unlockers
                .iter()
                .find(|u| u.kind == KIND_PRF && u.passkey_id.as_deref() == Some(&cred_id))
                .ok_or_else(|| {
                    AppError::BadRequest("That passkey doesn't unlock your diary.".into())
                })?;
            let kek = crypto::hkdf_key(&prf, &row.salt, INFO_PRF);
            finish_unlock(
                &state,
                uid,
                row,
                &kek,
                "That passkey didn't produce the right key. If you set it up in another \
                 browser, try that one (some browsers differ for security keys), or use your \
                 passphrase or recovery code.",
            )
            .await
        }
    }
}

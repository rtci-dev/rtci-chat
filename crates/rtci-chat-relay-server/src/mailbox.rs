//! Hardened RCP-016 Sealed Sender Mailbox HTTP + WebSocket endpoints.
//!
//! Mounted ONLY in the relay profile (`!policy.signaling_only`, matching `mls_ds.rs`).
//!
//! Security & privacy invariants (RCP-016 §8):
//! - Unauthenticated `POST /v1/mailbox/{blinded_id}` submission: zero sender identity headers
//!   inspected or stored, zero IP / sender / target logging.
//! - Stateless outer `SealedEnvelope` wire validation (`<= 18,432` bytes) and constant-time
//!   optional `X-Delivery-Auth-Token` verification against up to 4 registered SHA-256 verifiers.
//! - Clamped `X-Message-TTL-Ms` in `[1 minute, 7 days]`.
//! - Two-phase receive (`GET /v1/mailbox/{blinded_id}` peek + `POST .../ack` delete & zeroize)
//!   as well as optional atomic drain (`GET /v1/mailbox/{blinded_id}?drain=1`).
//! - Optional encrypted-at-rest persistence via `SEALED_MAILBOX_PATH` + `SEALED_MAILBOX_KEY_HEX`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use rtci_chat_crypto::sealed_sender::{
    DeliveryAuthToken, DeliveryAuthVerifier, MAX_DELIVERY_AUTH_VERIFIERS, derive_blinded_mailbox_id,
};
use rtci_chat_protocol::address::PeerId;
use rtci_chat_protocol::relay_auth::{PEERS_AUTH_SCHEME, PeersRequest};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use tokio::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

use crate::challenge::RelayNames;
use crate::client_ip::{client_ip, limiter_key};
use crate::peers_auth::{PeersAuthError, authenticate};
use crate::rate_limit::RateLimiter;
use crate::sfu::{parse_hex32, unix_now_secs};
use crate::storage::{
    MAX_SEALED_ENVELOPE_BYTES, SealedMailboxConfig, SealedMailboxStore, SealedStorageError,
    SealedStoreOutcome,
};

/// Optional sender-anonymous spam-gating token header (`64` hex characters = 32 bytes).
pub const HEADER_DELIVERY_AUTH_TOKEN: &str = "x-delivery-auth-token";
/// Optional message TTL header in milliseconds, clamped to `[60_000, 604_800_000]`.
pub const HEADER_MESSAGE_TTL_MS: &str = "x-message-ttl-ms";
/// Optional owner capability header (`64` hex characters = 32-byte `MailboxKey`) proving ownership
/// of a blinded mailbox ID (`HMAC-SHA256(mailbox_key, "RCP-016-mailbox-id-v1" || peer_id)`).
/// Never stored or logged by the relay.
pub const HEADER_MAILBOX_KEY: &str = "x-mailbox-key";
/// Default per-IP sealed mailbox submission rate limit per minute.
pub const MAILBOX_SUBMIT_PER_MINUTE_PER_IP: u32 = 120;

/// One sealed envelope entry returned by `GET /v1/mailbox/{blinded_id}` or WS `mailbox_envelopes`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MailboxEnvelopeJson {
    /// Receipt identifier to pass back in `POST /v1/mailbox/{blinded_id}/ack` (`0` when drained).
    pub id: u64,
    /// Base64-encoded raw `SealedEnvelope` bytes.
    pub envelope_b64: String,
}

/// Response body for `GET /v1/mailbox/{blinded_id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxFetchResponse {
    pub envelopes: Vec<MailboxEnvelopeJson>,
    pub drained: bool,
}

/// Request body for `POST /v1/mailbox/{blinded_id}/ack`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxAckRequest {
    pub ids: Vec<u64>,
}

/// Response body for `POST /v1/mailbox/{blinded_id}/ack`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxAckResponse {
    pub acked: usize,
}

/// Request body for `PUT /v1/mailbox/{blinded_id}/verifiers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxVerifiersRequest {
    /// Up to 4 hex-encoded 32-byte `DeliveryAuthVerifier` digests (`[]` disables token gating).
    pub verifiers: Vec<String>,
}

/// Response body for `PUT /v1/mailbox/{blinded_id}/verifiers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxVerifiersResponse {
    pub count: usize,
}

/// Shared state for hardened sealed mailbox HTTP endpoints.
#[derive(Clone)]
pub struct MailboxState {
    pub store: Arc<Mutex<SealedMailboxStore>>,
    pub submit_limiter: Arc<RateLimiter<IpAddr>>,
    pub owner_limiter: Arc<RateLimiter<IpAddr>>,
    pub relay_names: Arc<RelayNames>,
    pub trusted_proxies: Arc<HashSet<IpAddr>>,
}

impl MailboxState {
    /// Construct mailbox handler state backed by `store`.
    pub fn new(
        store: Arc<Mutex<SealedMailboxStore>>,
        submit_limiter: Arc<RateLimiter<IpAddr>>,
        owner_limiter: Arc<RateLimiter<IpAddr>>,
        relay_names: Arc<RelayNames>,
        trusted_proxies: Arc<HashSet<IpAddr>>,
    ) -> Self {
        Self {
            store,
            submit_limiter,
            owner_limiter,
            relay_names,
            trusted_proxies,
        }
    }
}

/// Verify that an authenticated peer (`caller_peer_id`) owns `target` (a raw `PeerId` or a
/// blinded mailbox ID `HMAC-SHA256(mailbox_key, "RCP-016-mailbox-id-v1" || peer_id)`).
///
/// The supplied `mailbox_key_hex` is decoded into a zeroizing stack buffer and never stored
/// or logged. Because contacts only hold `mailbox_key` + `dest_peer_id` (not the recipient's
/// Ed25519 account key), only the true owner can both authenticate as `dest_peer_id` and
/// produce the matching `blinded_id`.
#[must_use]
pub fn verify_mailbox_owner(
    caller_peer_id: &[u8; 32],
    target: &[u8; 32],
    mailbox_key_hex: Option<&str>,
) -> bool {
    if bool::from(caller_peer_id.ct_eq(target)) {
        return true;
    }
    let Some(hex_str) = mailbox_key_hex else {
        return false;
    };
    let Some(key_bytes) = parse_hex32(hex_str.trim()) else {
        return false;
    };
    let key = Zeroizing::new(key_bytes);
    let derived = derive_blinded_mailbox_id(&key, caller_peer_id);
    bool::from(derived.ct_eq(target))
}

/// Open a [`SealedMailboxStore`] from `SEALED_MAILBOX_PATH` + `SEALED_MAILBOX_KEY_HEX` if
/// configured, or an in-memory store otherwise.
pub fn open_mailbox_store_from_env(now_ms: u64) -> Result<SealedMailboxStore, String> {
    let path = std::env::var("SEALED_MAILBOX_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let key_hex = std::env::var("SEALED_MAILBOX_KEY_HEX")
        .ok()
        .filter(|s| !s.trim().is_empty());
    match (path, key_hex) {
        (None, None) => Ok(SealedMailboxStore::new()),
        (Some(_), None) => Err(
            "SEALED_MAILBOX_PATH is set without SEALED_MAILBOX_KEY_HEX (64 hex chars required)"
                .into(),
        ),
        (None, Some(_)) => Err("SEALED_MAILBOX_KEY_HEX is set without SEALED_MAILBOX_PATH".into()),
        (Some(p), Some(mut k_hex)) => {
            let trimmed = k_hex.trim().to_owned();
            k_hex.zeroize();
            let mut key_bytes = parse_hex32(&trimmed)
                .ok_or_else(|| "SEALED_MAILBOX_KEY_HEX must be 64 hex characters".to_owned())?;
            let res = SealedMailboxStore::open_persistent(
                p,
                key_bytes,
                SealedMailboxConfig::default(),
                now_ms,
            )
            .map_err(|e| format!("failed to open persistent sealed mailbox: {e}"));
            key_bytes.zeroize();
            res
        }
    }
}

/// Build the hardened sealed mailbox HTTP router (`/v1/mailbox/{blinded_id}/*`).
///
/// MUST only be merged when `!policy.signaling_only`.
pub fn mailbox_router(state: MailboxState) -> Router {
    Router::new()
        .route(
            "/v1/mailbox/{blinded_id}",
            post({
                let st = state.clone();
                move |Path(blinded_id): Path<String>,
                      headers: HeaderMap,
                      ConnectInfo(addr): ConnectInfo<SocketAddr>,
                      body: Bytes| {
                    let st = st.clone();
                    async move { handle_mailbox_submit(st, blinded_id, headers, addr, body).await }
                }
            })
            .get({
                let st = state.clone();
                move |Path(blinded_id): Path<String>,
                      headers: HeaderMap,
                      ConnectInfo(addr): ConnectInfo<SocketAddr>,
                      query: Query<HashMap<String, String>>| {
                    let st = st.clone();
                    async move { handle_mailbox_fetch(st, blinded_id, headers, addr, query).await }
                }
            }),
        )
        .route(
            "/v1/mailbox/{blinded_id}/ack",
            post({
                let st = state.clone();
                move |Path(blinded_id): Path<String>,
                      headers: HeaderMap,
                      ConnectInfo(addr): ConnectInfo<SocketAddr>,
                      Json(body): Json<MailboxAckRequest>| {
                    let st = st.clone();
                    async move { handle_mailbox_ack(st, blinded_id, headers, addr, body).await }
                }
            }),
        )
        .route(
            "/v1/mailbox/{blinded_id}/verifiers",
            put({
                let st = state.clone();
                move |Path(blinded_id): Path<String>,
                      headers: HeaderMap,
                      ConnectInfo(addr): ConnectInfo<SocketAddr>,
                      Json(body): Json<MailboxVerifiersRequest>| {
                    let st = st.clone();
                    async move {
                        handle_mailbox_set_verifiers(st, blinded_id, headers, addr, body).await
                    }
                }
            }),
        )
        // Allow checking mailbox existence/limits without hitting Axum's 2 MiB default while still
        // returning 413 for envelopes > MAX_SEALED_ENVELOPE_BYTES inside our handler.
        .route(
            "/v1/mailbox",
            get(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
}

async fn handle_mailbox_submit(
    state: MailboxState,
    blinded_id_hex: String,
    headers: HeaderMap,
    addr: SocketAddr,
    body: Bytes,
) -> Response {
    // Rate-limit without logging IP, sender, or target (RCP-016-MUST-017).
    let ip = limiter_key(client_ip(addr.ip(), &headers, &state.trusted_proxies));
    if state.submit_limiter.is_limited(&ip) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }

    let Some(target) = parse_hex32(&blinded_id_hex) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    if body.len() > MAX_SEALED_ENVELOPE_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }

    // Parse optional X-Delivery-Auth-Token header (64 hex chars = 32 bytes).
    let auth_token = if let Some(val) = headers.get(HEADER_DELIVERY_AUTH_TOKEN) {
        let Ok(s) = val.to_str() else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Some(bytes) = parse_hex32(s.trim()) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        Some(DeliveryAuthToken::from_bytes(bytes))
    } else {
        None
    };

    // Parse optional X-Message-TTL-Ms header (clamped to [1m, 7d] by SealedMailboxStore).
    let ttl_ms = if let Some(val) = headers.get(HEADER_MESSAGE_TTL_MS) {
        let Ok(s) = val.to_str() else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Ok(ms) = s.trim().parse::<u64>() else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        Some(ms)
    } else {
        None
    };

    let now_ms = unix_now_ms();
    let res =
        state
            .store
            .lock()
            .await
            .submit(target, body.to_vec(), auth_token.as_ref(), ttl_ms, now_ms);

    match res {
        Ok(SealedStoreOutcome::Stored) => StatusCode::ACCEPTED.into_response(),
        Ok(SealedStoreOutcome::Unauthorized) => StatusCode::UNAUTHORIZED.into_response(),
        Ok(SealedStoreOutcome::InvalidEnvelope) => StatusCode::BAD_REQUEST.into_response(),
        Ok(SealedStoreOutcome::TooLarge) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Ok(SealedStoreOutcome::Full) => StatusCode::INSUFFICIENT_STORAGE.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn mailbox_auth_refusal(e: PeersAuthError) -> Response {
    let reason = match e {
        PeersAuthError::Missing => "authentication required",
        PeersAuthError::Malformed => "malformed authorization",
        PeersAuthError::WrongRelay => "signed for another relay name",
        PeersAuthError::Stale => "stale or future timestamp",
        PeersAuthError::BadSignature => "signature verification failed",
    };
    (
        StatusCode::UNAUTHORIZED,
        [(axum::http::header::WWW_AUTHENTICATE, PEERS_AUTH_SCHEME)],
        reason,
    )
        .into_response()
}

/// Authenticate a mailbox owner HTTP request (`PeersAuthorization` + ownership proof over
/// `target`, rate-limited per client IP).
fn authenticate_mailbox_owner(
    state: &MailboxState,
    headers: &HeaderMap,
    addr: SocketAddr,
    target: &[u8; 32],
    request: PeersRequest,
) -> Result<(), Response> {
    let ip = limiter_key(client_ip(addr.ip(), headers, &state.trusted_proxies));
    if state.owner_limiter.is_limited(&ip) {
        return Err(StatusCode::TOO_MANY_REQUESTS.into_response());
    }
    let auth_header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let key = authenticate(auth_header, request, &state.relay_names, unix_now_secs())
        .map_err(mailbox_auth_refusal)?;
    let caller_peer_id = PeerId::from_public_key(&key).0;
    let mailbox_key_hex = headers
        .get(HEADER_MAILBOX_KEY)
        .and_then(|v| v.to_str().ok());
    if !verify_mailbox_owner(&caller_peer_id, target, mailbox_key_hex) {
        return Err((StatusCode::FORBIDDEN, "mailbox ownership proof failed").into_response());
    }
    Ok(())
}

async fn handle_mailbox_fetch(
    state: MailboxState,
    blinded_id_hex: String,
    headers: HeaderMap,
    addr: SocketAddr,
    query: Query<HashMap<String, String>>,
) -> Response {
    let Some(target) = parse_hex32(&blinded_id_hex) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if let Err(resp) = authenticate_mailbox_owner(
        &state,
        &headers,
        addr,
        &target,
        PeersRequest::MailboxFetch(target),
    ) {
        return resp;
    }
    let drain = query
        .get("drain")
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));
    let now_ms = unix_now_ms();

    let mut guard = state.store.lock().await;
    if drain {
        match guard.fetch(&target, now_ms) {
            Ok(items) => {
                let envelopes = items
                    .into_iter()
                    .map(|raw| MailboxEnvelopeJson {
                        id: 0,
                        envelope_b64: base64::engine::general_purpose::STANDARD.encode(&*raw),
                    })
                    .collect();
                (
                    StatusCode::OK,
                    Json(MailboxFetchResponse {
                        envelopes,
                        drained: true,
                    }),
                )
                    .into_response()
            }
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    } else {
        match guard.peek_with_ids(&target, now_ms) {
            Ok(items) => {
                let envelopes = items
                    .into_iter()
                    .map(|(id, raw)| MailboxEnvelopeJson {
                        id,
                        envelope_b64: base64::engine::general_purpose::STANDARD.encode(&*raw),
                    })
                    .collect();
                (
                    StatusCode::OK,
                    Json(MailboxFetchResponse {
                        envelopes,
                        drained: false,
                    }),
                )
                    .into_response()
            }
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
}

async fn handle_mailbox_ack(
    state: MailboxState,
    blinded_id_hex: String,
    headers: HeaderMap,
    addr: SocketAddr,
    body: MailboxAckRequest,
) -> Response {
    let Some(target) = parse_hex32(&blinded_id_hex) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if let Err(resp) = authenticate_mailbox_owner(
        &state,
        &headers,
        addr,
        &target,
        PeersRequest::MailboxAck(target),
    ) {
        return resp;
    }
    match state.store.lock().await.ack(&target, &body.ids) {
        Ok(acked) => (StatusCode::OK, Json(MailboxAckResponse { acked })).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn handle_mailbox_set_verifiers(
    state: MailboxState,
    blinded_id_hex: String,
    headers: HeaderMap,
    addr: SocketAddr,
    body: MailboxVerifiersRequest,
) -> Response {
    let Some(target) = parse_hex32(&blinded_id_hex) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if let Err(resp) = authenticate_mailbox_owner(
        &state,
        &headers,
        addr,
        &target,
        PeersRequest::MailboxVerifiers(target),
    ) {
        return resp;
    }
    let Some(verifiers) = parse_verifiers(&body.verifiers) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let count = verifiers.len();
    match state
        .store
        .lock()
        .await
        .set_auth_verifiers(target, verifiers)
    {
        Ok(()) => (StatusCode::OK, Json(MailboxVerifiersResponse { count })).into_response(),
        Err(SealedStorageError::TooManyVerifiers { .. }) => StatusCode::BAD_REQUEST.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Parse up to [`MAX_DELIVERY_AUTH_VERIFIERS`] hex-encoded 32-byte verifier digests.
pub fn parse_verifiers(hex_list: &[String]) -> Option<Vec<DeliveryAuthVerifier>> {
    if hex_list.len() > MAX_DELIVERY_AUTH_VERIFIERS {
        return None;
    }
    let mut out = Vec::with_capacity(hex_list.len());
    for h in hex_list {
        let bytes = parse_hex32(h)?;
        out.push(DeliveryAuthVerifier::from_bytes(bytes));
    }
    Some(out)
}

/// Current Unix epoch time in milliseconds.
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

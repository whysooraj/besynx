use crypto::{
    verify_noise_binding, Identity, NoiseHandshake, NoiseRole, NoiseTransport, MAX_NOISE_PACKET_LEN,
};
use protocol::{CookieEvent, HistoryItem, PeerMessage, TabItem};
use sqlx::{Row, SqlitePool};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

pub const MAX_PEER_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_SYNC_BATCH_SIZE: u32 = 1000;

pub type ExtensionTxMap =
    Arc<Mutex<HashMap<String, mpsc::UnboundedSender<axum::extract::ws::Message>>>>;

#[derive(Clone)]
pub struct P2pContext {
    pub db: SqlitePool,
    pub identity: Arc<Identity>,
    pub device_id: String,
    pub extension_txs: ExtensionTxMap,
    pub active_peers: Arc<Mutex<HashSet<String>>>,
    pub sync_interval: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    pub device_id: String,
    pub public_key_hex: String,
}

struct ActivePeerGuard {
    active_peers: Arc<Mutex<HashSet<String>>>,
    key: String,
}

impl ActivePeerGuard {
    fn try_acquire(active_peers: Arc<Mutex<HashSet<String>>>, key: String) -> Option<Self> {
        let mut guard = active_peers.lock().unwrap();
        if guard.insert(key.clone()) {
            drop(guard);
            Some(Self { active_peers, key })
        } else {
            None
        }
    }
}

impl Drop for ActivePeerGuard {
    fn drop(&mut self) {
        self.active_peers.lock().unwrap().remove(&self.key);
    }
}

pub struct NoiseStream<S> {
    inner: S,
    transport: NoiseTransport,
}

impl<S: AsyncRead + AsyncWrite + Unpin> NoiseStream<S> {
    /// Performs the 3-message Noise_XX_25519_ChaChaPoly_BLAKE2s handshake as initiator.
    pub async fn connect_initiator(mut stream: S) -> Result<Self, String> {
        let mut hs = NoiseHandshake::new_initiator()?;

        let msg1 = hs.write_message(&[])?;
        write_frame(&mut stream, &msg1).await?;

        let msg2 = read_frame(&mut stream)
            .await?
            .ok_or_else(|| "Peer closed connection during Noise handshake (msg2)".to_string())?;
        hs.read_message(&msg2)?;

        let msg3 = hs.write_message(&[])?;
        write_frame(&mut stream, &msg3).await?;

        let transport = hs.into_transport()?;
        Ok(Self {
            inner: stream,
            transport,
        })
    }

    /// Performs the 3-message Noise_XX_25519_ChaChaPoly_BLAKE2s handshake as responder.
    pub async fn accept_responder(mut stream: S) -> Result<Self, String> {
        let mut hs = NoiseHandshake::new_responder()?;

        let msg1 = read_frame(&mut stream)
            .await?
            .ok_or_else(|| "Peer closed connection during Noise handshake (msg1)".to_string())?;
        hs.read_message(&msg1)?;

        let msg2 = hs.write_message(&[])?;
        write_frame(&mut stream, &msg2).await?;

        let msg3 = read_frame(&mut stream)
            .await?
            .ok_or_else(|| "Peer closed connection during Noise handshake (msg3)".to_string())?;
        hs.read_message(&msg3)?;

        let transport = hs.into_transport()?;
        Ok(Self {
            inner: stream,
            transport,
        })
    }

    pub fn handshake_hash(&self) -> &[u8] {
        self.transport.handshake_hash()
    }

    pub async fn send_bytes(&mut self, plaintext: &[u8]) -> Result<(), String> {
        if plaintext.len() > MAX_PEER_MESSAGE_BYTES {
            return Err("Outgoing P2P message exceeds maximum size".to_string());
        }
        let frames = self.transport.encrypt_message(plaintext)?;
        for frame in frames {
            write_frame(&mut self.inner, &frame).await?;
        }
        Ok(())
    }

    pub async fn recv_bytes(&mut self) -> Result<Option<Vec<u8>>, String> {
        let mut assembled = Vec::new();
        loop {
            let Some(frame) = read_frame(&mut self.inner).await? else {
                if assembled.is_empty() {
                    return Ok(None);
                }
                return Err("Peer closed connection mid-message".to_string());
            };
            let (is_final, chunk) = self.transport.decrypt_frame(&frame)?;
            if assembled.len().saturating_add(chunk.len()) > MAX_PEER_MESSAGE_BYTES {
                return Err("Incoming P2P message exceeds maximum size".to_string());
            }
            assembled.extend_from_slice(&chunk);
            if is_final {
                return Ok(Some(assembled));
            }
        }
    }

    pub async fn send_message(&mut self, msg: &PeerMessage) -> Result<(), String> {
        let payload =
            serde_json::to_vec(msg).map_err(|e| format!("Failed to serialize PeerMessage: {e}"))?;
        self.send_bytes(&payload).await
    }

    pub async fn recv_message(&mut self) -> Result<Option<PeerMessage>, String> {
        let Some(bytes) = self.recv_bytes().await? else {
            return Ok(None);
        };
        let msg = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Failed to deserialize PeerMessage: {e}"))?;
        Ok(Some(msg))
    }
}

async fn write_frame<S: AsyncWrite + Unpin>(stream: &mut S, frame: &[u8]) -> Result<(), String> {
    if frame.is_empty() || frame.len() > MAX_NOISE_PACKET_LEN {
        return Err(format!("Invalid Noise wire frame length: {}", frame.len()));
    }
    let len_bytes = (frame.len() as u16).to_be_bytes();
    stream
        .write_all(&len_bytes)
        .await
        .map_err(|e| format!("Failed to write frame length: {e}"))?;
    stream
        .write_all(frame)
        .await
        .map_err(|e| format!("Failed to write frame body: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("Failed to flush frame: {e}"))?;
    Ok(())
}

async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Option<Vec<u8>>, String> {
    let mut len_buf = [0u8; 2];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(format!("Failed to read frame length: {e}")),
    }
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err("Empty Noise wire frame".to_string());
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("Failed to read frame body: {e}"))?;
    Ok(Some(buf))
}

/// Checks whether a `(device_id, public_key)` pair corresponds to a trusted paired device.
/// Rejects key substitution where a known `device_id` presents a different public key.
pub async fn verify_paired_peer_db(
    db: &SqlitePool,
    device_id: &str,
    pubkey_bytes: &[u8; 32],
) -> Result<Option<String>, String> {
    if let Some(row) = sqlx::query("SELECT id, public_key FROM devices WHERE id = ?")
        .bind(device_id)
        .fetch_optional(db)
        .await
        .map_err(|e| format!("Database error checking peer by id: {e}"))?
    {
        let stored_key: Vec<u8> = row.get("public_key");
        if stored_key.as_slice() != pubkey_bytes {
            return Err(format!(
                "Public key mismatch for paired device_id '{}'",
                device_id
            ));
        }
        let id: String = row.get("id");
        return Ok(Some(id));
    }

    if let Some(row) = sqlx::query("SELECT id FROM devices WHERE public_key = ?")
        .bind(pubkey_bytes.as_slice())
        .fetch_optional(db)
        .await
        .map_err(|e| format!("Database error checking peer by public_key: {e}"))?
    {
        let id: String = row.get("id");
        return Ok(Some(id));
    }

    Ok(None)
}

pub async fn is_paired_device(db: &SqlitePool, device_id: &str, pubkey_hex: &str) -> bool {
    let Ok(bytes) = hex::decode(pubkey_hex) else {
        return false;
    };
    let Ok(arr): Result<[u8; 32], _> = bytes.try_into() else {
        return false;
    };
    matches!(
        verify_paired_peer_db(db, device_id, &arr).await,
        Ok(Some(_))
    )
}

/// Performs mutual Ed25519 identity authentication inside the encrypted Noise transport,
/// cryptographically binding both peers' persistent Ed25519 keys to the Noise handshake hash.
pub async fn authenticate_peer<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut NoiseStream<S>,
    role: NoiseRole,
    ctx: &P2pContext,
) -> Result<AuthenticatedPeer, String> {
    let sig = ctx
        .identity
        .sign_noise_binding(role, stream.handshake_hash(), &ctx.device_id);
    let local_auth = PeerMessage::PeerAuth {
        device_id: ctx.device_id.clone(),
        public_key_hex: ctx.identity.public_key_hex(),
        signature_hex: hex::encode(sig.to_bytes()),
    };

    let remote_msg = match role {
        NoiseRole::Initiator => {
            stream.send_message(&local_auth).await?;
            stream
                .recv_message()
                .await?
                .ok_or_else(|| "Responder closed connection before PeerAuth".to_string())?
        }
        NoiseRole::Responder => {
            // Verify initiator BEFORE sending our own identity to avoid leaking it to LAN scanners.
            let msg = stream
                .recv_message()
                .await?
                .ok_or_else(|| "Initiator closed connection before PeerAuth".to_string())?;
            let verified =
                verify_remote_auth(msg, role.opposite(), stream.handshake_hash(), ctx).await?;
            stream.send_message(&local_auth).await?;
            return Ok(verified);
        }
    };

    verify_remote_auth(remote_msg, role.opposite(), stream.handshake_hash(), ctx).await
}

async fn verify_remote_auth(
    msg: PeerMessage,
    remote_role: NoiseRole,
    handshake_hash: &[u8],
    ctx: &P2pContext,
) -> Result<AuthenticatedPeer, String> {
    let (remote_device_id, remote_pubkey_hex, remote_sig_hex) = match msg {
        PeerMessage::PeerAuth {
            device_id,
            public_key_hex,
            signature_hex,
        } => (device_id, public_key_hex, signature_hex),
        _ => return Err("Expected PeerAuth as first encrypted message".to_string()),
    };

    if remote_device_id.is_empty() {
        return Err("Peer sent empty device_id".to_string());
    }
    if remote_device_id == ctx.device_id {
        return Err("Refusing self-connection (matching device_id)".to_string());
    }

    let pubkey_vec = hex::decode(&remote_pubkey_hex)
        .map_err(|_| "Invalid hex in peer public_key_hex".to_string())?;
    let pubkey_arr: [u8; 32] = pubkey_vec
        .try_into()
        .map_err(|_| "Peer public key must be 32 bytes".to_string())?;

    if pubkey_arr == ctx.identity.public_key().to_bytes() {
        return Err("Refusing self-connection (matching Ed25519 public key)".to_string());
    }

    let sig_vec = hex::decode(&remote_sig_hex)
        .map_err(|_| "Invalid hex in peer signature_hex".to_string())?;
    let sig_arr: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "Peer signature must be 64 bytes".to_string())?;

    let canonical_device_id = verify_paired_peer_db(&ctx.db, &remote_device_id, &pubkey_arr)
        .await?
        .ok_or_else(|| format!("Peer device '{}' is not paired", remote_device_id))?;

    if !verify_noise_binding(
        &pubkey_arr,
        remote_role,
        handshake_hash,
        &remote_device_id,
        &sig_arr,
    ) {
        return Err(format!(
            "Invalid Ed25519 Noise binding signature from peer '{}'",
            remote_device_id
        ));
    }

    let now = chrono::Utc::now().timestamp_millis();
    let _ = sqlx::query("UPDATE devices SET last_seen = ? WHERE id = ?")
        .bind(now)
        .bind(&canonical_device_id)
        .execute(&ctx.db)
        .await;

    Ok(AuthenticatedPeer {
        device_id: canonical_device_id,
        public_key_hex: hex::encode(pubkey_arr),
    })
}

pub async fn start_p2p_listener(
    bind_addr: SocketAddr,
    ctx: P2pContext,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("Failed to bind P2P listener on {}: {}", bind_addr, e))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed to query P2P local_addr: {}", e))?;
    tracing::info!("P2P Noise-encrypted listener active on {}", local_addr);

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((tcp, remote_addr)) => {
                            let peer_ctx = ctx.clone();
                            let peer_shutdown = shutdown.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_inbound_connection(tcp, peer_ctx, peer_shutdown).await {
                                    tracing::warn!("Inbound P2P connection from {} failed: {}", remote_addr, e);
                                }
                            });
                        }
                        Err(e) => {
                            tracing::error!("P2P accept error: {}", e);
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
    });

    Ok((local_addr, handle))
}

async fn handle_inbound_connection(
    tcp: TcpStream,
    ctx: P2pContext,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let mut stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, NoiseStream::accept_responder(tcp))
        .await
        .map_err(|_| "Timed out during inbound Noise handshake".to_string())??;

    let peer = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        authenticate_peer(&mut stream, NoiseRole::Responder, &ctx),
    )
    .await
    .map_err(|_| "Timed out during inbound peer authentication".to_string())??;

    tracing::info!(
        "Inbound P2P peer {} authenticated over Noise_XX",
        peer.device_id
    );
    run_authenticated_session(stream, peer, ctx, shutdown).await
}

pub async fn connect_to_peer(
    addr: SocketAddr,
    ctx: P2pContext,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let tcp = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("Timed out connecting to peer at {}", addr))?
        .map_err(|e| format!("TCP connect to {} failed: {}", addr, e))?;

    let mut stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, NoiseStream::connect_initiator(tcp))
        .await
        .map_err(|_| format!("Timed out during outbound Noise handshake with {}", addr))??;

    let peer = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        authenticate_peer(&mut stream, NoiseRole::Initiator, &ctx),
    )
    .await
    .map_err(|_| format!("Timed out during outbound authentication with {}", addr))??;

    tracing::info!(
        "Outbound P2P peer {} ({}) authenticated over Noise_XX",
        peer.device_id,
        addr
    );
    run_authenticated_session(stream, peer, ctx, shutdown).await
}

pub async fn run_authenticated_session<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: NoiseStream<S>,
    peer: AuthenticatedPeer,
    ctx: P2pContext,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let Some(_guard) =
        ActivePeerGuard::try_acquire(ctx.active_peers.clone(), peer.public_key_hex.clone())
    else {
        tracing::debug!(
            "Skipping duplicate P2P session for already-connected peer {}",
            peer.device_id
        );
        return Ok(());
    };

    send_sync_requests(&mut stream, &peer.device_id, &ctx.db).await?;

    let mut sync_tick = tokio::time::interval(ctx.sync_interval);
    sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // First tick fires immediately; consume it because we already sent initial sync requests.
    sync_tick.tick().await;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = sync_tick.tick() => {
                send_sync_requests(&mut stream, &peer.device_id, &ctx.db).await?;
            }
            incoming = stream.recv_message() => {
                match incoming? {
                    Some(msg) => {
                        handle_peer_message(&mut stream, msg, &peer, &ctx).await?;
                    }
                    None => break,
                }
            }
        }
    }

    tracing::info!("P2P session with {} ended", peer.device_id);
    Ok(())
}

async fn send_sync_requests<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut NoiseStream<S>,
    peer_device_id: &str,
    db: &SqlitePool,
) -> Result<(), String> {
    let last_history_ts: i64 =
        sqlx::query_scalar::<_, Option<i64>>("SELECT MAX(timestamp) FROM history WHERE device = ?")
            .bind(peer_device_id)
            .fetch_one(db)
            .await
            .map_err(|e| format!("Failed to query last history timestamp: {e}"))?
            .unwrap_or(0);

    stream
        .send_message(&PeerMessage::SyncRequest {
            last_timestamp: last_history_ts,
        })
        .await?;

    let last_cookie_ts: i64 =
        sqlx::query_scalar::<_, Option<i64>>("SELECT MAX(timestamp) FROM cookies WHERE device = ?")
            .bind(peer_device_id)
            .fetch_one(db)
            .await
            .map_err(|e| format!("Failed to query last cookie timestamp: {e}"))?
            .unwrap_or(0);

    stream
        .send_message(&PeerMessage::CookiesSyncRequest {
            last_timestamp: last_cookie_ts,
        })
        .await?;

    stream.send_message(&PeerMessage::TabsSyncRequest).await?;
    Ok(())
}

async fn handle_peer_message<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut NoiseStream<S>,
    msg: PeerMessage,
    peer: &AuthenticatedPeer,
    ctx: &P2pContext,
) -> Result<(), String> {
    match msg {
        PeerMessage::SyncRequest { last_timestamp } => {
            let rows = sqlx::query(
                "SELECT uuid, url, normalized_url, title, timestamp, browser, device, hash, visit_type
                 FROM history WHERE timestamp > ? ORDER BY timestamp ASC LIMIT ?",
            )
            .bind(last_timestamp)
            .bind(DEFAULT_SYNC_BATCH_SIZE)
            .fetch_all(&ctx.db)
            .await
            .map_err(|e| format!("Failed to read history for sync: {e}"))?;

            let visits: Vec<HistoryItem> = rows
                .into_iter()
                .map(|row| {
                    let raw_device: String = row.get("device");
                    let device = if raw_device == "local" {
                        ctx.device_id.clone()
                    } else {
                        raw_device
                    };
                    HistoryItem {
                        uuid: row.get("uuid"),
                        url: row.get("url"),
                        normalized_url: row.get("normalized_url"),
                        title: row.get("title"),
                        timestamp: row.get("timestamp"),
                        browser: row.get("browser"),
                        device,
                        hash: row.get("hash"),
                        visit_type: row.get("visit_type"),
                    }
                })
                .collect();

            stream
                .send_message(&PeerMessage::SyncData { visits })
                .await?;
        }
        PeerMessage::SyncData { visits } => {
            let count = visits.len();
            if count > 0 {
                let mut tx = ctx
                    .db
                    .begin()
                    .await
                    .map_err(|e| format!("Failed to begin history sync tx: {e}"))?;
                for visit in visits {
                    let device = if visit.device == "local" || visit.device.is_empty() {
                        peer.device_id.clone()
                    } else {
                        visit.device
                    };
                    sqlx::query(
                        "INSERT OR REPLACE INTO history (uuid, url, normalized_url, title, timestamp, browser, device, hash, visit_type)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&visit.uuid)
                    .bind(&visit.url)
                    .bind(&visit.normalized_url)
                    .bind(&visit.title)
                    .bind(visit.timestamp)
                    .bind(&visit.browser)
                    .bind(&device)
                    .bind(&visit.hash)
                    .bind(&visit.visit_type)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("Failed to store synced history visit: {e}"))?;

                    sqlx::query(
                        "INSERT OR REPLACE INTO event_log (uuid, operation, timestamp, vector_clock, device)
                         VALUES (?, ?, ?, ?, ?)",
                    )
                    .bind(&visit.uuid)
                    .bind("VisitedAdded")
                    .bind(visit.timestamp)
                    .bind("{}")
                    .bind(&device)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("Failed to store synced event_log: {e}"))?;
                }
                tx.commit()
                    .await
                    .map_err(|e| format!("Failed to commit history sync tx: {e}"))?;

                stream
                    .send_message(&PeerMessage::SyncAck {
                        kind: "history".to_string(),
                        count,
                    })
                    .await?;
            }
        }
        PeerMessage::CookiesSyncRequest { last_timestamp } => {
            let rows = sqlx::query(
                "SELECT domain, name, value, path, secure, http_only, expiration_date, same_site, timestamp
                 FROM cookies WHERE timestamp > ? ORDER BY timestamp ASC LIMIT ?",
            )
            .bind(last_timestamp)
            .bind(DEFAULT_SYNC_BATCH_SIZE)
            .fetch_all(&ctx.db)
            .await
            .map_err(|e| format!("Failed to read cookies for sync: {e}"))?;

            let cookies: Vec<CookieEvent> = rows
                .into_iter()
                .map(|row| {
                    let domain: String = row.get("domain");
                    let name: String = row.get("name");
                    let path: String = row.get("path");
                    CookieEvent {
                        id: format!("{}:{}:{}", domain, name, path),
                        event: "cookie_changed".to_string(),
                        domain,
                        name,
                        value: row.get("value"),
                        path,
                        secure: row.get("secure"),
                        http_only: row.get("http_only"),
                        expiration_date: row.get("expiration_date"),
                        same_site: row.get("same_site"),
                        timestamp: row.get("timestamp"),
                    }
                })
                .collect();

            stream
                .send_message(&PeerMessage::CookiesSyncData { cookies })
                .await?;
        }
        PeerMessage::CookiesSyncData { cookies } => {
            let mut applied = 0usize;
            let mut applied_cookies = Vec::new();
            if !cookies.is_empty() {
                let mut tx = ctx
                    .db
                    .begin()
                    .await
                    .map_err(|e| format!("Failed to begin cookies sync tx: {e}"))?;

                for cookie in cookies {
                    let existing_ts: Option<i64> = sqlx::query_scalar(
                        "SELECT timestamp FROM cookies WHERE domain = ? AND name = ? AND path = ?",
                    )
                    .bind(&cookie.domain)
                    .bind(&cookie.name)
                    .bind(&cookie.path)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| format!("Failed to check existing cookie: {e}"))?;

                    if existing_ts.is_some_and(|ts| ts >= cookie.timestamp) {
                        continue;
                    }

                    sqlx::query(
                        "INSERT OR REPLACE INTO cookies (domain, name, value, path, secure, http_only, expiration_date, same_site, device, timestamp)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&cookie.domain)
                    .bind(&cookie.name)
                    .bind(&cookie.value)
                    .bind(&cookie.path)
                    .bind(cookie.secure)
                    .bind(cookie.http_only)
                    .bind(cookie.expiration_date)
                    .bind(&cookie.same_site)
                    .bind(&peer.device_id)
                    .bind(cookie.timestamp)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("Failed to store synced cookie: {e}"))?;

                    applied += 1;
                    applied_cookies.push(cookie);
                }

                tx.commit()
                    .await
                    .map_err(|e| format!("Failed to commit cookies sync tx: {e}"))?;
            }

            for cookie in applied_cookies {
                if let Ok(json) = serde_json::to_string(&cookie) {
                    let broadcast_msg = axum::extract::ws::Message::Text(json);
                    let txs = ctx.extension_txs.lock().unwrap();
                    for tx in txs.values() {
                        let _ = tx.send(broadcast_msg.clone());
                    }
                }
            }

            if applied > 0 {
                stream
                    .send_message(&PeerMessage::SyncAck {
                        kind: "cookies".to_string(),
                        count: applied,
                    })
                    .await?;
            }
        }
        PeerMessage::TabsSyncRequest => {
            let rows = sqlx::query(
                "SELECT device_id, tab_id, url, title, favicon, window_id, active, pinned, last_active_at
                 FROM tabs ORDER BY last_active_at DESC",
            )
            .fetch_all(&ctx.db)
            .await
            .map_err(|e| format!("Failed to read tabs for sync: {e}"))?;

            let tabs: Vec<TabItem> = rows
                .into_iter()
                .map(|row| {
                    let raw_device: String = row.get("device_id");
                    let device_id = if raw_device == "local" {
                        ctx.device_id.clone()
                    } else {
                        raw_device
                    };
                    TabItem {
                        device_id,
                        tab_id: row.get("tab_id"),
                        url: row.get("url"),
                        title: row.get("title"),
                        favicon: row.get("favicon"),
                        window_id: row.get("window_id"),
                        active: row.get("active"),
                        pinned: row.get("pinned"),
                        last_active_at: row.get("last_active_at"),
                    }
                })
                .collect();

            stream
                .send_message(&PeerMessage::TabsSyncData { tabs })
                .await?;
        }
        PeerMessage::TabsSyncData { tabs } => {
            let mut applied = 0usize;
            if !tabs.is_empty() {
                let mut tx = ctx
                    .db
                    .begin()
                    .await
                    .map_err(|e| format!("Failed to begin tabs sync tx: {e}"))?;
                for tab in tabs {
                    let device_id = if tab.device_id == "local" || tab.device_id.is_empty() {
                        peer.device_id.clone()
                    } else {
                        tab.device_id
                    };
                    if device_id == ctx.device_id {
                        continue;
                    }
                    sqlx::query(
                        "INSERT OR REPLACE INTO tabs (device_id, tab_id, url, title, favicon, window_id, active, pinned, last_active_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&device_id)
                    .bind(tab.tab_id)
                    .bind(&tab.url)
                    .bind(&tab.title)
                    .bind(&tab.favicon)
                    .bind(tab.window_id)
                    .bind(tab.active)
                    .bind(tab.pinned)
                    .bind(tab.last_active_at)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("Failed to store synced tab: {e}"))?;
                    applied += 1;
                }
                tx.commit()
                    .await
                    .map_err(|e| format!("Failed to commit tabs sync tx: {e}"))?;
            }
            if applied > 0 {
                stream
                    .send_message(&PeerMessage::SyncAck {
                        kind: "tabs".to_string(),
                        count: applied,
                    })
                    .await?;
            }
        }
        PeerMessage::SyncAck { kind, count } => {
            tracing::debug!(
                "Peer {} acknowledged {} synced {} records",
                peer.device_id,
                count,
                kind
            );
        }
        PeerMessage::Ping => {
            stream.send_message(&PeerMessage::Pong).await?;
        }
        PeerMessage::Pong => {}
        PeerMessage::PeerAuth { .. } => {
            return Err("Unexpected PeerAuth inside already-authenticated session".to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    async fn setup_test_ctx(device_id: &str) -> P2pContext {
        let db = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        P2pContext {
            db,
            identity: Arc::new(Identity::generate()),
            device_id: device_id.to_string(),
            extension_txs: Arc::new(Mutex::new(HashMap::new())),
            active_peers: Arc::new(Mutex::new(HashSet::new())),
            sync_interval: Duration::from_secs(60),
        }
    }

    async fn pair_peer(db: &SqlitePool, peer_id: &str, peer_identity: &Identity) {
        let pubkey = peer_identity.public_key().to_bytes();
        sqlx::query(
            "INSERT OR REPLACE INTO devices (id, name, public_key, last_seen) VALUES (?, ?, ?, ?)",
        )
        .bind(peer_id)
        .bind(peer_id)
        .bind(&pubkey[..])
        .bind(1000i64)
        .execute(db)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_noise_handshake_and_mutual_auth_happy_path() {
        let ctx_a = setup_test_ctx("peer-a").await;
        let ctx_b = setup_test_ctx("peer-b").await;
        pair_peer(&ctx_a.db, "peer-b", &ctx_b.identity).await;
        pair_peer(&ctx_b.db, "peer-a", &ctx_a.identity).await;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn({
            let ctx_b = ctx_b.clone();
            async move {
                let mut stream = NoiseStream::accept_responder(server_io).await.unwrap();
                let peer = authenticate_peer(&mut stream, NoiseRole::Responder, &ctx_b)
                    .await
                    .unwrap();
                assert_eq!(peer.device_id, "peer-a");
                let msg = stream.recv_message().await.unwrap().unwrap();
                assert_eq!(msg, PeerMessage::Ping);
                stream.send_message(&PeerMessage::Pong).await.unwrap();
            }
        });

        let mut client_stream = NoiseStream::connect_initiator(client_io).await.unwrap();
        let peer = authenticate_peer(&mut client_stream, NoiseRole::Initiator, &ctx_a)
            .await
            .unwrap();
        assert_eq!(peer.device_id, "peer-b");
        client_stream
            .send_message(&PeerMessage::Ping)
            .await
            .unwrap();
        let reply = client_stream.recv_message().await.unwrap().unwrap();
        assert_eq!(reply, PeerMessage::Pong);

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_noise_rejects_unpaired_peer() {
        let ctx_a = setup_test_ctx("peer-a").await;
        let ctx_b = setup_test_ctx("peer-b").await;
        // Neither peer is paired with the other

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn({
            let ctx_b = ctx_b.clone();
            async move {
                let mut stream = NoiseStream::accept_responder(server_io).await.unwrap();
                authenticate_peer(&mut stream, NoiseRole::Responder, &ctx_b).await
            }
        });

        let mut client_stream = NoiseStream::connect_initiator(client_io).await.unwrap();
        let client_res = authenticate_peer(&mut client_stream, NoiseRole::Initiator, &ctx_a).await;
        let server_res = server_task.await.unwrap();

        assert!(server_res.is_err());
        assert!(server_res.unwrap_err().contains("not paired"));
        assert!(client_res.is_err());
    }

    #[tokio::test]
    async fn test_noise_rejects_mismatched_public_key_for_device_id() {
        let ctx_responder = setup_test_ctx("peer-b").await;
        let legitimate_a = Identity::generate();
        let attacker = setup_test_ctx("peer-a").await; // Claims device_id "peer-a" with attacker's key

        pair_peer(&ctx_responder.db, "peer-a", &legitimate_a).await;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn({
            let ctx_responder = ctx_responder.clone();
            async move {
                let mut stream = NoiseStream::accept_responder(server_io).await.unwrap();
                authenticate_peer(&mut stream, NoiseRole::Responder, &ctx_responder).await
            }
        });

        let mut client_stream = NoiseStream::connect_initiator(client_io).await.unwrap();
        let _ = authenticate_peer(&mut client_stream, NoiseRole::Initiator, &attacker).await;
        let server_res = server_task.await.unwrap();

        assert!(server_res.is_err());
        assert!(server_res.unwrap_err().contains("Public key mismatch"));
    }

    #[tokio::test]
    async fn test_noise_rejects_forged_signature() {
        let ctx_responder = setup_test_ctx("peer-b").await;
        let legitimate_a = Identity::generate();
        pair_peer(&ctx_responder.db, "peer-a", &legitimate_a).await;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn({
            let ctx_responder = ctx_responder.clone();
            async move {
                let mut stream = NoiseStream::accept_responder(server_io).await.unwrap();
                authenticate_peer(&mut stream, NoiseRole::Responder, &ctx_responder).await
            }
        });

        let mut client_stream = NoiseStream::connect_initiator(client_io).await.unwrap();
        // Send legitimate_a's pubkey with a forged signature
        client_stream
            .send_message(&PeerMessage::PeerAuth {
                device_id: "peer-a".to_string(),
                public_key_hex: legitimate_a.public_key_hex(),
                signature_hex: "00".repeat(64),
            })
            .await
            .unwrap();

        let server_res = server_task.await.unwrap();
        assert!(server_res.is_err());
        assert!(server_res
            .unwrap_err()
            .contains("Invalid Ed25519 Noise binding signature"));
    }

    #[tokio::test]
    async fn test_noise_rejects_tampered_ciphertext_on_wire() {
        let (mut mitm_to_server, server_side) = tokio::io::duplex(64 * 1024);
        let (client_side, mut client_to_mitm) = tokio::io::duplex(64 * 1024);

        // Relay task: forwards first 3 Noise handshake frames intact, then flips a bit in frame 4 (transport).
        let relay = tokio::spawn(async move {
            // Frame 1: client -> server
            let f1 = read_frame(&mut client_to_mitm).await.unwrap().unwrap();
            write_frame(&mut mitm_to_server, &f1).await.unwrap();

            // Frame 2: server -> client
            let f2 = read_frame(&mut mitm_to_server).await.unwrap().unwrap();
            write_frame(&mut client_to_mitm, &f2).await.unwrap();

            // Frame 3: client -> server
            let f3 = read_frame(&mut client_to_mitm).await.unwrap().unwrap();
            write_frame(&mut mitm_to_server, &f3).await.unwrap();

            // Frame 4 (encrypted transport payload): tamper 1 bit!
            let mut f4 = read_frame(&mut client_to_mitm).await.unwrap().unwrap();
            f4[0] ^= 0x80;
            write_frame(&mut mitm_to_server, &f4).await.unwrap();
        });

        let server_task = tokio::spawn(async move {
            let mut stream = NoiseStream::accept_responder(server_side).await.unwrap();
            stream.recv_bytes().await
        });

        let mut client_stream = NoiseStream::connect_initiator(client_side).await.unwrap();
        client_stream
            .send_bytes(b"sensitive sync frame")
            .await
            .unwrap();

        relay.await.unwrap();
        let recv_res = server_task.await.unwrap();
        assert!(recv_res.is_err());
        assert!(recv_res.unwrap_err().contains("Noise decryption failed"));
    }

    #[tokio::test]
    async fn test_wire_bytes_are_encrypted_not_plaintext() {
        let ctx_a = setup_test_ctx("peer-a").await;
        let ctx_b = setup_test_ctx("peer-b").await;
        pair_peer(&ctx_a.db, "peer-b", &ctx_b.identity).await;
        pair_peer(&ctx_b.db, "peer-a", &ctx_a.identity).await;

        let (client_side, client_tap) = tokio::io::duplex(128 * 1024);
        let (server_tap, server_side) = tokio::io::duplex(128 * 1024);

        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let cap_c2s = captured.clone();
        let cap_s2c = captured.clone();

        let (mut c_read, mut c_write) = tokio::io::split(client_tap);
        let (mut s_read, mut s_write) = tokio::io::split(server_tap);

        let forward_c2s = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match c_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        cap_c2s.lock().unwrap().extend_from_slice(&buf[..n]);
                        if s_write.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let forward_s2c = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match s_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        cap_s2c.lock().unwrap().extend_from_slice(&buf[..n]);
                        if c_write.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let secret_url = "https://super-secret-bank.example/account-987654321";
        let secret_cookie = "SESSION_SECRET_TOKEN_XYZ999";

        let server_task = tokio::spawn({
            let ctx_b = ctx_b.clone();
            async move {
                let mut stream = NoiseStream::accept_responder(server_side).await.unwrap();
                let peer = authenticate_peer(&mut stream, NoiseRole::Responder, &ctx_b)
                    .await
                    .unwrap();
                assert_eq!(peer.device_id, "peer-a");

                let msg1 = stream.recv_message().await.unwrap().unwrap();
                match msg1 {
                    PeerMessage::SyncData { visits } => {
                        assert_eq!(visits.len(), 1);
                        assert_eq!(visits[0].url, secret_url);
                    }
                    other => panic!("Expected SyncData, got {:?}", other),
                }

                let msg2 = stream.recv_message().await.unwrap().unwrap();
                match msg2 {
                    PeerMessage::CookiesSyncData { cookies } => {
                        assert_eq!(cookies.len(), 1);
                        assert_eq!(cookies[0].value, secret_cookie);
                    }
                    other => panic!("Expected CookiesSyncData, got {:?}", other),
                }
            }
        });

        let mut client_stream = NoiseStream::connect_initiator(client_side).await.unwrap();
        let peer = authenticate_peer(&mut client_stream, NoiseRole::Initiator, &ctx_a)
            .await
            .unwrap();
        assert_eq!(peer.device_id, "peer-b");

        client_stream
            .send_message(&PeerMessage::SyncData {
                visits: vec![HistoryItem {
                    uuid: "visit-1".to_string(),
                    url: secret_url.to_string(),
                    normalized_url: secret_url.to_string(),
                    title: "Secret Banking Portal".to_string(),
                    timestamp: 1_700_000_000_000,
                    browser: "chrome".to_string(),
                    device: "peer-a".to_string(),
                    hash: "abc".to_string(),
                    visit_type: "visited".to_string(),
                }],
            })
            .await
            .unwrap();

        client_stream
            .send_message(&PeerMessage::CookiesSyncData {
                cookies: vec![CookieEvent {
                    id: "c1".to_string(),
                    event: "cookie_changed".to_string(),
                    domain: ".bank.example".to_string(),
                    name: "sid".to_string(),
                    value: secret_cookie.to_string(),
                    path: "/".to_string(),
                    secure: true,
                    http_only: true,
                    expiration_date: None,
                    same_site: "strict".to_string(),
                    timestamp: 1_700_000_000_001,
                }],
            })
            .await
            .unwrap();

        drop(client_stream);
        server_task.await.unwrap();
        let _ = forward_c2s.await;
        let _ = forward_s2c.await;

        let wire = captured.lock().unwrap();
        assert!(!wire.is_empty());
        let wire_lossy = String::from_utf8_lossy(&wire);
        assert!(!wire_lossy.contains("super-secret-bank"));
        assert!(!wire_lossy.contains("account-987654321"));
        assert!(!wire_lossy.contains("SESSION_SECRET_TOKEN_XYZ999"));
        assert!(!wire_lossy.contains("PeerAuth"));
        assert!(!wire_lossy.contains("SyncData"));
        assert!(!wire_lossy.contains("peer-a"));
        assert!(!wire_lossy.contains("peer-b"));
    }

    #[tokio::test]
    async fn test_cookie_sync_transaction_and_sync_request_limit() {
        let ctx_a = setup_test_ctx("test-device-a").await;
        let ctx_b = setup_test_ctx("test-device-b").await;
        pair_peer(&ctx_a.db, "test-device-b", &ctx_b.identity).await;
        pair_peer(&ctx_b.db, "test-device-a", &ctx_a.identity).await;

        let peer_b_auth = AuthenticatedPeer {
            device_id: "test-device-b".to_string(),
            public_key_hex: ctx_b.identity.public_key_hex(),
        };

        // Seed 10 history items into ctx_a
        for i in 0..10 {
            sqlx::query(
                "INSERT INTO history (uuid, url, normalized_url, title, timestamp, browser, device, hash, visit_type)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(format!("uuid-{}", i))
            .bind(format!("https://example.com/{}", i))
            .bind(format!("https://example.com/{}", i))
            .bind(format!("Title {}", i))
            .bind(1000 + i as i64)
            .bind("chrome")
            .bind("local")
            .bind("hash")
            .bind("link")
            .execute(&ctx_a.db)
            .await
            .unwrap();
        }

        // Test SyncRequest handling over NoiseStream
        let (duplex_client, duplex_server) = tokio::io::duplex(64 * 1024);
        let server_task =
            tokio::spawn(
                async move { NoiseStream::accept_responder(duplex_server).await.unwrap() },
            );
        let mut client_side = NoiseStream::connect_initiator(duplex_client).await.unwrap();
        let mut server_side = server_task.await.unwrap();

        let server_ctx = ctx_a.clone();
        let peer_clone = peer_b_auth.clone();
        let handler = tokio::spawn(async move {
            handle_peer_message(
                &mut server_side,
                PeerMessage::SyncRequest {
                    last_timestamp: 1004,
                },
                &peer_clone,
                &server_ctx,
            )
            .await
            .unwrap();
        });

        // Client expects SyncData with items > 1004
        let resp = client_side.recv_message().await.unwrap().unwrap();
        match resp {
            PeerMessage::SyncData { visits } => {
                assert_eq!(visits.len(), 5); // 1005..=1009
                assert_eq!(visits[0].uuid, "uuid-5");
            }
            other => panic!("Expected SyncData, got {:?}", other),
        }
        handler.await.unwrap();

        // Test CookiesSyncData transaction handling
        let cookie_event = CookieEvent {
            id: "example.com:session:/".to_string(),
            event: "cookie_changed".to_string(),
            domain: "example.com".to_string(),
            name: "session".to_string(),
            value: "xyz123".to_string(),
            path: "/".to_string(),
            secure: true,
            http_only: true,
            expiration_date: None,
            same_site: "lax".to_string(),
            timestamp: 2000,
        };

        let (duplex_client2, duplex_server2) = tokio::io::duplex(64 * 1024);
        let server_task2 =
            tokio::spawn(
                async move { NoiseStream::accept_responder(duplex_server2).await.unwrap() },
            );
        let mut client_side2 = NoiseStream::connect_initiator(duplex_client2)
            .await
            .unwrap();
        let mut server_side2 = server_task2.await.unwrap();

        let server_ctx2 = ctx_a.clone();
        let peer_clone2 = peer_b_auth.clone();
        let handler2 = tokio::spawn(async move {
            handle_peer_message(
                &mut server_side2,
                PeerMessage::CookiesSyncData {
                    cookies: vec![cookie_event],
                },
                &peer_clone2,
                &server_ctx2,
            )
            .await
            .unwrap();
        });

        let ack = client_side2.recv_message().await.unwrap().unwrap();
        match ack {
            PeerMessage::SyncAck { kind, count } => {
                assert_eq!(kind, "cookies");
                assert_eq!(count, 1);
            }
            other => panic!("Expected SyncAck, got {:?}", other),
        }
        handler2.await.unwrap();

        // Verify cookie is in db
        let val: Option<String> = sqlx::query_scalar(
            "SELECT value FROM cookies WHERE domain = ? AND name = ? AND path = ?",
        )
        .bind("example.com")
        .bind("session")
        .bind("/")
        .fetch_optional(&ctx_a.db)
        .await
        .unwrap();
        assert_eq!(val, Some("xyz123".to_string()));
    }
}

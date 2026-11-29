use crate::p2p::{self, P2pContext};
use protocol::{DiscoveryBeacon, DISCOVERY_VERSION};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Notify};

pub const DEFAULT_DISCOVERY_PORT: u16 = 9097;
pub const DEFAULT_MULTICAST_IP: Ipv4Addr = Ipv4Addr::new(239, 255, 73, 89);

#[derive(Clone, Debug)]
pub struct DiscoveryConfig {
    pub enabled: bool,
    pub bind_addr: SocketAddr,
    pub broadcast_addr: Option<SocketAddr>,
    pub multicast_addr: Option<SocketAddr>,
    pub announce_interval: Duration,
    pub peer_ttl: Duration,
    pub reconnect_base: Duration,
    pub reconnect_max: Duration,
    pub static_peers: Vec<SocketAddr>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: SocketAddr::from(([0, 0, 0, 0], DEFAULT_DISCOVERY_PORT)),
            broadcast_addr: Some(SocketAddr::from((
                [255, 255, 255, 255],
                DEFAULT_DISCOVERY_PORT,
            ))),
            multicast_addr: Some(SocketAddr::new(
                IpAddr::V4(DEFAULT_MULTICAST_IP),
                DEFAULT_DISCOVERY_PORT,
            )),
            announce_interval: Duration::from_secs(5),
            peer_ttl: Duration::from_secs(30),
            reconnect_base: Duration::from_secs(1),
            reconnect_max: Duration::from_secs(30),
            static_peers: Vec::new(),
        }
    }
}

impl DiscoveryConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();

        if let Ok(val) = std::env::var("BESYNX_DISCOVERY_ENABLED") {
            let v = val.trim().to_ascii_lowercase();
            cfg.enabled = !matches!(v.as_str(), "0" | "false" | "no" | "off");
        }

        if let Ok(port_str) = std::env::var("BESYNX_DISCOVERY_PORT") {
            if let Ok(port) = port_str.trim().parse::<u16>() {
                cfg.bind_addr.set_port(port);
                if let Some(ref mut b) = cfg.broadcast_addr {
                    b.set_port(port);
                }
                if let Some(ref mut m) = cfg.multicast_addr {
                    m.set_port(port);
                }
            }
        }

        if let Ok(bind_str) = std::env::var("BESYNX_DISCOVERY_BIND") {
            if let Ok(addr) = bind_str.trim().parse::<SocketAddr>() {
                cfg.bind_addr = addr;
            }
        }

        if let Ok(bcast_str) = std::env::var("BESYNX_DISCOVERY_BROADCAST_ADDR") {
            let trimmed = bcast_str.trim();
            if trimmed.eq_ignore_ascii_case("none") || trimmed.is_empty() {
                cfg.broadcast_addr = None;
            } else if let Ok(addr) = trimmed.parse::<SocketAddr>() {
                cfg.broadcast_addr = Some(addr);
            }
        }

        if let Ok(mcast_str) = std::env::var("BESYNX_DISCOVERY_MULTICAST_ADDR") {
            let trimmed = mcast_str.trim();
            if trimmed.eq_ignore_ascii_case("none") || trimmed.is_empty() {
                cfg.multicast_addr = None;
            } else if let Ok(addr) = trimmed.parse::<SocketAddr>() {
                cfg.multicast_addr = Some(addr);
            }
        }

        if let Ok(ms_str) = std::env::var("BESYNX_DISCOVERY_INTERVAL_MS") {
            if let Ok(ms) = ms_str.trim().parse::<u64>() {
                if ms >= 50 {
                    cfg.announce_interval = Duration::from_millis(ms);
                }
            }
        }

        if let Ok(ms_str) = std::env::var("BESYNX_RECONNECT_BASE_MS") {
            if let Ok(ms) = ms_str.trim().parse::<u64>() {
                if ms >= 20 {
                    cfg.reconnect_base = Duration::from_millis(ms);
                }
            }
        }

        if let Ok(peers_str) = std::env::var("BESYNX_STATIC_PEERS") {
            for entry in peers_str.split(',') {
                if let Ok(addr) = entry.trim().parse::<SocketAddr>() {
                    cfg.static_peers.push(addr);
                }
            }
        }

        cfg
    }
}

#[derive(Clone, Debug)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub public_key_hex: String,
    pub addr: SocketAddr,
    pub first_seen: Instant,
    pub last_seen: Instant,
}

#[derive(Clone, Debug)]
struct PeerBackoff {
    attempts: u32,
    next_retry: Instant,
}

struct ConnectingGuard {
    connecting: Arc<Mutex<HashSet<String>>>,
    key: String,
}

impl ConnectingGuard {
    fn try_acquire(connecting: Arc<Mutex<HashSet<String>>>, key: String) -> Option<Self> {
        let mut guard = connecting.lock().unwrap();
        if guard.insert(key.clone()) {
            drop(guard);
            Some(Self { connecting, key })
        } else {
            None
        }
    }
}

impl Drop for ConnectingGuard {
    fn drop(&mut self) {
        self.connecting.lock().unwrap().remove(&self.key);
    }
}

pub fn build_beacon(device_id: &str, p2p_port: u16, public_key_hex: &str) -> DiscoveryBeacon {
    DiscoveryBeacon {
        version: DISCOVERY_VERSION,
        device_id: device_id.to_string(),
        p2p_port,
        public_key_hex: public_key_hex.to_string(),
    }
}

pub fn encode_beacon(beacon: &DiscoveryBeacon) -> Result<Vec<u8>, String> {
    serde_json::to_vec(beacon).map_err(|e| format!("Failed to serialize discovery beacon: {e}"))
}

/// Validates an incoming UDP discovery datagram and filters out malformed or self-originated beacons.
pub fn parse_and_filter_beacon(
    bytes: &[u8],
    src_ip: IpAddr,
    local_device_id: &str,
    local_pubkey_hex: &str,
) -> Option<DiscoveredPeer> {
    if bytes.is_empty() || bytes.len() > 1024 {
        return None;
    }
    let beacon: DiscoveryBeacon = serde_json::from_slice(bytes).ok()?;
    if beacon.version != DISCOVERY_VERSION {
        return None;
    }
    if beacon.p2p_port == 0 || beacon.device_id.is_empty() || beacon.device_id.len() > 128 {
        return None;
    }
    if beacon.device_id == local_device_id
        || beacon.public_key_hex.eq_ignore_ascii_case(local_pubkey_hex)
    {
        return None;
    }

    let pubkey_bytes = hex::decode(&beacon.public_key_hex).ok()?;
    let pubkey_arr: [u8; 32] = pubkey_bytes.try_into().ok()?;
    if !crypto::is_valid_public_key(&pubkey_arr) {
        return None;
    }

    let now = Instant::now();
    Some(DiscoveredPeer {
        device_id: beacon.device_id,
        public_key_hex: hex::encode(pubkey_arr),
        addr: SocketAddr::new(src_ip, beacon.p2p_port),
        first_seen: now,
        last_seen: now,
    })
}

pub fn compute_backoff(attempts: u32, base: Duration, max: Duration) -> Duration {
    let exp = attempts.saturating_sub(1).min(16);
    let factor = 1u32.checked_shl(exp).unwrap_or(u32::MAX);
    base.saturating_mul(factor).min(max)
}

fn create_discovery_socket(config: &DiscoveryConfig) -> Result<UdpSocket, String> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("Failed to create discovery UDP socket: {e}"))?;
    socket
        .set_reuse_address(true)
        .map_err(|e| format!("Failed to set SO_REUSEADDR on discovery socket: {e}"))?;

    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    {
        let _ = socket.set_reuse_port(true);
    }

    let _ = socket.set_broadcast(true);

    socket
        .bind(&SockAddr::from(config.bind_addr))
        .map_err(|e| {
            format!(
                "Failed to bind discovery UDP socket on {}: {e}",
                config.bind_addr
            )
        })?;

    if let Some(SocketAddr::V4(mcast)) = config.multicast_addr {
        if mcast.ip().is_multicast() {
            let iface = match config.bind_addr {
                SocketAddr::V4(v4) if v4.ip().is_loopback() => Ipv4Addr::LOCALHOST,
                _ => Ipv4Addr::UNSPECIFIED,
            };
            if let Err(e) = socket.join_multicast_v4(mcast.ip(), &iface) {
                tracing::debug!(
                    "Multicast join {} on {} unavailable (broadcast still active): {}",
                    mcast.ip(),
                    iface,
                    e
                );
            }
            let _ = socket.set_multicast_loop_v4(true);
        }
    }

    socket
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to set nonblocking on discovery socket: {e}"))?;

    let std_sock: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_sock)
        .map_err(|e| format!("Failed to wrap discovery socket in tokio: {e}"))
}

pub fn start_discovery_and_connector(
    config: DiscoveryConfig,
    p2p_port: u16,
    ctx: P2pContext,
    discovered_peers: Arc<Mutex<HashMap<String, DiscoveredPeer>>>,
    shutdown: watch::Receiver<bool>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, String> {
    let mut handles = Vec::new();
    let peer_notify = Arc::new(Notify::new());

    if config.enabled {
        let udp = Arc::new(create_discovery_socket(&config)?);
        let bound_addr = udp.local_addr().ok();
        tracing::info!(
            "LAN peer discovery active on {:?} (broadcast={:?}, multicast={:?})",
            bound_addr,
            config.broadcast_addr,
            config.multicast_addr
        );

        // Beacon announcer task
        let announce_udp = udp.clone();
        let announce_cfg = config.clone();
        let beacon_bytes = encode_beacon(&build_beacon(
            &ctx.device_id,
            p2p_port,
            &ctx.identity.public_key_hex(),
        ))?;
        let mut announce_shutdown = shutdown.clone();
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(announce_cfg.announce_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = announce_shutdown.changed() => {
                        if *announce_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        if let Some(bcast) = announce_cfg.broadcast_addr {
                            if let Err(e) = announce_udp.send_to(&beacon_bytes, bcast).await {
                                tracing::debug!("UDP broadcast beacon send to {} failed: {}", bcast, e);
                            }
                        }
                        if let Some(mcast) = announce_cfg.multicast_addr {
                            if let Err(e) = announce_udp.send_to(&beacon_bytes, mcast).await {
                                tracing::debug!("UDP multicast beacon send to {} failed: {}", mcast, e);
                            }
                        }
                    }
                }
            }
        }));

        // Beacon listener task
        let recv_udp = udp;
        let local_device_id = ctx.device_id.clone();
        let local_pubkey_hex = ctx.identity.public_key_hex();
        let recv_peers = discovered_peers.clone();
        let recv_notify = peer_notify.clone();
        let mut recv_shutdown = shutdown.clone();
        handles.push(tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                tokio::select! {
                    _ = recv_shutdown.changed() => {
                        if *recv_shutdown.borrow() {
                            break;
                        }
                    }
                    recv_res = recv_udp.recv_from(&mut buf) => {
                        match recv_res {
                            Ok((len, src_addr)) => {
                                if let Some(peer) = parse_and_filter_beacon(
                                    &buf[..len],
                                    src_addr.ip(),
                                    &local_device_id,
                                    &local_pubkey_hex,
                                ) {
                                    let is_new_or_changed = {
                                        let mut map = recv_peers.lock().unwrap();
                                        match map.get_mut(&peer.public_key_hex) {
                                            Some(existing) => {
                                                let changed = existing.addr != peer.addr
                                                    || existing.device_id != peer.device_id;
                                                existing.addr = peer.addr;
                                                existing.device_id = peer.device_id;
                                                existing.last_seen = peer.last_seen;
                                                changed
                                            }
                                            None => {
                                                tracing::info!(
                                                    "Discovered LAN peer {} at {}",
                                                    peer.device_id,
                                                    peer.addr
                                                );
                                                map.insert(peer.public_key_hex.clone(), peer);
                                                true
                                            }
                                        }
                                    };
                                    if is_new_or_changed {
                                        recv_notify.notify_one();
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::debug!("Discovery UDP recv error: {}", e);
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
            }
        }));
    }

    // Outbound connection manager loop
    let connector_handle = tokio::spawn(run_outbound_connector(
        config,
        ctx,
        discovered_peers,
        peer_notify,
        shutdown,
    ));
    handles.push(connector_handle);

    Ok(handles)
}

async fn run_outbound_connector(
    config: DiscoveryConfig,
    ctx: P2pContext,
    discovered_peers: Arc<Mutex<HashMap<String, DiscoveredPeer>>>,
    peer_notify: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) {
    let connecting: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let backoffs: Arc<Mutex<HashMap<String, PeerBackoff>>> = Arc::new(Mutex::new(HashMap::new()));
    let local_pubkey_hex = ctx.identity.public_key_hex();
    let poll_interval = config.reconnect_base.min(Duration::from_secs(2));
    let tie_break_delay = config.reconnect_base.min(Duration::from_millis(300));
    let mut tick = tokio::time::interval(poll_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = peer_notify.notified() => {}
            _ = tick.tick() => {}
        }

        if *shutdown.borrow() {
            break;
        }

        let now = Instant::now();

        // Prune expired peers and snapshot active discovery candidates
        let candidates: Vec<DiscoveredPeer> = {
            let mut map = discovered_peers.lock().unwrap();
            map.retain(|_, p| now.saturating_duration_since(p.last_seen) <= config.peer_ttl);
            map.values().cloned().collect()
        };

        for peer in candidates {
            let peer_key = peer.public_key_hex.clone();

            if ctx.active_peers.lock().unwrap().contains(&peer_key) {
                continue;
            }
            if connecting.lock().unwrap().contains(&peer_key) {
                continue;
            }

            // Deterministic tie-breaker to prevent simultaneous bidirectional dial races:
            // lexicographically smaller key dials immediately; larger waits briefly.
            if local_pubkey_hex > peer_key
                && now.saturating_duration_since(peer.first_seen) < tie_break_delay
            {
                continue;
            }

            if let Some(bo) = backoffs.lock().unwrap().get(&peer_key) {
                if now < bo.next_retry {
                    continue;
                }
            }

            // Only initiate outbound TCP/Noise connections to paired peers
            if !p2p::is_paired_device(&ctx.db, &peer.device_id, &peer_key).await {
                continue;
            }

            let Some(conn_guard) =
                ConnectingGuard::try_acquire(connecting.clone(), peer_key.clone())
            else {
                continue;
            };

            let dial_ctx = ctx.clone();
            let dial_shutdown = shutdown.clone();
            let dial_backoffs = backoffs.clone();
            let base = config.reconnect_base;
            let max = config.reconnect_max;

            tokio::spawn(async move {
                let _guard = conn_guard;
                match p2p::connect_to_peer(peer.addr, dial_ctx, dial_shutdown).await {
                    Ok(()) => {
                        let mut bo_map = dial_backoffs.lock().unwrap();
                        bo_map.insert(
                            peer_key,
                            PeerBackoff {
                                attempts: 0,
                                next_retry: Instant::now() + base,
                            },
                        );
                    }
                    Err(e) => {
                        tracing::debug!(
                            "Outbound P2P connect to {} ({}) failed: {}",
                            peer.device_id,
                            peer.addr,
                            e
                        );
                        let mut bo_map = dial_backoffs.lock().unwrap();
                        let attempts = bo_map
                            .get(&peer_key)
                            .map(|b| b.attempts.saturating_add(1))
                            .unwrap_or(1);
                        let delay = compute_backoff(attempts, base, max);
                        bo_map.insert(
                            peer_key,
                            PeerBackoff {
                                attempts,
                                next_retry: Instant::now() + delay,
                            },
                        );
                    }
                }
            });
        }

        // Also support optional explicitly configured static peers
        for addr in &config.static_peers {
            let static_key = format!("static:{}", addr);
            if connecting.lock().unwrap().contains(&static_key) {
                continue;
            }
            if let Some(bo) = backoffs.lock().unwrap().get(&static_key) {
                if now < bo.next_retry {
                    continue;
                }
            }
            let Some(conn_guard) =
                ConnectingGuard::try_acquire(connecting.clone(), static_key.clone())
            else {
                continue;
            };

            let addr = *addr;
            let dial_ctx = ctx.clone();
            let dial_shutdown = shutdown.clone();
            let dial_backoffs = backoffs.clone();
            let base = config.reconnect_base;
            let max = config.reconnect_max;

            tokio::spawn(async move {
                let _guard = conn_guard;
                match p2p::connect_to_peer(addr, dial_ctx, dial_shutdown).await {
                    Ok(()) => {
                        dial_backoffs.lock().unwrap().insert(
                            static_key,
                            PeerBackoff {
                                attempts: 0,
                                next_retry: Instant::now() + base,
                            },
                        );
                    }
                    Err(e) => {
                        tracing::debug!("Outbound static P2P connect to {} failed: {}", addr, e);
                        let mut bo_map = dial_backoffs.lock().unwrap();
                        let attempts = bo_map
                            .get(&static_key)
                            .map(|b| b.attempts.saturating_add(1))
                            .unwrap_or(1);
                        let delay = compute_backoff(attempts, base, max);
                        bo_map.insert(
                            static_key,
                            PeerBackoff {
                                attempts,
                                next_retry: Instant::now() + delay,
                            },
                        );
                    }
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto::Identity;
    use sqlx::{Row, SqlitePool};
    use tokio::sync::mpsc;

    fn pick_free_udp_port() -> u16 {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    }

    async fn setup_peer_ctx(device_id: &str) -> P2pContext {
        let db = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        P2pContext {
            db,
            identity: Arc::new(Identity::generate()),
            device_id: device_id.to_string(),
            extension_txs: Arc::new(Mutex::new(HashMap::new())),
            active_peers: Arc::new(Mutex::new(HashSet::new())),
            sync_interval: Duration::from_millis(250),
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

    #[test]
    fn test_beacon_serialization_and_self_filtering() {
        let local_id = Identity::generate();
        let remote_id = Identity::generate();

        let remote_beacon = build_beacon("peer-remote", 9099, &remote_id.public_key_hex());
        let encoded = encode_beacon(&remote_beacon).unwrap();

        // Beacon must only carry public identity + port (no tokens or private material)
        let json_val: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        let obj = json_val.as_object().unwrap();
        assert_eq!(obj.len(), 4);
        assert!(obj.contains_key("version"));
        assert!(obj.contains_key("device_id"));
        assert!(obj.contains_key("p2p_port"));
        assert!(obj.contains_key("public_key_hex"));

        // Valid remote beacon is parsed with source IP + advertised P2P port
        let src_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));
        let parsed =
            parse_and_filter_beacon(&encoded, src_ip, "peer-local", &local_id.public_key_hex())
                .unwrap();
        assert_eq!(parsed.device_id, "peer-remote");
        assert_eq!(parsed.public_key_hex, remote_id.public_key_hex());
        assert_eq!(parsed.addr, SocketAddr::new(src_ip, 9099));

        // Self-beacon filtered by matching device_id
        let self_by_id = encode_beacon(&build_beacon(
            "peer-local",
            9099,
            &remote_id.public_key_hex(),
        ))
        .unwrap();
        assert!(parse_and_filter_beacon(
            &self_by_id,
            src_ip,
            "peer-local",
            &local_id.public_key_hex()
        )
        .is_none());

        // Self-beacon filtered by matching public_key_hex even with different device_id
        let self_by_key = encode_beacon(&build_beacon(
            "other-name",
            9099,
            &local_id.public_key_hex(),
        ))
        .unwrap();
        assert!(parse_and_filter_beacon(
            &self_by_key,
            src_ip,
            "peer-local",
            &local_id.public_key_hex()
        )
        .is_none());

        // Malformed / invalid beacons rejected
        assert!(parse_and_filter_beacon(
            b"not-json",
            src_ip,
            "peer-local",
            &local_id.public_key_hex()
        )
        .is_none());

        let bad_version = serde_json::to_vec(&DiscoveryBeacon {
            version: 99,
            device_id: "peer-remote".to_string(),
            p2p_port: 9099,
            public_key_hex: remote_id.public_key_hex(),
        })
        .unwrap();
        assert!(parse_and_filter_beacon(
            &bad_version,
            src_ip,
            "peer-local",
            &local_id.public_key_hex()
        )
        .is_none());

        let zero_port =
            encode_beacon(&build_beacon("peer-remote", 0, &remote_id.public_key_hex())).unwrap();
        assert!(parse_and_filter_beacon(
            &zero_port,
            src_ip,
            "peer-local",
            &local_id.public_key_hex()
        )
        .is_none());

        let bad_pubkey = encode_beacon(&build_beacon("peer-remote", 9099, "deadbeef")).unwrap();
        assert!(parse_and_filter_beacon(
            &bad_pubkey,
            src_ip,
            "peer-local",
            &local_id.public_key_hex()
        )
        .is_none());
    }

    #[test]
    fn test_compute_backoff_exponential_and_capped() {
        let base = Duration::from_millis(100);
        let max = Duration::from_millis(1000);
        assert_eq!(compute_backoff(1, base, max), Duration::from_millis(100));
        assert_eq!(compute_backoff(2, base, max), Duration::from_millis(200));
        assert_eq!(compute_backoff(3, base, max), Duration::from_millis(400));
        assert_eq!(compute_backoff(4, base, max), Duration::from_millis(800));
        assert_eq!(compute_backoff(5, base, max), Duration::from_millis(1000));
        assert_eq!(compute_backoff(99, base, max), Duration::from_millis(1000));
    }

    #[tokio::test]
    async fn test_end_to_end_discovery_outbound_loop_and_encrypted_sync() {
        let ctx_a = setup_peer_ctx("peer-a").await;
        let ctx_b = setup_peer_ctx("peer-b").await;
        let ctx_c_unpaired = setup_peer_ctx("peer-c-unpaired").await;

        // Pair A <-> B mutually; leave C completely unpaired
        pair_peer(&ctx_a.db, "peer-b", &ctx_b.identity).await;
        pair_peer(&ctx_b.db, "peer-a", &ctx_a.identity).await;

        // Seed Peer A with history, cookie, and tab
        sqlx::query(
            "INSERT INTO history (uuid, url, normalized_url, title, timestamp, browser, device, hash, visit_type)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind("hist-a-1")
        .bind("https://peer-a.example/article")
        .bind("https://peer-a.example/article")
        .bind("Peer A Article")
        .bind(1_700_000_001_000i64)
        .bind("chrome")
        .bind("local")
        .bind("h1")
        .bind("visited")
        .execute(&ctx_a.db)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO cookies (domain, name, value, path, secure, http_only, expiration_date, same_site, device, timestamp)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(".example.com")
        .bind("session_a")
        .bind("secret_cookie_a")
        .bind("/")
        .bind(true)
        .bind(true)
        .bind(Option::<i64>::None)
        .bind("lax")
        .bind("local")
        .bind(1_700_000_001_500i64)
        .execute(&ctx_a.db)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO tabs (device_id, tab_id, url, title, favicon, window_id, active, pinned, last_active_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind("local")
        .bind(1i64)
        .bind("https://peer-a.example/open-tab")
        .bind("Peer A Open Tab")
        .bind(Option::<String>::None)
        .bind(Some(1i64))
        .bind(true)
        .bind(false)
        .bind(1_700_000_001_600i64)
        .execute(&ctx_a.db)
        .await
        .unwrap();

        // Seed Peer B with history, cookie, and tab
        sqlx::query(
            "INSERT INTO history (uuid, url, normalized_url, title, timestamp, browser, device, hash, visit_type)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind("hist-b-1")
        .bind("https://peer-b.example/docs")
        .bind("https://peer-b.example/docs")
        .bind("Peer B Docs")
        .bind(1_700_000_002_000i64)
        .bind("firefox")
        .bind("local")
        .bind("h2")
        .bind("visited")
        .execute(&ctx_b.db)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO cookies (domain, name, value, path, secure, http_only, expiration_date, same_site, device, timestamp)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(".example.org")
        .bind("session_b")
        .bind("secret_cookie_b")
        .bind("/")
        .bind(true)
        .bind(false)
        .bind(Option::<i64>::None)
        .bind("lax")
        .bind("local")
        .bind(1_700_000_002_500i64)
        .execute(&ctx_b.db)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO tabs (device_id, tab_id, url, title, favicon, window_id, active, pinned, last_active_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind("local")
        .bind(2i64)
        .bind("https://peer-b.example/open-tab")
        .bind("Peer B Open Tab")
        .bind(Option::<String>::None)
        .bind(Some(1i64))
        .bind(true)
        .bind(false)
        .bind(1_700_000_002_600i64)
        .execute(&ctx_b.db)
        .await
        .unwrap();

        // Attach a mock extension WS subscriber on Peer B to confirm synced cookies propagate
        let (ext_b_tx, mut ext_b_rx) = mpsc::unbounded_channel();
        ctx_b
            .extension_txs
            .lock()
            .unwrap()
            .insert("ext-b".to_string(), ext_b_tx);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // Start Noise-encrypted P2P listeners on ephemeral loopback ports
        let (p2p_addr_a, p2p_handle_a) = p2p::start_p2p_listener(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            ctx_a.clone(),
            shutdown_rx.clone(),
        )
        .await
        .unwrap();
        let (p2p_addr_b, p2p_handle_b) = p2p::start_p2p_listener(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            ctx_b.clone(),
            shutdown_rx.clone(),
        )
        .await
        .unwrap();
        let (p2p_addr_c, p2p_handle_c) = p2p::start_p2p_listener(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            ctx_c_unpaired.clone(),
            shutdown_rx.clone(),
        )
        .await
        .unwrap();

        // Configure deterministic loopback UDP discovery ports
        let udp_port_a = pick_free_udp_port();
        let udp_port_b = pick_free_udp_port();
        let udp_port_c = pick_free_udp_port();

        let cfg_a = DiscoveryConfig {
            enabled: true,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], udp_port_a)),
            broadcast_addr: Some(SocketAddr::from(([127, 0, 0, 1], udp_port_b))),
            multicast_addr: None,
            announce_interval: Duration::from_millis(100),
            peer_ttl: Duration::from_secs(10),
            reconnect_base: Duration::from_millis(50),
            reconnect_max: Duration::from_millis(500),
            static_peers: Vec::new(),
        };
        let cfg_b = DiscoveryConfig {
            enabled: true,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], udp_port_b)),
            broadcast_addr: Some(SocketAddr::from(([127, 0, 0, 1], udp_port_a))),
            multicast_addr: None,
            announce_interval: Duration::from_millis(100),
            peer_ttl: Duration::from_secs(10),
            reconnect_base: Duration::from_millis(50),
            reconnect_max: Duration::from_millis(500),
            static_peers: Vec::new(),
        };
        let cfg_c = DiscoveryConfig {
            enabled: true,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], udp_port_c)),
            broadcast_addr: Some(SocketAddr::from(([127, 0, 0, 1], udp_port_a))),
            multicast_addr: None,
            announce_interval: Duration::from_millis(100),
            peer_ttl: Duration::from_secs(10),
            reconnect_base: Duration::from_millis(50),
            reconnect_max: Duration::from_millis(500),
            static_peers: Vec::new(),
        };

        let discovered_a = Arc::new(Mutex::new(HashMap::new()));
        let discovered_b = Arc::new(Mutex::new(HashMap::new()));
        let discovered_c = Arc::new(Mutex::new(HashMap::new()));

        let mut handles = Vec::new();
        handles.extend(
            start_discovery_and_connector(
                cfg_a,
                p2p_addr_a.port(),
                ctx_a.clone(),
                discovered_a.clone(),
                shutdown_rx.clone(),
            )
            .unwrap(),
        );
        handles.extend(
            start_discovery_and_connector(
                cfg_b,
                p2p_addr_b.port(),
                ctx_b.clone(),
                discovered_b.clone(),
                shutdown_rx.clone(),
            )
            .unwrap(),
        );
        handles.extend(
            start_discovery_and_connector(
                cfg_c,
                p2p_addr_c.port(),
                ctx_c_unpaired.clone(),
                discovered_c.clone(),
                shutdown_rx.clone(),
            )
            .unwrap(),
        );

        // Wait up to 5 seconds for discovery + Noise auth + bidirectional sync to converge
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut converged = false;
        while Instant::now() < deadline {
            let a_hist: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM history")
                .fetch_one(&ctx_a.db)
                .await
                .unwrap();
            let b_hist: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM history")
                .fetch_one(&ctx_b.db)
                .await
                .unwrap();
            let a_cookies: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cookies")
                .fetch_one(&ctx_a.db)
                .await
                .unwrap();
            let b_cookies: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cookies")
                .fetch_one(&ctx_b.db)
                .await
                .unwrap();
            let a_tabs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tabs")
                .fetch_one(&ctx_a.db)
                .await
                .unwrap();
            let b_tabs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tabs")
                .fetch_one(&ctx_b.db)
                .await
                .unwrap();

            if a_hist == 2
                && b_hist == 2
                && a_cookies == 2
                && b_cookies == 2
                && a_tabs == 2
                && b_tabs == 2
            {
                converged = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            converged,
            "Expected Peer A and Peer B to discover each other and sync history, cookies, and tabs"
        );

        // Verify exact synced records on Peer A
        let row_b_on_a = sqlx::query("SELECT url, device FROM history WHERE uuid = 'hist-b-1'")
            .fetch_one(&ctx_a.db)
            .await
            .unwrap();
        assert_eq!(
            row_b_on_a.get::<String, _>("url"),
            "https://peer-b.example/docs"
        );
        assert_eq!(row_b_on_a.get::<String, _>("device"), "peer-b");

        let cookie_b_on_a: String =
            sqlx::query_scalar("SELECT value FROM cookies WHERE name = 'session_b'")
                .fetch_one(&ctx_a.db)
                .await
                .unwrap();
        assert_eq!(cookie_b_on_a, "secret_cookie_b");

        // Verify exact synced records on Peer B
        let row_a_on_b = sqlx::query("SELECT url, device FROM history WHERE uuid = 'hist-a-1'")
            .fetch_one(&ctx_b.db)
            .await
            .unwrap();
        assert_eq!(
            row_a_on_b.get::<String, _>("url"),
            "https://peer-a.example/article"
        );
        assert_eq!(row_a_on_b.get::<String, _>("device"), "peer-a");

        // Verify Peer B forwarded Peer A's synced cookie to its local connected browser extension
        let forwarded = ext_b_rx
            .try_recv()
            .expect("Expected cookie broadcast to local extension");
        let text = forwarded.into_text().unwrap();
        assert!(text.contains("session_a"));
        assert!(text.contains("secret_cookie_a"));

        // Verify unpaired Peer C was discovered by A via UDP, but NEVER connected or synced
        assert!(discovered_a
            .lock()
            .unwrap()
            .contains_key(&ctx_c_unpaired.identity.public_key_hex()));
        let c_hist: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM history")
            .fetch_one(&ctx_c_unpaired.db)
            .await
            .unwrap();
        assert_eq!(c_hist, 0);
        assert!(!ctx_a
            .active_peers
            .lock()
            .unwrap()
            .contains(&ctx_c_unpaired.identity.public_key_hex()));

        // Verify deduplication: each paired peer has exactly 1 active peer session
        assert_eq!(ctx_a.active_peers.lock().unwrap().len(), 1);
        assert_eq!(ctx_b.active_peers.lock().unwrap().len(), 1);

        // Clean shutdown
        let _ = shutdown_tx.send(true);
        for h in handles {
            let _ = h.await;
        }
        let _ = p2p_handle_a.await;
        let _ = p2p_handle_b.await;
        let _ = p2p_handle_c.await;
    }
}

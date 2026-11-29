use serde::{Deserialize, Serialize};

pub const DISCOVERY_VERSION: u8 = 1;

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryBeacon {
    pub version: u8,
    pub device_id: String,
    pub p2p_port: u16,
    pub public_key_hex: String,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct CookieEvent {
    pub id: String,
    pub event: String,
    pub domain: String,
    pub name: String,
    pub value: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub expiration_date: Option<i64>,
    pub same_site: String,
    pub timestamp: i64,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type")]
pub enum PeerMessage {
    /// Sent inside the encrypted Noise transport channel to bind the session's
    /// handshake hash to each peer's persistent Ed25519 identity.
    PeerAuth {
        device_id: String,
        public_key_hex: String,
        signature_hex: String,
    },
    SyncRequest {
        last_timestamp: i64,
    },
    SyncData {
        visits: Vec<HistoryItem>,
    },
    CookiesSyncRequest {
        last_timestamp: i64,
    },
    CookiesSyncData {
        cookies: Vec<CookieEvent>,
    },
    TabsSyncRequest,
    TabsSyncData {
        tabs: Vec<TabItem>,
    },
    SyncAck {
        kind: String,
        count: usize,
    },
    Ping,
    Pong,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct HistoryItem {
    pub uuid: String,
    pub url: String,
    pub normalized_url: String,
    pub title: String,
    pub timestamp: i64,
    pub browser: String,
    pub device: String,
    pub hash: String,
    pub visit_type: String,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct TabItem {
    pub device_id: String,
    pub tab_id: i64,
    pub url: String,
    pub title: String,
    #[serde(default)]
    pub favicon: Option<String>,
    #[serde(default)]
    pub window_id: Option<i64>,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub pinned: bool,
    pub last_active_at: i64,
}

pub fn get_config_dir() -> std::path::PathBuf {
    if let Some(custom) = std::env::var_os("BESYNX_CONFIG_DIR")
        && !custom.is_empty()
    {
        return std::path::PathBuf::from(custom);
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let mut path = std::path::PathBuf::from(appdata);
            path.push("Besynx");
            return path;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            let mut path = std::path::PathBuf::from(home);
            path.push("Library");
            path.push("Application Support");
            path.push("Besynx");
            return path;
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let mut path = std::path::PathBuf::from(xdg);
        path.push("besynx");
        return path;
    }
    if let Some(home) = std::env::var_os("HOME") {
        let mut path = std::path::PathBuf::from(home);
        path.push(".config");
        path.push("besynx");
        return path;
    }
    std::path::PathBuf::from(".")
}

# besynx

<p align="center">
  <img src="assets/readme/hero.svg" alt="besynx banner" width="100%" />
</p>

`besynx` (Browser Extension Sync) is a **local-first, peer-to-peer browser sync daemon and extension** that securely syncs browser history and active cookies across your browsers and devices without any cloud dependencies. It acts like **Bitwarden for browser history**.

## Current Scope & Architecture Status

* **Single Device Cross-Browser Sync**:
  * Real-time bidirectional cookie sync between **Chrome and Firefox** on the same machine via the local loopback daemon (`127.0.0.1:9098`).
  * Cross-browser tab registration and query bridge (`/v1/tabs/register` & `/tabs` in SQLite).
  * Centralized local history event aggregation into `besynx.db`.
  * Origin validation for Chrome (32-char ID) and Firefox (UUID) extensions + Bearer token authentication.
* **Multi-Device LAN Peer-to-Peer Sync**:
  * Automatic LAN peer discovery via UDP broadcast (`255.255.255.255:9097`) and IPv4 multicast (`239.255.73.89:9097`) with an outbound connection manager featuring exponential backoff and duplicate-session deduplication.
  * Dedicated Noise Protocol (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) encrypted P2P TCP transport (`0.0.0.0:9099`) with mutual Ed25519 identity authentication bound to the Noise handshake hash.
  * Bidirectional encrypted synchronization of history, cookies, and open tabs between paired devices, while keeping the local extension/control API strictly isolated on `127.0.0.1:9098`.

## Key Features
* **Zero Cloud Dependency**: Runs entirely locally on your network. Your history never leaves your devices.
* **Encrypted P2P Transport**: Peer-to-peer traffic runs over `Noise_XX_25519_ChaChaPoly_BLAKE2s` with ephemeral forward-secret keys and mutual **Ed25519** device identity binding.
* **Automatic LAN Discovery**: Daemons announce their public identity and P2P port over local UDP beacons (never leaking auth tokens or private keys) and automatically connect to paired peers.
* **History Event Queue**: The Manifest-V3 browser extension implements a queue-first storage model that guarantees no history events are lost even when the daemon is offline.
* **Cookie Sync**: Keeps your session active across multiple browsers (Firefox, Chrome, Brave, Zen) by synchronizing cookies bidirectionally with protection against feedback loops and domain mismatches.
* **Secured Local Connections**: Strictly validates WebSockets Origin headers and enforces random authorization tokens on the loopback extension listener (`127.0.0.1:9098`) to prevent Cross-Site WebSocket Hijacking (CSWSH).

---

## Architecture

```mermaid
graph TD
    subgraph Browser_A["Browser A (Chrome)"]
        extA[WebExtension background.js]
        dbLocalA[chrome.storage.local Queue]
    end

    subgraph Browser_B["Browser B (Firefox)"]
        extB[WebExtension background.js]
        dbLocalB[chrome.storage.local Queue]
    end

    subgraph Local_Machine["Local Machine"]
        daemon[besynx daemon - Rust]
        db[(SQLite db)]
    end

    subgraph Mobile_Peer["Mobile / Remote Peer"]
        peerDaemon[besynx peer daemon]
    end

    %% Extensions connect to local daemon
    extA -- "Secure WebSocket (Token)" --> daemon
    extB -- "Secure WebSocket (Token)" --> daemon
    
    %% Local reads/writes
    daemon -- "Saves history & cookies" --> db
    extA -- "Queues visits offline" --> dbLocalA
    extB -- "Queues visits offline" --> dbLocalB
    
    %% P2P daemon sync
    daemon -- "Noise_XX + Ed25519 Encrypted P2P (TCP 9099)" --> peerDaemon
```

---

## Installation & Setup

### 1. Run the Local Daemon
Ensure you have Rust installed. In your terminal, compile and run the daemon:
```bash
cargo run --manifest-path daemon/Cargo.toml
```
The daemon will:
1. Initialize the local database `besynx.db`.
2. Generate/load the local private key identity `besynx.key` (with locked `0o600` file permissions on Unix).
3. Generate a secure authentication token inside `besynx.token`.
4. Start the local-only extension API on `127.0.0.1:9098` (override with `BESYNX_LOCAL_BIND`).
5. Start the Noise-encrypted P2P listener on `0.0.0.0:9099` (override with `BESYNX_P2P_BIND`) and LAN UDP discovery on port `9097` (override with `BESYNX_DISCOVERY_PORT`, disable with `BESYNX_DISCOVERY_ENABLED=false`).

### 2. Load the Extension
1. Open the target browser's extension management page:
   * **Chromium (Brave, Chrome)**: Visit `chrome://extensions`, enable **Developer mode**, and click **Load unpacked**. Select the `extension/` folder in the project workspace.
   * **Firefox**: Visit `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on**, and choose `extension/manifest.json`.
2. Go to the extension's **Options** page.
3. Open `besynx.token` from the project directory, copy the token, paste it in the options settings field, and click **Save**.

---

## Developer Command Reference
All local development tasks can be run through `rtk` (Rust Token Killer) hooks:

```bash
# Manage Daemon
cargo build              # Build daemon target
cargo test               # Run workspace test suites

# Sync Checks
sqlite3 besynx.db "SELECT * FROM history LIMIT 10;"  # Check local synced history
sqlite3 besynx.db "SELECT * FROM cookies LIMIT 10;"  # Check local synced cookies
```

---

## License
Licensed under the [MIT License](LICENSE).

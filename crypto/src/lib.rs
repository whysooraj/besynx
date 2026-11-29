use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
pub const NOISE_PROLOGUE: &[u8] = b"besynx-p2p-noise-v1";
pub const MAX_NOISE_PACKET_LEN: usize = 65535;
pub const NOISE_TAG_LEN: usize = 16;
pub const FRAME_FLAG_MORE: u8 = 0x00;
pub const FRAME_FLAG_FINAL: u8 = 0x01;
pub const MAX_CHUNK_PAYLOAD_LEN: usize = MAX_NOISE_PACKET_LEN - NOISE_TAG_LEN - 1;

pub struct Identity {
    pub signing_key: SigningKey,
}

impl Identity {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Identity { signing_key }
    }

    pub fn load_or_generate<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        if path.as_ref().exists() {
            let mut file =
                File::open(path).map_err(|e| format!("Failed to open key file: {}", e))?;
            let mut bytes = [0u8; 32];
            file.read_exact(&mut bytes)
                .map_err(|e| format!("Failed to read key file: {}", e))?;
            let signing_key = SigningKey::from_bytes(&bytes);
            Ok(Identity { signing_key })
        } else {
            let signing_key = SigningKey::generate(&mut OsRng);
            let mut file =
                File::create(path).map_err(|e| format!("Failed to create key file: {}", e))?;
            // set permissions to 600 on unix
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = file.metadata() {
                    let mut perms = meta.permissions();
                    perms.set_mode(0o600);
                    let _ = file.set_permissions(perms);
                }
            }
            file.write_all(&signing_key.to_bytes())
                .map_err(|e| format!("Failed to write key file: {}", e))?;
            Ok(Identity { signing_key })
        }
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_key_hex(&self) -> String {
        encode_hex(&self.public_key().to_bytes())
    }

    /// Stable default device ID derived from the first 16 bytes of the Ed25519 public key.
    pub fn default_device_id(&self) -> String {
        encode_hex(&self.public_key().to_bytes()[..16])
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }

    pub fn sign_noise_binding(
        &self,
        role: NoiseRole,
        handshake_hash: &[u8],
        device_id: &str,
    ) -> Signature {
        let msg = noise_binding_message(role, handshake_hash, device_id);
        self.sign(&msg)
    }
}

pub fn verify_signature(
    pubkey_bytes: &[u8; 32],
    message: &[u8],
    signature_bytes: &[u8; 64],
) -> bool {
    if let Ok(verifying_key) = VerifyingKey::from_bytes(pubkey_bytes) {
        let sig = Signature::from_bytes(signature_bytes);
        return verifying_key.verify(message, &sig).is_ok();
    }
    false
}

pub fn is_valid_public_key(pubkey_bytes: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(pubkey_bytes).is_ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoiseRole {
    Initiator,
    Responder,
}

impl NoiseRole {
    pub fn as_str(self) -> &'static str {
        match self {
            NoiseRole::Initiator => "initiator",
            NoiseRole::Responder => "responder",
        }
    }

    pub fn opposite(self) -> Self {
        match self {
            NoiseRole::Initiator => NoiseRole::Responder,
            NoiseRole::Responder => NoiseRole::Initiator,
        }
    }
}

pub fn noise_binding_message(role: NoiseRole, handshake_hash: &[u8], device_id: &str) -> Vec<u8> {
    let prefix = b"besynx-noise-bind-v1:";
    let role_bytes = role.as_str().as_bytes();
    let device_bytes = device_id.as_bytes();
    let mut out = Vec::with_capacity(
        prefix.len() + role_bytes.len() + 1 + handshake_hash.len() + 1 + device_bytes.len(),
    );
    out.extend_from_slice(prefix);
    out.extend_from_slice(role_bytes);
    out.push(b':');
    out.extend_from_slice(handshake_hash);
    out.push(b':');
    out.extend_from_slice(device_bytes);
    out
}

pub fn verify_noise_binding(
    pubkey_bytes: &[u8; 32],
    role: NoiseRole,
    handshake_hash: &[u8],
    device_id: &str,
    signature_bytes: &[u8; 64],
) -> bool {
    let msg = noise_binding_message(role, handshake_hash, device_id);
    verify_signature(pubkey_bytes, &msg, signature_bytes)
}

pub struct NoiseHandshake {
    state: snow::HandshakeState,
}

impl NoiseHandshake {
    pub fn new_initiator() -> Result<Self, String> {
        let params: snow::params::NoiseParams = NOISE_PATTERN
            .parse()
            .map_err(|e| format!("Invalid Noise pattern: {}", e))?;
        let builder = snow::Builder::new(params);
        let keypair = builder
            .generate_keypair()
            .map_err(|e| format!("Failed to generate Noise keypair: {}", e))?;
        let state = builder
            .local_private_key(&keypair.private)
            .map_err(|e| format!("Failed to set local Noise key: {}", e))?
            .prologue(NOISE_PROLOGUE)
            .map_err(|e| format!("Failed to set Noise prologue: {}", e))?
            .build_initiator()
            .map_err(|e| format!("Failed to build Noise initiator: {}", e))?;
        Ok(Self { state })
    }

    pub fn new_responder() -> Result<Self, String> {
        let params: snow::params::NoiseParams = NOISE_PATTERN
            .parse()
            .map_err(|e| format!("Invalid Noise pattern: {}", e))?;
        let builder = snow::Builder::new(params);
        let keypair = builder
            .generate_keypair()
            .map_err(|e| format!("Failed to generate Noise keypair: {}", e))?;
        let state = builder
            .local_private_key(&keypair.private)
            .map_err(|e| format!("Failed to set local Noise key: {}", e))?
            .prologue(NOISE_PROLOGUE)
            .map_err(|e| format!("Failed to set Noise prologue: {}", e))?
            .build_responder()
            .map_err(|e| format!("Failed to build Noise responder: {}", e))?;
        Ok(Self { state })
    }

    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; MAX_NOISE_PACKET_LEN];
        let len = self
            .state
            .write_message(payload, &mut buf)
            .map_err(|e| format!("Noise handshake write failed: {}", e))?;
        buf.truncate(len);
        Ok(buf)
    }

    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; MAX_NOISE_PACKET_LEN];
        let len = self
            .state
            .read_message(message, &mut buf)
            .map_err(|e| format!("Noise handshake read failed: {}", e))?;
        buf.truncate(len);
        Ok(buf)
    }

    pub fn into_transport(self) -> Result<NoiseTransport, String> {
        let handshake_hash = self.state.get_handshake_hash().to_vec();
        let state = self
            .state
            .into_transport_mode()
            .map_err(|e| format!("Failed to enter Noise transport mode: {}", e))?;
        Ok(NoiseTransport {
            state,
            handshake_hash,
        })
    }
}

pub struct NoiseTransport {
    state: snow::TransportState,
    handshake_hash: Vec<u8>,
}

impl NoiseTransport {
    pub fn handshake_hash(&self) -> &[u8] {
        &self.handshake_hash
    }

    /// Encrypts an arbitrarily sized plaintext message into one or more AEAD-protected
    /// Noise transport frames, each <= MAX_NOISE_PACKET_LEN bytes.
    pub fn encrypt_message(&mut self, plaintext: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let mut frames = Vec::new();
        if plaintext.is_empty() {
            frames.push(self.encrypt_chunk(&[], true)?);
            return Ok(frames);
        }

        let total_chunks = plaintext.len().div_ceil(MAX_CHUNK_PAYLOAD_LEN);
        for (idx, chunk) in plaintext.chunks(MAX_CHUNK_PAYLOAD_LEN).enumerate() {
            let is_final = idx + 1 == total_chunks;
            frames.push(self.encrypt_chunk(chunk, is_final)?);
        }
        Ok(frames)
    }

    fn encrypt_chunk(&mut self, chunk: &[u8], is_final: bool) -> Result<Vec<u8>, String> {
        if chunk.len() > MAX_CHUNK_PAYLOAD_LEN {
            return Err("Chunk exceeds Noise packet limit".to_string());
        }
        let mut framed = Vec::with_capacity(1 + chunk.len());
        framed.push(if is_final {
            FRAME_FLAG_FINAL
        } else {
            FRAME_FLAG_MORE
        });
        framed.extend_from_slice(chunk);

        let mut ciphertext = vec![0u8; framed.len() + NOISE_TAG_LEN];
        let len = self
            .state
            .write_message(&framed, &mut ciphertext)
            .map_err(|e| format!("Noise encryption failed: {}", e))?;
        ciphertext.truncate(len);
        Ok(ciphertext)
    }

    /// Decrypts a single Noise transport frame and returns `(is_final, payload)`.
    pub fn decrypt_frame(&mut self, ciphertext: &[u8]) -> Result<(bool, Vec<u8>), String> {
        if ciphertext.is_empty() || ciphertext.len() > MAX_NOISE_PACKET_LEN {
            return Err("Invalid Noise frame length".to_string());
        }
        let mut plaintext = vec![0u8; ciphertext.len()];
        let len = self
            .state
            .read_message(ciphertext, &mut plaintext)
            .map_err(|e| format!("Noise decryption failed: {}", e))?;
        plaintext.truncate(len);

        let (&flag, body) = plaintext
            .split_first()
            .ok_or_else(|| "Empty decrypted Noise frame".to_string())?;
        let is_final = match flag {
            FRAME_FLAG_MORE => false,
            FRAME_FLAG_FINAL => true,
            _ => return Err(format!("Invalid Noise frame flag: {:#x}", flag)),
        };
        Ok((is_final, body.to_vec()))
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete_handshake() -> (NoiseTransport, NoiseTransport) {
        let mut initiator = NoiseHandshake::new_initiator().unwrap();
        let mut responder = NoiseHandshake::new_responder().unwrap();

        let msg1 = initiator.write_message(&[]).unwrap();
        responder.read_message(&msg1).unwrap();

        let msg2 = responder.write_message(&[]).unwrap();
        initiator.read_message(&msg2).unwrap();

        let msg3 = initiator.write_message(&[]).unwrap();
        responder.read_message(&msg3).unwrap();

        let init_transport = initiator.into_transport().unwrap();
        let resp_transport = responder.into_transport().unwrap();
        assert_eq!(
            init_transport.handshake_hash(),
            resp_transport.handshake_hash()
        );
        (init_transport, resp_transport)
    }

    #[test]
    fn test_noise_handshake_and_chunked_encryption() {
        let (mut init_t, mut resp_t) = complete_handshake();

        // Payload larger than MAX_CHUNK_PAYLOAD_LEN to exercise multi-frame chunking
        let big_payload = vec![0x42u8; MAX_CHUNK_PAYLOAD_LEN * 2 + 123];
        let frames = init_t.encrypt_message(&big_payload).unwrap();
        assert_eq!(frames.len(), 3);

        // Ciphertext must not contain plaintext
        assert!(!frames[0].windows(32).any(|w| w == [0x42u8; 32]));

        let mut reassembled = Vec::new();
        for (idx, frame) in frames.iter().enumerate() {
            let (is_final, chunk) = resp_t.decrypt_frame(frame).unwrap();
            assert_eq!(is_final, idx + 1 == frames.len());
            reassembled.extend_from_slice(&chunk);
        }
        assert_eq!(reassembled, big_payload);
    }

    #[test]
    fn test_noise_rejects_tampered_ciphertext() {
        let (mut init_t, mut resp_t) = complete_handshake();
        let mut frames = init_t.encrypt_message(b"secret browsing history").unwrap();
        frames[0][0] ^= 0x01;

        let err = resp_t.decrypt_frame(&frames[0]).unwrap_err();
        assert!(err.contains("Noise decryption failed"));
    }

    #[test]
    fn test_ed25519_noise_channel_binding_prevents_mitm_and_reflection() {
        let (init_t, resp_t) = complete_handshake();
        let (mitm_t, _) = complete_handshake();
        assert_ne!(init_t.handshake_hash(), mitm_t.handshake_hash());

        let alice = Identity::generate();
        let bob = Identity::generate();
        let sig = alice.sign_noise_binding(NoiseRole::Initiator, init_t.handshake_hash(), "alice");

        // Valid binding verifies
        assert!(verify_noise_binding(
            &alice.public_key().to_bytes(),
            NoiseRole::Initiator,
            resp_t.handshake_hash(),
            "alice",
            &sig.to_bytes(),
        ));

        // Wrong role (reflection) fails
        assert!(!verify_noise_binding(
            &alice.public_key().to_bytes(),
            NoiseRole::Responder,
            resp_t.handshake_hash(),
            "alice",
            &sig.to_bytes(),
        ));

        // Different handshake hash (MITM) fails
        assert!(!verify_noise_binding(
            &alice.public_key().to_bytes(),
            NoiseRole::Initiator,
            mitm_t.handshake_hash(),
            "alice",
            &sig.to_bytes(),
        ));

        // Wrong public key fails
        assert!(!verify_noise_binding(
            &bob.public_key().to_bytes(),
            NoiseRole::Initiator,
            resp_t.handshake_hash(),
            "alice",
            &sig.to_bytes(),
        ));

        // Mismatched device_id fails
        assert!(!verify_noise_binding(
            &alice.public_key().to_bytes(),
            NoiseRole::Initiator,
            resp_t.handshake_hash(),
            "eve",
            &sig.to_bytes(),
        ));
    }
}

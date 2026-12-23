//! ZELT v1, the Zero Enclave Link Transport: the protocol between the Zero Enclave app and this
//! server, server side.
//!
//! - `handshake`: keys and names, the handshake with the shared key and ML-KEM-1024, the access proof
//! - `tunnel`: frames, sessions, and handing over the key of a new device
//! - `pairing`: QR code and typed code
//!
//! Vectors: `tests/vectors/zelt.json`, from the repository of the app.

pub mod handshake;
pub mod pairing;
pub mod tunnel;

//! VaultSpec Pass core: the client protocol shared by the native Linux and Windows apps.
//!
//! Same steps as pass-FE (`web/src/crypto/vsp.ts`), the Mac app (PassCore) and the mobile apps,
//! checked against the shared vectors in `tests/vectors` (copied from pass-FE `spec/`).

pub mod encoding;
pub mod vsp;

pub use vsp::Error;

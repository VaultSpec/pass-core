//! VaultSpec Pass core: the client protocol shared by the native Linux and Windows apps.
//!
//! Same steps as pass-FE (`web/src/crypto/vsp.ts`, `lib/api.ts`), the Mac app (PassCore) and the mobile apps,
//! checked against the shared vectors in `tests/vectors` (copied from pass-FE `spec/`).
//!
//! Sign-in: [`cloud::CloudClient::sign_in`] (VaultSpec account) → [`api::PassClient::sign_in`] (Pass session) →
//! [`unlock::with_password`] → [`api::PassClient::sync`] → [`items::open_vault_key`] and [`items::open_item`]. [`store::Store`] keeps it all between runs.

pub mod api;
pub mod attachments;
pub mod cloud;
pub mod encoding;
pub mod edit;
pub mod env;
#[cfg(target_os = "linux")]
pub mod envmount;
pub mod control;
pub mod error;
mod http;
pub use http::Requests;
pub mod items;
pub mod logo;
pub mod org;
pub mod passkey;
pub mod passwords;
pub mod payload;
pub mod quick;
pub mod quickaccess;
pub mod rotate;
pub mod generate;
pub mod health;
pub mod export;
pub mod import;
pub mod share;
pub mod ssh;
pub mod sshkey;
pub mod store;
pub mod teams;
pub mod unlock;
pub mod vsp;

pub use error::{ApiError, Error};

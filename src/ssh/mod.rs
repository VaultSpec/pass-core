//! Pass as an SSH agent: the keys in `ssh_key` items sign for ssh and git once approved, and never leave the app
//! (a port of the Mac's SSHAgent, with the earlier Linux app's socket and setup).

pub mod key;
pub mod policy;
pub mod protocol;
#[cfg(target_os = "macos")]
pub mod darwin;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod server;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod setup;
pub mod wire;

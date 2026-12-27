//! Pass as an SSH agent: the keys in `ssh_key` items sign for ssh and git once approved, and never leave the app
//! (a port of the Mac's SSHAgent, with the earlier Linux app's socket and setup).

pub mod key;
pub mod policy;
pub mod protocol;
#[cfg(target_os = "linux")]
pub mod server;
#[cfg(target_os = "linux")]
pub mod setup;
pub mod wire;

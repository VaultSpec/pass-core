//! `vsp`: VaultSpec Pass on the command line. Every command that touches the vault goes through the Pass app over its
//! control socket, which asks you once per terminal session.

use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let backend = Arc::new(vsp::backend::SocketBackend::new(pass_core::control::socket_path(), true));
    let code = vsp::Vsp::new(backend, vsp::console::Console::standard()).main(args);
    std::process::exit(code);
}

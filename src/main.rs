use std::sync::Arc;

use aethel_mcp::keystore::MemoryKeyStore;
use aethel_mcp::server::{Server, Startup};
use rmcp::{transport::stdio, ServiceExt};

#[tokio::main]
async fn main() {
    // Fail closed: if the embedded component does not match its declared hash,
    // refuse to start rather than serve tools on an unverified artifact.
    let startup = match Startup::load() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}: refusing to start: {e}", aethel_mcp::brand::SERVER_NAME);
            std::process::exit(1);
        }
    };
    eprintln!(
        "{}: embedded component verified and compiled in {} ms",
        aethel_mcp::brand::SERVER_NAME,
        startup.load_ms
    );
    let server = Server::new(Arc::new(MemoryKeyStore::new()), startup);
    match server.serve(stdio()).await {
        Ok(running) => {
            let _ = running.waiting().await;
        }
        Err(e) => {
            eprintln!(
                "{}: failed to start MCP service: {e}",
                aethel_mcp::brand::SERVER_NAME
            );
            std::process::exit(1);
        }
    }
}

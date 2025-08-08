mod initial_setup_test;

use crate::Server;
use crate::create_server;
use anyhow::Context;
use lib::key_storage::{self, KeyStorage};
use lib::keys::CertificateData;
use lib::keys::Identity;
use lib::protocol::{info::ServerInfo, server_state::ServerState};
use once_cell::sync::Lazy;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use uuid::Uuid;

pub static INIT_CRYPTO: Lazy<()> = Lazy::new(|| {
    lib::tls::initialize().expect("Failed to initialise crypto");
});

pub(crate) fn create_server_state(client_addr: SocketAddr) -> ServerState {
    let identity = Identity::generate();

    {
        let info = ServerInfo {
            uuid: Uuid::new_v4(),
        };

        let mut key_store =
            KeyStorage::create_with_backend(Box::new(key_storage::backend::InMemoryBackend::new()))
                .unwrap();
        key_store
            .add_certificate(
                info.uuid,
                CertificateData::from_pem(identity.cert.clone().into_inner())
                    .context("Parsing this servers certificate")
                    .unwrap(),
                std::time::SystemTime::now(),
                client_addr,
            )
            .unwrap();

        ServerState::new(info, key_store)
    }
}

fn get_available_port() -> Option<u16> {
    (40_000..0xFFFF).find(|port| port_is_available(*port))
}

fn port_is_available(port: u16) -> bool {
    match TcpListener::bind(("127.0.0.1", port)) {
        Ok(_) => true,
        Err(_) => false,
    }
}

pub(crate) fn get_available_sock_addr() -> Option<SocketAddr> {
    Some(SocketAddr::new(
        std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        get_available_port()?,
    ))
}

pub(crate) async fn create_test_server() -> anyhow::Result<Server> {
    Lazy::force(&INIT_CRYPTO);

    let addr = get_available_sock_addr().unwrap();
    create_server(
        addr,
        Identity::generate(),
        Arc::new(create_server_state(addr)),
        Arc::new(tokio::sync::Notify::new()),
    )
    .await
}

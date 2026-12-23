//! Security and protocol integration tests for `opt-core`.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use opt_core::crypto::{
    build_mtls_client_config, build_mtls_server_config, cert_spki_sha256, compute_sas_6digit,
    generate_identity, verify_spki_pin, PinStore, PinnedClientCertVerifier, PinnedPeer,
    PinnedServerCertVerifier,
};
use opt_core::discovery::{
    decode_udp_beacon, encode_udp_beacon, DiscoveryBeacon, DEFAULT_TLS_PORT,
};
use opt_core::pairing::{
    decode_pairing_uri, encode_pairing_uri, PairingPayload, PairingToken, DEFAULT_PAIRING_TTL_SECS,
};
use opt_core::protocol::{
    decode_frame, encode_frame, HelloPayload, RpcCommand, RpcResponse, SessionTracker,
    MAX_FRAME_BYTES, PROTOCOL_VERSION,
};
use opt_core::transport::{
    mtls_accept, mtls_connect, perform_hello_client, perform_hello_server, recv_rpc_request,
    recv_rpc_response, send_rpc_request, send_rpc_response,
};
use opt_core::OptError;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

fn sample_hello(device_name: &str, hostname: &str) -> HelloPayload {
    HelloPayload {
        device_name: device_name.to_string(),
        os_version: "Windows 11 24H2".to_string(),
        hostname: hostname.to_string(),
        app_version: "1.0.0".to_string(),
        protocol_version: PROTOCOL_VERSION,
        session_nonce: "placeholder".to_string(),
    }
}

#[tokio::test]
async fn mtls13_loopback_handshake_accepts_pinned_and_exchanges_post_tls_hello() {
    let server_id = generate_identity("srv-0001").expect("server identity");
    let client_id = generate_identity("cli-0001").expect("client identity");

    let mut store = PinStore::new();
    store
        .pin_peer(PinnedPeer {
            opaque_id: client_id.opaque_id.clone(),
            spki_sha256: client_id.spki_sha256.clone(),
            display_name: None,
            pinned_at_unix: 1_750_000_000,
            last_seen_unix: 1_750_000_000,
            revoked: false,
        })
        .expect("pin client");

    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let client_verifier = Arc::new(PinnedClientCertVerifier::new_pinned(
        Arc::new(RwLock::new(store)),
        provider.signature_verification_algorithms,
    ));
    let server_cfg = build_mtls_server_config(&server_id, client_verifier).expect("server config");
    let client_cfg =
        build_mtls_client_config(&client_id, &server_id.spki_sha256).expect("client config");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let expected_client_pin = client_id.spki_sha256.clone();
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut session = mtls_accept(tcp, server_cfg, Duration::from_secs(5))
            .await
            .expect("mtls accept");
        assert_eq!(session.peer_spki_sha256, expected_client_pin);

        let peer_hello = perform_hello_server(
            &mut session,
            &sample_hello("Workstation", "WORKSTATION-01"),
            Duration::from_secs(5),
        )
        .await
        .expect("server hello");
        assert_eq!(peer_hello.device_name, "Pixel 10");
        assert_eq!(peer_hello.session_nonce, session.session_nonce);

        let req = recv_rpc_request(&mut session, Duration::from_secs(5))
            .await
            .expect("recv ping");
        assert_eq!(req.command, RpcCommand::Ping);
        let resp = RpcResponse::ok(req.id, req.seq, serde_json::json!({ "pong": true }));
        send_rpc_response(&mut session, &resp, Duration::from_secs(5))
            .await
            .expect("send pong");
        session.session_nonce
    });

    let mut client_session = mtls_connect(addr, client_cfg, Duration::from_secs(5))
        .await
        .expect("mtls connect");
    assert_eq!(client_session.peer_spki_sha256, server_id.spki_sha256);

    let server_hello = perform_hello_client(
        &mut client_session,
        &sample_hello("Pixel 10", "pixel-android"),
        Duration::from_secs(5),
    )
    .await
    .expect("client hello");
    assert_eq!(server_hello.device_name, "Workstation");
    assert_eq!(server_hello.session_nonce, client_session.session_nonce);

    let seq = send_rpc_request(
        &mut client_session,
        "req-1".to_string(),
        RpcCommand::Ping,
        Duration::from_secs(5),
    )
    .await
    .expect("send ping");
    let resp = recv_rpc_response(&mut client_session, "req-1", seq, Duration::from_secs(5))
        .await
        .expect("recv pong");
    assert!(resp.ok);
    assert_eq!(resp.payload, Some(serde_json::json!({ "pong": true })));

    let server_nonce = server_task.await.expect("server task join");
    assert_eq!(client_session.session_nonce, server_nonce);

    let sas_a = compute_sas_6digit(&client_id.spki_sha256, &server_id.spki_sha256).expect("sas a");
    let sas_b = compute_sas_6digit(&server_id.spki_sha256, &client_id.spki_sha256).expect("sas b");
    assert_eq!(sas_a, sas_b);
}

#[tokio::test]
async fn mtls13_rejects_unpinned_client_and_wrong_server_pin_and_tls12() {
    let server_id = generate_identity("srv-0002").expect("server id");
    let pinned_client_id = generate_identity("cli-pinned").expect("pinned client");
    let rogue_client_id = generate_identity("cli-rogue").expect("rogue client");

    let mut store = PinStore::new();
    store
        .pin_peer(PinnedPeer {
            opaque_id: pinned_client_id.opaque_id.clone(),
            spki_sha256: pinned_client_id.spki_sha256.clone(),
            display_name: None,
            pinned_at_unix: 1_750_000_000,
            last_seen_unix: 1_750_000_000,
            revoked: false,
        })
        .expect("pin");

    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let client_verifier = Arc::new(PinnedClientCertVerifier::new_pinned(
        Arc::new(RwLock::new(store)),
        provider.signature_verification_algorithms,
    ));
    let server_cfg = build_mtls_server_config(&server_id, client_verifier).expect("server config");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");

    let server_cfg_clone = Arc::clone(&server_cfg);
    let server_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (tcp, _) = listener.accept().await.expect("accept");
            let res = mtls_accept(tcp, Arc::clone(&server_cfg_clone), Duration::from_secs(5)).await;
            assert!(
                res.is_err(),
                "server must reject unauthorized or TLS 1.2 peer"
            );
        }
    });

    // 1. Rogue unpinned client must be rejected (in TLS 1.3, the server alert arrives
    //    post-Finished so either connect() or the first read inside hello fails).
    let rogue_cfg =
        build_mtls_client_config(&rogue_client_id, &server_id.spki_sha256).expect("rogue cfg");
    let rogue_rejected = match mtls_connect(addr, rogue_cfg, Duration::from_secs(5)).await {
        Err(_) => true,
        Ok(mut session) => {
            let hello = HelloPayload {
                device_name: "Rogue Phone".to_string(),
                os_version: "Android 17".to_string(),
                hostname: "rogue-01".to_string(),
                app_version: "1.0.0".to_string(),
                protocol_version: PROTOCOL_VERSION,
                session_nonce: session.session_nonce.clone(),
            };
            perform_hello_client(&mut session, &hello, Duration::from_secs(5))
                .await
                .is_err()
        }
    };
    assert!(rogue_rejected, "unpinned client must be rejected by server");

    // 2. Pinned client presenting wrong expected server pin must abort handshake.
    let wrong_pin = "11".repeat(32);
    assert!(!verify_spki_pin(&wrong_pin, &server_id.spki_sha256));
    let wrong_pin_cfg = build_mtls_client_config(&pinned_client_id, &wrong_pin).expect("wrong pin");
    assert!(mtls_connect(addr, wrong_pin_cfg, Duration::from_secs(5))
        .await
        .is_err());

    // 3. TLS 1.2-only client must be rejected by server enforcing TLS 1.3 only.
    #[allow(deprecated)]
    let tls12_provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls12_verifier = Arc::new(
        PinnedServerCertVerifier::new(
            &server_id.spki_sha256,
            tls12_provider.signature_verification_algorithms,
        )
        .expect("verifier"),
    );
    let tls12_cfg = Arc::new(
        ClientConfig::builder_with_provider(tls12_provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("tls12")
            .dangerous()
            .with_custom_certificate_verifier(tls12_verifier)
            .with_no_client_auth(),
    );
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let server_name = ServerName::IpAddress(addr.ip().into());
    let tls12_res = TlsConnector::from(tls12_cfg)
        .connect(server_name, tcp)
        .await;
    assert!(tls12_res.is_err(), "TLS 1.2 downgrade must fail");

    server_task.await.expect("server task completed");
}

#[test]
fn cwe348_discovery_beacon_and_pairing_uri_contain_no_device_metadata() {
    let beacon =
        DiscoveryBeacon::new(DEFAULT_TLS_PORT, "deadbeef0102".to_string()).expect("beacon");
    let encoded = encode_udp_beacon(&beacon).expect("encode beacon");
    let beacon_str = std::str::from_utf8(&encoded).expect("utf8");
    for forbidden in ["device_name", "hostname", "os_version", "name", "host"] {
        assert!(
            !beacon_str.contains(forbidden),
            "unexpected field {forbidden}"
        );
    }

    let spoofed =
        br#"{"magic":"AXOPT1","version":1,"port":49491,"nonce_hint":"deadbeef","hostname":"PC"}"#;
    assert!(decode_udp_beacon(spoofed).is_err());

    let now = 1_750_000_000;
    let tok = PairingToken::generate(now, DEFAULT_PAIRING_TTL_SECS).expect("token");
    let id = generate_identity("srv-cwe348").expect("id");
    assert_eq!(
        cert_spki_sha256(&id.cert_der).expect("spki"),
        id.spki_sha256
    );
    let payload = PairingPayload {
        version: PROTOCOL_VERSION,
        ip: "192.168.10.5".parse().expect("ip"),
        port: DEFAULT_TLS_PORT,
        spki_sha256: id.spki_sha256,
        token_hex: tok.token_hex(),
        expires_at_unix: tok.expires_at_unix(),
    };
    let uri = encode_pairing_uri(&payload).expect("encode uri");
    for forbidden in ["name=", "host=", "hostname=", "os="] {
        assert!(!uri.contains(forbidden), "unexpected uri param {forbidden}");
    }
    assert!(decode_pairing_uri(&format!("{uri}&name=FakeHost"), now).is_err());
    assert_eq!(decode_pairing_uri(&uri, now).expect("decode uri"), payload);
}

#[test]
fn framing_oversized_and_replay_rejection() {
    let huge = ((MAX_FRAME_BYTES as u32) + 42).to_be_bytes();
    assert_eq!(
        decode_frame(&huge),
        Err(OptError::FrameTooLarge {
            len: (MAX_FRAME_BYTES as u64) + 42,
            max: MAX_FRAME_BYTES as u64,
        })
    );

    let frame = encode_frame(br#"{"ok":true}"#).expect("encode");
    let (body, consumed) = decode_frame(&frame).expect("decode");
    assert_eq!(consumed, frame.len());
    assert_eq!(body, br#"{"ok":true}"#);

    let mut tracker = SessionTracker::new("0123456789abcdef".to_string()).expect("tracker");
    tracker
        .verify_incoming("0123456789abcdef", 1)
        .expect("seq 1");
    assert_eq!(
        tracker.verify_incoming("0123456789abcdef", 1),
        Err(OptError::ReplayDetected {
            seq: 1,
            last_seq: 1
        })
    );
    assert_eq!(
        tracker.verify_incoming("fedcba9876543210", 2),
        Err(OptError::SessionMismatch)
    );
}

#[test]
fn pinstore_atomic_save_and_reload() {
    let id = generate_identity("persist-01").expect("id");
    let mut store = PinStore::new();
    store
        .pin_peer(PinnedPeer {
            opaque_id: id.opaque_id.clone(),
            spki_sha256: id.spki_sha256.clone(),
            display_name: Some("Verified Phone".to_string()),
            pinned_at_unix: 1_750_000_000,
            last_seen_unix: 1_750_000_100,
            revoked: false,
        })
        .expect("pin");

    let path = std::env::temp_dir().join(format!("apexopt-pinstore-{}.json", uuid::Uuid::new_v4()));
    store.save_atomic(&path).expect("save atomic");
    let loaded = PinStore::load_from_file(&path).expect("load");
    let _ = std::fs::remove_file(&path);
    assert!(loaded.is_spki_trusted(&id.spki_sha256));
    assert_eq!(
        loaded
            .get_by_id(&id.opaque_id)
            .and_then(|p| p.display_name.as_deref()),
        Some("Verified Phone")
    );
}

#[test]
fn pairing_token_expiry_and_reuse_rejected() {
    let now = 1_750_000_000;
    let mut token = PairingToken::generate(now, 30).expect("token");
    let hex_token = token.token_hex();
    assert_eq!(
        token.verify_and_consume(&hex_token, now + 31),
        Err(OptError::PairingExpired)
    );
    token
        .verify_and_consume(&hex_token, now + 15)
        .expect("consume within ttl");
    assert_eq!(
        token.verify_and_consume(&hex_token, now + 16),
        Err(OptError::PairingTokenInvalid)
    );
}

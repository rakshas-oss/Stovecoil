use std::{net::IpAddr, time::{Duration, Instant}};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
};
use probe_engine::{
    execute_live_probe, AssessmentProbeScheduler, LiveAssessmentReceipt, LiveTransportError, ProbeAdmissionError,
};
use stovecoil_core::{LiveProbeRequest, NetworkAuthorization, ProbeMethod};

fn authorization(
    port: u16,
    method: ProbeMethod,
    max_requests: u32,
    max_concurrency: u16,
    requests_per_second: u16,
    max_response_bytes: u32,
) -> NetworkAuthorization {
    NetworkAuthorization {
        principal: "operator:local-integration-test".into(),
        allowed_authorities: vec![format!("probe.test:{port}")],
        allowed_paths: vec!["/probe".into()],
        approved_addresses: vec!["127.0.0.1".into()],
        permitted_methods: vec![method],
        expires_at_unix: u64::MAX,
        audit_id: "audit-local-integration".into(),
        max_requests,
        max_concurrency,
        requests_per_second,
        timeout_ms: 2_000,
        max_response_bytes,
        max_redirects: 0,
    }
}

fn request(port: u16, job_id: &str, method: ProbeMethod) -> LiveProbeRequest {
    LiveProbeRequest {
        job_id: job_id.into(),
        url: format!("http://probe.test:{port}/probe"),
        method,
    }
}

async fn read_request(stream: &mut TcpStream) {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 1024];
    while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
        let count = stream.read(&mut chunk).await.unwrap();
        assert_ne!(count, 0, "client closed before sending HTTP headers");
        bytes.extend_from_slice(&chunk[..count]);
        assert!(bytes.len() <= 16 * 1024, "test request headers unexpectedly large");
    }
}

async fn server_with_response(response: Vec<u8>) -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        stream.write_all(&response).await.unwrap();
        let _ = stream.shutdown().await;
    });
    (port, task)
}

fn pinned_loopback() -> [IpAddr; 1] {
    ["127.0.0.1".parse().unwrap()]
}

#[tokio::test]
async fn live_get_is_pinned_and_response_body_is_bounded() {
    let body = vec![b'x'; 128];
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nServer: local-fixture\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(&body);
    let (port, server) = server_with_response(response).await;
    let policy = authorization(port, ProbeMethod::Get, 2, 1, 10, 32);

    let evidence = execute_live_probe(
        &request(port, "job-bounded-get", ProbeMethod::Get),
        &policy,
        &pinned_loopback(),
    )
    .await
    .unwrap();

    assert_eq!(evidence.status, 200);
    assert_eq!(evidence.audit_id, "audit-local-integration");
    assert_eq!(evidence.body_bytes_read, 32);
    assert!(evidence.body_truncated);
    assert_eq!(evidence.content_type.as_deref(), Some("text/plain"));
    assert_eq!(evidence.server.as_deref(), Some("local-fixture"));
    assert_eq!(evidence.pinned_addresses, pinned_loopback());
    assert!(evidence.started_at_unix_ms <= evidence.completed_at_unix_ms);
    let receipt = LiveAssessmentReceipt::from_evidence("assessment-local-1", &policy, &evidence).unwrap();
    receipt.validate_against(&policy).unwrap();
    let encoded = serde_json::to_vec(&receipt).unwrap();
    let decoded: LiveAssessmentReceipt = serde_json::from_slice(&encoded).unwrap();
    decoded.validate_against(&policy).unwrap();
    let mut tampered = decoded;
    tampered.audit_id.push_str("-tampered");
    assert!(tampered.validate_against(&policy).is_err());
    server.await.unwrap();
}

#[tokio::test]
async fn live_transport_rejects_redirect_without_following_it() {
    let response = b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (port, server) = server_with_response(response).await;
    let policy = authorization(port, ProbeMethod::Head, 1, 1, 10, 64);

    let result = execute_live_probe(
        &request(port, "job-redirect", ProbeMethod::Head),
        &policy,
        &pinned_loopback(),
    )
    .await;

    assert!(matches!(result, Err(LiveTransportError::RedirectRejected(_))));
    server.await.unwrap();
}

#[tokio::test]
async fn live_transport_rejects_unapproved_pinned_address_before_connecting() {
    let port = 9;
    let policy = authorization(port, ProbeMethod::Head, 1, 1, 10, 64);
    let unapproved: [IpAddr; 1] = ["127.0.0.2".parse().unwrap()];

    let result = execute_live_probe(
        &request(port, "job-unapproved-ip", ProbeMethod::Head),
        &policy,
        &unapproved,
    )
    .await;

    assert!(matches!(
        result,
        Err(LiveTransportError::Policy(
            stovecoil_core::NetworkPolicyError::ResolvedAddressNotAuthorized
        ))
    ));
}

#[tokio::test]
async fn scheduler_cancellation_aborts_an_in_flight_http_request() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (started_tx, started_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        let _ = started_tx.send(());
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let policy = authorization(port, ProbeMethod::Head, 2, 1, 10, 64);
    let scheduler = AssessmentProbeScheduler::new(&policy).unwrap();
    let cancellation_handle = scheduler.clone();
    let probe = request(port, "job-cancel-in-flight", ProbeMethod::Head);
    let task = tokio::spawn(async move {
        scheduler.execute(&probe, &pinned_loopback()).await
    });

    tokio::time::timeout(Duration::from_secs(2), started_rx)
        .await
        .unwrap()
        .unwrap();
    cancellation_handle.cancel();
    let result = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(ProbeAdmissionError::Cancelled)));
    server.abort();
}

#[tokio::test]
async fn scheduler_enforces_aggregate_request_start_rate() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut accepted = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            accepted.push(Instant::now());
            read_request(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let _ = stream.shutdown().await;
        }
        accepted
    });
    let policy = authorization(port, ProbeMethod::Head, 2, 2, 10, 64);
    let scheduler = AssessmentProbeScheduler::new(&policy).unwrap();
    let first = request(port, "job-rate-1", ProbeMethod::Head);
    let second = request(port, "job-rate-2", ProbeMethod::Head);
    let pinned = pinned_loopback();

    let (one, two) = tokio::join!(
        scheduler.execute(&first, &pinned),
        scheduler.execute(&second, &pinned),
    );
    one.unwrap();
    two.unwrap();
    let accepted = server.await.unwrap();
    assert_eq!(accepted.len(), 2);
    assert!(accepted[1].duration_since(accepted[0]) >= Duration::from_millis(70));
}

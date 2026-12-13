//! The router, `request_filter`, driven with real HTTP/1.1 requests over an
//! in-memory stream, so these paths have unit tests and not only
//! `scripts/e2e.sh`. A stream that reports a TLS digest takes the gateway's
//! own path; one without takes the sidecar's, as the plain listener does.

use super::*;
use async_trait::async_trait;
use pingora::protocols::l4::socket::SocketAddr as PingoraAddr;
use pingora::protocols::raw_connect::ProxyDigest;
use pingora::protocols::tls::SslDigest;
use pingora::protocols::{
    GetProxyDigest, GetSocketDigest, GetTimingDigest, Peek, Shutdown, SocketDigest, Ssl,
    TimingDigest, UniqueID, UniqueIDType,
};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use veritell_events::MemoryRing;

const SECRET: &[u8] = b"router-test-secret-router-test-secret!!";
const KNOWN_KEY: &[u8] = b"router-known-key-router-known-key-0123";

/// The gateway's end of an in-memory connection: TLS or plain, from 203.0.113.9.
#[derive(Debug)]
struct Conn {
    io: DuplexStream,
    tls: bool,
}

impl AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[async_trait]
impl Shutdown for Conn {
    async fn shutdown(&mut self) {}
}
impl UniqueID for Conn {
    fn id(&self) -> UniqueIDType {
        1
    }
}
impl Ssl for Conn {
    fn get_ssl_digest(&self) -> Option<Arc<SslDigest>> {
        self.tls.then(|| {
            Arc::new(SslDigest::new(
                "TLS_AES_128_GCM_SHA256",
                "TLSv1.3",
                None,
                None,
                Vec::new(),
            ))
        })
    }
}
impl GetTimingDigest for Conn {
    fn get_timing_digest(&self) -> Vec<Option<TimingDigest>> {
        Vec::new()
    }
}
impl GetProxyDigest for Conn {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        None
    }
}
impl GetSocketDigest for Conn {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        let d = SocketDigest::from_raw_fd(0);
        let _ = d.peer_addr.set(Some(PingoraAddr::Inet(
            "203.0.113.9:40000".parse().unwrap(),
        )));
        Some(Arc::new(d))
    }
}
impl Peek for Conn {}

/// A gateway as main builds it, with test keys, the default shadow policy
/// unless one is given, no upstream (a passed request gets the score report),
/// and its events in a ring the test can read.
fn gateway(policy: Policy, trusted_proxies: Vec<IpAddr>) -> (Gateway, Arc<MemoryRing>) {
    let ring = Arc::new(MemoryRing::new(1000));
    let builder = veritell_probe_build::Builder::new(probe::TEMPLATE, SECRET).unwrap();
    let engine_truth = veritell_probe::parse_truth(crate::BUILTIN_ENGINE_TRUTH).unwrap();
    let g = Gateway {
        upstream: None,
        host_upstreams: Default::default(),
        upstream_tls: false,
        upstream_sni: None,
        upstream_ca: None,
        forwarded_replace: false,
        policy,
        data: Arc::new(LiveData {
            truth: veritell_feed::Live::new(veritell_ua::TruthTable::builtin()),
            engine_truth: veritell_feed::Live::new(engine_truth),
        }),
        probe_builds: Arc::new(ProbeBuilds::new(builder, Duration::from_secs(60), 300)),
        crawlers: CrawlerVerifier::new(SystemResolver::new(Duration::from_millis(100), 4)),
        asn: AsnDb::empty(),
        keys: Keys::from_secret(SECRET).unwrap(),
        token_budgets: Arc::new(MemoryBudgetStore::new(1000)),
        used_challenges: Arc::new(MemoryBudgetStore::new(1000)),
        throttle: Throttle::new(1000),
        flood: crate::flood::FloodGuard::new(
            crate::flood::GuardMode::Log,
            crate::flood::FloodGuard::DEFAULT_LIMIT,
            1000,
        ),
        page_rates: crate::flood::PageRates::new(
            crate::flood::PageRates::DEFAULT_NET_LIMIT,
            crate::flood::PageRates::DEFAULT_CLIENT_LIMIT,
            crate::flood::PageRates::DEFAULT_NO_PROBE_PAGES,
            1000,
        ),
        shed: crate::shed::Shedder::new(
            crate::flood::GuardMode::Log,
            crate::shed::Shedder::DEFAULT_CAP,
        ),
        fp_surge: crate::flood::FpSurge::new(
            crate::flood::FpSurge::DEFAULT_MIN_PAGES,
            crate::flood::FpSurge::DEFAULT_GROWTH,
            1000,
        ),
        token_budget: 500,
        probe_key: ProbeKey::from_secret(SECRET).unwrap(),
        probes: Arc::new(ProbeStore::new(1000)),
        used_nonces: Arc::new(MemoryBudgetStore::new(1000)),
        agents: Arc::new(veritell_feed::Live::new(TrustedAgents::new())),
        wba_replays: Arc::new(crate::state::Replays::new(ReplayCache::new(100))),
        quotas: Arc::new(veritell_quota::Quotas::new(veritell_quota::Config::default()).unwrap()),
        events: ring.clone(),
        behaviors: BehaviorStore::new(1000),
        behavior_params: veritell_behavior::Params::default(),
        used_behavior_nonces: Arc::new(MemoryBudgetStore::new(1000)),
        agg: Aggregates::new(veritell_agg::Config::default()).unwrap(),
        trusted_proxies,
        model: None,
        share: None,
        pass: None,
        addr: veritell_events::addr::AddrRedactor::new(veritell_events::addr::AddrMode::Full),
        known_key: Some(crate::known::KnownKey::new(KNOWN_KEY)),
        inject_probe: false,
        log_requests: false,
        body_timeout: Duration::from_secs(2),
        write_timeout: Duration::from_secs(2),
        source_link: String::new(),
    };
    (g, ring)
}

/// Sends `request` (raw HTTP/1.1) and returns the status, the response head
/// in lowercase, the body, and whether the router handled it itself.
async fn send(g: &Gateway, request: &str, tls: bool) -> (u16, String, String, bool) {
    let (mut client, server) = tokio::io::duplex(1 << 20);
    client.write_all(request.as_bytes()).await.unwrap();
    let mut session = Session::new_h1(Box::new(Conn { io: server, tls }));
    assert!(session.read_request().await.unwrap(), "the request is read");
    let mut ctx = g.new_ctx();
    let handled = g.request_filter(&mut session, &mut ctx).await.unwrap();
    let _ = session.finish_body().await;
    drop(session);
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut raw)).await;
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, head.to_ascii_lowercase(), body.to_string(), handled)
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15\r\nConnection: close\r\n\r\n")
}

fn post(path: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: curl/8.7.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn outcomes(ring: &MemoryRing) -> Vec<String> {
    ring.events().into_iter().map(|e| e.outcome).collect()
}

#[tokio::test]
async fn a_page_passes_in_shadow_mode_and_is_logged() {
    let (g, ring) = gateway(Policy::default_shadow(), Vec::new());
    let (status, head, body, handled) = send(&g, &get("/catalog?page=2"), true).await;
    assert!(handled, "no upstream: the router answers itself");
    assert_eq!(status, 200, "{head}");
    assert!(body.contains("\"class\""), "the score report: {body}");
    assert_eq!(outcomes(&ring), ["passed"]);
    let e = &ring.events()[0];
    assert_eq!((e.path.as_str(), e.method.as_str()), ("/catalog", "GET"));
    assert_eq!(e.token, "none");
}

#[tokio::test]
async fn the_gateway_paths_answer_only_their_method() {
    let (g, ring) = gateway(Policy::default_shadow(), Vec::new());
    for (request, want) in [
        (post(CHALLENGE_PATH, ""), 405),
        (get(VERIFY_PATH), 405),
        (post(probe::SCRIPT_PATH, ""), 405),
        (get(probe::REPORT_PATH), 405),
        (post(behavior::SCRIPT_PATH, ""), 405),
        (get(behavior::REPORT_PATH), 405),
    ] {
        let (status, head, _, handled) = send(&g, &request, true).await;
        assert!(handled);
        assert_eq!(status, want, "{}: {head}", request.lines().next().unwrap());
    }
    assert!(
        ring.events().is_empty(),
        "a wrong method is not an assessed request"
    );
}

#[tokio::test]
async fn the_scripts_are_served_with_a_fresh_nonce() {
    let (g, _) = gateway(Policy::default_shadow(), Vec::new());
    for path in [probe::SCRIPT_PATH, behavior::SCRIPT_PATH] {
        let (status, head, body, _) = send(&g, &get(path), true).await;
        assert_eq!(status, 200, "{path}");
        assert!(
            head.contains("content-type: text/javascript"),
            "{path}: {head}"
        );
        assert!(!body.is_empty());
    }
    let (_, _, a, _) = send(&g, &get(behavior::SCRIPT_PATH), true).await;
    let (_, _, b, _) = send(&g, &get(behavior::SCRIPT_PATH), true).await;
    assert_ne!(a, b, "each script carries its own nonce");
}

#[tokio::test]
async fn junk_reports_are_refused_with_their_reason() {
    let (g, ring) = gateway(Policy::default_shadow(), Vec::new());
    let (status, _, _, _) = send(&g, &post(probe::REPORT_PATH, "not a sealed report"), true).await;
    assert_eq!(status, 403);
    let (status, _, _, _) = send(&g, &post(behavior::REPORT_PATH, "{}"), true).await;
    assert_eq!(status, 403);
    assert_eq!(outcomes(&ring), ["probe_malformed", "behavior_malformed"]);
    // Junk that names no nonce of this client's leaves no evidence: anyone on
    // the client's /24 with its User-Agent could have sent it.
    assert!(ring.events()[0].detections.is_empty());
}

/// The string after `key` in a served probe script (`"nonce":"`, `{"id":"`).
fn field_in(script: &str, key: &str) -> String {
    let start = script.find(key).expect("the script carries the field") + key.len();
    script[start..].split('"').next().unwrap().to_string()
}

#[tokio::test]
async fn a_forged_report_marks_the_client_only_under_its_own_nonce() {
    let (g, ring) = gateway(Policy::default_shadow(), Vec::new());
    // The same client as `post` (curl/8.7.1) fetches the script, and so gets a nonce.
    let fetch = get(probe::SCRIPT_PATH).replace("User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15", "User-Agent: curl/8.7.1");
    let (_, _, script, _) = send(&g, &fetch, true).await;
    let ours = field_in(&script, "\"nonce\":\"");
    let build = field_in(&script, "{\"id\":\"");
    // Another client's nonce (a different User-Agent, so a different binding).
    let (_, _, other, _) = send(&g, &get(probe::SCRIPT_PATH), true).await;
    let theirs = field_in(&other, "\"nonce\":\"");
    // This build, any nonce, data that does not decrypt: probe_seal_invalid.
    let sealed = |nonce: &str| {
        format!(
            r#"{{"b":"{build}","n":"{nonce}","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}"#
        )
    };
    for (body, marked) in [
        (sealed("made-up"), false),
        (sealed(&theirs), false),
        (sealed(&ours), true),
    ] {
        let before = ring.events().len();
        let (status, _, _, _) = send(&g, &post(probe::REPORT_PATH, &body), true).await;
        assert_eq!(status, 403);
        let event = &ring.events()[before];
        assert_eq!(event.outcome, "probe_seal_invalid");
        let ids: Vec<&str> = event.detections.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(ids == [probe::FORGED], marked, "{}: {ids:?}", event.outcome);
    }
}

#[test]
fn the_outer_nonce_is_read_without_opening() {
    assert_eq!(
        probe::outer_nonce(br#"{"b":"x","n":"abc","d":""}"#).as_deref(),
        Some("abc")
    );
    assert_eq!(probe::outer_nonce(b"not json"), None);
    assert_eq!(probe::outer_nonce(br#"{"n":1}"#), None);
    let long = format!(
        r#"{{"n":"{}"}}"#,
        "n".repeat(veritell_probe_build::MAX_NONCE_BYTES + 1)
    );
    assert_eq!(probe::outer_nonce(long.as_bytes()), None);
}

#[tokio::test]
async fn a_known_person_link_sets_the_mark_and_a_forged_one_does_not() {
    use hmac::{Hmac, Mac};
    let (g, _) = gateway(Policy::default_shadow(), Vec::new());
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(KNOWN_KEY).unwrap();
    mac.update(b"veritell-known\0p07-test");
    let hex: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let (status, head, body, handled) = send(
        &g,
        &get(&format!("/__veritell/known/p07-test/{}", &hex[..32])),
        true,
    )
    .await;
    assert!(handled);
    assert_eq!(status, 200);
    assert!(
        head.contains("set-cookie: __host-veritell-known=p07-test."),
        "{head}"
    );
    assert!(body.contains("p07-test"));
    let (_, head, _, _) = send(
        &g,
        &get(&format!("/__veritell/known/p07-test/{}", "0".repeat(32))),
        true,
    )
    .await;
    assert!(
        !head.contains("set-cookie: __host-veritell-known"),
        "a forged link marks nothing"
    );
}

#[tokio::test]
async fn an_enforcing_policy_challenges_and_its_open_route_passes() {
    let policy = Policy::from_yaml(
        "mode: enforce\nroutes:\n  - name: open\n    match: path.startsWith(\"/open\")\n    rules: []\n  - name: rest\n    rules:\n      - when: score < 101\n        action: challenge(pow)\n",
    )
    .unwrap();
    let (g, ring) = gateway(policy, Vec::new());
    let (status, head, body, handled) = send(&g, &get("/cart"), true).await;
    assert!(handled);
    assert_eq!(status, 403, "{head}");
    assert!(
        body.contains(VERIFY_PATH) && body.contains("data-difficulty"),
        "the proof-of-work page: {body}"
    );
    let (status, _, _, _) = send(&g, &get("/open/page"), true).await;
    assert_eq!(status, 200, "the open route passes");
    assert_eq!(outcomes(&ring), ["challenged", "passed"]);
}

#[tokio::test]
async fn the_plain_listener_serves_only_the_sidecar_endpoint() {
    let (g, _) = gateway(Policy::default_shadow(), Vec::new());
    let (status, _, _, handled) = send(&g, &get("/catalog"), false).await;
    assert!(handled);
    assert_eq!(
        status, 404,
        "only the authorization endpoint is served without TLS"
    );
    let (status, _, _, _) = send(&g, &get(AUTHZ_PATH), false).await;
    assert_eq!(status, 403, "a peer that is not a trusted proxy is refused");

    let trusted = vec!["203.0.113.9".parse().unwrap()];
    let (g, _) = gateway(Policy::default_shadow(), trusted);
    let (status, _, body, _) = send(&g, &get(AUTHZ_PATH), false).await;
    assert_eq!(
        status, 400,
        "a trusted peer that names no original request: {body}"
    );
    let request = format!(
        "GET {AUTHZ_PATH} HTTP/1.1\r\nHost: shop.test\r\nX-Original-URI: /cart\r\nX-Original-Method: GET\r\nX-Forwarded-For: 198.51.100.4\r\nUser-Agent: curl/8.7.1\r\nConnection: close\r\n\r\n"
    );
    let (status, head, _, _) = send(&g, &request, false).await;
    assert_eq!(status, 200, "shadow mode allows: {head}");
}

#[tokio::test]
async fn http11_without_host_is_refused_and_http10_is_not() {
    let (g, ring) = gateway(Policy::default_shadow(), Vec::new());
    let (status, _, body, handled) = send(
        &g,
        "GET / HTTP/1.1\r\nUser-Agent: curl/8.7.1\r\nConnection: close\r\n\r\n",
        true,
    )
    .await;
    assert!(handled);
    assert_eq!((status, body.as_str()), (400, "missing Host"));
    assert!(ring.events().is_empty(), "not an assessed request");
    let (status, _, _, _) =
        send(&g, "GET / HTTP/1.0\r\nUser-Agent: curl/8.7.1\r\n\r\n", true).await;
    assert_ne!(status, 400, "HTTP/1.0 needs no Host");
}

#[tokio::test]
async fn the_flood_guard_in_log_mode_lets_everything_through() {
    let (mut g, ring) = gateway(Policy::default_shadow(), Vec::new());
    g.flood = crate::flood::FloodGuard::new(crate::flood::GuardMode::Log, 3, 100);
    for _ in 0..6 {
        let (status, head, _, _) = send(&g, &get("/"), true).await;
        assert_eq!(status, 200, "{head}");
    }
    // Past the ceiling, 1 in 100 is kept: the first past it (the 4th).
    assert_eq!(
        outcomes(&ring).len(),
        4,
        "3 under the ceiling and the first past it"
    );
}

#[tokio::test]
async fn a_flood_in_log_mode_keeps_one_event_in_a_hundred() {
    let (mut g, ring) = gateway(Policy::default_shadow(), Vec::new());
    g.flood = crate::flood::FloodGuard::new(crate::flood::GuardMode::Log, 3, 100);
    for _ in 0..3 + 250 {
        send(&g, &get("/"), true).await;
    }
    // 3 under the ceiling; of the 250 past it, the 1st, 101st and 201st.
    assert_eq!(outcomes(&ring).len(), 6);
}

#[tokio::test]
async fn the_flood_guard_in_enforce_mode_answers_429_past_its_limit() {
    let (mut g, ring) = gateway(Policy::default_shadow(), Vec::new());
    g.flood = crate::flood::FloodGuard::new(crate::flood::GuardMode::Enforce, 3, 100);
    for _ in 0..3 {
        let (status, head, _, _) = send(&g, &get("/"), true).await;
        assert_eq!(status, 200, "{head}");
    }
    let (status, head, body, handled) = send(&g, &get("/"), true).await;
    assert!(handled);
    assert_eq!(status, 429, "{head}");
    assert!(head.contains("retry-after: 10"), "{head}");
    assert_eq!(body, "too many requests");
    assert_eq!(
        outcomes(&ring).len(),
        3,
        "a refused request is not scored or sent on"
    );
}

#[tokio::test]
async fn pages_served_past_the_network_limit_carry_rate_net_high() {
    let (mut g, ring) = gateway(Policy::default_shadow(), Vec::new());
    g.page_rates = crate::flood::PageRates::new(2, 1000, 20, 100);
    send(&g, &get("/"), true).await;
    let has = |i: usize| {
        ring.events()[i]
            .detections
            .iter()
            .any(|d| d.id == "rate_net_high")
    };
    assert!(!has(0));
    // Pages are counted as the origin's HTML goes out; there is no origin
    // here, so count them for the client's address directly.
    let ip: IpAddr = ring.events()[0].ip.parse().unwrap();
    for _ in 0..3 {
        g.page_rates.record(ip, [0u8; 16], 200, now_secs());
    }
    send(&g, &get("/"), true).await;
    assert!(has(1), "past the limit: {:?}", ring.events()[1].detections);
}

/// `request`, with the origin answering `status` and an HTML body: the two
/// filters a proxied request goes through, in order.
async fn served_html(g: &Gateway, request: &str, status: u16) {
    let (mut client, server) = tokio::io::duplex(1 << 20);
    client.write_all(request.as_bytes()).await.unwrap();
    let mut session = Session::new_h1(Box::new(Conn {
        io: server,
        tls: true,
    }));
    assert!(session.read_request().await.unwrap(), "the request is read");
    let mut ctx = g.new_ctx();
    g.request_filter(&mut session, &mut ctx).await.unwrap();
    let mut answer = ResponseHeader::build(status, None).unwrap();
    answer
        .insert_header("content-type", "text/html; charset=utf-8")
        .unwrap();
    g.response_filter(&mut session, &mut answer, &mut ctx)
        .await
        .unwrap();
}

#[tokio::test]
async fn error_pages_carry_no_probe_so_they_do_not_count_toward_pages_no_probe() {
    let (mut g, ring) = gateway(Policy::default_shadow(), Vec::new());
    g.inject_probe = true;
    g.page_rates = crate::flood::PageRates::new(1000, 4, 3, 100);
    let last_has = |id: &str| {
        ring.events()
            .last()
            .unwrap()
            .detections
            .iter()
            .any(|d| d.id == id)
    };

    // A browser's icon fetcher, on a site whose "not found" page is HTML.
    for _ in 0..5 {
        served_html(&g, &get("/apple-touch-icon.png"), 404).await;
    }
    send(&g, &get("/apple-touch-icon.png"), true).await;
    assert!(
        !last_has("pages_no_probe"),
        "none of those answers had the probe in it"
    );
    assert!(
        last_has("rate_client_high"),
        "the page rates still count them: a scan is mostly these"
    );

    // Pages that did carry it, whatever the client says they are for.
    let image = get("/").replace(
        "Connection: close",
        "Sec-Fetch-Dest: image\r\nConnection: close",
    );
    for _ in 0..3 {
        served_html(&g, &image, 200).await;
    }
    send(&g, &get("/"), true).await;
    assert!(last_has("pages_no_probe"));
}

#[tokio::test]
async fn a_busy_origin_sheds_low_trust_requests_in_enforce() {
    let (mut g, ring) = gateway(Policy::default_shadow(), Vec::new());
    g.shed = crate::shed::Shedder::new(crate::flood::GuardMode::Enforce, 4);
    let held: Vec<_> = (0..4).map(|_| g.shed.enter()).collect();
    let (status, head, _, handled) = send(&g, &get("/"), true).await;
    assert!(handled);
    assert_eq!(status, 503, "{head}");
    assert!(head.contains("retry-after: 5"), "{head}");
    assert_eq!(outcomes(&ring), ["shed"]);
    drop(held);
    let (status, _, _, _) = send(&g, &get("/"), true).await;
    assert_eq!(status, 200, "places given back: admitted again");
    assert_eq!(
        g.shed.in_flight(),
        0,
        "the request's place is given back with its context"
    );
}

#[tokio::test]
async fn shedding_in_log_mode_lets_everything_through() {
    let (mut g, _) = gateway(Policy::default_shadow(), Vec::new());
    g.shed = crate::shed::Shedder::new(crate::flood::GuardMode::Log, 1);
    let _held = g.shed.enter();
    let (status, _, _, _) = send(&g, &get("/"), true).await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn a_decoy_is_the_ordinary_not_found_on_both_paths() {
    // The head without the date, which differs from one answer to the next.
    fn shape(answer: (u16, String, String, bool)) -> (u16, Vec<String>, String) {
        let (status, head, body, _) = answer;
        let lines = head
            .lines()
            .skip(1)
            .filter(|l| !l.starts_with("date:"))
            .map(str::to_string)
            .collect();
        (status, lines, body)
    }
    let policy = Policy::from_yaml(
        "mode: enforce\nroutes:\n  - name: trap\n    match: path.startsWith(\"/trap\")\n    rules:\n      - when: score < 101\n        action: decoy\n",
    )
    .unwrap();
    let trusted = vec!["203.0.113.9".parse().unwrap()];
    let (g, ring) = gateway(policy, trusted);

    // What any path the gateway does not serve gets.
    let normal = shape(send(&g, &get("/not-here"), false).await);
    assert_eq!((normal.0, normal.2.as_str()), (404, "not found"));

    let inline = send(&g, &get("/trap/x"), true).await;
    assert!(inline.3, "answered by the gateway");
    assert_eq!(shape(inline), normal, "in-line");

    let request = format!(
        "GET {AUTHZ_PATH} HTTP/1.1\r\nHost: shop.test\r\nX-Original-URI: /trap/x\r\nX-Forwarded-For: 198.51.100.4\r\nUser-Agent: curl/8.7.1\r\nConnection: close\r\n\r\n"
    );
    let sidecar = shape(send(&g, &request, false).await);
    assert_eq!(sidecar, normal, "sidecar");
    assert!(
        sidecar.1.iter().all(|l| !l.starts_with("x-veritell")),
        "{:?}",
        sidecar.1
    );
    assert_eq!(outcomes(&ring), ["decoyed", "decoyed"]);
}

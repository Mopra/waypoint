//! DHT nodes talking over real UDP sockets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use sha1::{Digest, Sha1};
use tokio::time::{Instant, sleep, timeout};
use waypoint_core::dht::node::{DhtConfig, DhtHandle};
use waypoint_core::id::InfoHash;
use waypoint_core::testkit::fixture;

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const LOOPBACK6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

fn local(bootstrap: Vec<String>) -> DhtConfig {
    DhtConfig {
        bind: Some(LOOPBACK),
        bootstrap,
        ..DhtConfig::default()
    }
}

/// IPv6 only, on `[::1]`.
fn local6(bootstrap: Vec<String>) -> DhtConfig {
    DhtConfig {
        bind: Some(LOOPBACK6),
        bootstrap,
        ..DhtConfig::default()
    }
}

/// Both families: IPv4 on 127.0.0.1 and IPv6 on `[::1]`.
fn dual(bootstrap: Vec<String>) -> DhtConfig {
    DhtConfig {
        bind: Some(LOOPBACK),
        bind6: Some(Ipv6Addr::LOCALHOST),
        bootstrap,
        ..DhtConfig::default()
    }
}

/// True if this machine can bind a UDP socket on `[::1]`.
fn has_ipv6_loopback() -> bool {
    let ok = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok();
    if !ok {
        eprintln!("skipped: no IPv6 loopback on this machine");
    }
    ok
}

async fn wait_for_nodes(nodes: &[DhtHandle], min: usize, limit: Duration) {
    let deadline = Instant::now() + limit;
    while nodes.iter().any(|n| n.node_count() < min) {
        assert!(
            Instant::now() < deadline,
            "routing tables did not fill: {:?}",
            nodes.iter().map(DhtHandle::node_count).collect::<Vec<_>>()
        );
        sleep(Duration::from_millis(50)).await;
    }
}

async fn collect(handle: &DhtHandle, info_hash: InfoHash, limit: Duration) -> Vec<SocketAddr> {
    let mut rx = handle.get_peers(info_hash).await;
    let mut out = Vec::new();
    let _ = timeout(limit, async {
        while let Some(p) = rx.recv().await {
            out.push(p);
        }
    })
    .await;
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_nodes_on_loopback_find_an_announced_peer() {
    let first = DhtHandle::start(local(vec![])).await.unwrap();
    let boot = first.local_addr().to_string();
    let mut nodes = vec![first];
    for _ in 1..20 {
        nodes.push(DhtHandle::start(local(vec![boot.clone()])).await.unwrap());
    }
    wait_for_nodes(&nodes, 3, Duration::from_secs(20)).await;

    let info_hash = InfoHash([0x5a; 20]);
    timeout(Duration::from_secs(30), nodes[7].announce(info_hash, 6881))
        .await
        .expect("announce finished");

    let peers = collect(&nodes[16], info_hash, Duration::from_secs(30)).await;
    let want = SocketAddr::new(LOOPBACK, 6881);
    assert!(peers.contains(&want), "peers found: {peers:?}");

    // An unknown hash ends the lookup with nothing.
    let none = collect(&nodes[3], InfoHash([0x11; 20]), Duration::from_secs(30)).await;
    assert!(none.is_empty());

    // Saved state restarts a node with the same id and its known nodes.
    let saved = nodes[16].save_state().await;
    assert!(!saved.is_empty());
    let revived = DhtHandle::start(DhtConfig {
        state: Some(saved),
        ..local(vec![])
    })
    .await
    .unwrap();
    wait_for_nodes(std::slice::from_ref(&revived), 1, Duration::from_secs(10)).await;
    let again = collect(&revived, info_hash, Duration::from_secs(30)).await;
    assert!(
        again.contains(&want),
        "peers found after restart: {again:?}"
    );

    revived.shutdown().await;
    for n in &nodes {
        n.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn eight_nodes_on_ipv6_loopback_find_an_announced_peer() {
    if !has_ipv6_loopback() {
        return;
    }
    let first = DhtHandle::start(local6(vec![])).await.unwrap();
    assert!(first.local_addr_v4().is_none());
    let boot = first.local_addr_v6().unwrap().to_string();
    let mut nodes = vec![first];
    for _ in 1..8 {
        nodes.push(DhtHandle::start(local6(vec![boot.clone()])).await.unwrap());
    }
    wait_for_nodes(&nodes, 3, Duration::from_secs(20)).await;
    assert!(nodes.iter().all(|n| n.node_count_v4() == 0));

    let info_hash = InfoHash([0x66; 20]);
    timeout(Duration::from_secs(30), nodes[2].announce(info_hash, 6881))
        .await
        .expect("announce finished");
    let peers = collect(&nodes[6], info_hash, Duration::from_secs(30)).await;
    assert!(
        peers.contains(&SocketAddr::new(LOOPBACK6, 6881)),
        "peers found: {peers:?}"
    );

    // Saved state carries the IPv6 table.
    let saved = nodes[6].save_state().await;
    let state = waypoint_core::dht::decode_state(&saved).unwrap();
    assert!(state.nodes.is_empty());
    assert!(!state.nodes6.is_empty());

    for n in &nodes {
        n.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_stack_nodes_announce_and_find_on_both_families() {
    if !has_ipv6_loopback() {
        return;
    }
    let first = DhtHandle::start(dual(vec![])).await.unwrap();
    // Bootstrapping through the IPv4 router address alone: the router is
    // asked for both `nodes` and `nodes6`, which seeds the IPv6 table too.
    let boot4 = first.local_addr_v4().unwrap().to_string();
    let boot6 = first.local_addr_v6().unwrap().to_string();
    let mut nodes = vec![first];
    for i in 1..8 {
        let boot = if i % 2 == 0 {
            vec![boot4.clone()]
        } else {
            vec![boot4.clone(), boot6.clone()]
        };
        nodes.push(DhtHandle::start(dual(boot)).await.unwrap());
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while nodes
        .iter()
        .any(|n| n.node_count_v4() < 2 || n.node_count_v6() < 2)
    {
        assert!(
            Instant::now() < deadline,
            "tables did not fill: {:?}",
            nodes
                .iter()
                .map(|n| (n.node_count_v4(), n.node_count_v6()))
                .collect::<Vec<_>>()
        );
        sleep(Duration::from_millis(50)).await;
    }

    let info_hash = InfoHash([0x77; 20]);
    timeout(Duration::from_secs(30), nodes[3].announce(info_hash, 7000))
        .await
        .expect("announce finished");
    let peers = collect(&nodes[6], info_hash, Duration::from_secs(30)).await;
    assert!(
        peers.contains(&SocketAddr::new(LOOPBACK, 7000)),
        "{peers:?}"
    );
    assert!(
        peers.contains(&SocketAddr::new(LOOPBACK6, 7000)),
        "{peers:?}"
    );
    assert_eq!(
        nodes[6].node_count(),
        nodes[6].node_count_v4() + nodes[6].node_count_v6()
    );
    for n in &nodes {
        n.shutdown().await;
    }
}

#[tokio::test]
async fn ipv4_pinned_bind_runs_no_ipv6() {
    let cfg = DhtConfig {
        ipv6: true,
        ..local(vec![])
    };
    let n = DhtHandle::start(cfg).await.unwrap();
    assert!(n.local_addr_v4().is_some());
    assert!(n.local_addr_v6().is_none());
    n.shutdown().await;
}

#[tokio::test]
async fn add_node_pings_into_the_table() {
    let a = DhtHandle::start(local(vec![])).await.unwrap();
    let b = DhtHandle::start(local(vec![])).await.unwrap();
    a.add_node(b.local_addr()).await;
    wait_for_nodes(&[a.clone(), b.clone()], 1, Duration::from_secs(10)).await;
    a.shutdown().await;
    b.shutdown().await;
}

/// Bootstraps from the public routers and looks up the Ubuntu fixture.
/// Needs the internet: `cargo test -p waypoint-core --test dht -- --ignored`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the internet"]
async fn public_dht_finds_peers_for_ubuntu() {
    let torrent = fixture("ubuntu-26.04.1-live-server-amd64.iso.torrent");
    let info = bencode::raw_dict_value(&torrent, b"info").unwrap().unwrap();
    let info_hash = InfoHash(Sha1::digest(info).into());
    assert_eq!(
        info_hash.to_hex(),
        "e4f19cf636409b72571766c2ae89c98fc21a109d"
    );

    let dht = DhtHandle::start(DhtConfig {
        bootstrap: vec![
            "router.bittorrent.com:6881".into(),
            "dht.transmissionbt.com:6881".into(),
            "router.utorrent.com:6881".into(),
        ],
        ipv6: true,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    eprintln!(
        "sockets: IPv4 {:?}, IPv6 {:?}",
        dht.local_addr_v4(),
        dht.local_addr_v6()
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while (dht.node_count_v4() < 8 || (dht.local_addr_v6().is_some() && dht.node_count_v6() < 8))
        && Instant::now() < deadline
    {
        sleep(Duration::from_millis(200)).await;
    }
    eprintln!(
        "routing tables: {} IPv4 nodes, {} IPv6 nodes",
        dht.node_count_v4(),
        dht.node_count_v6()
    );
    let peers = collect(&dht, info_hash, Duration::from_secs(90)).await;
    let six = peers.iter().filter(|p| p.is_ipv6()).count();
    eprintln!("peers found: {} IPv4, {} IPv6", peers.len() - six, six);
    dht.shutdown().await;
    assert!(!peers.is_empty(), "no peers found");
}

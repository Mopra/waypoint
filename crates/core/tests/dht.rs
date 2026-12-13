//! DHT nodes talking over real UDP sockets.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use sha1::{Digest, Sha1};
use tokio::time::{Instant, sleep, timeout};
use waypoint_core::dht::node::{DhtConfig, DhtHandle};
use waypoint_core::id::InfoHash;
use waypoint_core::testkit::fixture;

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn local(bootstrap: Vec<String>) -> DhtConfig {
    DhtConfig {
        port: 0,
        bind: Some(LOOPBACK),
        bootstrap,
        state: None,
    }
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

#[tokio::test]
async fn ipv6_bind_is_refused() {
    let cfg = DhtConfig {
        bind: Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
        ..DhtConfig::default()
    };
    assert!(DhtHandle::start(cfg).await.is_err());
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
        port: 0,
        bind: None,
        bootstrap: vec![
            "router.bittorrent.com:6881".into(),
            "dht.transmissionbt.com:6881".into(),
            "router.utorrent.com:6881".into(),
        ],
        state: None,
    })
    .await
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while dht.node_count() < 8 && Instant::now() < deadline {
        sleep(Duration::from_millis(200)).await;
    }
    eprintln!("routing table: {} nodes", dht.node_count());
    let peers = collect(&dht, info_hash, Duration::from_secs(90)).await;
    eprintln!("peers found: {}", peers.len());
    dht.shutdown().await;
    assert!(!peers.is_empty(), "no peers found");
}

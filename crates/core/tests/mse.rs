//! MSE/PE: RC4 vectors, 768-bit modular exponentiation, and full handshakes
//! between our Initiator and Receiver.
//!
//! The modpow and handshake constants were computed once with an independent
//! Python implementation (Python's `pow(g, x, p)`, `hashlib.sha1` and a
//! separate RC4) and are committed here.

use sha1::{Digest, Sha1};
use waypoint_core::id::{InfoHash, hex_decode, hex_encode};
use waypoint_core::peer::mse::{
    CryptoMethod, EncryptionPolicy, Established, Initiator, MAX_HANDSHAKE_BYTES, MseError, Rc4,
    Receiver, dh_public, dh_secret, is_plaintext_handshake, mod_pow,
};
use waypoint_core::testkit::Rng;

fn unhex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex_decode(&clean).expect("valid hex in test vector")
}

fn arr96(s: &str) -> [u8; 96] {
    unhex(s).try_into().expect("96 bytes")
}

// RC4, RFC 6229

/// (key, [(offset, 16 bytes of keystream)]) from RFC 6229 section 2.
const RFC6229: &[(&str, &[(usize, &str)])] = &[
    (
        "0102030405",
        &[
            (0, "b2396305f03dc027ccc3524a0a1118a8"),
            (16, "6982944f18fc82d589c403a47a0d0919"),
            (240, "28cb1132c96ce286421dcaadb8b69eae"),
            (256, "1cfcf62b03eddb641d77dfcf7f8d8c93"),
            (496, "42b7d0cdd918a8a33dd51781c81f4041"),
            (512, "6459844432a7da923cfb3eb4980661f6"),
            (752, "ec10327bde2beefd18f9277680457e22"),
            (768, "eb62638d4f0ba1fe9fca20e05bf8ff2b"),
            (1008, "45129048e6a0ed0b56b490338f078da5"),
            (1024, "30abbcc7c20b01609f23ee2d5f6bb7df"),
            (1520, "3294f744d8f9790507e70f62e5bbceea"),
            (1536, "d8729db41882259bee4f825325f5a130"),
            (2032, "1eb14a0c13b3bf47fa2a0ba93ad45b8b"),
            (2048, "cc582f8ba9f265e2b1be9112e975d2d7"),
            (3056, "f2e30f9bd102ecbf75aaade9bc35c43c"),
            (3072, "ec0e11c479dc329dc8da7968fe965681"),
            (4080, "068326a2118416d21f9d04b2cd1ca050"),
            (4096, "ff25b58995996707e51fbdf08b34d875"),
        ],
    ),
    (
        "0102030405060708090a0b0c0d0e0f10",
        &[
            (0, "9ac7cc9a609d1ef7b2932899cde41b97"),
            (16, "5248c4959014126a6e8a84f11d1a9e1c"),
            (240, "065902e4b620f6cc36c8589f66432f2b"),
            (256, "d39d566bc6bce3010768151549f3873f"),
            (496, "b6d1e6c4a5e4771cad79538df295fb11"),
            (512, "c68c1d5c559a974123df1dbc52a43b89"),
            (752, "c5ecf88de897fd57fed301701b82a259"),
            (768, "eccbe13de1fcc91c11a0b26c0bc8fa4d"),
            (1008, "e7a72574f8782ae26aabcf9ebcd66065"),
            (1024, "bdf0324e6083dcc6d3cedd3ca8c53c16"),
            (1520, "b40110c4190b5622a96116b0017ed297"),
            (1536, "ffa0b514647ec04f6306b892ae661181"),
            (2032, "d03d1bc03cd33d70dff9fa5d71963ebd"),
            (2048, "8a44126411eaa78bd51e8d87a8879bf5"),
            (3056, "fabeb76028ade2d0e48722e46c4615a3"),
            (3072, "c05d88abd50357f935a63c59ee537623"),
            (4080, "ff38265c1642c1abe8d3c2fe5e572bf8"),
            (4096, "a36a4c301ae8ac13610ccbc12256cacc"),
        ],
    ),
    (
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        &[
            (0, "eaa6bd25880bf93d3f5d1e4ca2611d91"),
            (16, "cfa45c9f7e714b54bdfa80027cb14380"),
            (240, "114ae344ded71b35f2e60febad727fd8"),
            (256, "02e1e7056b0f623900496422943e97b6"),
            (496, "91cb93c787964e10d9527d999c6f936b"),
            (512, "49b18b42f8e8367cbeb5ef104ba1c7cd"),
            (752, "87084b3ba700bade955610672745b374"),
            (768, "e7a7b9e9ec540d5ff43bdb12792d1b35"),
            (1008, "c799b596738f6b018c76c74b1759bd90"),
            (1024, "7fec5bfd9f9b89ce6548309092d7e958"),
            (1520, "40f250b26d1f096a4afd4c340a588815"),
            (1536, "3e34135c79db010200767651cf263073"),
            (2032, "f656abccf88dd827027b2ce917d464ec"),
            (2048, "18b62503bfbc077fbabb98f20d98ab34"),
            (3056, "8aed95ee5b0dcbfbef4eb21d3a3f52f9"),
            (3072, "625a1ab00ee39a5327346bddb01a9c18"),
            (4080, "a13a7c79c7e119b5ab0296ab28c300b9"),
            (4096, "f3e4c0a2e02d1d01f7f0a74618af2b48"),
        ],
    ),
    (
        "ebb46227c6cc8b37641910833222772a",
        &[
            (0, "720c94b63edf44e131d950ca211a5a30"),
            (16, "c366fdeacf9ca80436be7c358424d20b"),
            (240, "b3394a40aabf75cba42282ef25a0059f"),
            (256, "4847d81da4942dbc249defc48c922b9f"),
            (496, "08128c469f275342adda202b2b58da95"),
            (512, "970dacef40ad98723bac5d6955b81761"),
            (752, "3cb89993b07b0ced93de13d2a11013ac"),
            (768, "ef2d676f1545c2c13dc680a02f4adbfe"),
            (1008, "b60595514f24bc9fe522a6cad7393644"),
            (1024, "b515a8c5011754f59003058bdb81514e"),
            (1520, "3c70047e8cbc038e3b9820db601da495"),
            (1536, "1175da6ee756de46a53e2b075660b770"),
            (2032, "00a542bba02111cc2c65b38ebdba587e"),
            (2048, "5865fdbb5b48064104e830b380f2aede"),
            (3056, "34b21ad2ad44e999db2d7f0863f0d9b6"),
            (3072, "84a9218fc36e8a5f2ccfbeae53a27d25"),
            (4080, "a2221a11b833ccb498a59540f0545f4a"),
            (4096, "5bbeb4787d59e5373fdbea6c6f75c29b"),
        ],
    ),
];

#[test]
fn rc4_rfc6229_vectors() {
    for (key, rows) in RFC6229 {
        let key = unhex(key);
        let mut stream = vec![0u8; 4112];
        Rc4::new(&key).apply(&mut stream);
        for (offset, expected) in *rows {
            assert_eq!(
                hex_encode(&stream[*offset..offset + 16]),
                hex_encode(&unhex(expected)),
                "key {} offset {offset}",
                hex_encode(&key)
            );
        }
        // discard(n) then apply equals the keystream from offset n.
        let mut c = Rc4::new(&key);
        c.discard(1024);
        let mut block = [0u8; 16];
        c.apply(&mut block);
        assert_eq!(&block[..], &stream[1024..1040]);
    }
}

#[test]
fn rc4_is_symmetric_and_streams_across_calls() {
    let mut rng = Rng::new(1);
    let key = rng.bytes(20);
    let data = rng.bytes(3000);
    let mut whole = data.clone();
    Rc4::new(&key).apply(&mut whole);
    let mut pieces = data.clone();
    let mut c = Rc4::new(&key);
    let mut at = 0;
    while at < pieces.len() {
        let n = (1 + rng.below(100) as usize).min(pieces.len() - at);
        c.apply(&mut pieces[at..at + n]);
        at += n;
    }
    assert_eq!(whole, pieces);
    Rc4::new(&key).apply(&mut whole);
    assert_eq!(whole, data);
}

// Modular exponentiation

/// (exponent as 96 bytes, 2^x mod P) from Python `pow(2, x, P)`.
const G_POW: &[(&str, &str)] = &[
    (
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
    ),
    (
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000deadbeef",
        "78b6238224bdc759fb727f015aa053c0b8e6101ff559214a0b5d673489420604b0c1f794237230f7fbfd4b339658de0ec7696287b14a2d0a49fb4b1db384808f177744ddf5548eb436c9957ad3938f595e0146a18a9bc4ea4796e68f287bbc36",
    ),
    (
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        "34c591c346dcbf076ad1d4fa3b491240e7007021d6e59f49a57dbbbd05120803b87e11f50596d30b4a8958b9172e52f6aa4247b0f9070636af7bc85b24b63a19ce913d9f13bd813e37bbeb9b6ab5968ca1eea23ed18c77b3003e091d48bb0726",
    ),
    (
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "fd92cd1f65dbca7a8baf9a286b5118ea4054f42b1e2ba9061892fdc95f3f4927ee44e10ab5c2d6b7ffd0ce3bdd538c7e4d88e525549fdbe05c875be9430a006fa96879d96710196a8af63f0a7c1a4974aafb19122b77a2ba24fa2d531efb30dd",
    ),
];

#[test]
fn g_pow_matches_independent_values() {
    for (x, expected) in G_POW {
        assert_eq!(hex_encode(&dh_public(&arr96(x))), *expected);
    }
}

#[test]
fn general_mod_pow_matches_independent_value() {
    // a = int(sha1(b"a") * 5) % P, b = int(sha1(b"b") * 5) (800 bits), from Python.
    let a = arr96(
        "faa5a7fcfe54041998df7a98bd13fc237687ee05f86b687541aedf978e868d0b5bd52245baedd094c67a247c2250347d8c16c02a41bbc4fe3b7c1c6ac50918b45097e86a65467460fc689c24c5ebd54ab639553ed2cf18c5b9e6295c28351373",
    );
    let b = unhex(
        "e9d71f5ee7c92d6dc9e92ffdad17b8bd49418f98e9d71f5ee7c92d6dc9e92ffdad17b8bd49418f98e9d71f5ee7c92d6dc9e92ffdad17b8bd49418f98e9d71f5ee7c92d6dc9e92ffdad17b8bd49418f98e9d71f5ee7c92d6dc9e92ffdad17b8bd49418f98",
    );
    let expected = "2baa8a15e9a50dc578a125db1a817d27a0ea6e37975667ead7d94ca250a9e007f258a4ea3f05556f9ec85ffc2b77f7d3b9eb5a74d1e2a3c22db363b05375cd5c5872a9c016fb60efd2f269d7c7789e8e3f2c643b48b202ed17169fd2ae98827b";
    assert_eq!(hex_encode(&mod_pow(&a, &b)), expected);
}

#[test]
fn mod_pow_edge_cases() {
    let mut two = [0u8; 96];
    two[95] = 2;
    let mut one = [0u8; 96];
    one[95] = 1;
    assert_eq!(mod_pow(&two, &[]), one, "x^0 = 1");
    assert_eq!(
        mod_pow(&two, &[0, 0, 1]),
        two,
        "leading zero exponent bytes"
    );
    assert_eq!(mod_pow(&[0u8; 96], &[5]), [0u8; 96]);
    // A base above P is reduced first: (P + 2)^1 = 2 is not representable,
    // but all ones (2^768 - 1) is, and equals 2^768 - 1 - P mod P.
    let r = mod_pow(&[0xff; 96], &[1]);
    let p = arr96(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A36210000000000090563",
    );
    // (2^768 - 1) - P computed bytewise.
    let mut expected = [0u8; 96];
    let mut borrow = 0i16;
    for i in (0..96).rev() {
        let mut d = 0xff_i16 - i16::from(p[i]) - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        expected[i] = d as u8;
    }
    assert_eq!(r, expected);
}

#[test]
fn dh_identities() {
    let mut rng = Rng::new(99);
    for _ in 0..5 {
        let mut a = [0u8; 96];
        let mut b = [0u8; 96];
        rng.fill(&mut a);
        rng.fill(&mut b);
        let ya = dh_public(&a);
        let yb = dh_public(&b);
        assert_eq!(dh_secret(&yb, &a).unwrap(), dh_secret(&ya, &b).unwrap());
    }
    // g^(a*b) == (g^a)^b with a*b small enough to multiply natively.
    for _ in 0..5 {
        let a = rng.next_u64();
        let b = rng.next_u64();
        let mut ea = [0u8; 96];
        ea[88..].copy_from_slice(&a.to_be_bytes());
        let ga = dh_public(&ea);
        let gab = mod_pow(&ga, &b.to_be_bytes());
        let mut eab = [0u8; 96];
        eab[80..].copy_from_slice(&(u128::from(a) * u128::from(b)).to_be_bytes());
        assert_eq!(dh_public(&eab), gab);
    }
}

// Handshakes

fn random_with_pads(rng: &mut Rng, pad1: u16, pad2: u16) -> [u8; 128] {
    let mut r = [0u8; 128];
    rng.fill(&mut r);
    r[96..98].copy_from_slice(&pad1.to_be_bytes());
    r[98..100].copy_from_slice(&pad2.to_be_bytes());
    r
}

struct Side {
    outbox: Vec<u8>,
    done: Option<Established>,
    after: Vec<u8>,
    err: Option<MseError>,
    fed: usize,
}

impl Side {
    fn new(outbox: Vec<u8>) -> Self {
        Self {
            outbox,
            done: None,
            after: Vec::new(),
            err: None,
            fed: 0,
        }
    }
}

enum Role<'a> {
    A(&'a mut Initiator),
    B(&'a mut Receiver),
}

impl Role<'_> {
    fn feed(&mut self, bytes: &[u8]) -> Result<waypoint_core::peer::mse::Progress, MseError> {
        match self {
            Role::A(a) => a.feed(bytes),
            Role::B(b) => b.feed(bytes),
        }
    }
}

/// Delivers bytes both ways in random fragment sizes until nothing moves.
/// When a side finishes it queues `payload` encrypted with its new cipher.
fn pump(
    init: &mut Initiator,
    recv: &mut Receiver,
    rng: &mut Rng,
    payload_a: &[u8],
    payload_b: &[u8],
) -> (Side, Side) {
    let mut a = Side::new(init.start());
    let mut b = Side::new(Vec::new());
    let mut roles = [Role::A(init), Role::B(recv)];
    for _ in 0..100_000 {
        let a_can = !a.outbox.is_empty();
        let b_can = !b.outbox.is_empty();
        if !a_can && !b_can {
            break;
        }
        // from_a: bytes travel A to B.
        let from_a = if a_can && b_can {
            rng.below(2) == 0
        } else {
            a_can
        };
        let (src, dst, dst_role, payload) = if from_a {
            (&mut a, &mut b, &mut roles[1], payload_b)
        } else {
            (&mut b, &mut a, &mut roles[0], payload_a)
        };
        let n = (1 + rng.below(200) as usize).min(src.outbox.len());
        let chunk: Vec<u8> = src.outbox.drain(..n).collect();
        if dst.err.is_some() {
            continue;
        }
        if dst.done.is_some() {
            dst.after.extend_from_slice(&chunk);
            continue;
        }
        dst.fed += chunk.len();
        match dst_role.feed(&chunk) {
            Ok(p) => {
                dst.outbox.extend_from_slice(&p.send);
                if let Some(mut est) = p.done {
                    let mut data = payload.to_vec();
                    if let Some(enc) = est.encrypt.as_mut() {
                        enc.apply(&mut data);
                    }
                    dst.outbox.extend_from_slice(&data);
                    dst.done = Some(est);
                }
            }
            Err(e) => dst.err = Some(e),
        }
    }
    (a, b)
}

/// Everything a side received after its handshake, decrypted.
fn received(side: &mut Side) -> Vec<u8> {
    let est = side.done.as_mut().expect("handshake done");
    let mut after = std::mem::take(&mut side.after);
    if let Some(dec) = est.decrypt.as_mut() {
        dec.apply(&mut after);
    }
    let mut out = est.leftover.clone();
    out.extend_from_slice(&after);
    out
}

#[test]
fn initiator_and_receiver_agree() {
    let mut rng = Rng::new(2024);
    let ih = InfoHash([0x42; 20]);
    let others: Vec<InfoHash> = (0..5u8).map(|i| InfoHash([i; 20])).collect();
    let pads: [u16; 6] = [0, 1, 17, 256, 511, 512];
    let policies = [EncryptionPolicy::Require, EncryptionPolicy::Prefer];
    let mut round = 0usize;
    for pa in policies {
        for pb in policies {
            for (i, &p1) in pads.iter().enumerate() {
                let p2 = pads[(i + round) % pads.len()];
                round += 1;
                let n = rng.below(100) as usize;
                let ia = rng.bytes(n);
                let ra = random_with_pads(&mut rng, p1, p2);
                let rb = random_with_pads(&mut rng, p2, p1);
                let mut known = others.clone();
                known.insert(rng.below(6) as usize, ih);
                let mut init = Initiator::new(ih, pa, &ra, ia.clone());
                let mut recv = Receiver::new(known, pb, &rb);
                let n = 1 + rng.below(3000) as usize;
                let msg_a = rng.bytes(n);
                let n = 1 + rng.below(3000) as usize;
                let msg_b = rng.bytes(n);
                let (mut a, mut b) = pump(&mut init, &mut recv, &mut rng, &msg_a, &msg_b);
                assert!(
                    a.err.is_none() && b.err.is_none(),
                    "{:?} {:?}",
                    a.err,
                    b.err
                );
                assert!(a.fed <= MAX_HANDSHAKE_BYTES && b.fed <= MAX_HANDSHAKE_BYTES);
                let ea = a.done.as_ref().unwrap();
                let eb = b.done.as_ref().unwrap();
                assert_eq!(ea.method, CryptoMethod::Rc4);
                assert_eq!(eb.method, CryptoMethod::Rc4);
                assert_eq!(eb.info_hash, ih);
                assert_eq!(ea.info_hash, ih);
                assert_eq!(eb.initial_payload, ia);
                assert!(ea.initial_payload.is_empty());
                assert_eq!(received(&mut a), msg_b);
                assert_eq!(received(&mut b), msg_a);
            }
        }
    }
}

#[test]
fn receiver_leftover_from_initiator_payload() {
    // The initiator's payload arrives in the same read as the end of step 3.
    let ih = InfoHash([9; 20]);
    let ra = [0x11u8; 128];
    let rb = [0x22u8; 128];
    let mut init = Initiator::new(ih, EncryptionPolicy::Require, &ra, b"IA".to_vec());
    let mut recv = Receiver::new(vec![ih], EncryptionPolicy::Require, &rb);
    let step1 = init.start();
    let step2 = recv.feed(&step1).unwrap().send;
    let step3 = init.feed(&step2).unwrap().send;
    let p4 = recv.feed(&step3).unwrap();
    let mut est_a = init.feed(&p4.send).unwrap().done.unwrap();
    let mut payload = b"payload after step 3".to_vec();
    est_a.encrypt.as_mut().unwrap().apply(&mut payload);

    // Same randomness gives the same receiver; feed step 3 plus payload at once.
    let mut recv2 = Receiver::new(vec![ih], EncryptionPolicy::Require, &rb);
    assert_eq!(recv2.feed(&step1).unwrap().send, step2);
    let mut joined = step3.clone();
    joined.extend_from_slice(&payload);
    let est_b = recv2.feed(&joined).unwrap().done.unwrap();
    assert_eq!(est_b.initial_payload, b"IA");
    assert_eq!(est_b.leftover, b"payload after step 3");
}

#[test]
fn known_answer_from_independent_implementation() {
    // Randomness, info hash and IA as in the Python reference script.
    let ra: [u8; 128] = std::array::from_fn(|i| i as u8);
    let rb: [u8; 128] = std::array::from_fn(|i| 255 - i as u8);
    let ih = InfoHash(std::array::from_fn(|i| 100 + i as u8));
    let mut ia = b"\x13BitTorrent protocol".to_vec();
    ia.extend_from_slice(&[0; 48]);
    let cases = [
        (
            EncryptionPolicy::Require,
            "348dacc5b2fe1c04143d749e82fe37864dbc07b5",
        ),
        (
            EncryptionPolicy::Prefer,
            "7b32eca31d979f2abb098e9a92c7250db0f3769f",
        ),
    ];
    for (policy, a_sha1) in cases {
        let mut init = Initiator::new(ih, policy, &ra, ia.clone());
        let mut recv = Receiver::new(vec![ih], EncryptionPolicy::Require, &rb);
        let mut a_out = init.start();
        assert_eq!(
            hex_encode(&a_out[..96]),
            "34c591c346dcbf076ad1d4fa3b491240e7007021d6e59f49a57dbbbd05120803b87e11f50596d30b4a8958b9172e52f6aa4247b0f9070636af7bc85b24b63a19ce913d9f13bd813e37bbeb9b6ab5968ca1eea23ed18c77b3003e091d48bb0726"
        );
        let mut b_out = recv.feed(&a_out).unwrap().send;
        let step3 = init.feed(&b_out).unwrap().send;
        a_out.extend_from_slice(&step3);
        let p4 = recv.feed(&step3).unwrap();
        b_out.extend_from_slice(&p4.send);
        assert_eq!(a_out.len(), 319);
        assert_eq!(b_out.len(), 779);
        assert_eq!(hex_encode(&Sha1::digest(&a_out)), a_sha1);
        assert_eq!(
            hex_encode(&Sha1::digest(&b_out)),
            "e4b0fe96f9ee5545d7ef88a355ca475952bc2566"
        );
        let mut est_b = p4.done.unwrap();
        let mut est_a = init.feed(&p4.send).unwrap().done.unwrap();
        let mut hello = b"hello".to_vec();
        est_a.encrypt.as_mut().unwrap().apply(&mut hello);
        assert_eq!(hex_encode(&hello), "6ccb837efc");
        let mut world = b"world".to_vec();
        est_b.encrypt.as_mut().unwrap().apply(&mut world);
        assert_eq!(hex_encode(&world), "57c6951f30");
        assert_eq!(est_b.initial_payload, ia);
    }
}

// Failures

#[test]
fn wrong_info_hash_fails() {
    let mut rng = Rng::new(5);
    let mut init = Initiator::new(
        InfoHash([1; 20]),
        EncryptionPolicy::Require,
        &random_with_pads(&mut rng, 10, 10),
        Vec::new(),
    );
    let mut recv = Receiver::new(
        vec![InfoHash([2; 20]), InfoHash([3; 20])],
        EncryptionPolicy::Prefer,
        &random_with_pads(&mut rng, 10, 10),
    );
    let (a, b) = pump(&mut init, &mut recv, &mut rng, b"", b"");
    assert_eq!(b.err, Some(MseError::UnknownInfoHash));
    assert!(a.done.is_none());
    let mut recv = Receiver::new(Vec::new(), EncryptionPolicy::Prefer, &[3; 128]);
    let mut init = Initiator::new(
        InfoHash([1; 20]),
        EncryptionPolicy::Prefer,
        &[4; 128],
        Vec::new(),
    );
    let (_, b) = pump(&mut init, &mut recv, &mut rng, b"", b"");
    assert_eq!(b.err, Some(MseError::UnknownInfoHash));
}

#[test]
fn truncated_handshakes_never_finish() {
    let mut rng = Rng::new(6);
    let ih = InfoHash([7; 20]);
    let ra = random_with_pads(&mut rng, 100, 50);
    let rb = random_with_pads(&mut rng, 80, 30);
    let mut init = Initiator::new(ih, EncryptionPolicy::Require, &ra, b"ia".to_vec());
    let mut recv = Receiver::new(vec![ih], EncryptionPolicy::Require, &rb);
    let step1 = init.start();
    let step2 = recv.feed(&step1).unwrap().send;
    let step3 = init.feed(&step2).unwrap().send;
    let step4 = recv.feed(&step3).unwrap().send;

    for cut in [0, 1, 95, 96, 97, step3.len() - 1] {
        let mut r = Receiver::new(vec![ih], EncryptionPolicy::Require, &rb);
        let mut fed = step1.clone();
        if cut < step3.len() {
            fed.extend_from_slice(&step3[..cut]);
        }
        let p = r.feed(&fed).unwrap();
        assert!(p.done.is_none(), "receiver cut {cut}");
    }
    for cut in [0, 1, 8, 13, 14, step4.len() - 1] {
        let mut i = Initiator::new(ih, EncryptionPolicy::Require, &ra, b"ia".to_vec());
        i.start();
        let mut fed = step2.clone();
        fed.extend_from_slice(&step4[..cut]);
        let p = i.feed(&fed).unwrap();
        assert!(p.done.is_none(), "initiator cut {cut}");
    }
}

#[test]
fn garbage_fails_within_bounds() {
    let mut rng = Rng::new(7);
    for _ in 0..20 {
        let ih = InfoHash([8; 20]);
        // Receiver: a valid looking Ya then garbage, byte by byte.
        let mut recv = Receiver::new(vec![ih], EncryptionPolicy::Prefer, &[5; 128]);
        let mut fed = 0usize;
        let mut ok_bytes = 0usize;
        let garbage = rng.bytes(2000);
        let mut result = Ok(());
        let ya = dh_public(&[9; 96]);
        let mut stream = ya.to_vec();
        stream.extend_from_slice(&garbage);
        for chunk in stream.chunks(1 + rng.below(64) as usize) {
            fed += chunk.len();
            match recv.feed(chunk) {
                Ok(_) => ok_bytes = fed,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        assert_eq!(result, Err(MseError::SyncNotFound));
        assert!(ok_bytes < 96 + 532);

        // Initiator: a valid looking Yb then garbage.
        let mut init = Initiator::new(ih, EncryptionPolicy::Prefer, &[6; 128], Vec::new());
        init.start();
        let yb = dh_public(&[10; 96]);
        let mut stream = yb.to_vec();
        stream.extend_from_slice(&garbage);
        let mut result = Ok(());
        let mut ok_bytes = 0usize;
        let mut fed = 0usize;
        for chunk in stream.chunks(1 + rng.below(64) as usize) {
            fed += chunk.len();
            match init.feed(chunk) {
                Ok(_) => ok_bytes = fed,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        assert_eq!(result, Err(MseError::SyncNotFound));
        assert!(ok_bytes < 616);
    }
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng::new(8);
    let ih = InfoHash([1; 20]);
    for round in 0..150 {
        let len = rng.below(1500) as usize;
        let data = rng.bytes(len);
        let mut r = Receiver::new(vec![ih], EncryptionPolicy::Prefer, &[round as u8; 128]);
        let mut i = Initiator::new(
            ih,
            EncryptionPolicy::Prefer,
            &[round as u8; 128],
            Vec::new(),
        );
        i.start();
        let mut r_dead = false;
        let mut i_dead = false;
        let mut at = 0;
        while at < data.len() {
            let n = (1 + rng.below(300) as usize).min(data.len() - at);
            let chunk = &data[at..at + n];
            if !r_dead {
                r_dead = matches!(
                    r.feed(chunk),
                    Err(_) | Ok(waypoint_core::peer::mse::Progress { done: Some(_), .. })
                );
            }
            if !i_dead {
                i_dead = matches!(
                    i.feed(chunk),
                    Err(_) | Ok(waypoint_core::peer::mse::Progress { done: Some(_), .. })
                );
            }
            at += n;
        }
    }
}

#[test]
fn mutated_transcripts_never_panic() {
    let mut rng = Rng::new(9);
    let ih = InfoHash([2; 20]);
    let ra = random_with_pads(&mut rng, 40, 20);
    let rb = random_with_pads(&mut rng, 30, 10);
    let mut init = Initiator::new(ih, EncryptionPolicy::Prefer, &ra, b"hello".to_vec());
    let mut recv = Receiver::new(vec![ih], EncryptionPolicy::Prefer, &rb);
    let step1 = init.start();
    let step2 = recv.feed(&step1).unwrap().send;
    let step3 = init.feed(&step2).unwrap().send;
    let step4 = recv.feed(&step3).unwrap().send;
    let mut to_b = step1.clone();
    to_b.extend_from_slice(&step3);
    let to_a = [step2.clone(), step4.clone()].concat();
    for _ in 0..60 {
        let mut m = to_b.clone();
        let pos = rng.below(m.len() as u64) as usize;
        m[pos] ^= 1 + rng.below(255) as u8;
        let mut r = Receiver::new(vec![ih], EncryptionPolicy::Prefer, &rb);
        let _ = r.feed(&m);

        let mut m = to_a.clone();
        let pos = rng.below(m.len() as u64) as usize;
        m[pos] ^= 1 + rng.below(255) as u8;
        let mut i = Initiator::new(ih, EncryptionPolicy::Prefer, &ra, b"hello".to_vec());
        i.start();
        let _ = i.feed(&m);
    }
}

#[test]
fn plaintext_handshake_detection() {
    let mut hs = vec![19u8];
    hs.extend_from_slice(b"BitTorrent protocol");
    hs.extend_from_slice(&[0; 48]);
    assert!(is_plaintext_handshake(&hs));
    assert!(!is_plaintext_handshake(&dh_public(&[1; 96])));
}

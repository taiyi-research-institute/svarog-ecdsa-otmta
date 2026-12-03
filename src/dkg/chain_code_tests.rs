use super::keygen;
use crate::toy_messenger::ToyMessenger;
use curve_abstract::{TrPoint, TrScalar};
use dashmap::DashMap;
use erreur::Resultat;
use hmac::{Hmac, KeyInit, Mac};
use rug::{Integer, integer::Order};
use sha2::Sha512;
use std::{collections::HashSet, sync::Arc, sync::atomic::Ordering, time::Duration};
use svarog_lagrange::Keystore;
use svarog_secp256k1::{Point, Scalar, Secp256k1};

async fn keygen_with_codes(
    codes: [Option<[u8; 32]>; 3],
) -> [(Resultat<Keystore<Secp256k1>>, usize); 3] {
    let db = Arc::new(DashMap::new());
    let member = |i: usize| {
        let channel = ToyMessenger::new(db.clone());
        let rounds = channel.round_counter();
        let cc = codes[i - 1];
        async move {
            let result = keygen(
                channel,
                "chain-code-agreement".into(),
                HashSet::from([1, 2, 3]),
                i,
                2,
                Some(Integer::from(i)),
                cc,
            )
            .await;
            (result, rounds.load(Ordering::Relaxed))
        }
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        let (a, b, c) = tokio::join!(member(1), member(2), member(3));
        [a, b, c]
    })
    .await
    .expect("all participants should finish key generation")
}

// Matches the business layer's non-hardened derivation at m/7.
fn child_at_seven(root: &Point, cc: &[u8; 32]) -> Point {
    let mut mac = Hmac::<Sha512>::new_from_slice(cc).unwrap();
    mac.update(&root.to_bytes());
    mac.update(&7u32.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let tweak = Scalar::new_from_int(Integer::from_digits(&digest[..32], Order::Msf));
    root.add_gx(&tweak)
}

#[tokio::test]
async fn matching_explicit_codes_produce_the_same_child_public_key() {
    let cc = [0x37; 32];
    let root = Point::new_gx(&Scalar::new(6));
    let child = child_at_seven(&root, &cc);
    for (result, rounds) in keygen_with_codes([Some(cc); 3]).await {
        let ks = result.unwrap();
        assert_eq!(rounds, 5);
        assert_eq!(ks.chain_code, cc);
        assert_eq!(ks.public_key(), root);
        assert_eq!(child_at_seven(&ks.public_key(), &ks.chain_code), child);
    }
}

#[tokio::test]
async fn omitted_and_explicit_default_codes_agree() {
    let root = Point::new_gx(&Scalar::new(6));
    for codes in [[None; 3], [None, Some([0; 32]), None]] {
        for (result, rounds) in keygen_with_codes(codes).await {
            let ks = result.unwrap();
            assert_eq!(rounds, 5);
            assert_eq!(ks.chain_code, [0; 32]);
            assert_eq!(ks.public_key(), root);
        }
    }
}

#[tokio::test]
async fn one_different_code_stops_all_members_before_reveal() {
    let codes = [Some([1; 32]), Some([1; 32]), Some([2; 32])];
    for (result, rounds) in keygen_with_codes(codes).await {
        let error = result.err().expect("each member must reject the mismatch");
        assert_eq!(error.get_name(), "InconsistentKeygenCommitments");
        // Two handshake exchanges, then commitment and confirmation.
        assert_eq!(rounds, 4);
    }
}

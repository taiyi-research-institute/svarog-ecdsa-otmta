use std::{collections::HashSet, sync::Arc};

use curve_abstract::{TrPoint, TrScalar};
use dashmap::DashMap;
use k256::{
    ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier},
    elliptic_curve::{Curve, bigint::Encoding},
};
use svarog_secp256k1::Scalar;
use tokio::task::JoinSet;

use crate::{EcdsaSignature, keygen, sign, sign_batch, toy_messenger::ToyMessenger};

fn verify_prehash(key: &VerifyingKey, prehash: &[u8; 32], signature: &EcdsaSignature) {
    let compact = [signature.r.to_bytes(), signature.s.to_bytes()].concat();
    let signature = Signature::from_slice(&compact).unwrap();
    // k256 requires low S. Normalize only the independent verifier's copy.
    let signature = signature.normalize_s().unwrap_or(signature);
    key.verify_prehash(prehash, &signature).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_and_batch_signatures_verify_over_the_original_prehash() {
    let order = k256::Secp256k1::ORDER.to_be_bytes();
    let mut above_order = order;
    above_order[31] += 1;
    let batch_prehashes = [above_order, [0x42; 32]];

    let db = Arc::new(DashMap::new());
    let mut parties = JoinSet::new();
    for me in [1, 2] {
        let db = Arc::clone(&db);
        parties.spawn(async move {
            let channel = || ToyMessenger::new(Arc::clone(&db));
            let members = HashSet::from([1, 2]);
            let keys = keygen(
                channel(),
                "prehash-keygen".into(),
                members.clone(),
                me,
                2,
                None,
                None,
            )
            .await
            .unwrap();
            let verifier = VerifyingKey::from_sec1_bytes(&keys.public_key().to_bytes()).unwrap();

            let signature = sign(
                channel(),
                "prehash-single".into(),
                members.clone(),
                &keys,
                Scalar::default(),
                order,
            )
            .await
            .unwrap();
            verify_prehash(&verifier, &order, &signature);

            let signatures = sign_batch(
                channel(),
                "prehash-batch".into(),
                members,
                &keys,
                vec![Scalar::default(); batch_prehashes.len()],
                batch_prehashes.to_vec(),
            )
            .await
            .unwrap();
            assert_eq!(signatures.len(), batch_prehashes.len());
            for (digest, signature) in batch_prehashes.iter().zip(&signatures) {
                verify_prehash(&verifier, digest, signature);
            }
        });
    }
    while let Some(party) = parties.join_next().await {
        party.unwrap();
    }
}

//! DKLS23 批量 Sign 编排.
//!
//! 每笔、每个有向参与方对各自初始化 OT，独立执行单笔宽度的 RVOLE。同轮消息一起交换。
//! * R1  同时发送批量 nonce 承诺与 SoftSpoken Receiver 消息。
//! * R2  逐笔完成 RVOLE 并打开有序 nonce 列表的共同承诺。
//! * R3  广播 $N$ 组 $(s_0^{(s)}, s_1^{(s)})$ 部分签名, 各自聚合 $s = s_0 / s_1$.

use std::collections::{HashMap, HashSet};

use curve_abstract::{TrMessenger, TrPoint, TrScalar};
use erreur::*;
use serde::{Deserialize, Serialize};
use svarog_lagrange::{Keystore, VerifiableSecretSharing};
use svarog_secp256k1::{Point, Scalar, Secp256k1};

use crate::dkg::{KeygenAux, ot_setup_many};
use crate::dsg::EcdsaSignature;
use crate::dsg::helpers::{
    compute_zeta_i, mta_session_id, recovery_id, signing_context, verify_nonce_echo,
    verify_signature_nonce,
};
use crate::dsg::rvole::{RVOLEMsg2, rvole_round1, rvole_round2, rvole_round3};
use crate::dsg::softspoken_ot::{SSReceiverKeys, SoftSpokenMsg1, ss_receiver, ss_sender};
use crate::secure_messenger::{SecureMessenger, SessionProtocol};

use super::helpers::{digest_after_round1, hash_commitment_r_batch, per_sig_sid, sorted_others};

/// 门限 ECDSA 批量签名. 一次调用完成 N 笔签名.
pub async fn sign_batch(
    ch: impl TrMessenger,
    sid: String,
    signers: HashSet<usize>,
    keystore: &Keystore<Secp256k1>,
    offsets: Vec<Scalar>,
    msg_hashes: Vec<[u8; 32]>,
) -> Resultat<Vec<EcdsaSignature>> {
    let n_sigs = msg_hashes.len();
    assert_throw!(n_sigs >= 1, "EmptyBatch", "sign_batch: msg_hashes is empty");
    assert_throw!(
        offsets.len() == n_sigs,
        "OffsetLenMismatch",
        format!(
            "sign_batch: offsets.len()={} but msg_hashes.len()={}",
            offsets.len(),
            n_sigs
        )
    );

    let i = keystore.i;
    let n_signers = signers.len();
    assert_throw!(
        signers.contains(&i),
        "NotASigner",
        format!("party {} not in signers set", i)
    );
    let base_pk = crate::checked_root_public_key(keystore)?;
    let mut pk_prime_per_sig = Vec::with_capacity(n_sigs);
    for offset in &offsets {
        let derived = base_pk.add_gx(offset);
        crate::validate_public_key(&derived)?;
        pk_prime_per_sig.push(derived);
    }

    let mut ch = SecureMessenger::establish(ch, &sid, &signers, i, SessionProtocol::BatchSign)
        .await
        .catch("SecureChannelFailed", "sign_batch")?;
    let others = sorted_others(&signers, i);
    let setup_sid = format!("{sid}/batch/independent-ot/v1");
    let setup_sids: Vec<_> = (0..n_sigs).map(|s| per_sig_sid(&setup_sid, s)).collect();
    let mut setups = ot_setup_many(&mut ch, &setup_sid, &setup_sids, i, &others)
        .await
        .catch("OTSetupFailed", "batch signing OT setup")?;
    let context = signing_context(
        &sid,
        &setup_sid,
        &base_pk,
        &signers,
        &msg_hashes,
        &offsets,
        true,
    );

    let item_contexts: Vec<_> = (0..n_sigs).map(|s| per_sig_sid(&context, s)).collect();

    // ── Round 0. 本地准备 ────────────────────────────────────────────
    // 每笔签名均摊到本方的偏移 $\nabla x^{(s)} / |S|$.
    let n_inv = Scalar::new(n_signers as i64).inv_ct();
    let delta_per_share_per_sig: Vec<Scalar> = offsets.iter().map(|o| o.mul(&n_inv)).collect();

    // 每笔签名各自的 $\phi_i^{(s)}$, $r_i^{(s)}$, $R_i^{(s)}$; 共用一个 blind.
    let phi_per_sig: Vec<Scalar> = (0..n_sigs).map(|_| Scalar::new_rand()).collect();
    let r_per_sig: Vec<Scalar> = (0..n_sigs).map(|_| Scalar::new_rand()).collect();
    let big_r_per_sig: Vec<Point> = r_per_sig.iter().map(Point::new_gx).collect();
    let blind_i: [u8; 32] = {
        let bytes = hash!(32; b"dsg_batch/blind", &Scalar::new_rand().to_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    };
    let commit_i = hash_commitment_r_batch(&context, &big_r_per_sig, &blind_i);

    // 每笔签名各自的 $\zeta_i^{(s)}$ (per-sig sid 派生) -> $\mathrm{sk}_i^{(s)}$.
    let lambda_i = Secp256k1::lagrange_lambda(i, &signers);
    let lambda_xi = lambda_i.mul(&keystore.xi);
    let sk_per_sig: Vec<Scalar> = (0..n_sigs)
        .map(|s| {
            let zeta_s = compute_zeta_i(&setups[s].seeds, i, &item_contexts[s], &others);
            lambda_xi.add(&zeta_s).add(&delta_per_share_per_sig[s])
        })
        .collect();
    let pk_i_per_sig: Vec<Point> = sk_per_sig.iter().map(Point::new_gx).collect();

    // ── Round 1: 交换批量承诺 ──────────────────────────────────────
    let mut commits: HashMap<usize, [u8; 32]> = HashMap::new();
    commits.insert(i, commit_i);
    for &j in &others {
        commits.insert(j, [0u8; 32]);
    }
    ch.register_send(&commit_i, &sid, "dsg_batch/r1/commit", i, 0, 0);
    for &j in &others {
        let slot = commits.get_mut(&j).unwrap();
        ch.register_recv(slot, &sid, "dsg_batch/r1/commit", j, 0, 0);
    }

    // 每个接收状态只对应一个有向参与方对和一个批内位置。
    let mut receivers = HashMap::new();
    let mut their_round1: HashMap<usize, Vec<SoftSpokenMsg1>> =
        others.iter().map(|&j| (j, Vec::new())).collect();
    for (&j, slot) in &mut their_round1 {
        let (states, messages) = start_receivers(&item_contexts, &mut setups, i, j)?;
        receivers.insert(j, states);
        ch.register_send(&messages, &sid, "dsg_batch/r1/mta1", i, j, 0);
        ch.register_recv(slot, &sid, "dsg_batch/r1/mta1", j, i, 0);
    }
    ch.exchange()
        .await
        .catch("ExchangeFailed", "dsg_batch round 1")?;

    let digest_i = digest_after_round1(&context, &pk_prime_per_sig, &commits, &signers);
    let opening = BatchOpening {
        digest: digest_i,
        blind: blind_i,
        nonces: big_r_per_sig.clone(),
    };
    let mut openings: HashMap<usize, BatchOpening> = others
        .iter()
        .map(|&j| (j, BatchOpening::default()))
        .collect();
    ch.register_send(&opening, &sid, "dsg_batch/r2/opening", i, 0, 0);
    for (&j, slot) in &mut openings {
        ch.register_recv(slot, &sid, "dsg_batch/r2/opening", j, 0, 0);
    }

    // 每项单独编码，避免把整批修正矩阵装入一条有长度限制的消息。
    let mut their_r2: HashMap<usize, Vec<Option<Round2Item>>> =
        others.iter().map(|&j| (j, vec![None; n_sigs])).collect();
    let mut sender_shares = HashMap::new();
    for (&j, slots) in &mut their_r2 {
        let messages = &their_round1[&j];
        assert_throw!(
            messages.len() == n_sigs,
            "ShapeMismatch",
            format!("dsg_batch: peer {j} sent a different number of OT messages")
        );
        let mut shares = Vec::with_capacity(n_sigs);
        for (s, slot) in slots.iter_mut().enumerate() {
            let pair_sid = mta_session_id(&item_contexts[s], i, j);
            let seed = setups[s]
                .pprf_seeds
                .as_receiver
                .remove(&j)
                .ifnone("MissingPPRFSeed", format!("sender to peer {j}, entry {s}"))?;
            let send_out = ss_sender(&pair_sid, &seed, &messages[s])
                .catch("SoftSpokenOTFailed", format!("to peer {j}, entry {s}"))?;
            let (output, c) = rvole_round2(
                &pair_sid,
                send_out,
                &[r_per_sig[s].clone(), sk_per_sig[s].clone()],
            );
            let message = Some(Round2Item {
                rvole_output: output,
                pk: pk_i_per_sig[s],
                gamma_u: Point::new_gx(&c[0]),
                gamma_v: Point::new_gx(&c[1]),
                psi: phi_per_sig[s].sub(&receivers[&j][s].mask),
            });
            ch.register_send(&message, &sid, "dsg_batch/r2/mta2", i, j, s);
            ch.register_recv(slot, &sid, "dsg_batch/r2/mta2", j, i, s);
            shares.push(c);
        }
        sender_shares.insert(j, shares);
    }
    ch.exchange()
        .await
        .catch("ExchangeFailed", "dsg_batch round 2")?;

    // ── 本地聚合 ────────────────────────────────────────────────────
    let mut big_r_sum: Vec<Point> = big_r_per_sig.clone();
    let mut sum_pk_per_sig: Vec<Point> = pk_i_per_sig.clone();
    let mut sum_psi_to_me_per_sig = vec![Scalar::default(); n_sigs];
    let mut sum_u_per_sig = vec![Scalar::default(); n_sigs];
    let mut sum_v_per_sig = vec![Scalar::default(); n_sigs];

    for &j in &others {
        let opening = &openings[&j];
        assert_throw!(
            opening.digest == digest_i && opening.nonces.len() == n_sigs,
            "InvalidOpening",
            format!("dsg_batch: peer {j} disagrees on the batch or its commitments")
        );
        let recomputed = hash_commitment_r_batch(&context, &opening.nonces, &opening.blind);
        assert_throw!(
            recomputed == commits[&j],
            "InvalidCommitment",
            format!("dsg_batch: peer {j} nonce commitment open mismatch")
        );

        let states = receivers.remove(&j).unwrap();
        let replies = their_r2.remove(&j).unwrap();
        let shares = &sender_shares[&j];
        for (s, (receiver, reply)) in states.into_iter().zip(replies).enumerate() {
            let r2 = reply.ifnone(
                "MissingRound2Item",
                format!("dsg_batch: peer {j}, entry {s}"),
            )?;
            let d = rvole_round3(
                &receiver.sid,
                &receiver.bits,
                receiver.keys,
                &r2.rvole_output,
            )
            .catch("RVOLEReceiverFailed", format!("from peer {j}, entry {s}"))?;
            let nonce = &opening.nonces[s];
            assert_throw!(
                nonce.mul_x(&receiver.mask) == r2.gamma_u.add_gx(&d[0]),
                "RVOLEConsistencyU",
                format!("dsg_batch: R-side check failed for peer {j}, entry {s}")
            );
            assert_throw!(
                r2.pk.mul_x(&receiver.mask) == r2.gamma_v.add_gx(&d[1]),
                "RVOLEConsistencyV",
                format!("dsg_batch: pk-side check failed for peer {j}, entry {s}")
            );
            big_r_sum[s] = big_r_sum[s].add(nonce);
            sum_pk_per_sig[s] = sum_pk_per_sig[s].add(&r2.pk);
            sum_psi_to_me_per_sig[s] = sum_psi_to_me_per_sig[s].add(&r2.psi);
            let c = &shares[s];
            sum_u_per_sig[s] = sum_u_per_sig[s].add(&c[0]).add(&d[0]);
            sum_v_per_sig[s] = sum_v_per_sig[s].add(&c[1]).add(&d[1]);
        }
    }

    for s in 0..n_sigs {
        assert_throw!(
            sum_pk_per_sig[s] == pk_prime_per_sig[s],
            "PublicKeyConsistency",
            format!("dsg_batch: sum of P_i mismatch at sig {}", s)
        );
    }

    // 每笔签名的 $\Phi_i^{(s)} = \phi_i^{(s)} + \sum_j \psi_{j,i}^{(s)}$,
    // 以及 $(s_0^{(s)}, s_1^{(s)})$ 和 $r_x^{(s)}$.
    let mut my_parts: Vec<(Scalar, Scalar)> = Vec::with_capacity(n_sigs);
    let mut r_x_per_sig: Vec<Scalar> = Vec::with_capacity(n_sigs);
    for s in 0..n_sigs {
        let r_long = big_r_sum[s].to_bytes_long();
        assert_throw!(
            r_long.len() == 65,
            "InvalidPoint",
            "to_bytes_long must return 65 bytes"
        );
        let r_x = crate::dsg::reduce_public_scalar(&r_long[1..33]);
        r_x_per_sig.push(r_x.clone());

        let phi_star_s = phi_per_sig[s].add(&sum_psi_to_me_per_sig[s]);
        let mut s_0 = r_x.mul(&sk_per_sig[s].mul(&phi_star_s).add(&sum_v_per_sig[s]));
        let s_1 = r_per_sig[s].mul(&phi_star_s).add(&sum_u_per_sig[s]);
        let m = crate::dsg::reduce_public_scalar(&msg_hashes[s]);
        s_0 = s_0.add(&m.mul(&phi_per_sig[s]));
        my_parts.push((s_0, s_1));
    }

    // ── Round 3: 广播每笔签名的部分签名 ──────────────────────────
    let my_bcast = Round3Bcast {
        nonces: big_r_sum.clone(),
        parts: my_parts.clone(),
    };
    let mut partials: HashMap<usize, Round3Bcast> = HashMap::new();
    partials.insert(i, my_bcast.clone());
    let empty_bcast = Round3Bcast {
        nonces: vec![Point::default(); n_sigs],
        parts: vec![(Scalar::default(), Scalar::default()); n_sigs],
    };
    for &j in &others {
        partials.insert(j, empty_bcast.clone());
    }
    ch.register_send(&my_bcast, &sid, "dsg_batch/r3/partial", i, 0, 0);
    for &j in &others {
        let slot = partials.get_mut(&j).unwrap();
        ch.register_recv(slot, &sid, "dsg_batch/r3/partial", j, 0, 0);
    }
    ch.exchange()
        .await
        .catch("ExchangeFailed", "dsg_batch round 3")?;

    for peer in partials.values() {
        verify_nonce_echo(&big_r_sum, &peer.nonces)?;
    }
    // 聚合 + 本地 ECDSA 验签自检.
    let mut sigs = Vec::with_capacity(n_sigs);
    for s in 0..n_sigs {
        let mut sum_s_0 = Scalar::default();
        let mut sum_s_1 = Scalar::default();
        for &j in signers.iter() {
            let p = &partials[&j];
            assert_throw!(
                p.parts.len() == n_sigs,
                "ShapeMismatch",
                format!("dsg_batch: peer {} partial length mismatch", j)
            );
            sum_s_0 = sum_s_0.add(&p.parts[s].0);
            sum_s_1 = sum_s_1.add(&p.parts[s].1);
        }
        assert_throw!(
            sum_s_1 != Scalar::default(),
            "ZeroDenominator",
            "restart batch with fresh randomness"
        );
        let s_val = sum_s_0.mul(&sum_s_1.inv_ct());
        let r_val = r_x_per_sig[s].clone();

        let m = crate::dsg::reduce_public_scalar(&msg_hashes[s]);
        verify_signature_nonce(&pk_prime_per_sig[s], &m, &r_val, &s_val, &big_r_sum[s])?;
        sigs.push(EcdsaSignature {
            r: r_val,
            s: s_val,
            v: recovery_id(&big_r_sum[s]),
        });
    }

    Ok(sigs)
}

// ── 轮间消息 ─────────────────────────────────────────────────────────────

struct ItemReceiver {
    sid: String,
    bits: Vec<u8>,
    mask: Scalar,
    keys: SSReceiverKeys,
}

// 绑定批内索引，并逐项消费本次 setup 的独立 PPRF 种子。
fn start_receivers(
    contexts: &[String],
    setups: &mut [KeygenAux],
    me: usize,
    peer: usize,
) -> Resultat<(Vec<ItemReceiver>, Vec<SoftSpokenMsg1>)> {
    let mut states = Vec::with_capacity(contexts.len());
    let mut messages = Vec::with_capacity(contexts.len());
    for (s, (context, setup)) in contexts.iter().zip(setups).enumerate() {
        let sid = mta_session_id(context, peer, me);
        let seed = setup.pprf_seeds.as_sender.remove(&peer).ifnone(
            "MissingPPRFSeed",
            format!("receiver from peer {peer}, entry {s}"),
        )?;
        let (bits, mask) = rvole_round1(&sid);
        let (message, keys) = ss_receiver(&sid, &seed, &bits);
        states.push(ItemReceiver {
            sid,
            bits,
            mask,
            keys,
        });
        messages.push(message);
    }
    Ok((states, messages))
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct BatchOpening {
    digest: [u8; 32],
    blind: [u8; 32],
    nonces: Vec<Point>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Round2Item {
    rvole_output: RVOLEMsg2,
    pk: Point,
    gamma_u: Point,
    gamma_v: Point,
    psi: Scalar,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Round3Bcast {
    /// 2026-929：按批次顺序回传完整聚合点。
    nonces: Vec<Point>,
    /// 每笔签名一对 $(s_0^{(s)}, s_1^{(s)})$.
    parts: Vec<(Scalar, Scalar)>,
}

// ── tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::keygen;
    use crate::toy_messenger::ToyMessenger;
    use dashmap::DashMap;
    use std::sync::Arc;

    #[test]
    fn each_entry_consumes_its_own_receiver_setup_and_draws_new_masks() {
        use crate::dkg::{PPRFSeeds, PPRFSenderOTSeed, PairwiseSeeds};
        let contexts = [per_sig_sid("batch", 0), per_sig_sid("batch", 1)];
        let mut setups: Vec<_> = contexts
            .iter()
            .map(|sid| KeygenAux {
                keygen_sid: sid.clone(),
                pprf_seeds: PPRFSeeds {
                    as_sender: HashMap::from([(2, PPRFSenderOTSeed::default())]),
                    as_receiver: HashMap::new(),
                },
                seeds: PairwiseSeeds {
                    sent: HashMap::new(),
                    rec: HashMap::new(),
                },
            })
            .collect();
        let (states, messages) = start_receivers(&contexts, &mut setups, 1, 2).unwrap();
        assert_eq!(states.len(), 2);
        assert_eq!(messages.len(), 2);
        assert_ne!(states[0].sid, states[1].sid);
        assert_ne!(states[0].bits, states[1].bits);
        assert_ne!(states[0].mask, states[1].mask);
        assert!(
            setups
                .iter()
                .all(|setup| setup.pprf_seeds.as_sender.is_empty())
        );
        assert!(start_receivers(&contexts, &mut setups, 1, 2).is_err());
    }

    async fn run_dkg(n: usize, th: usize) -> Vec<Keystore<Secp256k1>> {
        let players: HashSet<usize> = (1..=n).collect();
        let db = Arc::new(DashMap::new());
        let mut handles = Vec::new();
        for i in 1..=n {
            let dbi = db.clone();
            let players_i = players.clone();
            let h = tokio::spawn(async move {
                let ch = ToyMessenger::new(dbi);
                keygen(ch, "dkg-sid".into(), players_i, i, th, None, None)
                    .await
                    .unwrap()
            });
            handles.push(h);
        }
        let mut keystores = Vec::with_capacity(n);
        for h in handles {
            keystores.push(h.await.unwrap());
        }
        keystores.sort_by_key(|k| k.i);
        keystores
    }

    async fn run_batch_sign(
        keystores: Vec<Keystore<Secp256k1>>,
        signers: HashSet<usize>,
        msgs: Vec<[u8; 32]>,
        offsets: Vec<Scalar>,
    ) {
        assert_eq!(offsets.len(), msgs.len());
        let base_pk = keystores[0].public_key();
        let db = Arc::new(DashMap::new());
        let sid = "batch-sign-sid".to_string();
        let mut handles = Vec::new();
        for ks in keystores.into_iter().filter(|k| signers.contains(&k.i)) {
            let dbi = db.clone();
            let signers_i = signers.clone();
            let sid_i = sid.clone();
            let msgs_i = msgs.clone();
            let offsets_i = offsets.clone();
            let h = tokio::spawn(async move {
                let ch = ToyMessenger::new(dbi);
                let rounds = ch.round_counter();
                let result = sign_batch(ch, sid_i, signers_i, &ks, offsets_i, msgs_i)
                    .await
                    .unwrap();
                // Two transport handshake exchanges precede five signing exchanges.
                assert_eq!(rounds.load(std::sync::atomic::Ordering::Relaxed), 7);
                result
            });
            handles.push(h);
        }
        let mut all = Vec::new();
        for h in handles {
            all.push(h.await.unwrap());
        }
        let first = all[0].clone();
        assert_eq!(first.len(), msgs.len());
        for (s, sig) in first.iter().enumerate() {
            let inverse = sig.s.inv_ct();
            let msg = Scalar::new_from_bytes(&msgs[s]);
            let pk = base_pk.add_gx(&offsets[s]);
            let point = pk.mul_x(&sig.r.mul(&inverse)).add_gx(&msg.mul(&inverse));
            assert_eq!(Scalar::new_from_bytes(&point.to_bytes_long()[1..33]), sig.r);
            assert_eq!(recovery_id(&point), sig.v);
        }
        for batch in &all[1..] {
            assert_eq!(batch.len(), first.len());
            for s in 0..first.len() {
                assert_eq!(batch[s].r, first[s].r);
                assert_eq!(batch[s].s, first[s].s);
                assert_eq!(batch[s].v, first[s].v);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn test_batch_sign_2_of_2_n3() {
        let keystores = run_dkg(2, 2).await;
        let signers: HashSet<usize> = [1usize, 2].iter().copied().collect();
        // Identical messages at distinct positions still use independent OT sessions.
        let msgs = vec![[0; 32], [0; 32], [2; 32]];
        let offsets = vec![Scalar::default(); msgs.len()];
        run_batch_sign(keystores, signers, msgs, offsets).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn test_batch_sign_2_of_3_n2() {
        let keystores = run_dkg(3, 2).await;
        let signers: HashSet<usize> = [1usize, 3].iter().copied().collect();
        let msgs: Vec<[u8; 32]> = (10..12u8).map(|x| [x; 32]).collect();
        let offsets = vec![Scalar::default(); msgs.len()];
        run_batch_sign(keystores, signers, msgs, offsets).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn test_batch_sign_3_of_3_n1() {
        // N=1 边界, 应当等价于单笔 sign.
        let keystores = run_dkg(3, 3).await;
        let signers: HashSet<usize> = [1usize, 2, 3].iter().copied().collect();
        let msgs: Vec<[u8; 32]> = vec![[0xA5u8; 32]];
        let offsets = vec![Scalar::default(); msgs.len()];
        run_batch_sign(keystores, signers, msgs, offsets).await;
    }

    /// 每笔签名独立 BIP-32 offset, 真正跑 per-sig $\nabla x^{(s)}$ 路径.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn test_batch_sign_distinct_offsets() {
        let keystores = run_dkg(3, 2).await;
        let signers: HashSet<usize> = [2usize, 3].iter().copied().collect();
        let msgs: Vec<[u8; 32]> = (0..4u8).map(|x| [x ^ 0x37; 32]).collect();
        let offsets: Vec<Scalar> = (0..msgs.len()).map(|_| Scalar::new_rand()).collect();
        run_batch_sign(keystores, signers, msgs, offsets).await;
    }
}

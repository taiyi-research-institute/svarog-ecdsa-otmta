//! DKLS23 重分享。成员集合保持不变，调用方指定新份额的签名门限。
//!
//! 五次协议交换，OT Setup 延后到每次签名。
//! * Round 0a (广播) 存活宣告. 每方公开是否仍持有旧份额; 持有者还顺带广播
//!   从旧 keystore 读出的公钥、链码和门限。所有成员确认新门限。
//! * Round 0b (P2P)  active producer 将 $\lambda_i x_i$ 随机加性 split 成
//!   $N$ 份; 第 $k$ 份 P2P 发给 party $k$. 自己留第 $i$ 份.
//! * 标准 keygen 的三次交换：发送承诺、全员确认承诺摘要、揭示并验证份额。
//!   各方多项式常数项 $=$ 收到的 splits 之和.
//!   末尾在 `keygen_inner` 内比对聚合公钥与 Round 0a 共识 PK.
//!
//! 设计要点:
//!
//! * **不直接交付 $\lambda_i x_i$**. 任意单一接收方只看到一个均匀随机标量 (该
//!   producer 给它的那份); 集齐 $N$ 份才能重建 producer 的本地 $\lambda_i x_i$,
//!   而 $\lambda_i x_i$ 又是 secret 的加性份额 — 这一层 split 提供了与 fresh
//!   keygen 同等的"无单点可重构性".
//!
//! * 提供 `old_keystore` 的成员参与旧份额插值，丢失旧份额的成员仍可接收新份额。
//!
//! * 旧公钥、链码和门限由持有旧份额的成员在 Round 0a 广播，取值必须一致。
//!   丢失旧份额的成员使用持有者共同确认的值。
//!
//! 已确立约束:
//! * `new_players` 与旧 `vss_scheme.keys()` 完全相同 (人数和 id 都不变).
//! * `new_threshold` 是重分享后签名所需的最少份额数。
//! * 持有旧份额的成员人数必须达到旧门限，旧门限取自旧 VSS 的系数承诺数量。
//!
//! 注: 与 fresh keygen 的关系 — 建钥阶段复用 [`keygen_inner`], 仅常数项来源
//! 与公钥校验不同; 见 [`crate::dkg::KeygenMode`].

use std::collections::{HashMap, HashSet};

use curve_abstract::{TrCurve, TrMessenger, TrScalar};
use erreur::*;
use serde::{Deserialize, Serialize};
use svarog_lagrange::{Keystore, VerifiableSecretSharing};
use svarog_secp256k1::{Point, Scalar, Secp256k1};

use super::super::dkg::{KeygenMode, keygen_inner};
use crate::secure_messenger::{SecureMessenger, SessionProtocol};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct OldKeyInfo {
    public_key: Point,
    chain_code: [u8; 32],
    threshold: usize,
}

impl OldKeyInfo {
    fn from_keystore(ks: &Keystore<Secp256k1>) -> Resultat<Self> {
        let threshold = ks.vss_scheme.get(&ks.i).map_or(0, Vec::len);
        assert_throw!(
            (1..=ks.vss_scheme.len()).contains(&threshold)
                && ks
                    .vss_scheme
                    .values()
                    .all(|coeffs| coeffs.len() == threshold),
            "InvalidOldThreshold",
            "reshare: old VSS commitments must have one consistent, valid threshold"
        );
        Ok(Self {
            public_key: crate::checked_root_public_key(ks)?,
            chain_code: ks.chain_code,
            threshold,
        })
    }
}

/// Round 0a 包含全员采用的新门限，以及旧份额持有人提供的旧密钥信息。
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
enum AliveAnnounce {
    #[default]
    InvalidKeystore,
    Ready {
        new_threshold: usize,
        old_key: Option<OldKeyInfo>,
    },
}

/// 为同一组成员重新分配份额，保留原公钥。
///
/// 参数:
/// * `new_players` - 新 (= 旧) 参与方 id 集合. 必须含 `i`.
/// * `i` - 本方 id。
/// * `new_threshold` - 使用新份额签名所需的最少成员数，可与旧门限不同。
/// * `old_keystore`:
///     - `Some(ks)`: active producer, `ks.vss_scheme.keys() == new_players`;
///     - `None`:     lost-share 方 (旧曾参与 keygen 但已丢失份额).
pub async fn reshare(
    ch: impl TrMessenger,
    sid: String,
    new_players: HashSet<usize>,
    i: usize,
    new_threshold: usize,
    old_keystore: Option<&Keystore<Secp256k1>>,
) -> Resultat<Keystore<Secp256k1>> {
    assert_throw!(
        new_players.contains(&i),
        "InvalidArgument",
        format!("reshare: party {} not in new_players", i)
    );
    if let Some(ks) = old_keystore {
        let old_players: HashSet<_> = ks.vss_scheme.keys().copied().collect();
        assert_throw!(
            ks.i == i && old_players == new_players,
            "InvalidArgument",
            "reshare: old keystore must match the participant and player set"
        );
    }

    let local_old_key = old_keystore.map(OldKeyInfo::from_keystore).transpose();
    let my_announce = match &local_old_key {
        Ok(old_key) => AliveAnnounce::Ready {
            new_threshold,
            old_key: *old_key,
        },
        Err(_) => AliveAnnounce::InvalidKeystore,
    };

    let mut ch = SecureMessenger::establish(ch, &sid, &new_players, i, SessionProtocol::Reshare)
        .await
        .catch("SecureChannelFailed", "reshare")?;

    let others: Vec<usize> = {
        let mut v: Vec<usize> = new_players.iter().copied().filter(|&p| p != i).collect();
        v.sort();
        v
    };
    let new_player_ordered: Vec<usize> = {
        let mut v: Vec<usize> = new_players.iter().copied().collect();
        v.sort();
        v
    };

    // ── Round 0a: 核对新旧门限及存活的旧份额 ─────────────────

    let mut announces: HashMap<usize, AliveAnnounce> = HashMap::new();
    announces.insert(i, my_announce);
    for &j in &others {
        announces.insert(j, AliveAnnounce::default());
    }

    ch.register_send(&my_announce, &sid, "reshare/r0a/announce", i, 0, 0);
    for &j in &others {
        let slot = announces.get_mut(&j).unwrap();
        ch.register_recv(slot, &sid, "reshare/r0a/announce", j, 0, 0);
    }
    ch.exchange()
        .await
        .catch("FailedToExchange", "reshare Round 0a")?;

    // 本地旧资料异常也先告知其他成员，让丢失份额的成员能在同一轮中止。
    local_old_key?;
    assert_throw!(
        (1..=new_players.len()).contains(&new_threshold),
        "InvalidArgument",
        "reshare: new threshold must be between one and the number of participants"
    );
    let mut consensus = None;
    let mut active_producers = HashSet::new();
    for &p in &new_player_ordered {
        let AliveAnnounce::Ready {
            new_threshold: peer_threshold,
            old_key,
        } = announces[&p]
        else {
            throw!(
                "InvalidOldKeystore",
                format!("reshare: participant {p} reported an invalid old keystore")
            );
        };
        assert_throw!(
            peer_threshold == new_threshold,
            "InconsistentReshareAnnounce",
            format!("reshare: participant {p} disagrees on the new threshold")
        );
        if let Some(info) = old_key {
            assert_throw!(
                *consensus.get_or_insert(info) == info,
                "InconsistentReshareAnnounce",
                format!(
                    "reshare: producer {p} disagrees on public key, chain code or old threshold"
                )
            );
            active_producers.insert(p);
        }
    }
    let old_key = consensus.ifnone(
        "InsufficientActiveProducers",
        "reshare: no participant holds an old share",
    )?;
    crate::validate_public_key(&old_key.public_key)?;
    assert_throw!(
        old_key.threshold > 0 && active_producers.len() >= old_key.threshold,
        "InsufficientActiveProducers",
        format!(
            "reshare: old threshold is {}, got {} active producers",
            old_key.threshold,
            active_producers.len()
        )
    );

    // ── Round 0b: producer 随机 split + P2P 发送 ──────────────────────────

    let mut received_splits: HashMap<usize, Scalar> = HashMap::new();
    let mut my_pieces: HashMap<usize, Scalar> = HashMap::new();

    if let Some(ks) = old_keystore {
        // 本方是 active producer: 算 $\lambda_i x_i$, 随机 split.
        //
        // split 规则: 前 $N-1$ 份取均匀随机, 第 $N$ 份取 $\lambda_i x_i$ 减
        // 前面之和. 这样 $\sum_k$ 份额 $= \lambda_i x_i$ 严格成立.
        let lambda_i = Secp256k1::lagrange_lambda(i, &active_producers);
        let s_i = lambda_i.mul(&ks.xi);

        let mut running = s_i.clone();
        for (idx, &k) in new_player_ordered.iter().enumerate() {
            if idx + 1 < new_player_ordered.len() {
                let r = Scalar::new_rand();
                running = running.sub(&r);
                my_pieces.insert(k, r);
            } else {
                my_pieces.insert(k, running.clone());
            }
        }

        // 第 $i$ 份本地留存; 其余 P2P 发出.
        received_splits.insert(i, my_pieces[&i].clone());
        for &j in &others {
            ch.register_send(&my_pieces[&j], &sid, "reshare/r0b/split", i, j, 0);
        }
    }

    // 从其他 active producer 收 split.
    for &p in &active_producers {
        if p == i {
            continue;
        }
        received_splits.insert(p, Scalar::default());
    }
    for &p in &active_producers {
        if p == i {
            continue;
        }
        let slot = received_splits.get_mut(&p).unwrap();
        ch.register_recv(slot, &sid, "reshare/r0b/split", p, i, 0);
    }
    ch.exchange()
        .await
        .catch("FailedToExchange", "reshare Round 0b")?;

    // 多项式常数项 $:= \sum_p$ (收到的来自 $p$ 的 split).
    let mut ui_scalar = Secp256k1::zero().clone();
    for s in received_splits.values() {
        ui_scalar = ui_scalar.add(s);
    }

    // ── Round 1-2: 走 keygen_inner; 末尾比对 expected_pk ──────────────────

    keygen_inner(
        ch,
        sid,
        new_players,
        i,
        new_threshold,
        ui_scalar,
        old_key.chain_code,
        KeygenMode::Reshare {
            expected_public_key: old_key.public_key,
        },
    )
    .await
}

// ── tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::keygen;
    use crate::dsg::sign;
    use crate::toy_messenger::ToyMessenger;
    use dashmap::DashMap;
    use std::sync::Arc;

    async fn run_keygen(players: HashSet<usize>, th: usize) -> Vec<Keystore<Secp256k1>> {
        let db = Arc::new(DashMap::new());
        let mut handles = Vec::new();
        for &i in &players {
            let dbi = db.clone();
            let pls = players.clone();
            let h = tokio::spawn(async move {
                let ch = ToyMessenger::new(dbi);
                keygen(ch, "dkg-sid".into(), pls, i, th, None, Some([0x5a; 32]))
                    .await
                    .unwrap()
            });
            handles.push(h);
        }
        let mut keystores = Vec::with_capacity(players.len());
        for h in handles {
            keystores.push(h.await.unwrap());
        }
        keystores.sort_by_key(|k| k.i);
        keystores
    }

    async fn run_reshare(
        sid: &str,
        inputs: Vec<(usize, Option<Keystore<Secp256k1>>)>,
        new_players: HashSet<usize>,
        new_threshold: usize,
    ) -> Vec<Keystore<Secp256k1>> {
        let db = Arc::new(DashMap::new());
        let mut handles = Vec::new();
        for (i, ks_opt) in inputs {
            let dbi = db.clone();
            let pls = new_players.clone();
            let sid_i = sid.to_string();
            let h = tokio::spawn(async move {
                let ch = ToyMessenger::new(dbi);
                reshare(ch, sid_i, pls, i, new_threshold, ks_opt.as_ref())
                    .await
                    .unwrap()
            });
            handles.push(h);
        }
        let mut keystores = Vec::with_capacity(handles.len());
        for h in handles {
            keystores.push(h.await.unwrap());
        }
        keystores.sort_by_key(|k| k.i);
        keystores
    }

    async fn run_sign(keystores: Vec<Keystore<Secp256k1>>, signers: HashSet<usize>) {
        let db = Arc::new(DashMap::new());
        let msg = [0xA5u8; 32];
        let sid = "sign-sid".to_string();
        let mut handles = Vec::new();
        for ks in keystores.into_iter().filter(|k| signers.contains(&k.i)) {
            let dbi = db.clone();
            let sg = signers.clone();
            let sid_i = sid.clone();
            let h = tokio::spawn(async move {
                let ch = ToyMessenger::new(dbi);
                sign(ch, sid_i, sg, &ks, Scalar::default(), msg)
                    .await
                    .unwrap()
            });
            handles.push(h);
        }
        let mut sigs = Vec::new();
        for h in handles {
            sigs.push(h.await.unwrap());
        }
        let first = sigs[0].clone();
        for s in &sigs[1..] {
            assert_eq!(s.r, first.r);
            assert_eq!(s.s, first.s);
            assert_eq!(s.v, first.v);
        }
    }

    /// Rotation: 全员都有旧份额, 2-of-3 → 2-of-3. 公钥/链码不变, 任选 2 方可签.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn test_reshare_rotation_2_of_3() {
        let old_players: HashSet<usize> = [1usize, 2, 3].iter().copied().collect();
        let old_keystores = run_keygen(old_players.clone(), 2).await;
        let expected_pk = old_keystores[0].public_key();
        let chain_code = old_keystores[0].chain_code;
        let new_players = old_players.clone();
        let inputs: Vec<(usize, Option<Keystore<Secp256k1>>)> = old_keystores
            .iter()
            .map(|ks| (ks.i, Some(ks.clone())))
            .collect();

        let new_keystores = run_reshare("reshare-rot", inputs, new_players, 2).await;

        for ks in &new_keystores {
            assert_eq!(ks.public_key(), expected_pk);
            assert_eq!(ks.chain_code, chain_code);
        }

        let signers: HashSet<usize> = [2usize, 3].iter().copied().collect();
        run_sign(new_keystores, signers).await;
    }

    /// 3-of-2 keygen, 2 方提供分片 (party 3 丢份额), 全部 3 个 2-子集均可签.
    ///
    /// 与 `test_reshare_recover_lost_share` 的差异:
    /// * lost party 换到 3 号 (验证协议对任意 producer 子集对称);
    /// * 跑 $\binom{3}{2}=3$ 个签名子集 — 含/不含恢复方都覆盖;
    /// * 验证 active producer 的 `xi` 真被刷新 (保证 reshare 不是恒等映射).
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn test_reshare_2_of_3_providers() {
        let old_players: HashSet<usize> = [1usize, 2, 3].iter().copied().collect();
        let old_keystores = run_keygen(old_players.clone(), 2).await;
        let expected_pk = old_keystores[0].public_key();
        let chain_code = old_keystores[0].chain_code;

        // Party 3 丢份额, 1 和 2 提供.
        let new_players = old_players.clone();
        let inputs: Vec<(usize, Option<Keystore<Secp256k1>>)> = old_keystores
            .iter()
            .map(|ks| {
                let opt = if ks.i == 3 { None } else { Some(ks.clone()) };
                (ks.i, opt)
            })
            .collect();

        let new_keystores = run_reshare("reshare-2of3-providers", inputs, new_players, 2).await;

        // 公钥与链码不变.
        for ks in &new_keystores {
            assert_eq!(ks.public_key(), expected_pk);
            assert_eq!(ks.chain_code, chain_code);
        }

        // active producer 的 xi 真被刷新, 不是恒等映射.
        for new_ks in &new_keystores {
            if new_ks.i == 3 {
                continue; // 旧 3 号无份额可比.
            }
            let old_ks = old_keystores.iter().find(|k| k.i == new_ks.i).unwrap();
            assert_ne!(
                new_ks.xi, old_ks.xi,
                "reshare did not rotate xi for party {}",
                new_ks.i
            );
        }

        // 全部 3 个 2-签名子集都能跑通.
        for subset in [[1usize, 2], [1, 3], [2, 3]] {
            let signers: HashSet<usize> = subset.iter().copied().collect();
            run_sign(new_keystores.clone(), signers).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn test_raise_threshold_with_two_old_shares() {
        let players = HashSet::from([1, 2, 3]);
        let old_keystores = run_keygen(players.clone(), 2).await;
        let expected_pk = old_keystores[0].public_key();
        let chain_code = old_keystores[0].chain_code;
        let inputs = old_keystores
            .into_iter()
            .map(|ks| (ks.i, (ks.i != 3).then_some(ks)))
            .collect();

        let new_keystores = run_reshare("reshare-2-to-3", inputs, players.clone(), 3).await;
        assert_eq!(new_keystores.len(), players.len());
        for ks in &new_keystores {
            assert_eq!(ks.public_key(), expected_pk);
            assert_eq!(ks.chain_code, chain_code);
            for player in &players {
                assert_eq!(ks.vss_scheme[player].len(), 3);
            }
        }
        run_sign(new_keystores, players).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn test_insufficient_old_shares_stops_before_split() {
        let players = HashSet::from([1, 2, 3]);
        let old_keystores = run_keygen(players.clone(), 3).await;
        let db = Arc::new(DashMap::new());
        let mut handles = Vec::new();
        for ks in old_keystores {
            let players = players.clone();
            let ch = ToyMessenger::new(db.clone());
            let rounds = ch.round_counter();
            handles.push(tokio::spawn(async move {
                let i = ks.i;
                let old_share = (i != 3).then_some(&ks);
                match reshare(ch, "reshare-3-to-2".into(), players, i, 2, old_share).await {
                    Ok(_) => panic!("party {i} accepted too few old shares"),
                    Err(error) => assert_eq!(error.get_name(), "InsufficientActiveProducers"),
                }
                // 两轮握手和一次存活宣告之后即返回。
                assert_eq!(rounds.load(std::sync::atomic::Ordering::Relaxed), 3);
            }));
        }
        for handle in handles {
            tokio::time::timeout(std::time::Duration::from_secs(15), handle)
                .await
                .expect("parties should finish after the announcements")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn invalid_old_vss_aborts_for_the_holder_and_the_recovering_party() {
        let players = HashSet::from([1, 2]);
        let stores = run_keygen(players.clone(), 2).await;
        let mut empty_row = stores[0].clone();
        empty_row.vss_scheme.get_mut(&2).unwrap().clear();
        let mut invalid_root = stores[0].clone();
        for row in invalid_root.vss_scheme.values_mut() {
            row[0] = Point::default();
        }
        for (old, expected) in [
            (empty_row, "InvalidOldThreshold"),
            (invalid_root, "InvalidPublicKey"),
        ] {
            let db = Arc::new(DashMap::new());
            let holder = ToyMessenger::new(db.clone());
            let recovering = ToyMessenger::new(db);
            let rounds = [holder.round_counter(), recovering.round_counter()];
            let sid = "invalid-old-vss";
            let (holder, recovering) =
                tokio::time::timeout(std::time::Duration::from_secs(15), async {
                    tokio::join!(
                        reshare(holder, sid.into(), players.clone(), 1, 2, Some(&old)),
                        reshare(recovering, sid.into(), players.clone(), 2, 2, None),
                    )
                })
                .await
                .expect("both parties should finish after the announcements");
            assert_eq!(holder.err().unwrap().get_name(), expected);
            assert_eq!(recovering.err().unwrap().get_name(), "InvalidOldKeystore");
            for count in rounds {
                // 两轮握手和一轮旧密钥信息确认，尚未交换分片。
                assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 3);
            }
        }
    }

    /// Lost-share 恢复: party 1 丢份额, party 2/3 协助, 协议自动识别.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn test_reshare_recover_lost_share() {
        let old_players: HashSet<usize> = [1usize, 2, 3].iter().copied().collect();
        let old_keystores = run_keygen(old_players.clone(), 2).await;
        let expected_pk = old_keystores[0].public_key();
        let chain_code = old_keystores[0].chain_code;

        let new_players = old_players.clone();
        let inputs: Vec<(usize, Option<Keystore<Secp256k1>>)> = old_keystores
            .iter()
            .map(|ks| {
                let opt = if ks.i == 1 { None } else { Some(ks.clone()) };
                (ks.i, opt)
            })
            .collect();

        let new_keystores = run_reshare("reshare-recover", inputs, new_players, 2).await;

        for ks in &new_keystores {
            assert_eq!(ks.public_key(), expected_pk);
            assert_eq!(ks.chain_code, chain_code);
        }

        let signers: HashSet<usize> = [1usize, 2].iter().copied().collect();
        run_sign(new_keystores, signers).await;
    }
}

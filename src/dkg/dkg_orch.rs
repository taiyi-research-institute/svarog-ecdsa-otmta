//! DKLS23 DKG 编排层.
//!
//! 密钥生成共三次交换，OT Setup 在每次签名开始时执行。
//! * Round 1  广播多项式承诺 $\mathrm{Com}(\vec F_i)$，再由全员核对收到的承诺表摘要。
//! * Round 2  揭示 $\vec F_i$ 与盲化值, DLog 证明, 点对点发 $f_i(j)$ 份额.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::hash::FramedHash;
use crate::secure_messenger::{SecureMessenger, SessionProtocol};

use curve_abstract::{TrCurve, TrMessenger, TrPoint, TrScalar};
use erreur::*;
use rug::Integer;
use serde::{Deserialize, Serialize};
use serde_pickle::DeOptions;
use svarog_lagrange::{Keystore, VerifiableSecretSharing};
use svarog_secp256k1::{Point, Scalar, Secp256k1};

use super::endemic_ot::{self, EndemicOTMsg1, EndemicOTMsg2, EndemicOTRound1};
use super::helpers::{
    DLogProof, dlog_prove_batch, dlog_verify_batch, hash_commitment, verify_polynomial_commitment,
};
use super::softspoken_pprf::{
    PPRFOutput, PPRFReceiverOTSeed, PPRFSenderOTSeed, pprf_build_and_prove, pprf_eval_and_verify,
};
use crate::rng::fill_random;

/// `keygen_inner` 的模式选项: 纯 keygen vs reshare.
///
/// 两者协议骨架完全一致, 唯一差别:
/// * `Reshare` 允许 $F_j(0) = \mathcal{O}$ (lost-share / 新加入方 $s_j^{(0)} = 0$);
/// * `Reshare` 在 Round 2 聚合后比对 `expected_public_key`, 不一致即拒绝.
pub(crate) enum KeygenMode {
    Fresh,
    Reshare { expected_public_key: Point },
}

/// 全员确认相同的有效链码和第一轮承诺表后，再揭示份额。
async fn confirm_keygen_commitments(
    ch: &mut impl TrMessenger,
    sid: &str,
    me: usize,
    threshold: usize,
    mode: &KeygenMode,
    chain_code: &[u8; 32],
    commitments: &BTreeMap<usize, [u8; 32]>,
) -> Resultat<()> {
    let mut hash = FramedHash::new(32).unwrap();
    hash.update(b"dkg/round1/commitment-view");
    hash.update(match mode {
        KeygenMode::Fresh => b"keygen",
        KeygenMode::Reshare { .. } => b"reshare",
    });
    hash.update(sid.as_bytes());
    hash.update(&(threshold as u64).to_be_bytes());
    hash.update(chain_code);
    hash.update(&(commitments.len() as u64).to_be_bytes());
    for (&player, commitment) in commitments {
        hash.update(&(player as u64).to_be_bytes());
        hash.update(commitment);
    }
    let mut digest = [0; 32];
    hash.finalize_variable(&mut digest).unwrap();

    const TOPIC: &str = "keygen/r1/commitment-view";
    let confirmation = Some(digest);
    let mut confirmations: Vec<_> = commitments
        .keys()
        .copied()
        .filter(|&player| player != me)
        .map(|player| (player, None::<[u8; 32]>))
        .collect();
    ch.register_send(&confirmation, sid, TOPIC, me, 0, 0);
    for (player, received) in &mut confirmations {
        ch.register_recv(received, sid, TOPIC, *player, 0, 0);
    }
    ch.exchange().await.catch(
        "FailedToExchangeMpcMessages",
        "At keygen commitment confirmation",
    )?;
    for (player, received) in confirmations {
        assert_throw!(
            received == confirmation,
            "InconsistentKeygenCommitments",
            format!("keygen: player {player} disagrees on the commitment view or chain code")
        );
    }
    Ok(())
}

/// DKLS23 keygen 主流程.
pub async fn keygen(
    ch: impl TrMessenger,
    sid: String,
    players: HashSet<usize>,
    i: usize,
    th: usize,
    ui: Option<Integer>,
    cc: Option<[u8; 32]>,
) -> Resultat<Keystore<Secp256k1>> {
    assert_throw!(
        players.contains(&i),
        "InvalidArgument",
        "keygen: party not in players"
    );
    let ch = SecureMessenger::establish(ch, &sid, &players, i, SessionProtocol::KeyManagement)
        .await
        .catch("SecureChannelFailed", "keygen")?;
    let ui_scalar = match ui {
        Some(v) => Scalar::new_from_int(v),
        None => Scalar::new_rand(),
    };
    let chain_code = cc.unwrap_or([0u8; 32]);
    keygen_inner(
        ch,
        sid,
        players,
        i,
        th,
        ui_scalar,
        chain_code,
        KeygenMode::Fresh,
    )
    .await
}

/// 共享的 keygen 主流程, 被 `keygen` 与 `reshare` 复用.
///
/// 参数语义:
/// * `ui_scalar` - 本方多项式的常数项 (= 本方对最终秘密的加性份额贡献).
///   Fresh 模式下为均匀随机标量; Reshare 模式下为 $\lambda_i x_i$ (有旧份额方)
///   或 $0$ (lost-share / 新加入方).
/// * `chain_code` - BIP-32 链码. Fresh 默认 `[0; 32]`; Reshare 沿用旧链码.
/// * `mode` - 决定是否放宽 $F_j(0)\neq\mathcal{O}$ 检查, 以及是否校验
///   `expected_public_key`.
// 显式保留密钥生成各项输入，供初始化和重分享共用。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn keygen_inner(
    mut ch: impl TrMessenger,
    sid: String,
    players: HashSet<usize>,
    i: usize,
    th: usize,
    ui_scalar: Scalar,
    chain_code: [u8; 32],
    mode: KeygenMode,
) -> Resultat<Keystore<Secp256k1>> {
    let others: Vec<usize> = {
        let mut val: Vec<usize> = players.iter().copied().filter(|&p| p != i).collect();
        val.sort();
        val
    };

    // [Round 1] Shamir 多项式份额.
    let (polycoeff_i, my_polycom, my_polyeval_at_j) =
        Secp256k1::generate_shares(&ui_scalar, &players, th);

    // [Round 1] commitment 的盲化项. 在 Round 2 一并揭示.
    let my_com0_blind: [u8; 32] = {
        let mut buf = [0u8; 32];
        fill_random(&mut buf);
        buf
    };
    let my_com0 = hash_commitment(&sid, i, &my_polycom, &my_com0_blind);

    let mut our_com0 = BTreeMap::new();
    our_com0.insert(i, my_com0);
    for &j in &others {
        our_com0.insert(j, [0u8; 32]);
    }

    ch.register_send(&my_com0, &sid, "keygen/r1/com", i, 0, 0);
    for &j in &others {
        let obj = our_com0.get_mut(&j).unwrap();
        ch.register_recv(obj, &sid, "keygen/r1/com", j, 0, 0);
    }
    ch.exchange()
        .await
        .catch("FailedToExchangeMpcMessages", "At keygen Round 1")?;
    confirm_keygen_commitments(&mut ch, &sid, i, th, &mode, &chain_code, &our_com0).await?;

    // [Round 2] DLog 证明: 自己知晓多项式的每个系数.
    let my_dlog_proofs = dlog_prove_batch(&sid, i, &polycoeff_i, &my_polycom);

    let mut others_com0_blind: HashMap<usize, [u8; 32]> = HashMap::new();
    let mut others_polycom: HashMap<usize, Vec<Point>> = HashMap::new();
    let mut others_polyeval: HashMap<usize, Scalar> = HashMap::new();
    let mut others_dlog: HashMap<usize, Vec<DLogProof>> = HashMap::new();
    for &j in &others {
        others_com0_blind.insert(j, [0u8; 32]);
        others_polycom.insert(j, vec![]);
        others_polyeval.insert(j, Scalar::default());
        others_dlog.insert(j, vec![]);
    }

    for &j in &others {
        ch.register_send(&my_com0_blind, &sid, "keygen/r2/com0_blind", i, j, 0);
        ch.register_send(&my_polycom, &sid, "keygen/r2/polycom", i, j, 0);
        ch.register_send(&my_polyeval_at_j[&j], &sid, "keygen/r2/polyeval", i, j, 0);
        ch.register_send(&my_dlog_proofs, &sid, "keygen/r2/dlog", i, j, 0);
    }
    for &j in &others {
        let slot = others_com0_blind.get_mut(&j).unwrap();
        ch.register_recv(slot, &sid, "keygen/r2/com0_blind", j, i, 0);
        let slot = others_polycom.get_mut(&j).unwrap();
        ch.register_recv(slot, &sid, "keygen/r2/polycom", j, i, 0);
        let slot = others_polyeval.get_mut(&j).unwrap();
        ch.register_recv(slot, &sid, "keygen/r2/polyeval", j, i, 0);
        let slot = others_dlog.get_mut(&j).unwrap();
        ch.register_recv(slot, &sid, "keygen/r2/dlog", j, i, 0);
    }
    ch.exchange()
        .await
        .catch("FailedToExchangeMpcMessages", "At keygen Round 2")?;

    let mut vss_scheme: HashMap<usize, Vec<Point>> = HashMap::new();
    vss_scheme.insert(i, my_polycom.clone());

    let mut my_lagrange_shares_j: HashMap<usize, Scalar> = HashMap::new();

    for &j in &others {
        let coefficients = &others_polycom[&j];
        verify_polynomial_commitment(
            &sid,
            j,
            th,
            coefficients,
            &others_com0_blind[&j],
            &our_com0[&j],
        )?;

        // Reshare 允许 $F_j(0) = \mathcal{O}$ — 对应 lost-share / 新加入方
        // $s_j^{(0)} = 0$ 的合法情形; 非常数系数仍需非平凡.
        let skip_constant = matches!(mode, KeygenMode::Reshare { .. });
        for (k, pt) in coefficients.iter().enumerate() {
            if skip_constant && k == 0 {
                continue;
            }
            assert_throw!(
                pt != Secp256k1::identity(),
                "InvalidPolynomialPoint",
                format!("keygen: identity point in F_j[{}] for player {}", k, j)
            );
        }

        // [Round 2] DLog 验证: 对手确实知晓他的多项式的每个系数.
        dlog_verify_batch(&sid, j, &others_dlog[&j], coefficients)?;

        vss_scheme.insert(j, coefficients.clone());
        my_lagrange_shares_j.insert(j, others_polyeval[&j].clone());
    }

    let mut keystore = Keystore {
        i,
        ui: ui_scalar.to_int(),
        xi: my_polyeval_at_j[&i].clone(),
        vss_scheme,
        chain_code,
        aux: vec![],
    };
    let public_key = crate::checked_root_public_key(&keystore)?;

    // 验证各方份额后，合计本方的秘密份额。
    Secp256k1::verify_fj_at_i(i, &my_lagrange_shares_j, &keystore.vss_scheme)?;
    for fji in my_lagrange_shares_j.values() {
        keystore.xi = keystore.xi.add(fji);
    }

    // Reshare: 全员聚合后比对预期公钥. 任一方乱填 $s_j^{(0)}$ 都会在这里暴露.
    if let KeygenMode::Reshare {
        expected_public_key,
    } = &mode
    {
        assert_throw!(
            &public_key == expected_public_key,
            "InvalidKeyRefresh",
            "reshare: aggregated public key does not match expected"
        );
    }

    // 工程自检, 防实现 bug, 不防恶意对手.
    //
    // 公钥有两条本地可推导的等价表达式 (均仅用 `vss_scheme`):
    // 常数项之和   `PK_A = sum(j, polycom[j][0])`
    // Lagrange 插值 `PK_B = sum(j, λ_j * (sum(k, F_k(j))))`
    // 二者必然相等 — 不等则说明 Lagrange/多项式库有 bug, 或 `vss_scheme` 阶不匹配 `th`.
    // 对手恶意行为由 `verify_fj_at_i` 兜底.
    {
        let mut recovered = *Secp256k1::identity();
        for &j in players.iter() {
            let xj_com = Secp256k1::eval_xi_com(j, &keystore.vss_scheme);
            let lambda_j = Secp256k1::lagrange_lambda(j, &players);
            recovered = recovered.add(&xj_com.mul_x(&lambda_j));
        }
        assert_throw!(
            recovered == public_key,
            "PublicKeyRecoveryMismatch",
            "keygen: two local derivations of the public key disagree (likely a Lagrange / VSS implementation bug)"
        );
    }

    Ok(keystore)
}

/// 为单笔签名初始化两轮 OT。
pub(crate) async fn ot_setup(
    ch: &mut impl TrMessenger,
    sid: &str,
    i: usize,
    others: &[usize],
) -> Resultat<KeygenAux> {
    let mut peers: Vec<_> = others
        .iter()
        .map(|&j| PeerSetup::start(sid, i, j))
        .collect();
    for peer in &mut peers {
        let j = peer.id;
        ch.register_send(&peer.local_first, sid, "ot-setup/r1/ot_msg1", i, j, 0);
        ch.register_recv(&mut peer.peer_first, sid, "ot-setup/r1/ot_msg1", j, i, 0);
    }
    ch.exchange()
        .await
        .catch("FailedToExchangeMpcMessages", "At OT setup Round 1")?;
    complete_ot_setups(ch, i, vec![(sid, peers)])
        .await?
        .pop()
        .ifnone("MissingOTSetup", "missing single signing setup")
}

#[derive(Default)]
struct SetupReply {
    ot: EndemicOTMsg2,
    pprf: PPRFOutput,
}

struct PeerSetup {
    id: usize,
    receiver: EndemicOTRound1,
    local_first: EndemicOTMsg1,
    peer_first: EndemicOTMsg1,
    local_reply: SetupReply,
    peer_reply: SetupReply,
    sender_seed: PPRFSenderOTSeed,
    pairwise_seed: [u8; 32],
}

impl PeerSetup {
    fn start(sid: &str, i: usize, j: usize) -> Self {
        let mut local_first = EndemicOTMsg1::default();
        let receiver = endemic_ot::round1(&format!("{sid}/base-ot/s={j}/r={i}"), &mut local_first);
        Self {
            id: j,
            receiver,
            local_first,
            peer_first: EndemicOTMsg1::default(),
            local_reply: SetupReply::default(),
            peer_reply: SetupReply::default(),
            sender_seed: PPRFSenderOTSeed::default(),
            pairwise_seed: [0; 32],
        }
    }

    fn prepare_reply(&mut self, sid: &str, i: usize) -> Resultat<()> {
        let j = self.id;
        let base_sid = format!("{sid}/base-ot/s={i}/r={j}");
        let reply = &mut self.local_reply;
        let sender_out = endemic_ot::round2(&base_sid, &self.peer_first, &mut reply.ot)
            .catch("OTSenderFailed", format!("OT setup from {i} to {j}"))?;
        let pprf_sid = format!("{sid}/pprf/s={i}/r={j}");
        pprf_build_and_prove(
            &pprf_sid,
            &sender_out,
            &mut self.sender_seed,
            &mut reply.pprf,
        );
        self.sender_seed.setup_digest =
            ot_setup_digest(sid, i, j, &self.peer_first, &reply.ot, &reply.pprf);
        if i < j {
            fill_random(&mut self.pairwise_seed);
        }
        Ok(())
    }

    fn finish(self, sid: &str, i: usize, aux: &mut KeygenAux) -> Resultat<()> {
        let j = self.id;
        let reply = self.peer_reply;
        let receiver_out = endemic_ot::round3(self.receiver, &reply.ot)
            .catch("OTReceiverFailed", format!("OT setup from {j} to {i}"))?;
        let pprf_sid = format!("{sid}/pprf/s={j}/r={i}");
        let mut receiver_seed = PPRFReceiverOTSeed::default();
        pprf_eval_and_verify(&pprf_sid, &receiver_out, &reply.pprf, &mut receiver_seed)
            .catch("PPRFEvalFailed", format!("OT setup from {j} to {i}"))?;
        receiver_seed.setup_digest =
            ot_setup_digest(sid, j, i, &self.local_first, &reply.ot, &reply.pprf);
        aux.pprf_seeds.as_sender.insert(j, self.sender_seed);
        aux.pprf_seeds.as_receiver.insert(j, receiver_seed);
        if i < j {
            aux.seeds.sent.insert(j, self.pairwise_seed);
        } else {
            aux.seeds.rec.insert(j, self.pairwise_seed);
        }
        Ok(())
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct BatchSetupStart {
    sessions_digest: [u8; 32],
    messages: Vec<EndemicOTMsg1>,
}

/// 每个 sid 对应一笔签名，从 Base OT 开始独立采样。首轮走整批共用的路由，
/// 待参与方确认数量和次序一致，才使用各项的独立路由。
pub(crate) async fn ot_setup_many(
    ch: &mut impl TrMessenger,
    route: &str,
    sids: &[String],
    i: usize,
    others: &[usize],
) -> Resultat<Vec<KeygenAux>> {
    assert_throw!(
        !sids.is_empty() && sids.iter().collect::<HashSet<_>>().len() == sids.len(),
        "InvalidOTSessions",
        "expected distinct signing setup sessions"
    );
    let mut h = FramedHash::new(32).unwrap();
    h.update(b"ot/setup/batch-sessions/v1");
    h.update(&(sids.len() as u64).to_be_bytes());
    for sid in sids {
        h.update(sid.as_bytes());
    }
    let mut sessions_digest = [0; 32];
    h.finalize_variable(&mut sessions_digest).unwrap();

    let mut sessions: Vec<(&str, Vec<PeerSetup>)> = sids
        .iter()
        .map(|sid| {
            let peers = others
                .iter()
                .map(|&j| PeerSetup::start(sid, i, j))
                .collect();
            (sid.as_str(), peers)
        })
        .collect();
    // 在注册接收地址之前分配好每个槽位，直到 exchange 返回才移动消息。
    let mut packets: Vec<_> = (0..others.len())
        .map(|idx| {
            let messages = sessions
                .iter_mut()
                .map(|(_, peers)| std::mem::take(&mut peers[idx].local_first))
                .collect();
            (
                BatchSetupStart {
                    sessions_digest,
                    messages,
                },
                BatchSetupStart::default(),
            )
        })
        .collect();
    for (&j, (sent, received)) in others.iter().zip(&mut packets) {
        ch.register_send(sent, route, "ot-setup/batch/r1", i, j, 0);
        ch.register_recv(received, route, "ot-setup/batch/r1", j, i, 0);
    }
    ch.exchange()
        .await
        .catch("FailedToExchangeMpcMessages", "At batch OT setup Round 1")?;
    for (idx, (sent, received)) in packets.into_iter().enumerate() {
        assert_throw!(
            received.sessions_digest == sessions_digest
                && received.messages.len() == sessions.len(),
            "OTSetupBatchMismatch",
            "OT setup sessions differ between signers"
        );
        for ((_, peers), (local_first, peer_first)) in sessions
            .iter_mut()
            .zip(sent.messages.into_iter().zip(received.messages))
        {
            peers[idx].local_first = local_first;
            peers[idx].peer_first = peer_first;
        }
    }
    complete_ot_setups(ch, i, sessions).await
}

async fn complete_ot_setups(
    ch: &mut impl TrMessenger,
    i: usize,
    mut sessions: Vec<(&str, Vec<PeerSetup>)>,
) -> Resultat<Vec<KeygenAux>> {
    for (sid, peers) in &mut sessions {
        for peer in peers {
            peer.prepare_reply(sid, i)?;
        }
    }
    for (sid, peers) in &mut sessions {
        for peer in peers {
            let j = peer.id;
            ch.register_send(&peer.local_reply.ot, sid, "ot-setup/r2/ot_msg2", i, j, 0);
            ch.register_send(&peer.local_reply.pprf, sid, "ot-setup/r2/pprf", i, j, 0);
            ch.register_recv(&mut peer.peer_reply.ot, sid, "ot-setup/r2/ot_msg2", j, i, 0);
            ch.register_recv(&mut peer.peer_reply.pprf, sid, "ot-setup/r2/pprf", j, i, 0);
            if i < j {
                ch.register_send(&peer.pairwise_seed, sid, "ot-setup/r2/seed", i, j, 0);
            } else {
                ch.register_recv(&mut peer.pairwise_seed, sid, "ot-setup/r2/seed", j, i, 0);
            }
        }
    }
    ch.exchange()
        .await
        .catch("FailedToExchangeMpcMessages", "At OT setup Round 2")?;

    let mut outputs = Vec::with_capacity(sessions.len());
    for (sid, peers) in sessions {
        let mut aux = KeygenAux {
            keygen_sid: sid.to_owned(),
            pprf_seeds: PPRFSeeds {
                as_sender: HashMap::new(),
                as_receiver: HashMap::new(),
            },
            seeds: PairwiseSeeds {
                sent: HashMap::new(),
                rec: HashMap::new(),
            },
        };
        for peer in peers {
            peer.finish(sid, i, &mut aux)?;
        }
        outputs.push(aux);
    }
    Ok(outputs)
}

// ── keygen 输出类型 + 解码辅助 ─────────────────────────────────────────

/// 单方持有的全部 PPRF 种子 (覆盖与所有对手的 pairwise PPRF 实例).
///
/// 本次 OT Setup 的 Base OT 输出在 PPRF 展开后丢弃。
/// 展开后的种子仅供本次签名使用。
///
/// 对每个对手 $j \neq i$:
/// * `as_receiver[j]`: 穿孔下标 + 重建叶子 (我作 PPRF Receiver, j 作 Sender).
/// * `as_sender[j]`: 完整叶子表 (我作 PPRF Sender, j 作 Receiver).
#[derive(Clone, Serialize, Deserialize)]
pub struct PPRFSeeds {
    pub as_receiver: HashMap<usize, PPRFReceiverOTSeed>,
    pub as_sender: HashMap<usize, PPRFSenderOTSeed>,
}

/// 签名期用于派生 $\zeta_i$ 的明文 pairwise seed (工程添加, `notes/09` 未覆盖).
///
/// 对每对 $(i, j), i < j$, 较小 id 方生成 32 字节随机数, 明文发给较大 id 方.
/// seed 本身不是秘密, 跨 keygen session 唯一即可.
///
/// 签名期双方派生
/// $v_{ij} = \mathrm{Hash}(\mathrm{seed}_{ij} \| \mathrm{sig\_id})$,
/// 进而 $\zeta_i = \sum_{j < i} v_{ji} - \sum_{j > i} v_{ij}$, 全局抵消
/// $\sum_i \zeta_i = 0$, 见 `dsg/helpers.rs::compute_zeta_i`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PairwiseSeeds {
    /// 我 (较小 id) 生成发给 j (较大 id) 的 seed, key 为 j.
    pub sent: HashMap<usize, [u8; 32]>,
    /// 我 (较大 id) 从 j (较小 id) 收到的 seed, key 为 j.
    pub rec: HashMap<usize, [u8; 32]>,
}

/// 一次签名调用内使用的辅助资料，keygen 返回的 Keystore::aux 为空。
///
/// 公钥份额本身放在 `Keystore`; 这里只装签名期 OT/PPRF 物料 + pairwise seed.
#[derive(Clone, Serialize, Deserialize)]
pub struct KeygenAux {
    pub keygen_sid: String,
    pub pprf_seeds: PPRFSeeds,
    pub seeds: PairwiseSeeds,
}

pub fn decode_keygen_aux(aux: &[u8]) -> Resultat<KeygenAux> {
    serde_pickle::from_slice(aux, DeOptions::new()).catch(
        "KeygenAuxDecodeFailed",
        "failed to decode keygen aux payload; patched OT setup is required",
    )
}

/// 2026-976 §4.5：按协议顺序绑定公开消息；不哈希双方不同的秘密 OT 输出。
/// sender/receiver 是初始化中的 PPRF 角色，签名期 SoftSpoken 的角色相反。
fn ot_setup_digest(
    sid: &str,
    sender: usize,
    receiver: usize,
    first: &EndemicOTMsg1,
    second: &EndemicOTMsg2,
    pprf: &PPRFOutput,
) -> [u8; 32] {
    let mut h = crate::hash::FramedHash::new(32).unwrap();
    h.update(b"ot/setup/v2");
    h.update(sid.as_bytes());
    h.update(&(sender as u64).to_be_bytes());
    h.update(&(receiver as u64).to_be_bytes());
    h.update(b"base-ot/receiver-message");
    for list in [&first.R0_list, &first.R1_list] {
        h.update(&(list.len() as u64).to_be_bytes());
        for point in list {
            h.update(&point.to_bytes());
        }
    }
    h.update(b"base-ot/sender-message");
    for list in [&second.ma0_list, &second.ma1_list] {
        h.update(&(list.len() as u64).to_be_bytes());
        for point in list {
            h.update(&point.to_bytes());
        }
    }
    h.update(b"pprf/sender-message");
    h.update(&(pprf.trees.len() as u64).to_be_bytes());
    for tree in &pprf.trees {
        for list in [&tree.t_left, &tree.t_right] {
            h.update(&(list.len() as u64).to_be_bytes());
            for cell in list {
                h.update(cell);
            }
        }
        h.update(&tree.tilde_t);
        h.update(&tree.tilde_s);
    }
    let mut out = [0; 32];
    h.finalize_variable(&mut out).unwrap();
    out
}

#[cfg(test)]
mod keygen_tests {
    use super::*;
    use crate::toy_messenger::ToyMessenger;
    use dashmap::DashMap;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    #[tokio::test]
    async fn keygen_rejects_an_identity_group_public_key() {
        let db = Arc::new(DashMap::new());
        let players = HashSet::from([1, 2]);
        let sid = "identity-aggregate";
        let member = |i, contribution: i32| {
            keygen(
                ToyMessenger::new(db.clone()),
                sid.into(),
                players.clone(),
                i,
                2,
                Some(contribution.into()),
                None,
            )
        };
        let (left, right) = tokio::join!(member(1, 7), member(2, -7));
        for result in [left, right] {
            assert_eq!(result.err().unwrap().get_name(), "InvalidPublicKey");
        }
    }

    #[tokio::test]
    async fn keygen_rejects_inconsistent_thresholds() {
        let db = Arc::new(DashMap::new());
        let players = HashSet::from([1, 2]);
        let sid = "inconsistent-thresholds";
        let left = ToyMessenger::new(db.clone());
        let right = ToyMessenger::new(db);
        let rounds = [left.round_counter(), right.round_counter()];
        let (first, second) = tokio::join!(
            keygen(left, sid.into(), players.clone(), 1, 1, None, None),
            keygen(right, sid.into(), players, 2, 2, None, None),
        );
        for (result, rounds) in [first, second].into_iter().zip(rounds) {
            let error = result
                .err()
                .expect("each party must reject the other's threshold");
            assert_eq!(error.get_name(), "InconsistentKeygenCommitments");
            // 两轮握手、承诺、确认；进入份额揭示会多一次交换。
            assert_eq!(rounds.load(Ordering::Relaxed), 4);
        }
    }

    #[tokio::test]
    async fn all_parties_reject_commitments_with_different_linear_coefficients() {
        let db = Arc::new(DashMap::new());
        let sid = "different-linear-coefficients";
        let constant = Point::new_gx(&Scalar::new(5));
        let mut handles = Vec::new();
        for (me, slope) in [(1, 7), (2, 11), (3, 7)] {
            let coefficients = [constant, Point::new_gx(&Scalar::new(slope))];
            let third = hash_commitment(sid, 3, &coefficients, &[0x33; 32]);
            let commitments = BTreeMap::from([(1, [0x11; 32]), (2, [0x22; 32]), (3, third)]);
            let mut ch = ToyMessenger::new(db.clone());
            handles.push(tokio::spawn(async move {
                confirm_keygen_commitments(
                    &mut ch,
                    sid,
                    me,
                    2,
                    &KeygenMode::Fresh,
                    &[0; 32],
                    &commitments,
                )
                .await
            }));
        }
        for handle in handles {
            let result = tokio::time::timeout(Duration::from_secs(5), handle)
                .await
                .expect("all parties must finish the confirmation exchange")
                .unwrap();
            assert_eq!(
                result.unwrap_err().get_name(),
                "InconsistentKeygenCommitments"
            );
        }
    }

    #[tokio::test]
    async fn confirmation_waits_for_every_party() {
        let db = Arc::new(DashMap::new());
        let commitments = BTreeMap::from([(1, [1; 32]), (2, [2; 32]), (3, [3; 32])]);
        let confirm = |me| {
            let mut ch = ToyMessenger::new(db.clone());
            let commitments = &commitments;
            async move {
                confirm_keygen_commitments(
                    &mut ch,
                    "late-confirmation",
                    me,
                    2,
                    &KeygenMode::Fresh,
                    &[0; 32],
                    commitments,
                )
                .await
            }
        };
        let first = confirm(1);
        let second = confirm(2);
        tokio::pin!(first, second);
        tokio::select! {
            _ = &mut first => panic!("party 1 finished without party 3"),
            _ = &mut second => panic!("party 2 finished without party 3"),
            _ = tokio::time::sleep(Duration::from_millis(150)) => {}
        }
        let (first, second, third) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(first, second, confirm(3))
        })
        .await
        .expect("confirmation should finish once party 3 joins");
        for result in [first, second, third] {
            result.unwrap();
        }
    }
}

#[cfg(test)]
mod batch_setup_tests {
    use super::*;
    use crate::toy_messenger::ToyMessenger;
    use dashmap::DashMap;
    use std::{sync::Arc, time::Duration};

    async fn setup_pair(
        left_sids: &[String],
        right_sids: &[String],
    ) -> (Resultat<Vec<KeygenAux>>, Resultat<Vec<KeygenAux>>) {
        let db = Arc::new(DashMap::new());
        let mut left = ToyMessenger::new(db.clone());
        let mut right = ToyMessenger::new(db);
        tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(
                ot_setup_many(&mut left, "batch-setup", left_sids, 1, &[2]),
                ot_setup_many(&mut right, "batch-setup", right_sids, 2, &[1]),
            )
        })
        .await
        .expect("both signers must finish setup")
    }

    #[tokio::test]
    async fn independent_ot_setup_for_each_batch_slot() {
        let sids = ["item/0".to_owned(), "item/1".to_owned()];
        let (left, right) = setup_pair(&sids, &sids).await;
        let left = left.unwrap();
        let right = right.unwrap();
        assert_eq!(left.len(), sids.len());
        assert_eq!(right.len(), sids.len());
        for ((a, b), sid) in left.iter().zip(&right).zip(&sids) {
            assert_eq!(&a.keygen_sid, sid);
            assert_eq!(&b.keygen_sid, sid);
            assert_eq!(a.seeds.sent[&2], b.seeds.rec[&1]);
            assert_eq!(
                a.pprf_seeds.as_sender[&2].setup_digest,
                b.pprf_seeds.as_receiver[&1].setup_digest
            );
            assert_eq!(
                b.pprf_seeds.as_sender[&1].setup_digest,
                a.pprf_seeds.as_receiver[&2].setup_digest
            );
        }
        assert_ne!(left[0].seeds.sent[&2], left[1].seeds.sent[&2]);
        for (slots, peer) in [(&left, 2), (&right, 1)] {
            assert_ne!(
                slots[0].pprf_seeds.as_sender[&peer].otp_enc_keys[0],
                slots[1].pprf_seeds.as_sender[&peer].otp_enc_keys[0]
            );
        }
    }

    #[tokio::test]
    async fn different_ot_batch_sizes_fail_at_first_exchange() {
        let sids = ["item/0".to_owned(), "item/1".to_owned()];
        let (left, right) = setup_pair(&sids, &sids[..1]).await;
        for result in [left, right] {
            assert!(
                result
                    .err()
                    .expect("inconsistent batch sizes")
                    .to_string()
                    .contains("OTSetupBatchMismatch")
            );
        }
    }
}

//! "多缺一" PPRF (SoftSpoken 扩展的种子层), 见 `04-pprf.md`.
//!
//! 输入: `KAPPA = 256` 对 base OT 密钥 ($\rho_0, \rho_1$).
//! 输出: `NUM_TREES = 64` 棵小 GGM 树, 每棵 $Q = 16$ 个叶子.
//! Sender 拿到全部 $64 \times 16$ 个叶子;
//! Receiver 拿到每棵树除一个被打孔叶子 (punctured) 之外的全部叶子.
//!
//! 论文出处: Roy 2022 "SoftSpokenOT", <https://eprint.iacr.org/2022/192.pdf>.

use crate::hash::FramedHash;

use erreur::*;
use serde::{Deserialize, Serialize};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use super::endemic_ot::{EndemicOTReceiverOutput, EndemicOTSenderKeys};

/// Sender 构造和证明 PPRF
pub fn pprf_build_and_prove(
    sid: &str,
    sender_base: &EndemicOTSenderKeys,
    sender_seed: &mut PPRFSenderOTSeed,
    pprf_output: &mut PPRFOutput,
) {
    for j in 0..NUM_TREES {
        // 公式 (first-layer)
        let mut Ti: Vec<Vec<u8>> = vec![vec![0u8; LAMBDA_C_BYTES]; SOFT_SPOKEN_Q];
        Ti[0] = sender_base.rho_0_list[j * SOFT_SPOKEN_K].clone();
        Ti[1] = sender_base.rho_1_list[j * SOFT_SPOKEN_K].clone();

        let pprf_j = &mut pprf_output.trees[j];

        for i in 1..SOFT_SPOKEN_K {
            let mut Tnext: Vec<Vec<u8>> = vec![vec![0u8; LAMBDA_C_BYTES]; SOFT_SPOKEN_Q];

            // 公式 (next-layer)
            for y in 0..(1usize << i) {
                let (left, right) = prg_expand(sid, j, i, y, &Ti[y]);
                Tnext[2 * y] = left;
                Tnext[2 * y + 1] = right;
            }

            // 公式 (correction)
            let big_idx = j * SOFT_SPOKEN_K + i;
            let mut t_left = sender_base.rho_0_list[big_idx].clone();
            let mut t_right = sender_base.rho_1_list[big_idx].clone();
            for y in 0..(1usize << i) {
                for b in 0..LAMBDA_C_BYTES {
                    t_left[b] ^= Tnext[2 * y][b];
                    t_right[b] ^= Tnext[2 * y + 1][b];
                }
            }
            pprf_j.t_left[i - 1] = t_left;
            pprf_j.t_right[i - 1] = t_right;

            Ti = Tnext;
        }

        sender_seed.otp_enc_keys[j] = Ti.clone();

        // Sender 进行 ProvePPRF, 为所有叶子生成异或承诺 和 哈希承诺.
        let mut t_tilda = vec![0u8; LAMBDA_C_BYTES * 2];
        let mut vec_s_tilda: Vec<Vec<u8>> = Vec::with_capacity(SOFT_SPOKEN_Q);
        for z in 0..SOFT_SPOKEN_Q {
            let sz_tilda = leaf_proof(sid, j, z, &Ti[z]);
            for b in 0..(LAMBDA_C_BYTES * 2) {
                t_tilda[b] ^= sz_tilda[b];
            }
            vec_s_tilda.push(sz_tilda);
        }
        pprf_j.tilde_t = t_tilda;
        pprf_j.tilde_s = aggregate_proof(sid, j, &vec_s_tilda);
    }
}

/// Receiver 重构和验证 PPRF
pub fn pprf_eval_and_verify(
    sid: &str,
    receiver_base: &EndemicOTReceiverOutput,
    pprf_output: &PPRFOutput,
    receiver_seed: &mut PPRFReceiverOTSeed,
) -> Resultat<()> {
    pprf_output.validate_shape()?;
    let mut valid = Choice::from(1);
    let mut choices = Vec::with_capacity(NUM_TREES);
    let mut keys = Vec::with_capacity(NUM_TREES);
    for (j, tree) in pprf_output.trees.iter().enumerate() {
        let base = j * SOFT_SPOKEN_K;
        let first_bit = extract_bit(&receiver_base.choice_bits, base);
        let mut nodes = vec![vec![0u8; LAMBDA_C_BYTES]; 2];
        for (index, node) in nodes.iter_mut().enumerate() {
            let known = first_bit.ct_eq(&(index as u8));
            for (out, seed) in node.iter_mut().zip(&receiver_base.otp_dec_keys[base]) {
                out.conditional_assign(seed, known);
            }
        }
        let mut hole = first_bit ^ 1;

        for level in 1..SOFT_SPOKEN_K {
            let bit = extract_bit(&receiver_base.choice_bits, base + level);
            let right_side = Choice::from(bit);
            let mut recovered = [0u8; LAMBDA_C_BYTES];
            for (b, out) in recovered.iter_mut().enumerate() {
                let correction = u8::conditional_select(
                    &tree.t_left[level - 1][b],
                    &tree.t_right[level - 1][b],
                    right_side,
                );
                *out = correction ^ receiver_base.otp_dec_keys[base + level][b];
            }

            // Expand every parent. The dummy expansion under the hole contributes zero.
            let parents = 1 << level;
            let mut children = Vec::with_capacity(2 * parents);
            for (y, parent) in nodes.iter().enumerate() {
                let known = !(y as u8).ct_eq(&hole);
                let (mut left, mut right) = prg_expand(sid, j, level, y, parent);
                for b in 0..LAMBDA_C_BYTES {
                    left[b] = u8::conditional_select(&0, &left[b], known);
                    right[b] = u8::conditional_select(&0, &right[b], known);
                    recovered[b] ^= u8::conditional_select(&left[b], &right[b], right_side);
                }
                children.push(left);
                children.push(right);
            }

            // Restore one child of the missing parent; its sibling is the next hole.
            let restored = 2 * hole + bit;
            for (z, child) in children.iter_mut().enumerate() {
                let restore = (z as u8).ct_eq(&restored);
                for (out, value) in child.iter_mut().zip(&recovered) {
                    out.conditional_assign(value, restore);
                }
            }
            nodes = children;
            hole = restored ^ 1;
        }

        let mut missing_tag = tree.tilde_t.clone();
        let mut tags = Vec::with_capacity(SOFT_SPOKEN_Q);
        for (z, leaf) in nodes.iter().enumerate() {
            let known = !(z as u8).ct_eq(&hole);
            let tag = leaf_proof(sid, j, z, leaf);
            for (out, value) in missing_tag.iter_mut().zip(&tag) {
                *out ^= u8::conditional_select(&0, value, known);
            }
            tags.push(tag);
        }
        for (z, tag) in tags.iter_mut().enumerate() {
            let is_hole = (z as u8).ct_eq(&hole);
            for (out, missing) in tag.iter_mut().zip(&missing_tag) {
                out.conditional_assign(missing, is_hole);
            }
        }
        valid &= aggregate_proof(sid, j, &tags).ct_eq(&tree.tilde_s);
        choices.push(hole);
        keys.push(nodes);
    }
    assert_throw!(bool::from(valid), "InvalidPPRFProof", "PPRF proof mismatch");
    receiver_seed.random_choices = choices;
    receiver_seed.otp_dec_keys = keys;
    Ok(())
}

// ── 协议消息和密钥类型 ──────────────────────────────────────────────────

/// 单棵 PPRF
#[derive(Clone, Serialize, Deserialize)]
// 保留现有协议类型名与公开接口。
#[allow(clippy::upper_case_acronyms)]
pub struct PPRF {
    /// 所有层在选 0 时的校正串, 详见公式 (correction).
    pub t_left: Vec<Vec<u8>>,
    /// 所有层在选 1 时的校正串, 详见公式 (correction).
    pub t_right: Vec<Vec<u8>>,
    /// Sender 对所有叶子节点的哈希承诺.
    pub tilde_s: Vec<u8>,
    /// Sender 对所有叶子节点的异或承诺.
    pub tilde_t: Vec<u8>,
}

impl Default for PPRF {
    fn default() -> Self {
        Self {
            t_left: (0..SOFT_SPOKEN_K - 1)
                .map(|_| vec![0u8; LAMBDA_C_BYTES])
                .collect(),
            t_right: (0..SOFT_SPOKEN_K - 1)
                .map(|_| vec![0u8; LAMBDA_C_BYTES])
                .collect(),
            tilde_s: vec![0u8; LAMBDA_C_BYTES * 2],
            tilde_t: vec![0u8; LAMBDA_C_BYTES * 2],
        }
    }
}

/// PPRF 网线消息: NUM_TREES 棵并行的小树, Sender -> Receiver.
#[derive(Clone, Serialize, Deserialize)]
pub struct PPRFOutput {
    pub trees: Vec<PPRF>,
}

impl PPRFOutput {
    fn validate_shape(&self) -> Resultat<()> {
        assert_throw!(
            self.trees.len() == NUM_TREES,
            "InvalidPPRFShape",
            format!("expected {NUM_TREES} PPRF trees, got {}", self.trees.len())
        );
        for (j, tree) in self.trees.iter().enumerate() {
            for (side, corrections) in [("left", &tree.t_left), ("right", &tree.t_right)] {
                assert_throw!(
                    corrections.len() == SOFT_SPOKEN_K - 1
                        && corrections.iter().all(|c| c.len() == LAMBDA_C_BYTES),
                    "InvalidPPRFShape",
                    format!("invalid {side} correction lengths at tree {j}")
                );
            }
            assert_throw!(
                tree.tilde_t.len() == 2 * LAMBDA_C_BYTES
                    && tree.tilde_s.len() == 2 * LAMBDA_C_BYTES,
                "InvalidPPRFShape",
                format!("invalid proof lengths at tree {j}")
            );
        }
        Ok(())
    }
}

impl Default for PPRFOutput {
    fn default() -> Self {
        Self {
            trees: (0..NUM_TREES).map(|_| PPRF::default()).collect(),
        }
    }
}

/// Sender 侧状态: 每棵小树的完整叶子表.
#[derive(Clone, Serialize, Deserialize)]
pub struct PPRFSenderOTSeed {
    /// 2026-976：已验证的 Base OT 与 PPRF 公开记录摘要，旧密钥资料不兼容。
    pub(crate) setup_digest: [u8; 32],
    /// `otp_enc_keys[j][y]` = 第 $j$ 棵树的第 $y$ 个叶子, LAMBDA_C_BYTES 字节.
    pub otp_enc_keys: Vec<Vec<Vec<u8>>>,
}

impl Default for PPRFSenderOTSeed {
    fn default() -> Self {
        Self {
            setup_digest: [0u8; 32],
            otp_enc_keys: (0..NUM_TREES)
                .map(|_| {
                    (0..SOFT_SPOKEN_Q)
                        .map(|_| vec![0u8; LAMBDA_C_BYTES])
                        .collect()
                })
                .collect(),
        }
    }
}

/// Receiver 侧状态: 打孔叶子下标 + 可重建的叶子表.
#[derive(Clone, Serialize, Deserialize)]
pub struct PPRFReceiverOTSeed {
    /// 2026-976：已验证的 Base OT 与 PPRF 公开记录摘要，旧密钥资料不兼容。
    pub(crate) setup_digest: [u8; 32],
    /// 每棵树的打孔叶子下标 `y^*_j ∈ [Q]`。
    pub random_choices: Vec<u8>,
    /// `otp_dec_keys[j][y]` = 第 $j$ 棵树的第 $y$ 个叶子.
    /// $y = y^*_j$ 处保留为 0 (Receiver 不知道这个叶子).
    pub otp_dec_keys: Vec<Vec<Vec<u8>>>,
}

impl Default for PPRFReceiverOTSeed {
    fn default() -> Self {
        Self {
            setup_digest: [0u8; 32],
            random_choices: vec![0u8; NUM_TREES],
            otp_dec_keys: (0..NUM_TREES)
                .map(|_| {
                    (0..SOFT_SPOKEN_Q)
                        .map(|_| vec![0u8; LAMBDA_C_BYTES])
                        .collect()
                })
                .collect(),
        }
    }
}

// ── 协议常量 + 内部辅助 ─────────────────────────────────────────────────

/// 计算安全参数 $\kappa$ (= secp256k1 标量比特数).
const LAMBDA_C: usize = 256;
const LAMBDA_C_BYTES: usize = 32;

/// 单棵小树深度 $K$.
const SOFT_SPOKEN_K: usize = 4;
/// 单棵小树叶子数 $Q = 2^K$.
const SOFT_SPOKEN_Q: usize = 1 << SOFT_SPOKEN_K;
/// 并行小树数量, $\kappa / K$.
const NUM_TREES: usize = LAMBDA_C / SOFT_SPOKEN_K;

/// 辅助函数. 从 bitvec 提取第 idx 比特.
fn extract_bit(packed: &[u8], idx: usize) -> u8 {
    (packed[idx / 8] >> (idx % 8)) & 1
}

/// PRG: 32 字节种子 -> (左孩子, 右孩子), 每个 LAMBDA_C_BYTES 字节.
/// 对应 `notes/04` 中 GGM 树的内部展开.
fn prg_expand(
    sid: &str,
    tree: usize,
    level: usize,
    node: usize,
    seed: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let out = hash!(LAMBDA_C_BYTES * 2; b"abo-pprf-prg", sid.as_bytes(), (tree as u64).to_be_bytes(),
        (level as u64).to_be_bytes(), (node as u64).to_be_bytes(), seed);
    let left = out[..LAMBDA_C_BYTES].to_vec();
    let right = out[LAMBDA_C_BYTES..].to_vec();
    (left, right)
}

/// 公式 (sz-tag)
fn leaf_proof(sid: &str, tree: usize, index: usize, leaf: &[u8]) -> Vec<u8> {
    hash!(LAMBDA_C_BYTES * 2; b"abo-pprf-proof", sid.as_bytes(), (tree as u64).to_be_bytes(), (index as u64).to_be_bytes(), leaf)
}

/// 单棵树所有 $\tilde{s}_y$ 的聚合哈希 (即 `notes/04` 中的 $\tilde s$).
fn aggregate_proof(sid: &str, tree: usize, stildas: &[Vec<u8>]) -> Vec<u8> {
    let mut h = FramedHash::new(LAMBDA_C_BYTES * 2).unwrap();
    h.update(b"abo-pprf-hash");
    h.update(sid.as_bytes());
    h.update(&(tree as u64).to_be_bytes());
    h.update(&(stildas.len() as u64).to_be_bytes());
    for s in stildas {
        h.update(s);
    }
    let mut out = vec![0u8; LAMBDA_C_BYTES * 2];
    h.finalize_variable(&mut out).unwrap();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::endemic_ot::{self, EndemicOTMsg1, EndemicOTMsg2};

    fn honest_setup(sid: &str) -> (EndemicOTReceiverOutput, PPRFSenderOTSeed, PPRFOutput) {
        // First run base OT to get matched (SenderOutput, ReceiverOutput).
        let mut msg1 = EndemicOTMsg1::default();
        let receiver = endemic_ot::round1(sid, &mut msg1);
        let mut msg2 = EndemicOTMsg2::default();
        let sender_base = endemic_ot::round2(sid, &msg1, &mut msg2).unwrap();
        let receiver_base = endemic_ot::round3(receiver, &msg2).unwrap();

        // Build PPRF as Sender.
        let mut sender_seed = PPRFSenderOTSeed::default();
        let mut pprf_out = PPRFOutput::default();
        pprf_build_and_prove(sid, &sender_base, &mut sender_seed, &mut pprf_out);
        (receiver_base, sender_seed, pprf_out)
    }

    /// 端到端正确性: Sender 构造的 PPRF 树能被 Receiver 正确打开 (除打孔叶子之外),
    /// 且 Receiver 的已知叶子等于 Sender 的对应叶子.
    #[test]
    fn test_pprf_correctness() {
        let sid = "test-pprf-session";
        let (receiver_base, sender_seed, pprf_out) = honest_setup(sid);
        // Evaluate as Receiver.
        let mut receiver_seed = PPRFReceiverOTSeed::default();
        pprf_eval_and_verify(sid, &receiver_base, &pprf_out, &mut receiver_seed).unwrap();

        // For each tree, every non-punctured leaf must match Sender's leaf.
        for j in 0..NUM_TREES {
            let y_star = receiver_seed.random_choices[j] as usize;
            for y in 0..SOFT_SPOKEN_Q {
                if y == y_star {
                    continue;
                }
                assert_eq!(
                    sender_seed.otp_enc_keys[j][y], receiver_seed.otp_dec_keys[j][y],
                    "leaf mismatch: j={}, y={}, y_star={}",
                    j, y, y_star
                );
            }
        }
    }

    #[test]
    fn reconstructs_every_puncture_position() {
        let sid = "pprf-all-positions";
        let mut sender_base = EndemicOTSenderKeys::default();
        let mut receiver_base = EndemicOTReceiverOutput {
            choice_bits: vec![0; LAMBDA_C_BYTES],
            otp_dec_keys: Vec::with_capacity(LAMBDA_C),
        };
        for idx in 0..LAMBDA_C {
            let tree = idx / SOFT_SPOKEN_K;
            let level = idx % SOFT_SPOKEN_K;
            let hole = tree % SOFT_SPOKEN_Q;
            // Follow the complement of the desired hole, most significant bit first.
            let bit = 1 ^ ((hole >> (SOFT_SPOKEN_K - 1 - level)) & 1) as u8;
            receiver_base.choice_bits[idx / 8] |= bit << (idx % 8);
            let left = vec![idx as u8; LAMBDA_C_BYTES];
            let right = vec![!idx as u8; LAMBDA_C_BYTES];
            receiver_base.otp_dec_keys.push(if bit == 0 {
                left.clone()
            } else {
                right.clone()
            });
            sender_base.rho_0_list.push(left);
            sender_base.rho_1_list.push(right);
        }
        let mut sender_seed = PPRFSenderOTSeed::default();
        let mut message = PPRFOutput::default();
        pprf_build_and_prove(sid, &sender_base, &mut sender_seed, &mut message);
        let mut receiver_seed = PPRFReceiverOTSeed::default();
        pprf_eval_and_verify(sid, &receiver_base, &message, &mut receiver_seed).unwrap();
        for tree in 0..NUM_TREES {
            let hole = tree % SOFT_SPOKEN_Q;
            assert_eq!(receiver_seed.random_choices[tree] as usize, hole);
            for (z, leaf) in receiver_seed.otp_dec_keys[tree].iter().enumerate() {
                if z == hole {
                    assert_eq!(leaf, &[0u8; LAMBDA_C_BYTES]);
                } else {
                    assert_eq!(leaf, &sender_seed.otp_enc_keys[tree][z]);
                }
            }
        }
    }

    #[test]
    fn malformed_shapes_are_rejected_before_seed_writes() {
        // Check both length boundaries independently for each variable-length field.
        fn check_sizes<T: Default>(
            valid: &PPRFOutput,
            select: impl Fn(&mut PPRFOutput) -> &mut Vec<T>,
            check: &impl Fn(&PPRFOutput),
        ) {
            for delta in [-1, 1] {
                let mut message = valid.clone();
                let field = select(&mut message);
                field.resize_with(field.len().checked_add_signed(delta).unwrap(), T::default);
                check(&message);
            }
        }

        let sid = "test-pprf-shape";
        let (base, _, valid) = honest_setup(sid);
        let last = NUM_TREES - 1;
        let layer = SOFT_SPOKEN_K - 2;
        let mut initial = PPRFReceiverOTSeed::default();
        initial.random_choices.fill(u8::MAX);
        let check = |message: &PPRFOutput| {
            let mut output = initial.clone();
            let error = pprf_eval_and_verify(sid, &base, message, &mut output).unwrap_err();
            assert_eq!(error.get_name(), "InvalidPPRFShape");
            assert_eq!(output.random_choices, initial.random_choices);
            assert_eq!(output.otp_dec_keys, initial.otp_dec_keys);
            assert_eq!(output.setup_digest, initial.setup_digest);
        };
        check_sizes(&valid, |m| &mut m.trees, &check);
        check_sizes(&valid, |m| &mut m.trees[last].t_left, &check);
        check_sizes(&valid, |m| &mut m.trees[last].t_right, &check);
        check_sizes(&valid, |m| &mut m.trees[last].t_left[layer], &check);
        check_sizes(&valid, |m| &mut m.trees[last].t_right[layer], &check);
        check_sizes(&valid, |m| &mut m.trees[last].tilde_s, &check);
        check_sizes(&valid, |m| &mut m.trees[last].tilde_t, &check);
    }

    #[test]
    fn well_shaped_message_still_requires_a_valid_proof() {
        let sid = "test-pprf-proof";
        let (base, _, mut message) = honest_setup(sid);
        message.trees[NUM_TREES - 1].tilde_s[0] ^= 1;
        let mut output = PPRFReceiverOTSeed::default();
        output.random_choices.fill(u8::MAX);
        let before = output.clone();
        let error = pprf_eval_and_verify(sid, &base, &message, &mut output).unwrap_err();
        assert_eq!(error.get_name(), "InvalidPPRFProof");
        assert_eq!(output.random_choices, before.random_choices);
        assert_eq!(output.otp_dec_keys, before.otp_dec_keys);
    }
}

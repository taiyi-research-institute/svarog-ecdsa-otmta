//! Endemic OT. 见 `notes/03-endemic-ot.md`.
//!
//! 一次调用并行执行 `KAPPA = 256` 个 1-2 OT, 对每个实例:
//! * Receiver 持选择位 $w\in\{0,1\}$, 拿到密钥 $\rho_w$;
//! * Sender 同时拿到 $(\rho_0, \rho_1)$, 但学不到 $w$.
//!
//! 论文出处: Masny–Rindal, "Endemic OT", Fig.8,
//! <https://eprint.iacr.org/2019/706.pdf>.

use curve_abstract::{TrCurve, TrPoint, TrScalar};
use erreur::*;
use k256::elliptic_curve::{
    hash2curve::{ExpandMsgXmd, GroupDigest},
    sec1::ToEncodedPoint,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::{Choice, ConditionallySelectable};
use svarog_secp256k1::{Point, Scalar, Secp256k1};

use crate::rng::fill_random;

/// Receiver 对每个 Endemic OT 实例,
/// * 生成并保存选择位 $w$ 和 盲化标量 $t_b$;
/// * 发送 Msg1 = $(R_0, R_1)$, 恰有一个是 $R_w$, 另一个是 $R_{1-w}$.
pub fn round1(sid: &str, ret_msg1: &mut EndemicOTMsg1) -> EndemicOTRound1 {
    ret_msg1.R0_list = Vec::with_capacity(KAPPA);
    ret_msg1.R1_list = Vec::with_capacity(KAPPA);

    let mut choices = vec![0u8; KAPPA_BYTES];
    fill_random(&mut choices);
    let blind_terms: Vec<Scalar> = (0..KAPPA).map(|_| Scalar::new_rand()).collect();

    for (idx, blind) in blind_terms.iter().enumerate() {
        let mut nonce = [0u8; 32];
        fill_random(&mut nonce);
        let choice = Choice::from(extract_bit(&choices, idx));
        let (r0, r1) = receiver_points(sid, idx, &nonce, &Point::new_gx(blind), choice);
        ret_msg1.R0_list.push(r0);
        ret_msg1.R1_list.push(r1);
    }

    EndemicOTRound1 {
        sid: sid.to_owned(),
        choices,
        blind_terms,
    }
}

fn select_encoding<const N: usize>(zero: &[u8], one: &[u8], choice: Choice) -> [u8; N] {
    <[u8; N]>::conditional_select(
        zero.try_into().expect("fixed-width OT encoding"),
        one.try_into().expect("fixed-width OT encoding"),
        choice,
    )
}

fn receiver_points(
    sid: &str,
    idx: usize,
    nonce: &[u8; 32],
    base: &Point,
    choice: Choice,
) -> (Point, Point) {
    // MR19 Fig. 8 uses the other branch's point for the mask. Evaluate both
    // possibilities before selecting the two public encodings for Msg1.
    let sample0 = ot_point(SAMPLE_DST, sid, idx, 0, nonce).to_bytes();
    let sample1 = ot_point(SAMPLE_DST, sid, idx, 1, nonce).to_bytes();
    let masked0 = base
        .sub(&ot_point(MASK_DST, sid, idx, 0, &sample1))
        .to_bytes();
    let masked1 = base
        .sub(&ot_point(MASK_DST, sid, idx, 1, &sample0))
        .to_bytes();
    let r0 = select_encoding::<33>(&masked0, &sample0, choice);
    let r1 = select_encoding::<33>(&sample1, &masked1, choice);
    (
        Point::new_from_bytes(&r0).expect("valid public OT point"),
        Point::new_from_bytes(&r1).expect("valid public OT point"),
    )
}

// ════════════════════════════════════════════════
// Sender (无状态)
// ════════════════════════════════════════════════

/// Sender 对每个 Endemic OT 实例,
///
/// * 接收 $R_0, R_1$,
/// * 生成并发送消息 $M_{a,0}, M_{a,1}$,
/// * 生成并保存密钥 $\rho_0, \rho_1$.
pub fn round2(
    sid: &str,
    msg1: &EndemicOTMsg1,
    msg2: &mut EndemicOTMsg2,
) -> Resultat<EndemicOTSenderKeys> {
    assert_throw!(
        msg1.R0_list.len() == KAPPA && msg1.R1_list.len() == KAPPA,
        "EndemicOTMsg1LengthMismatch",
        format!(
            "expected {} entries in Msg1, got R0_list: {}, R1_list: {}",
            KAPPA,
            msg1.R0_list.len(),
            msg1.R1_list.len()
        )
    );

    msg2.ma0_list = Vec::with_capacity(KAPPA);
    msg2.ma1_list = Vec::with_capacity(KAPPA);
    let mut rho_0_list = Vec::with_capacity(KAPPA);
    let mut rho_1_list = Vec::with_capacity(KAPPA);

    for idx in 0..KAPPA {
        let r_0 = &msg1.R0_list[idx];
        let r_1 = &msg1.R1_list[idx];

        let Mb0 = r_0.add(&ot_point(MASK_DST, sid, idx, 0, &r_1.to_bytes()));
        let Mb1 = r_1.add(&ot_point(MASK_DST, sid, idx, 1, &r_0.to_bytes()));

        let ta0 = Scalar::new_rand();
        let ta1 = Scalar::new_rand();

        let m_a_0 = Point::new_gx(&ta0);
        let m_a_1 = Point::new_gx(&ta1);
        msg2.ma0_list.push(m_a_0);
        msg2.ma1_list.push(m_a_1);

        let rho_0 = hash!(
            KAPPA_BYTES;
            b"endemic-ot-seed",
            sid.as_bytes(),
            endemic_ot_idx(idx).to_be_bytes(),
            Mb0.mul_x(&ta0).to_bytes()
        );
        let rho_1 = hash!(
            KAPPA_BYTES;
            b"endemic-ot-seed",
            sid.as_bytes(),
            endemic_ot_idx(idx).to_be_bytes(),
            Mb1.mul_x(&ta1).to_bytes()
        );

        rho_0_list.push(rho_0);
        rho_1_list.push(rho_1);
    }

    Ok(EndemicOTSenderKeys {
        rho_0_list,
        rho_1_list,
    })
}

/// Receiver 对每个 Endemic OT 实例,
/// * 计算并保存密钥 $\rho_w$;
/// * 保存选择位 $w$ 以供后续 PPRF 使用.
pub fn round3(state: EndemicOTRound1, msg2: &EndemicOTMsg2) -> Resultat<EndemicOTReceiverOutput> {
    assert_throw!(
        msg2.ma0_list.len() == KAPPA && msg2.ma1_list.len() == KAPPA,
        "EndemicOTMsg2LengthMismatch",
        format!(
            "expected {} entries in each Msg2 list, got ma0: {}, ma1: {}",
            KAPPA,
            msg2.ma0_list.len(),
            msg2.ma1_list.len()
        )
    );

    let mut otp_dec_keys = Vec::with_capacity(KAPPA);
    for idx in 0..KAPPA {
        let choice = Choice::from(extract_bit(&state.choices, idx));
        let derive = |point: &Point| {
            hash!(
                KAPPA_BYTES;
                b"endemic-ot-seed",
                state.sid.as_bytes(),
                endemic_ot_idx(idx).to_be_bytes(),
                point.mul_x(&state.blind_terms[idx]).to_bytes()
            )
        };
        let rho0 = derive(&msg2.ma0_list[idx]);
        let rho1 = derive(&msg2.ma1_list[idx]);
        otp_dec_keys.push(select_encoding::<KAPPA_BYTES>(&rho0, &rho1, choice).to_vec());
    }

    Ok(EndemicOTReceiverOutput {
        choice_bits: state.choices,
        otp_dec_keys,
    })
}

// ── 协议消息和密钥类型 ──────────────────────────────────────────────────

/// Endemic OT 第一条消息 (Receiver -> Sender). 对每个 idx 携带 $(R_0, R_1)$.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct EndemicOTMsg1 {
    pub(crate) R0_list: Vec<Point>,
    pub(crate) R1_list: Vec<Point>,
}

/// Endemic OT 第二条消息 (Sender -> Receiver). 对每个 idx 携带 $M_{a,0}, M_{a,1}$.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct EndemicOTMsg2 {
    pub(crate) ma0_list: Vec<Point>,
    pub(crate) ma1_list: Vec<Point>,
}

/// Sender 输出: KAPPA 对加密密钥 $(\rho_0, \rho_1)$, 按 idx 平铺成两个并列向量.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct EndemicOTSenderKeys {
    pub rho_0_list: Vec<Vec<u8>>,
    pub rho_1_list: Vec<Vec<u8>>,
}

/// Receiver 输出: KAPPA 个选择位 + KAPPA 个解密密钥 $\rho_w$.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct EndemicOTReceiverOutput {
    pub choice_bits: Vec<u8>,
    pub otp_dec_keys: Vec<Vec<u8>>,
}

/// Receiver 中间状态. `round1` 创建并产出 Msg1; 收到 Msg2 后传给 `round3` 完成.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct EndemicOTRound1 {
    sid: String,
    choices: Vec<u8>,
    blind_terms: Vec<Scalar>,
}

// ── 协议常量 + 内部辅助 ─────────────────────────────────────────────────

/// 安全参数: 并行执行 KAPPA 个 OT 实例 (= secp256k1 标量比特数).
const KAPPA: usize = 256;

/// KAPPA 对应的字节数.
const KAPPA_BYTES: usize = 32;

fn endemic_ot_idx(idx: usize) -> u16 {
    debug_assert!(idx <= u16::MAX as usize);
    idx as u16
}

/// 从字节数组里取出第 `idx` 比特.
fn extract_bit(packed: &[u8], idx: usize) -> u8 {
    (packed[idx / 8] >> (idx % 8)) & 1
}

// 协议版本、用途及 RFC 9380 套件分离。sid 在 OT 初始化时已绑定双方角色和方向。
const MASK_DST: &[u8] = b"SVAROG-EndemicOT-v1-Mask-secp256k1_XMD:SHA-256_SSWU_RO_";
const SAMPLE_DST: &[u8] = b"SVAROG-EndemicOT-v1-Sample-secp256k1_XMD:SHA-256_SSWU_RO_";

fn ot_point(dst: &[u8], sid: &str, idx: usize, branch: u16, value: &[u8]) -> Point {
    // 变长字段有显式长度，槽号及分支各占两个字节。
    let fields: &[&[u8]] = &[
        &(sid.len() as u64).to_be_bytes(),
        sid.as_bytes(),
        &endemic_ot_idx(idx).to_be_bytes(),
        &branch.to_be_bytes(),
        &(value.len() as u64).to_be_bytes(),
        value,
    ];
    hash_to_curve(fields, dst)
}

fn hash_to_curve(fields: &[&[u8]], dst: &[u8]) -> Point {
    let group_point = k256::Secp256k1::hash_from_bytes::<ExpandMsgXmd<Sha256>>(fields, &[dst])
        .expect("RFC 9380 suite has fixed output length and nonempty DST");
    let encoded = group_point.to_affine().to_encoded_point(true);
    if encoded.is_identity() {
        return *Secp256k1::identity();
    }
    Point::new_from_bytes(encoded.as_bytes()).expect("k256 produced a valid secp256k1 point")
}

// ════════════════════════════════════════════════
// Tests
// ════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiver_points_match_both_wire_branches() {
        let sid = "receiver-points";
        let idx = 23;
        let nonce = [42; 32];
        let base = Secp256k1::generator();
        for w in [0u8, 1] {
            let sample = ot_point(SAMPLE_DST, sid, idx, u16::from(1 - w), &nonce);
            let masked = base.sub(&ot_point(
                MASK_DST,
                sid,
                idx,
                u16::from(w),
                &sample.to_bytes(),
            ));
            let expected = if w == 0 {
                (masked, sample)
            } else {
                (sample, masked)
            };
            assert_eq!(
                receiver_points(sid, idx, &nonce, base, Choice::from(w)),
                expected
            );
        }
    }

    /// 正确性测试: Receiver 的 $\rho_w$ 必须等于 Sender 的 $\rho_w$.
    #[test]
    fn test_endemic_ot_correctness() {
        let sid = "test-endemic-ot-session";

        let mut msg1 = EndemicOTMsg1::default();
        let receiver = round1(sid, &mut msg1);

        let mut msg2 = EndemicOTMsg2::default();
        let sender_output = round2(sid, &msg1, &mut msg2).unwrap();

        let receiver_output = round3(receiver, &msg2).unwrap();

        for idx in 0..KAPPA {
            let w = extract_bit(&receiver_output.choice_bits, idx);
            let sender_rho = if w == 0 {
                &sender_output.rho_0_list[idx]
            } else {
                &sender_output.rho_1_list[idx]
            };
            assert_eq!(
                sender_rho, &receiver_output.otp_dec_keys[idx],
                "OT key mismatch: idx={}, w={}",
                idx, w
            );
        }
    }

    #[test]
    fn rfc9380_secp256k1_vectors() {
        // RFC 9380, Appendix J.8.1. SEC1 前缀取自向量中 P.y 的奇偶性。
        let dst = b"QUUX-V01-CS02-with-secp256k1_XMD:SHA-256_SSWU_RO_";
        let q128 = format!("q128_{}", "q".repeat(128));
        let a512 = format!("a512_{}", "a".repeat(512));
        let vectors: &[(&[u8], &str)] = &[
            (
                b"",
                "03c1cae290e291aee617ebaef1be6d73861479c48b841eaba9b7b5852ddfeb1346",
            ),
            (
                b"abc",
                "023377e01eab42db296b512293120c6cee72b6ecf9f9205760bd9ff11fb3cb2c4b",
            ),
            (
                b"abcdef0123456789",
                "02bac54083f293f1fe08e4a70137260aa90783a5cb84d3f35848b324d0674b0e3a",
            ),
            (
                q128.as_bytes(),
                "03e2167bc785333a37aa562f021f1e881defb853839babf52a7f72b102e41890e9",
            ),
            (
                a512.as_bytes(),
                "02e3c8d35aaaf0b9b647e88a0a0a7ee5d5bed5ad38238152e4e6fd8c1f8cb7c998",
            ),
        ];
        for &(msg, expected) in vectors {
            let encoded: String = hash_to_curve(&[msg], dst)
                .to_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            assert_eq!(encoded, expected);
        }
    }

    #[test]
    fn point_hash_binds_role_and_instance() {
        let input = Secp256k1::generator().to_bytes();
        let reference = ot_point(MASK_DST, "s=1/r=2", 3, 0, &input);
        for other in [
            ot_point(SAMPLE_DST, "s=1/r=2", 3, 0, &input),
            ot_point(MASK_DST, "s=2/r=1", 3, 0, &input),
            ot_point(MASK_DST, "s=1/r=2", 4, 0, &input),
            ot_point(MASK_DST, "s=1/r=2", 3, 1, &input),
            ot_point(MASK_DST, "s=1/r=2", 3, 0, &reference.to_bytes()),
        ] {
            assert_ne!(reference, other);
        }
    }

    #[test]
    fn opposite_branch_sampler_covers_both_point_signs() {
        let mut signs = [false; 2];
        for seed in 0..32 {
            let point = ot_point(SAMPLE_DST, "sampler-test", 0, 0, &[seed; 32]);
            match point.to_bytes()[0] {
                0x02 => signs[0] = true,
                0x03 => signs[1] = true,
                _ => panic!("expected a compressed affine test point"),
            }
        }
        assert_eq!(signs, [true, true]);
    }
}

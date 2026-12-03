//! 协议哈希编码 v2：每个参数为 u64 大端长度与原始字节，连续参数可唯一解析。
//! 每次 update 是一个完整参数；列表须先写元素个数，嵌套列表逐层写长度。

use blake2::{
    Blake2bVarCore,
    digest::{
        InvalidOutputSize, Output,
        block_api::{Buffer, UpdateCore, VariableOutputCore},
    },
};

#[derive(Clone)]
pub(crate) struct FramedHash {
    core: Blake2bVarCore,
    buffer: Buffer<Blake2bVarCore>,
    output_len: usize,
}

impl FramedHash {
    pub(crate) fn new(size: usize) -> Result<Self, InvalidOutputSize> {
        let mut h = Self {
            core: Blake2bVarCore::new(size)?,
            buffer: Default::default(),
            output_len: size,
        };
        h.update(b"svarog-ecdsa-otmta/hash/v2");
        h.update(&(size as u64).to_be_bytes());
        Ok(h)
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        let length = u64::try_from(bytes.len())
            .expect("argument too large")
            .to_be_bytes();
        for input in [&length[..], bytes] {
            self.buffer
                .digest_blocks(input, |blocks| self.core.update_blocks(blocks));
        }
    }

    pub(crate) fn finalize_variable(mut self, out: &mut [u8]) -> Result<(), InvalidOutputSize> {
        if out.len() != self.output_len {
            return Err(InvalidOutputSize);
        }
        // BLAKE2b encodes the requested length in its initial state, and emits the leftmost bytes.
        let mut full = Output::<Blake2bVarCore>::default();
        self.core
            .finalize_variable_core(&mut self.buffer, &mut full);
        out.copy_from_slice(&full[..self.output_len]);
        Ok(())
    }
}

/// 首个参数须为域分离标签；每个参数单独编码边界。
macro_rules! hash {
    ($nbytes:expr; $($arg:expr),+ $(,)?) => {{
        let mut out = vec![0u8; $nbytes];
        let mut h = $crate::hash::FramedHash::new(out.len()).unwrap();
        $(
            let bytes = $arg;
            h.update(bytes.as_ref());
        )+
        h.finalize_variable(&mut out).unwrap();
        out
    }};
}

/// 将随机预言机输出拒绝采样为均匀 secp256k1 标量，避免直接模约减的偏差。
pub(crate) fn scalar(domain: &[u8], args: &[&[u8]]) -> svarog_secp256k1::Scalar {
    protocol_scalar(ScalarCandidates::new(domain, args).sample())
}

/// hash/v2 密钥派生共用同一个参数前缀；最后一个参数为大端重试计数。
pub(crate) struct ScalarCandidates(FramedHash);

impl ScalarCandidates {
    pub(crate) fn new(domain: &[u8], args: &[&[u8]]) -> Self {
        let mut prefix = FramedHash::new(32).unwrap();
        prefix.update(domain);
        prefix.update(&(args.len() as u64).to_be_bytes());
        for arg in args {
            prefix.update(arg);
        }
        Self(prefix)
    }

    fn digest(&self, counter: u64) -> k256::FieldBytes {
        let mut h = self.0.clone();
        h.update(&counter.to_be_bytes());
        let mut bytes = k256::FieldBytes::default();
        h.finalize_variable(&mut bytes).unwrap();
        bytes
    }

    /// 公共输入或发送端可按 hash/v2 继续重试，直到首个规范标量。
    pub(crate) fn sample(&self) -> k256::Scalar {
        use k256::{Scalar, elliptic_curve::PrimeField};
        for counter in 0..=u64::MAX {
            let candidate = Scalar::from_repr(self.digest(counter));
            if bool::from(candidate.is_some()) {
                return candidate.unwrap_or(Scalar::ZERO);
            }
        }
        unreachable!("scalar rejection counter exhausted")
    }

    /// 接收端派生已选 OT 种子时固定计算两个候选，只在整批校验时公开失败。
    pub(crate) fn first_pair(&self) -> subtle::CtOption<k256::Scalar> {
        first_canonical(self.digest(0), self.digest(1))
    }
}

fn first_canonical(a: k256::FieldBytes, b: k256::FieldBytes) -> subtle::CtOption<k256::Scalar> {
    use k256::{Scalar, elliptic_curve::PrimeField};
    let first = Scalar::from_repr(a);
    let second = Scalar::from_repr(b);
    first.or_else(|| second)
}

/// Convert a field element to the project scalar using its canonical 32-byte encoding.
pub(crate) fn protocol_scalar(value: k256::Scalar) -> svarog_secp256k1::Scalar {
    use curve_abstract::TrScalar;
    svarog_secp256k1::Scalar::new_from_bytes(&value.to_bytes())
}

#[cfg(test)]
mod tests {
    use curve_abstract::{TrCurve, TrPoint};
    use svarog_secp256k1::Secp256k1;

    #[test]
    fn test_hash_macros_accept_mixed_inputs() {
        let sid = "test-hash-macro";
        let sid_owned = sid.to_string();
        let point = *Secp256k1::generator();

        let digest_a = hash!(
            32;
            b"endemic-ot-seed",
            7u16.to_be_bytes(),
            sid.as_bytes(),
            point.to_bytes(),
            b"tag",
            [1u8, 2, 3],
            vec![4u8, 5, 6]
        );
        let digest_b = hash!(
            32;
            b"endemic-ot-seed",
            7u16.to_be_bytes(),
            sid_owned.as_bytes(),
            point.clone().to_bytes(),
            b"tag",
            [1u8, 2, 3],
            vec![4u8, 5, 6]
        );
        assert_eq!(digest_a, digest_b);
    }
}

#[cfg(test)]
mod framing_tests {
    use super::*;

    #[test]
    fn argument_boundaries_are_unambiguous() {
        assert_ne!(
            hash!(32; b"test", b"ab", b"c"),
            hash!(32; b"test", b"a", b"bc")
        );
        assert_ne!(
            hash!(32; b"test", b"a|", b"b"),
            hash!(32; b"test", b"a", b"|b")
        );
        assert_ne!(hash!(32; b"test", b"a"), hash!(32; b"test", b"a", b""));
        assert_ne!(hash!(32; b"test", b"", b"a"), hash!(32; b"test", b"a", b""));
        assert_ne!(
            hash!(32; b"test", [0, 1], [2]),
            hash!(32; b"test", [0], [1, 2])
        );
    }

    #[test]
    fn fixed_pair_accepts_first_canonical_candidate_or_rejects_both() {
        let invalid = [0xff; 32].into();
        let zero = k256::Scalar::ZERO.to_bytes();
        let one = k256::Scalar::ONE.to_bytes();
        assert_eq!(first_canonical(zero, one).unwrap(), k256::Scalar::ZERO);
        assert_eq!(first_canonical(invalid, one).unwrap(), k256::Scalar::ONE);
        assert!(bool::from(first_canonical(invalid, invalid).is_none()));
    }

    #[test]
    fn ot_seed_scalar_matches_hash_v2_encoding() {
        use curve_abstract::TrScalar;
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let candidates = ScalarCandidates::new(
            b"dsg/softspoken/expand",
            &[
                b"test-sid",
                &11u64.to_be_bytes(),
                &seed,
                &3u64.to_be_bytes(),
                &0u64.to_be_bytes(),
            ],
        );
        let result = candidates.sample();
        assert_eq!(candidates.first_pair().unwrap(), result);
        assert_eq!(
            crate::dsg::softspoken_ot::expand_seed("test-sid", 11, &seed, 3)[0],
            result.to_bytes()[..]
        );
        assert_eq!(
            protocol_scalar(result).to_bytes(),
            [
                0x2f, 0xf8, 0xf0, 0xa4, 0xc6, 0x81, 0xb8, 0xcc, 0xc6, 0x41, 0xbc, 0x1d, 0x40, 0x37,
                0x05, 0x05, 0x1c, 0x9c, 0xcb, 0x7a, 0xe3, 0xd2, 0x6d, 0x71, 0x2a, 0x25, 0x1c, 0x9f,
                0x82, 0x1f, 0xef, 0xe3
            ]
        );
    }

    #[test]
    fn encoding_matches_explicit_length_prefixes() {
        use blake2::{Blake2b256, Digest};
        let mut raw = Blake2b256::new();
        for field in [
            b"svarog-ecdsa-otmta/hash/v2".as_slice(),
            &32u64.to_be_bytes(),
            b"tag",
            b"a",
            b"bc",
        ] {
            raw.update((field.len() as u64).to_be_bytes());
            raw.update(field);
        }
        assert_eq!(hash!(32; b"tag", b"a", b"bc"), raw.finalize().as_slice());
    }

    #[test]
    fn variable_output_matches_hash_v2_across_blake2b_blocks() {
        use sha2::{Digest, Sha256};
        let payload: Vec<u8> = (0..=255).collect();
        let mut checksum = Sha256::new();
        for len in 1..=64 {
            checksum.update(hash!(len; b"test/hash-v2", &payload));
        }
        // SHA-256 of the 64 framed digests, independently generated with Python hashlib.blake2b.
        assert_eq!(
            checksum.finalize().as_slice(),
            &[
                0x62, 0xc6, 0x7d, 0x8b, 0x34, 0xa6, 0x48, 0x75, 0x80, 0x57, 0x8d, 0x4d, 0xb0, 0xa4,
                0xe6, 0x2a, 0x3d, 0xb2, 0x73, 0x47, 0xe3, 0x4d, 0x78, 0x08, 0x61, 0x47, 0x77, 0x24,
                0x2d, 0xed, 0x7a, 0x2a,
            ]
        );
    }
}

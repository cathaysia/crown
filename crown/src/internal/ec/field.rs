//! Pure-stack, zero-allocation, constant-time fixed-width elliptic curve field,
//! scalar, and group arithmetic for NIST P-256, P-384, P-521, and SM2-P-256.
//!
//! All field elements, scalars, affine points, and Jacobian points live on the
//! stack in fixed-width `[u64; MAX_LIMBS]` arrays (`MAX_LIMBS = 9`, covering up
//! to 576 bits: P-256/SM2 = 4 limbs, P-384 = 6 limbs, P-521 = 9 limbs) with no
//! heap allocation (`alloc`) and no `unsafe` code.

use crate::error::{CryptoError, CryptoResult};
use crate::internal::ec::CurveId;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// Maximum number of 64-bit little-endian limbs needed across supported curves
/// (P-256/SM2: 4, P-384: 6, P-521: 9).
pub(crate) const MAX_LIMBS: usize = 9;

/// Maximum coordinate / scalar width in bytes across supported curves (P-521).
pub(crate) const MAX_FIELD_BYTES: usize = 66;

/// Maximum byte length of a canonical DER-encoded ECDSA/SM2 signature across
/// supported curves (P-521: `3 + 2 * (2 + 1 + 66) = 141 <= 144`).
pub(crate) const MAX_DER_SIG_LEN: usize = 144;

/// Fixed-width unsigned integer stored as little-endian 64-bit limbs.
/// Limbs at indices `>= active_limbs` are kept zero.
pub(crate) type Limbs = [u64; MAX_LIMBS];

/// Precomputed modular arithmetic parameters for an odd modulus `m`.
///
/// Montgomery domain uses `R = 2^(64 * limbs)`:
/// - `m * m_inv ≡ -1 (mod 2^64)`
/// - `r = R mod m`
/// - `r2 = R^2 mod m`
/// - `m_minus_2 = m - 2`
#[derive(Clone, Copy, Debug)]
pub(crate) struct ModParams {
    pub limbs: usize,
    pub byte_len: usize,
    pub bit_len: usize,
    pub m: Limbs,
    pub m_inv: u64,
    pub r: Limbs,
    pub r2: Limbs,
    pub m_minus_2: Limbs,
}

/// Compile-time curve parameters for short-Weierstrass prime curves
/// `y^2 = x^3 + a*x + b (mod p)` with `p ≡ 3 (mod 4)`.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct StaticCurve {
    pub id: Option<CurveId>,
    pub field: ModParams,
    pub scalar: ModParams,
    pub a: Limbs,
    pub b: Limbs,
    pub a_domain: Limbs,
    pub b_domain: Limbs,
    pub gx: Limbs,
    pub gy: Limbs,
    pub gx_domain: Limbs,
    pub gy_domain: Limbs,
    pub sqrt_exp: Limbs,
    pub sqrt_exp_bits: usize,
    pub fast_p521: bool,
}

/// NIST P-256 / secp256r1 (FIPS 186-4 D.1.2.3).
pub(crate) const P256: StaticCurve = StaticCurve {
    id: Some(CurveId::P256),
    field: ModParams {
        limbs: 4,
        byte_len: 32,
        bit_len: 256,
        m: [
            0xffff_ffff_ffff_ffff,
            0x0000_0000_ffff_ffff,
            0x0000_0000_0000_0000,
            0xffff_ffff_0000_0001,
            0,
            0,
            0,
            0,
            0,
        ],
        m_inv: 0x0000_0000_0000_0001,
        r: [
            0x0000_0000_0000_0001,
            0xffff_ffff_0000_0000,
            0xffff_ffff_ffff_ffff,
            0x0000_0000_ffff_fffe,
            0,
            0,
            0,
            0,
            0,
        ],
        r2: [
            0x0000_0000_0000_0003,
            0xffff_fffb_ffff_ffff,
            0xffff_ffff_ffff_fffe,
            0x0000_0004_ffff_fffd,
            0,
            0,
            0,
            0,
            0,
        ],
        m_minus_2: [
            0xffff_ffff_ffff_fffd,
            0x0000_0000_ffff_ffff,
            0x0000_0000_0000_0000,
            0xffff_ffff_0000_0001,
            0,
            0,
            0,
            0,
            0,
        ],
    },
    scalar: ModParams {
        limbs: 4,
        byte_len: 32,
        bit_len: 256,
        m: [
            0xf3b9_cac2_fc63_2551,
            0xbce6_faad_a717_9e84,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_0000_0000,
            0,
            0,
            0,
            0,
            0,
        ],
        m_inv: 0xccd1_c8aa_ee00_bc4f,
        r: [
            0x0c46_353d_039c_daaf,
            0x4319_0552_58e8_617b,
            0x0000_0000_0000_0000,
            0x0000_0000_ffff_ffff,
            0,
            0,
            0,
            0,
            0,
        ],
        r2: [
            0x8324_4c95_be79_eea2,
            0x4699_799c_49bd_6fa6,
            0x2845_b239_2b6b_ec59,
            0x66e1_2d94_f3d9_5620,
            0,
            0,
            0,
            0,
            0,
        ],
        m_minus_2: [
            0xf3b9_cac2_fc63_254f,
            0xbce6_faad_a717_9e84,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_0000_0000,
            0,
            0,
            0,
            0,
            0,
        ],
    },
    a: [
        0xffff_ffff_ffff_fffc,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_ffff_0000_0001,
        0,
        0,
        0,
        0,
        0,
    ],
    b: [
        0x3bce_3c3e_27d2_604b,
        0x651d_06b0_cc53_b0f6,
        0xb3eb_bd55_7698_86bc,
        0x5ac6_35d8_aa3a_93e7,
        0,
        0,
        0,
        0,
        0,
    ],
    a_domain: [
        0xffff_ffff_ffff_fffc,
        0x0000_0003_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_fffc_0000_0004,
        0,
        0,
        0,
        0,
        0,
    ],
    b_domain: [
        0xd89c_df62_29c4_bddf,
        0xacf0_05cd_7884_3090,
        0xe5a2_20ab_f721_2ed6,
        0xdc30_061d_0487_4834,
        0,
        0,
        0,
        0,
        0,
    ],
    gx: [
        0xf4a1_3945_d898_c296,
        0x7703_7d81_2deb_33a0,
        0xf8bc_e6e5_63a4_40f2,
        0x6b17_d1f2_e12c_4247,
        0,
        0,
        0,
        0,
        0,
    ],
    gy: [
        0xcbb6_4068_37bf_51f5,
        0x2bce_3357_6b31_5ece,
        0x8ee7_eb4a_7c0f_9e16,
        0x4fe3_42e2_fe1a_7f9b,
        0,
        0,
        0,
        0,
        0,
    ],
    gx_domain: [
        0x79e7_30d4_18a9_143c,
        0x75ba_95fc_5fed_b601,
        0x79fb_732b_7762_2510,
        0x1890_5f76_a537_55c6,
        0,
        0,
        0,
        0,
        0,
    ],
    gy_domain: [
        0xddf2_5357_ce95_560a,
        0x8b4a_b8e4_ba19_e45c,
        0xd2e8_8688_dd21_f325,
        0x8571_ff18_2588_5d85,
        0,
        0,
        0,
        0,
        0,
    ],
    sqrt_exp: [
        0x0000_0000_0000_0000,
        0x0000_0000_4000_0000,
        0x4000_0000_0000_0000,
        0x3fff_ffff_c000_0000,
        0,
        0,
        0,
        0,
        0,
    ],
    sqrt_exp_bits: 254,
    fast_p521: false,
};

/// NIST P-384 / secp384r1 (FIPS 186-4 D.1.2.4).
pub(crate) const P384: StaticCurve = StaticCurve {
    id: Some(CurveId::P384),
    field: ModParams {
        limbs: 6,
        byte_len: 48,
        bit_len: 384,
        m: [
            0x0000_0000_ffff_ffff,
            0xffff_ffff_0000_0000,
            0xffff_ffff_ffff_fffe,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0,
            0,
            0,
        ],
        m_inv: 0x0000_0001_0000_0001,
        r: [
            0xffff_ffff_0000_0001,
            0x0000_0000_ffff_ffff,
            0x0000_0000_0000_0001,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        r2: [
            0xffff_fffe_0000_0001,
            0x0000_0002_0000_0000,
            0xffff_fffe_0000_0000,
            0x0000_0002_0000_0000,
            0x0000_0000_0000_0001,
            0,
            0,
            0,
            0,
        ],
        m_minus_2: [
            0x0000_0000_ffff_fffd,
            0xffff_ffff_0000_0000,
            0xffff_ffff_ffff_fffe,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0,
            0,
            0,
        ],
    },
    scalar: ModParams {
        limbs: 6,
        byte_len: 48,
        bit_len: 384,
        m: [
            0xecec_196a_ccc5_2973,
            0x581a_0db2_48b0_a77a,
            0xc763_4d81_f437_2ddf,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0,
            0,
            0,
        ],
        m_inv: 0x6ed4_6089_e88f_dc45,
        r: [
            0x1313_e695_333a_d68d,
            0xa7e5_f24d_b74f_5885,
            0x389c_b27e_0bc8_d220,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        r2: [
            0x2d31_9b24_19b4_09a9,
            0xff3d_81e5_df1a_a419,
            0xbc3e_483a_fcb8_2947,
            0xd40d_4917_4aab_1cc5,
            0x3fb0_5b7a_2826_6895,
            0x0c84_ee01_2b39_bf21,
            0,
            0,
            0,
        ],
        m_minus_2: [
            0xecec_196a_ccc5_2971,
            0x581a_0db2_48b0_a77a,
            0xc763_4d81_f437_2ddf,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0,
            0,
            0,
        ],
    },
    a: [
        0x0000_0000_ffff_fffc,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0,
        0,
        0,
    ],
    b: [
        0x2a85_c8ed_d3ec_2aef,
        0xc656_398d_8a2e_d19d,
        0x0314_088f_5013_875a,
        0x181d_9c6e_fe81_4112,
        0x988e_056b_e3f8_2d19,
        0xb331_2fa7_e23e_e7e4,
        0,
        0,
        0,
    ],
    a_domain: [
        0x0000_0003_ffff_fffc,
        0xffff_fffc_0000_0000,
        0xffff_ffff_ffff_fffb,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0,
        0,
        0,
    ],
    b_domain: [
        0x0811_8871_9d41_2dcc,
        0xf729_add8_7a4c_32ec,
        0x77f2_209b_1920_022e,
        0xe337_4bee_9493_8ae2,
        0xb62b_21f4_1f02_2094,
        0xcd08_114b_604f_bff9,
        0,
        0,
        0,
    ],
    gx: [
        0x3a54_5e38_7276_0ab7,
        0x5502_f25d_bf55_296c,
        0x59f7_41e0_8254_2a38,
        0x6e1d_3b62_8ba7_9b98,
        0x8eb1_c71e_f320_ad74,
        0xaa87_ca22_be8b_0537,
        0,
        0,
        0,
    ],
    gy: [
        0x7a43_1d7c_90ea_0e5f,
        0x0a60_b1ce_1d7e_819d,
        0xe9da_3113_b5f0_b8c0,
        0xf8f4_1dbd_289a_147c,
        0x5d9e_98bf_9292_dc29,
        0x3617_de4a_9626_2c6f,
        0,
        0,
        0,
    ],
    gx_domain: [
        0x3dd0_7566_49c0_b528,
        0x20e3_78e2_a0d6_ce38,
        0x879c_3afc_541b_4d6e,
        0x6454_8684_59a3_0eff,
        0x812f_f723_614e_de2b,
        0x4d3a_adc2_299e_1513,
        0,
        0,
        0,
    ],
    gy_domain: [
        0x2304_3dad_4b03_a4fe,
        0xa1bf_a8bf_7bb4_a9ac,
        0x8bad_e756_2e83_b050,
        0xc6c3_5219_68f4_ffd9,
        0xdd80_0226_3969_a840,
        0x2b78_abc2_5a15_c5e9,
        0,
        0,
        0,
    ],
    sqrt_exp: [
        0x0000_0000_4000_0000,
        0xbfff_ffff_c000_0000,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x3fff_ffff_ffff_ffff,
        0,
        0,
        0,
    ],
    sqrt_exp_bits: 382,
    fast_p521: false,
};

/// NIST P-521 / secp521r1 (FIPS 186-4 D.1.2.5).
/// Uses plain-domain Mersenne folding (`2^521 - 1`) for the field and
/// Montgomery arithmetic for the scalar order `n`.
pub(crate) const P521: StaticCurve = StaticCurve {
    id: Some(CurveId::P521),
    field: ModParams {
        limbs: 9,
        byte_len: 66,
        bit_len: 521,
        m: [
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x0000_0000_0000_01ff,
        ],
        m_inv: 0x0000_0000_0000_0001,
        r: [0x0080_0000_0000_0000, 0, 0, 0, 0, 0, 0, 0, 0],
        r2: [0, 0x0000_4000_0000_0000, 0, 0, 0, 0, 0, 0, 0],
        m_minus_2: [
            0xffff_ffff_ffff_fffd,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x0000_0000_0000_01ff,
        ],
    },
    scalar: ModParams {
        limbs: 9,
        byte_len: 66,
        bit_len: 521,
        m: [
            0xbb6f_b71e_9138_6409,
            0x3bb5_c9b8_899c_47ae,
            0x7fcc_0148_f709_a5d0,
            0x5186_8783_bf2f_966b,
            0xffff_ffff_ffff_fffa,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x0000_0000_0000_01ff,
        ],
        m_inv: 0x1d2f_5ccd_79a9_95c7,
        r: [
            0xfb80_0000_0000_0000,
            0x28a2_4824_70b7_63cd,
            0x17e2_251b_23bb_31dc,
            0xca40_19ff_5b84_7b2d,
            0x02d7_3cbc_3e20_6834,
            0,
            0,
            0,
            0,
        ],
        r2: [
            0x137c_d04d_cf15_dd04,
            0xf707_badc_e554_7ea3,
            0x12a7_8d38_7945_73ff,
            0xd372_1ef5_57f7_5e06,
            0xdd6e_23d8_2e49_c7db,
            0xcff3_d142_b775_6e3e,
            0x5bcc_6d61_a8e5_67bc,
            0x2d8e_03d1_492d_0d45,
            0x0000_0000_0000_003d,
        ],
        m_minus_2: [
            0xbb6f_b71e_9138_6407,
            0x3bb5_c9b8_899c_47ae,
            0x7fcc_0148_f709_a5d0,
            0x5186_8783_bf2f_966b,
            0xffff_ffff_ffff_fffa,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x0000_0000_0000_01ff,
        ],
    },
    a: [
        0xffff_ffff_ffff_fffc,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x0000_0000_0000_01ff,
    ],
    b: [
        0xef45_1fd4_6b50_3f00,
        0x3573_df88_3d2c_34f1,
        0x1652_c0bd_3bb1_bf07,
        0x5619_3951_ec7e_937b,
        0xb8b4_8991_8ef1_09e1,
        0xa2da_725b_99b3_15f3,
        0x929a_21a0_b685_40ee,
        0x953e_b961_8e1c_9a1f,
        0x0000_0000_0000_0051,
    ],
    a_domain: [
        0xffff_ffff_ffff_fffc,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x0000_0000_0000_01ff,
    ],
    b_domain: [
        0xef45_1fd4_6b50_3f00,
        0x3573_df88_3d2c_34f1,
        0x1652_c0bd_3bb1_bf07,
        0x5619_3951_ec7e_937b,
        0xb8b4_8991_8ef1_09e1,
        0xa2da_725b_99b3_15f3,
        0x929a_21a0_b685_40ee,
        0x953e_b961_8e1c_9a1f,
        0x0000_0000_0000_0051,
    ],
    gx: [
        0xf97e_7e31_c2e5_bd66,
        0x3348_b3c1_856a_429b,
        0xfe1d_c127_a2ff_a8de,
        0xa14b_5e77_efe7_5928,
        0xf828_af60_6b4d_3dba,
        0x9c64_8139_053f_b521,
        0x9e3e_cb66_2395_b442,
        0x858e_06b7_0404_e9cd,
        0x0000_0000_0000_00c6,
    ],
    gy: [
        0x88be_9476_9fd1_6650,
        0x353c_7086_a272_c240,
        0xc550_b901_3fad_0761,
        0x97ee_7299_5ef4_2640,
        0x17af_bd17_273e_662c,
        0x98f5_4449_579b_4468,
        0x5c8a_5fb4_2c7d_1bd9,
        0x3929_6a78_9a3b_c004,
        0x0000_0000_0000_0118,
    ],
    gx_domain: [
        0xf97e_7e31_c2e5_bd66,
        0x3348_b3c1_856a_429b,
        0xfe1d_c127_a2ff_a8de,
        0xa14b_5e77_efe7_5928,
        0xf828_af60_6b4d_3dba,
        0x9c64_8139_053f_b521,
        0x9e3e_cb66_2395_b442,
        0x858e_06b7_0404_e9cd,
        0x0000_0000_0000_00c6,
    ],
    gy_domain: [
        0x88be_9476_9fd1_6650,
        0x353c_7086_a272_c240,
        0xc550_b901_3fad_0761,
        0x97ee_7299_5ef4_2640,
        0x17af_bd17_273e_662c,
        0x98f5_4449_579b_4468,
        0x5c8a_5fb4_2c7d_1bd9,
        0x3929_6a78_9a3b_c004,
        0x0000_0000_0000_0118,
    ],
    sqrt_exp: [0, 0, 0, 0, 0, 0, 0, 0, 0x0000_0000_0000_0080],
    sqrt_exp_bits: 520,
    fast_p521: true,
};

/// SM2-P-256 (GM/T 0003.1 / GM/T 0003.5-2012).
pub(crate) const SM2: StaticCurve = StaticCurve {
    id: None,
    field: ModParams {
        limbs: 4,
        byte_len: 32,
        bit_len: 256,
        m: [
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_0000_0000,
            0xffff_ffff_ffff_ffff,
            0xffff_fffe_ffff_ffff,
            0,
            0,
            0,
            0,
            0,
        ],
        m_inv: 0x0000_0000_0000_0001,
        r: [
            0x0000_0000_0000_0001,
            0x0000_0000_ffff_ffff,
            0x0000_0000_0000_0000,
            0x0000_0001_0000_0000,
            0,
            0,
            0,
            0,
            0,
        ],
        r2: [
            0x0000_0002_0000_0003,
            0x0000_0002_ffff_ffff,
            0x0000_0001_0000_0001,
            0x0000_0004_0000_0002,
            0,
            0,
            0,
            0,
            0,
        ],
        m_minus_2: [
            0xffff_ffff_ffff_fffd,
            0xffff_ffff_0000_0000,
            0xffff_ffff_ffff_ffff,
            0xffff_fffe_ffff_ffff,
            0,
            0,
            0,
            0,
            0,
        ],
    },
    scalar: ModParams {
        limbs: 4,
        byte_len: 32,
        bit_len: 256,
        m: [
            0x53bb_f409_39d5_4123,
            0x7203_df6b_21c6_052b,
            0xffff_ffff_ffff_ffff,
            0xffff_fffe_ffff_ffff,
            0,
            0,
            0,
            0,
            0,
        ],
        m_inv: 0x327f_9e88_7235_0975,
        r: [
            0xac44_0bf6_c62a_bedd,
            0x8dfc_2094_de39_fad4,
            0x0000_0000_0000_0000,
            0x0000_0001_0000_0000,
            0,
            0,
            0,
            0,
            0,
        ],
        r2: [
            0x9011_92af_7c11_4f20,
            0x3464_504a_de6f_a2fa,
            0x620f_c84c_3aff_e0d4,
            0x1eb5_e412_a22b_3d3b,
            0,
            0,
            0,
            0,
            0,
        ],
        m_minus_2: [
            0x53bb_f409_39d5_4121,
            0x7203_df6b_21c6_052b,
            0xffff_ffff_ffff_ffff,
            0xffff_fffe_ffff_ffff,
            0,
            0,
            0,
            0,
            0,
        ],
    },
    a: [
        0xffff_ffff_ffff_fffc,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_ffff,
        0xffff_fffe_ffff_ffff,
        0,
        0,
        0,
        0,
        0,
    ],
    b: [
        0xddbc_bd41_4d94_0e93,
        0xf397_89f5_15ab_8f92,
        0x4d5a_9e4b_cf65_09a7,
        0x28e9_fa9e_9d9f_5e34,
        0,
        0,
        0,
        0,
        0,
    ],
    a_domain: [
        0xffff_ffff_ffff_fffc,
        0xffff_fffc_0000_0003,
        0xffff_ffff_ffff_ffff,
        0xffff_fffb_ffff_ffff,
        0,
        0,
        0,
        0,
        0,
    ],
    b_domain: [
        0x90d2_3063_2bc0_dd42,
        0x71cf_379a_e9b5_37ab,
        0x5279_8150_5ea5_1c3c,
        0x240f_e188_ba20_e2c8,
        0,
        0,
        0,
        0,
        0,
    ],
    gx: [
        0x715a_4589_334c_74c7,
        0x8fe3_0bbf_f266_0be1,
        0x5f99_0446_6a39_c994,
        0x32c4_ae2c_1f19_8119,
        0,
        0,
        0,
        0,
        0,
    ],
    gy: [
        0x02df_32e5_2139_f0a0,
        0xd0a9_877c_c62a_4740,
        0x59bd_cee3_6b69_2153,
        0xbc37_36a2_f4f6_779c,
        0,
        0,
        0,
        0,
        0,
    ],
    gx_domain: [
        0x6132_8990_f418_029e,
        0x3e79_81ed_dca6_c050,
        0xd6a1_ed99_ac24_c3c3,
        0x9116_7a5e_e1c1_3b05,
        0,
        0,
        0,
        0,
        0,
    ],
    gy_domain: [
        0xc135_4e59_3c2d_0ddd,
        0xc1f5_e578_8d32_95fa,
        0x8d4c_fb06_6e2a_48f8,
        0x63cd_65d4_81d7_35bd,
        0,
        0,
        0,
        0,
        0,
    ],
    sqrt_exp: [
        0x4000_0000_0000_0000,
        0xffff_ffff_c000_0000,
        0xffff_ffff_ffff_ffff,
        0x3fff_ffff_bfff_ffff,
        0,
        0,
        0,
        0,
        0,
    ],
    sqrt_exp_bits: 254,
    fast_p521: false,
};

/// GB/T 32918.1-2016 annex A example curve (used by SM2 worked-example tests).
#[cfg(test)]
pub(crate) const GBT_EXAMPLE_CURVE: StaticCurve = StaticCurve {
    id: None,
    field: ModParams {
        limbs: 4,
        byte_len: 32,
        bit_len: 256,
        m: [
            0x722e_db8b_08f1_dfc3,
            0x4572_8391_5c45_517d,
            0xe8b9_2435_bf6f_f7de,
            0x8542_d69e_4c04_4f18,
            0,
            0,
            0,
            0,
            0,
        ],
        m_inv: 0xa2a0_380c_50f7_7715,
        r: [
            0x8dd1_2474_f70e_203d,
            0xba8d_7c6e_a3ba_ae82,
            0x1746_dbca_4090_0821,
            0x7abd_2961_b3fb_b0e7,
            0,
            0,
            0,
            0,
            0,
        ],
        r2: [
            0x3d57_9c46_f6de_18f2,
            0xeb37_2da8_3fc9_c636,
            0xee4d_87da_90d8_c66c,
            0x0ae5_5229_283c_d96a,
            0,
            0,
            0,
            0,
            0,
        ],
        m_minus_2: [
            0x722e_db8b_08f1_dfc1,
            0x4572_8391_5c45_517d,
            0xe8b9_2435_bf6f_f7de,
            0x8542_d69e_4c04_4f18,
            0,
            0,
            0,
            0,
            0,
        ],
    },
    scalar: ModParams {
        limbs: 4,
        byte_len: 32,
        bit_len: 256,
        m: [
            0x5ae7_4ee7_c32e_79b7,
            0x2977_2063_0485_628d,
            0xe8b9_2435_bf6f_f7dd,
            0x8542_d69e_4c04_4f18,
            0,
            0,
            0,
            0,
            0,
        ],
        m_inv: 0x0de3_063e_62f5_4bf9,
        r: [
            0xa518_b118_3cd1_8649,
            0xd688_df9c_fb7a_9d72,
            0x1746_dbca_4090_0822,
            0x7abd_2961_b3fb_b0e7,
            0,
            0,
            0,
            0,
            0,
        ],
        r2: [
            0xce21_2b94_1127_d053,
            0xd545_f52a_3adc_0b84,
            0xbcc0_0bdb_e3d0_dcc3,
            0x623c_d33a_f648_f57f,
            0,
            0,
            0,
            0,
            0,
        ],
        m_minus_2: [
            0x5ae7_4ee7_c32e_79b5,
            0x2977_2063_0485_628d,
            0xe8b9_2435_bf6f_f7dd,
            0x8542_d69e_4c04_4f18,
            0,
            0,
            0,
            0,
            0,
        ],
    },
    a: [
        0xec65_228b_3937_e498,
        0x2f3c_848b_6831_d7e0,
        0x2417_842e_73bb_feff,
        0x7879_68b4_fa32_c3fd,
        0,
        0,
        0,
        0,
        0,
    ],
    b: [
        0x6e12_d1da_27c5_249a,
        0xf61d_59a5_b16b_a06e,
        0x9cf8_4241_484b_fe48,
        0x63e4_c6d3_b23b_0c84,
        0,
        0,
        0,
        0,
        0,
    ],
    a_domain: [
        0x5641_407e_d723_5e97,
        0x5b81_faf7_9bbe_1a8b,
        0x4266_528f_10ce_d262,
        0x836b_7fdc_b299_cbaf,
        0,
        0,
        0,
        0,
        0,
    ],
    b_domain: [
        0xf2ae_6f20_fdcb_5d92,
        0xe056_7688_5776_554f,
        0xc38a_e3e6_774c_8c7b,
        0x6f39_572c_790d_3a1e,
        0,
        0,
        0,
        0,
        0,
    ],
    gx: [
        0x4c4e_6c14_7fed_d43d,
        0x3222_0b3b_add5_0bdc,
        0x7464_34eb_c3cc_315e,
        0x421d_ebd6_1b62_eab6,
        0,
        0,
        0,
        0,
        0,
    ],
    gy: [
        0xa858_41b9_e46e_09a2,
        0xe5d7_fdfc_bfa3_6ea1,
        0xd473_49d2_153b_70c4,
        0x0680_512b_cbb4_2c07,
        0,
        0,
        0,
        0,
        0,
    ],
    gx_domain: [
        0x00d8_2731_f368_870c,
        0x9d12_c0a0_a010_5395,
        0x9868_1543_b6f5_6b25,
        0x4ec8_e57d_36e7_5430,
        0,
        0,
        0,
        0,
        0,
    ],
    gy_domain: [
        0x7cc6_6917_4300_6ada,
        0xc6f6_2c40_da12_2cde,
        0xfa7e_55ca_0749_bd88,
        0x5ff1_658d_ad3a_b75c,
        0,
        0,
        0,
        0,
        0,
    ],
    sqrt_exp: [
        0x5c8b_b6e2_c23c_77f1,
        0x915c_a0e4_5711_545f,
        0x3a2e_490d_6fdb_fdf7,
        0x2150_b5a7_9301_13c6,
        0,
        0,
        0,
        0,
        0,
    ],
    sqrt_exp_bits: 254,
    fast_p521: false,
};

/// Return the compile-time curve parameters for a NIST [`CurveId`].
pub(crate) const fn curve_for(id: CurveId) -> &'static StaticCurve {
    match id {
        CurveId::P256 => &P256,
        CurveId::P384 => &P384,
        CurveId::P521 => &P521,
    }
}

// ---------------------------------------------------------------------------
// Constant-time fixed-width limb primitives
// ---------------------------------------------------------------------------

#[inline]
pub(crate) const fn limbs_zero() -> Limbs {
    [0u64; MAX_LIMBS]
}

#[inline]
pub(crate) const fn limbs_one() -> Limbs {
    [1, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// Constant-time check for `a[..s] == 0`.
#[inline]
pub(crate) fn limbs_is_zero(a: &Limbs, s: usize) -> Choice {
    let mut acc = 0u64;
    for &limb in &a[..s] {
        acc |= limb;
    }
    acc.ct_eq(&0u64)
}

/// Constant-time equality over the active `s` limbs.
#[inline]
pub(crate) fn limbs_eq(a: &Limbs, b: &Limbs, s: usize) -> Choice {
    let mut diff = 0u64;
    for i in 0..s {
        diff |= a[i] ^ b[i];
    }
    diff.ct_eq(&0u64)
}

/// Constant-time comparison `a[..s] < b[..s]`.
#[inline]
pub(crate) fn limbs_lt(a: &Limbs, b: &Limbs, s: usize) -> Choice {
    let mut borrow = 0u64;
    for i in 0..s {
        let (d, b1) = a[i].overflowing_sub(b[i]);
        let (_, b2) = d.overflowing_sub(borrow);
        borrow = (b1 as u64) | (b2 as u64);
    }
    !borrow.ct_eq(&0u64)
}

/// Constant-time canonical check: `a < b` over `s` limbs AND limbs `s..MAX_LIMBS` are zero.
#[inline]
pub(crate) fn limbs_lt_canonical(a: &Limbs, b: &Limbs, s: usize) -> Choice {
    let mut hi = 0u64;
    for &limb in &a[s..MAX_LIMBS] {
        hi |= limb;
    }
    limbs_lt(a, b, s) & hi.ct_eq(&0u64)
}

/// Constant-time range check `1 <= a < upper` (also verifying limbs `s..MAX_LIMBS` are zero).
#[inline]
pub(crate) fn limbs_in_range_1_to(a: &Limbs, upper: &Limbs, s: usize) -> Choice {
    !limbs_is_zero(a, s) & limbs_lt_canonical(a, upper, s)
}

/// Constant-time select: returns `b` when `choice` is true, `a` otherwise.
#[inline]
pub(crate) fn limbs_ct_select(a: &Limbs, b: &Limbs, choice: Choice) -> Limbs {
    let mut out = limbs_zero();
    for i in 0..MAX_LIMBS {
        out[i] = u64::conditional_select(&a[i], &b[i], choice);
    }
    out
}

/// Constant-time parity check (`a & 1 == 1`).
#[inline]
pub(crate) fn limbs_is_odd(a: &Limbs) -> Choice {
    (a[0] & 1).ct_eq(&1u64)
}

/// Minimal byte length of a public (non-secret) integer (0 for zero).
pub(crate) fn limbs_byte_len(a: &Limbs) -> usize {
    for i in (0..MAX_LIMBS).rev() {
        if a[i] != 0 {
            let top_bytes = ((64 - a[i].leading_zeros()) as usize).div_ceil(8);
            return i * 8 + top_bytes;
        }
    }
    0
}

/// Parse big-endian bytes of length `<= width <= MAX_LIMBS * 8` into [`Limbs`].
pub(crate) fn from_be_bytes(bytes: &[u8], width: usize) -> Limbs {
    debug_assert!(bytes.len() <= width && width <= MAX_LIMBS * 8);
    let mut out = limbs_zero();
    for (i, &b) in bytes.iter().rev().enumerate() {
        out[i / 8] |= (b as u64) << ((i % 8) * 8);
    }
    out
}

/// Write `a` in big-endian form left-padded to `out.len()` bytes in constant time.
pub(crate) fn to_be_bytes_padded(a: &Limbs, out: &mut [u8]) {
    let len = out.len();
    debug_assert!(len <= MAX_LIMBS * 8);
    for i in 0..len {
        let limb = a[i / 8];
        out[len - 1 - i] = (limb >> ((i % 8) * 8)) as u8;
    }
}

/// Minimal big-endian encoding of a public integer into a caller buffer,
/// returning the slice `&buf[start..len]` (empty slice for zero).
#[allow(dead_code)]
pub(crate) fn to_minimal_be_slice<'a>(a: &Limbs, buf: &'a mut [u8; MAX_LIMBS * 8]) -> &'a [u8] {
    to_be_bytes_padded(a, buf);
    let first = buf.iter().position(|&b| b != 0).unwrap_or(buf.len());
    &buf[first..]
}

// ---------------------------------------------------------------------------
// Constant-time modular addition, subtraction, negation, doubling
// ---------------------------------------------------------------------------

/// Constant-time `(a + b) mod m` for `a, b < m` (active width `s`).
#[inline]
pub(crate) fn mod_add(a: &Limbs, b: &Limbs, m: &Limbs, s: usize) -> Limbs {
    let mut sum = limbs_zero();
    let mut carry = 0u64;
    for j in 0..s {
        let (v, c1) = a[j].overflowing_add(b[j]);
        let (v, c2) = v.overflowing_add(carry);
        sum[j] = v;
        carry = (c1 as u64) | (c2 as u64);
    }

    let mut diff = limbs_zero();
    let mut borrow = 0u64;
    for j in 0..s {
        let (v, b1) = sum[j].overflowing_sub(m[j]);
        let (v, b2) = v.overflowing_sub(borrow);
        diff[j] = v;
        borrow = (b1 as u64) | (b2 as u64);
    }

    // sum >= m iff carry != 0 or subtracting m produced no borrow.
    let ge = (!carry.ct_eq(&0u64)) | borrow.ct_eq(&0u64);
    limbs_ct_select(&sum, &diff, ge)
}

/// Constant-time `(a - b) mod m` for `a, b < m` (active width `s`).
#[inline]
pub(crate) fn mod_sub(a: &Limbs, b: &Limbs, m: &Limbs, s: usize) -> Limbs {
    let mut diff = limbs_zero();
    let mut borrow = 0u64;
    for j in 0..s {
        let (v, b1) = a[j].overflowing_sub(b[j]);
        let (v, b2) = v.overflowing_sub(borrow);
        diff[j] = v;
        borrow = (b1 as u64) | (b2 as u64);
    }

    let mut plus_m = limbs_zero();
    let mut carry = 0u64;
    for j in 0..s {
        let (v, c1) = diff[j].overflowing_add(m[j]);
        let (v, c2) = v.overflowing_add(carry);
        plus_m[j] = v;
        carry = (c1 as u64) | (c2 as u64);
    }

    let underflow = !borrow.ct_eq(&0u64);
    limbs_ct_select(&diff, &plus_m, underflow)
}

/// Constant-time `(-a) mod m` for `a < m` (maps `0 -> 0`).
#[inline]
pub(crate) fn mod_neg(a: &Limbs, m: &Limbs, s: usize) -> Limbs {
    mod_sub(&limbs_zero(), a, m, s)
}

/// Constant-time `(2 * a) mod m` for `a < m`.
#[inline]
pub(crate) fn mod_dbl(a: &Limbs, m: &Limbs, s: usize) -> Limbs {
    mod_add(a, a, m, s)
}

// ---------------------------------------------------------------------------
// Constant-time CIOS Montgomery multiplication & P-521 Mersenne fold
// ---------------------------------------------------------------------------

/// Constant-time reduction of a raw `(s + 1)`-word value (`< 2m`) modulo `m`.
#[inline]
fn mont_finish(raw: &[u64], m: &Limbs, s: usize) -> Limbs {
    let mut diff = limbs_zero();
    let mut borrow = 0u64;
    for j in 0..s {
        let (d, b1) = raw[j].overflowing_sub(m[j]);
        let (d, b2) = d.overflowing_sub(borrow);
        borrow = (b1 as u64) | (b2 as u64);
        diff[j] = d;
    }
    let ge = (!raw[s].ct_eq(&0u64)) | borrow.ct_eq(&0u64);
    let mut out = limbs_zero();
    for j in 0..s {
        out[j] = u64::conditional_select(&raw[j], &diff[j], ge);
    }
    out
}

/// Constant-time pure-stack CIOS Montgomery multiplication:
/// returns `a * b * R^-1 mod m` in `[0, m)`.
///
/// Valid whenever `a < R` and `b < m` (or `a < m` and `b < R`).
pub(crate) fn mont_mul(a: &Limbs, b: &Limbs, params: &ModParams) -> Limbs {
    let s = params.limbs;
    let m = &params.m;
    let m_inv = params.m_inv;
    let mut scratch = [0u64; 2 * MAX_LIMBS + 1];

    for i in 0..s {
        let bi = b[i] as u128;
        let mut carry = 0u128;
        for j in 0..s {
            let v = (scratch[i + j] as u128) + (a[j] as u128) * bi + carry;
            scratch[i + j] = v as u64;
            carry = v >> 64;
        }
        let v = (scratch[i + s] as u128) + carry;
        scratch[i + s] = v as u64;
        scratch[i + s + 1] = (v >> 64) as u64;

        let u = scratch[i].wrapping_mul(m_inv) as u128;
        let mut carry = 0u128;
        for j in 0..s {
            let v = (scratch[i + j] as u128) + u * (m[j] as u128) + carry;
            scratch[i + j] = v as u64;
            carry = v >> 64;
        }
        let v = (scratch[i + s] as u128) + carry;
        scratch[i + s] = v as u64;
        scratch[i + s + 1] += (v >> 64) as u64;
    }

    let out = mont_finish(&scratch[s..2 * s + 1], m, s);
    scratch.zeroize();
    out
}

/// Enter Montgomery domain: `a * R mod m` (works for any `a < R`).
#[inline]
pub(crate) fn mont_to(a: &Limbs, params: &ModParams) -> Limbs {
    mont_mul(a, &params.r2, params)
}

/// Leave Montgomery domain: `a * R^-1 mod m` (requires `a < m` or `a < R`).
#[inline]
pub(crate) fn mont_from(a: &Limbs, params: &ModParams) -> Limbs {
    mont_mul(a, &limbs_one(), params)
}

/// Constant-time P-521 field multiplication in the plain domain (`p = 2^521 - 1`).
///
/// Folds bits at and above 521 straight back onto bit 0 (`2^521 ≡ 1 mod p`)
/// in a fixed sequence of additions with no secret-dependent branches.
pub(crate) fn p521_fe_mul(a: &Limbs, b: &Limbs) -> Limbs {
    debug_assert!(a[8] <= 0x1ff && b[8] <= 0x1ff);

    let mut v = [0u64; 18];
    for i in 0..9 {
        let ai = a[i] as u128;
        let mut carry = 0u128;
        for j in 0..9 {
            let cur = (v[i + j] as u128) + ai * (b[j] as u128) + carry;
            v[i + j] = cur as u64;
            carry = cur >> 64;
        }
        v[i + 9] = carry as u64;
    }

    // Split P = a * b (< 2^1042) at bit 521: P = L + H * 2^521 with L, H < 2^521.
    let mut h = [0u64; 9];
    for i in 0..9 {
        h[i] = (v[8 + i] >> 9) | (v[9 + i] << 55);
    }
    let mut t = [0u64; 9];
    t[..8].copy_from_slice(&v[..8]);
    t[8] = v[8] & 0x1ff;

    // Fold 1: T1 = L + H < 2^522 (no carry out of limb 8).
    let mut carry = 0u64;
    for i in 0..9 {
        let (s1, o1) = t[i].overflowing_add(h[i]);
        let (s2, o2) = s1.overflowing_add(carry);
        t[i] = s2;
        carry = (o1 as u64) | (o2 as u64);
    }
    debug_assert_eq!(carry, 0);

    // Fold 2: fold bits >= 521 (at most 1) back into limb 0 -> T2 <= 2^521.
    let mut carry = t[8] >> 9;
    t[8] &= 0x1ff;
    for limb in t.iter_mut() {
        let (s, o) = limb.overflowing_add(carry);
        *limb = s;
        carry = o as u64;
    }
    debug_assert_eq!(carry, 0);

    // Fold 3: fold any carry past bit 521 -> T3 in [0, 2^521 - 1] = [0, p].
    let mut carry = t[8] >> 9;
    t[8] &= 0x1ff;
    for limb in t.iter_mut() {
        let (s, o) = limb.overflowing_add(carry);
        *limb = s;
        carry = o as u64;
    }
    debug_assert_eq!(carry, 0);

    // Constant-time reduction of p = 2^521 - 1 (all ones) to 0.
    let is_p = t[8].ct_eq(&0x1ff)
        & t[0].ct_eq(&u64::MAX)
        & t[1].ct_eq(&u64::MAX)
        & t[2].ct_eq(&u64::MAX)
        & t[3].ct_eq(&u64::MAX)
        & t[4].ct_eq(&u64::MAX)
        & t[5].ct_eq(&u64::MAX)
        & t[6].ct_eq(&u64::MAX)
        & t[7].ct_eq(&u64::MAX);
    let mut out = limbs_zero();
    for i in 0..9 {
        out[i] = u64::conditional_select(&t[i], &0u64, is_p);
    }
    v.zeroize();
    h.zeroize();
    t.zeroize();
    out
}

// ---------------------------------------------------------------------------
// Active-domain field operations
// ---------------------------------------------------------------------------

#[inline]
pub(crate) fn fe_mul(a: &Limbs, b: &Limbs, c: &StaticCurve) -> Limbs {
    if c.fast_p521 {
        p521_fe_mul(a, b)
    } else {
        mont_mul(a, b, &c.field)
    }
}

#[inline]
pub(crate) fn fe_sqr(a: &Limbs, c: &StaticCurve) -> Limbs {
    fe_mul(a, a, c)
}

#[inline]
pub(crate) fn fe_to_domain(a: &Limbs, c: &StaticCurve) -> Limbs {
    if c.fast_p521 {
        mod_add(a, &limbs_zero(), &c.field.m, c.field.limbs)
    } else {
        mont_to(a, &c.field)
    }
}

#[inline]
pub(crate) fn fe_from_domain(a: &Limbs, c: &StaticCurve) -> Limbs {
    if c.fast_p521 {
        *a
    } else {
        mont_from(a, &c.field)
    }
}

#[inline]
pub(crate) const fn fe_one_domain(c: &StaticCurve) -> Limbs {
    if c.fast_p521 {
        limbs_one()
    } else {
        c.field.r
    }
}

/// Square-and-multiply exponentiation by a **public** exponent `exp` (length
/// `exp_bits` bits). Constant-time with respect to `base_domain` whenever
/// `mul_fn` is constant-time.
pub(crate) fn mod_pow_public_exp<F>(
    base_domain: &Limbs,
    exp: &Limbs,
    exp_bits: usize,
    mul_fn: F,
    one_domain: Limbs,
) -> Limbs
where
    F: Fn(&Limbs, &Limbs) -> Limbs,
{
    let mut acc = one_domain;
    for i in (0..exp_bits).rev() {
        acc = mul_fn(&acc, &acc);
        if ((exp[i / 64] >> (i % 64)) & 1) == 1 {
            acc = mul_fn(&acc, base_domain);
        }
    }
    acc
}

/// Constant-time field inversion `z^(p - 2) mod p` in the active field domain
/// (returns `0` when `z == 0`).
pub(crate) fn fe_inv_ct(z_domain: &Limbs, c: &StaticCurve) -> Limbs {
    mod_pow_public_exp(
        z_domain,
        &c.field.m_minus_2,
        c.field.bit_len,
        |x, y| fe_mul(x, y, c),
        fe_one_domain(c),
    )
}

/// Constant-time modular square root candidate `rhs^((p + 1) / 4) mod p` in
/// the active field domain (valid for all primes `p ≡ 3 (mod 4)`).
/// Callers must verify `fe_sqr(&root, c) == rhs_domain`.
pub(crate) fn fe_sqrt_ct(rhs_domain: &Limbs, c: &StaticCurve) -> Limbs {
    mod_pow_public_exp(
        rhs_domain,
        &c.sqrt_exp,
        c.sqrt_exp_bits,
        |x, y| fe_mul(x, y, c),
        fe_one_domain(c),
    )
}

// ---------------------------------------------------------------------------
// Constant-time scalar arithmetic mod n
// ---------------------------------------------------------------------------

#[inline]
pub(crate) fn sc_add(a: &Limbs, b: &Limbs, c: &StaticCurve) -> Limbs {
    mod_add(a, b, &c.scalar.m, c.scalar.limbs)
}

#[inline]
pub(crate) fn sc_sub(a: &Limbs, b: &Limbs, c: &StaticCurve) -> Limbs {
    mod_sub(a, b, &c.scalar.m, c.scalar.limbs)
}

/// Constant-time `(a * b) mod n` in the plain scalar domain.
/// Works for any `a < R` and `b < R`.
#[inline]
pub(crate) fn sc_mul(a: &Limbs, b: &Limbs, c: &StaticCurve) -> Limbs {
    let mut a_m = mont_to(a, &c.scalar);
    let out = mont_mul(&a_m, b, &c.scalar);
    a_m.zeroize();
    out
}

/// Constant-time scalar inversion `s^(n - 2) mod n` in the plain domain
/// (returns `0` when `s mod n == 0`).
pub(crate) fn sc_inv_ct(s_plain: &Limbs, c: &StaticCurve) -> Limbs {
    let mut base_m = mont_to(s_plain, &c.scalar);
    let mut res_m = mod_pow_public_exp(
        &base_m,
        &c.scalar.m_minus_2,
        c.scalar.bit_len,
        |x, y| mont_mul(x, y, &c.scalar),
        c.scalar.r,
    );
    let out = mont_from(&res_m, &c.scalar);
    base_m.zeroize();
    res_m.zeroize();
    out
}

/// Constant-time reduction of an `s`-limb integer `< R` modulo `params.m`.
#[inline]
pub(crate) fn sc_reduce_limbs(a: &Limbs, params: &ModParams) -> Limbs {
    let mut a_m = mont_to(a, params);
    let out = mont_from(&a_m, params);
    a_m.zeroize();
    out
}

/// Reduce an arbitrary-length big-endian byte string modulo `params.m` on the
/// stack in constant time (for a given `bytes.len()`).
#[allow(dead_code)]
pub(crate) fn sc_reduce_be_bytes(bytes: &[u8], params: &ModParams) -> Limbs {
    let chunk_bytes = params.limbs * 8;
    if bytes.is_empty() {
        return limbs_zero();
    }
    if bytes.len() <= chunk_bytes {
        let mut x = from_be_bytes(bytes, chunk_bytes);
        let out = sc_reduce_limbs(&x, params);
        x.zeroize();
        return out;
    }

    // Split from the LSB so every chunk after the first has exact width `chunk_bytes`
    // (representing multiplication by `R = 2^(8 * chunk_bytes)` per step).
    let first_len = match bytes.len() % chunk_bytes {
        0 => chunk_bytes,
        r => r,
    };
    let mut first = from_be_bytes(&bytes[..first_len], chunk_bytes);
    let mut acc = sc_reduce_limbs(&first, params);
    first.zeroize();

    let mut off = first_len;
    while off < bytes.len() {
        let mut acc_times_r = mont_to(&acc, params);
        let mut chunk = from_be_bytes(&bytes[off..off + chunk_bytes], chunk_bytes);
        let mut chunk_mod = sc_reduce_limbs(&chunk, params);
        acc = mod_add(&acc_times_r, &chunk_mod, &params.m, params.limbs);
        acc_times_r.zeroize();
        chunk.zeroize();
        chunk_mod.zeroize();
        off += chunk_bytes;
    }
    acc
}

/// RFC 6979 §2.3.2 `bits2int`: convert bit string `bytes` into an integer of at
/// most `bit_len` bits (keeping the leftmost `bit_len` bits when `8 * len > bit_len`).
pub(crate) fn bits2int(bytes: &[u8], bit_len: usize) -> Limbs {
    debug_assert!(bit_len <= MAX_LIMBS * 64);
    let blen = bytes.len() * 8;
    if blen <= bit_len {
        return from_be_bytes(bytes, MAX_LIMBS * 8);
    }
    let take_bytes = bit_len.div_ceil(8);
    let excess = take_bytes * 8 - bit_len;
    if excess == 0 {
        return from_be_bytes(&bytes[..take_bytes], take_bytes);
    }
    let mut shifted = [0u8; MAX_FIELD_BYTES];
    let mut carry = 0u8;
    for i in 0..take_bytes {
        let byte = bytes[i];
        shifted[i] = (byte >> excess) | carry;
        carry = byte << (8 - excess);
    }
    let out = from_be_bytes(&shifted[..take_bytes], take_bytes);
    shifted.zeroize();
    out
}

/// FIPS 186-4 B.2 / RFC 6979 §2.3.4: `e = bits2int(digest) mod n`.
pub(crate) fn ecdsa_bits2int_mod(digest: &[u8], params: &ModParams) -> Limbs {
    let mut raw = bits2int(digest, params.bit_len);
    let out = sc_reduce_limbs(&raw, params);
    raw.zeroize();
    out
}

// ---------------------------------------------------------------------------
// Pure-stack affine & Jacobian curve arithmetic
// ---------------------------------------------------------------------------

/// Stack-allocated affine point on a short-Weierstrass curve.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AffinePoint {
    pub x: Limbs,
    pub y: Limbs,
    pub infinity: bool,
}

impl AffinePoint {
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn infinity() -> Self {
        Self {
            x: limbs_zero(),
            y: limbs_zero(),
            infinity: true,
        }
    }

    #[inline]
    pub(crate) const fn is_infinity(&self) -> bool {
        self.infinity
    }
}

impl Zeroize for AffinePoint {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.infinity.zeroize();
    }
}

impl PartialEq for AffinePoint {
    fn eq(&self, other: &Self) -> bool {
        let inf_eq = (self.infinity as u8).ct_eq(&(other.infinity as u8));
        let both_inf = Choice::from(self.infinity as u8) & Choice::from(other.infinity as u8);
        let x_eq = limbs_eq(&self.x, &other.x, MAX_LIMBS);
        let y_eq = limbs_eq(&self.y, &other.y, MAX_LIMBS);
        bool::from(inf_eq & (both_inf | (x_eq & y_eq)))
    }
}

impl Eq for AffinePoint {}

/// Return the curve generator `G` as an [`AffinePoint`].
#[inline]
#[allow(dead_code)]
pub(crate) const fn generator_affine(c: &StaticCurve) -> AffinePoint {
    AffinePoint {
        x: c.gx,
        y: c.gy,
        infinity: false,
    }
}

/// Check that `pt` is canonical (`x < p`, `y < p`) and lies on `c`
/// (`y^2 == x^3 + a*x + b (mod p)`). Returns `true` for infinity.
pub(crate) fn is_on_curve(c: &StaticCurve, pt: &AffinePoint) -> bool {
    if pt.infinity {
        return true;
    }
    let s = c.field.limbs;
    let p = &c.field.m;
    if !bool::from(limbs_lt_canonical(&pt.x, p, s) & limbs_lt_canonical(&pt.y, p, s)) {
        return false;
    }
    let x = fe_to_domain(&pt.x, c);
    let y = fe_to_domain(&pt.y, c);
    let lhs = fe_sqr(&y, c);
    let x2 = fe_sqr(&x, c);
    let x3 = fe_mul(&x2, &x, c);
    let ax = fe_mul(&c.a_domain, &x, c);
    let rhs = mod_add(&mod_add(&x3, &ax, p, s), &c.b_domain, p, s);
    bool::from(limbs_eq(&lhs, &rhs, s))
}

/// Strictly decode a non-infinity uncompressed SEC1 point (`0x04 || x || y`)
/// on `c`, rejecting infinity, wrong lengths, non-canonical coordinates
/// (`>= p`), and off-curve points.
pub(crate) fn decode_strict_uncompressed(
    c: &StaticCurve,
    bytes: &[u8],
) -> CryptoResult<AffinePoint> {
    let n = c.field.byte_len;
    let s = c.field.limbs;
    let p = &c.field.m;
    if bytes.len() != 1 + 2 * n || bytes[0] != 0x04 {
        return Err(CryptoError::InvalidKey(
            crate::error::KeyError::InvalidEncoding,
        ));
    }
    let x = from_be_bytes(&bytes[1..1 + n], n);
    let y = from_be_bytes(&bytes[1 + n..], n);
    if !bool::from(limbs_lt_canonical(&x, p, s) & limbs_lt_canonical(&y, p, s)) {
        return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
    }
    let pt = AffinePoint {
        x,
        y,
        infinity: false,
    };
    if !is_on_curve(c, &pt) {
        return Err(CryptoError::InvalidKey(
            crate::error::KeyError::PointNotOnCurve,
        ));
    }
    Ok(pt)
}

/// Strictly decode a non-infinity SEC1 point on `c` in either uncompressed
/// (`0x04 || x || y`) or compressed (`0x02`/`0x03 || x`) form.
pub(crate) fn decode_strict_sec1(c: &StaticCurve, bytes: &[u8]) -> CryptoResult<AffinePoint> {
    let Some(&first) = bytes.first() else {
        return Err(CryptoError::InvalidKey(
            crate::error::KeyError::InvalidEncoding,
        ));
    };
    if first == 0x04 {
        return decode_strict_uncompressed(c, bytes);
    }
    if first != 0x02 && first != 0x03 {
        return Err(CryptoError::InvalidKey(
            crate::error::KeyError::InvalidEncoding,
        ));
    }
    let n = c.field.byte_len;
    let s = c.field.limbs;
    let p = &c.field.m;
    if bytes.len() != 1 + n {
        return Err(CryptoError::InvalidKey(
            crate::error::KeyError::InvalidEncoding,
        ));
    }
    let x = from_be_bytes(&bytes[1..], n);
    if !bool::from(limbs_lt_canonical(&x, p, s)) {
        return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
    }

    let x_d = fe_to_domain(&x, c);
    let x2_d = fe_sqr(&x_d, c);
    let x3_d = fe_mul(&x2_d, &x_d, c);
    let ax_d = fe_mul(&c.a_domain, &x_d, c);
    let rhs_d = mod_add(&mod_add(&x3_d, &ax_d, p, s), &c.b_domain, p, s);

    let y_root_d = fe_sqrt_ct(&rhs_d, c);
    let check_d = fe_sqr(&y_root_d, c);
    if !bool::from(limbs_eq(&check_d, &rhs_d, s)) {
        return Err(CryptoError::InvalidKey(
            crate::error::KeyError::PointNotOnCurve,
        ));
    }

    let y_root = fe_from_domain(&y_root_d, c);
    let want_odd = Choice::from(u8::from(first == 0x03));
    if bool::from(limbs_is_zero(&y_root, s) & want_odd) {
        return Err(CryptoError::InvalidKey(
            crate::error::KeyError::PointNotOnCurve,
        ));
    }
    let y_neg = mod_neg(&y_root, p, s);
    let parity_matches = !(limbs_is_odd(&y_root) ^ want_odd);
    let y = limbs_ct_select(&y_neg, &y_root, parity_matches);

    let pt = AffinePoint {
        x,
        y,
        infinity: false,
    };
    if !is_on_curve(c, &pt) {
        return Err(CryptoError::InvalidKey(
            crate::error::KeyError::PointNotOnCurve,
        ));
    }
    Ok(pt)
}

/// Encode a non-infinity affine point in uncompressed SEC1 form (`0x04 || x || y`)
/// into `out`, returning the number of bytes written (`1 + 2 * c.field.byte_len`).
pub(crate) fn encode_uncompressed(
    c: &StaticCurve,
    pt: &AffinePoint,
    out: &mut [u8],
) -> CryptoResult<usize> {
    if pt.infinity {
        return Err(CryptoError::InvalidKey(
            crate::error::KeyError::IdentityPoint,
        ));
    }
    let width = c.field.byte_len;
    let total = 1 + 2 * width;
    if out.len() < total {
        return Err(CryptoError::BufferTooSmall);
    }
    out[0] = 0x04;
    to_be_bytes_padded(&pt.x, &mut out[1..1 + width]);
    to_be_bytes_padded(&pt.y, &mut out[1 + width..total]);
    Ok(total)
}

/// Jacobian projective point `(X : Y : Z)` in the active field domain.
#[derive(Clone, Copy)]
struct Jac {
    x: Limbs,
    y: Limbs,
    z: Limbs,
}

impl Zeroize for Jac {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

#[inline]
const fn jac_infinity(c: &StaticCurve) -> Jac {
    let one_d = fe_one_domain(c);
    Jac {
        x: one_d,
        y: one_d,
        z: limbs_zero(),
    }
}

#[inline]
fn jac_is_inf(j: &Jac, c: &StaticCurve) -> Choice {
    limbs_is_zero(&j.z, c.field.limbs)
}

#[inline]
fn jac_ct_select(a: &Jac, b: &Jac, choice: Choice) -> Jac {
    Jac {
        x: limbs_ct_select(&a.x, &b.x, choice),
        y: limbs_ct_select(&a.y, &b.y, choice),
        z: limbs_ct_select(&a.z, &b.z, choice),
    }
}

fn to_jac(pt: &AffinePoint, c: &StaticCurve) -> Jac {
    let one_d = fe_one_domain(c);
    if pt.infinity {
        jac_infinity(c)
    } else {
        Jac {
            x: fe_to_domain(&pt.x, c),
            y: fe_to_domain(&pt.y, c),
            z: one_d,
        }
    }
}

fn from_jac(j: &Jac, c: &StaticCurve) -> AffinePoint {
    let is_inf = jac_is_inf(j, c);

    let mut zinv = fe_inv_ct(&j.z, c);
    let mut zinv2 = fe_sqr(&zinv, c);
    let mut zinv3 = fe_mul(&zinv2, &zinv, c);
    let mut x_d = fe_mul(&j.x, &zinv2, c);
    let mut y_d = fe_mul(&j.y, &zinv3, c);

    let mut x_plain = fe_from_domain(&x_d, c);
    let mut y_plain = fe_from_domain(&y_d, c);

    let zero = limbs_zero();
    let pt = AffinePoint {
        x: limbs_ct_select(&x_plain, &zero, is_inf),
        y: limbs_ct_select(&y_plain, &zero, is_inf),
        infinity: bool::from(is_inf),
    };

    zinv.zeroize();
    zinv2.zeroize();
    zinv3.zeroize();
    x_d.zeroize();
    y_d.zeroize();
    x_plain.zeroize();
    y_plain.zeroize();

    pt
}

/// Public compile-time check whether curve coefficient `a == p - 3` (`-3 mod p`).
#[inline]
fn curve_a_is_minus_3(c: &StaticCurve) -> bool {
    let s = c.field.limbs;
    let p = &c.field.m;
    let (p0_m3, borrow) = p[0].overflowing_sub(3);
    if borrow || c.a[0] != p0_m3 {
        return false;
    }
    for i in 1..s {
        if c.a[i] != p[i] {
            return false;
        }
    }
    true
}

/// Constant-time Jacobian point doubling (`dbl-2001-b`, with the `a = -3`
/// shortcut `M = 3*(X - Z^2)*(X + Z^2)` for P-256, P-384, P-521, and SM2).
fn jac_dbl_ct(a: &Jac, c: &StaticCurve) -> Jac {
    let s = c.field.limbs;
    let p = &c.field.m;

    let mut yy = fe_sqr(&a.y, c);
    let mut yyyy = fe_sqr(&yy, c);
    let mut zz = fe_sqr(&a.z, c);

    // S = 4 * X * YY
    let mut xyy = fe_mul(&a.x, &yy, c);
    let mut xyy2 = mod_dbl(&xyy, p, s);
    let mut s_v = mod_dbl(&xyy2, p, s);

    // M = 3 * X^2 + a * Z^4 (using 3*(X - Z^2)*(X + Z^2) when public `a == -3`)
    let mut m = if curve_a_is_minus_3(c) {
        let mut x_minus_zz = mod_sub(&a.x, &zz, p, s);
        let mut x_plus_zz = mod_add(&a.x, &zz, p, s);
        let mut prod = fe_mul(&x_minus_zz, &x_plus_zz, c);
        let mut prod2 = mod_dbl(&prod, p, s);
        let res = mod_add(&prod2, &prod, p, s);
        x_minus_zz.zeroize();
        x_plus_zz.zeroize();
        prod.zeroize();
        prod2.zeroize();
        res
    } else {
        let mut xx = fe_sqr(&a.x, c);
        let mut m2 = mod_dbl(&xx, p, s);
        let mut m3 = mod_add(&m2, &xx, p, s);
        let mut z4 = fe_sqr(&zz, c);
        let mut az4 = fe_mul(&c.a_domain, &z4, c);
        let res = mod_add(&m3, &az4, p, s);
        xx.zeroize();
        m2.zeroize();
        m3.zeroize();
        z4.zeroize();
        az4.zeroize();
        res
    };

    // X3 = M^2 - 2*S
    let mut msq = fe_sqr(&m, c);
    let mut s2 = mod_dbl(&s_v, p, s);
    let x3 = mod_sub(&msq, &s2, p, s);

    // Y3 = M*(S - X3) - 8*YYYY
    let mut st = mod_sub(&s_v, &x3, p, s);
    let mut mst = fe_mul(&m, &st, c);
    let mut yyyy2 = mod_dbl(&yyyy, p, s);
    let mut yyyy4 = mod_dbl(&yyyy2, p, s);
    let mut yyyy8 = mod_dbl(&yyyy4, p, s);
    let y3 = mod_sub(&mst, &yyyy8, p, s);

    // Z3 = 2*Y*Z
    let mut y2 = mod_dbl(&a.y, p, s);
    let z3 = fe_mul(&y2, &a.z, c);

    let doubled = Jac {
        x: x3,
        y: y3,
        z: z3,
    };
    let inf = jac_infinity(c);
    let is_inf = jac_is_inf(a, c) | limbs_is_zero(&a.y, s);
    let out = jac_ct_select(&doubled, &inf, is_inf);

    yy.zeroize();
    yyyy.zeroize();
    zz.zeroize();
    xyy.zeroize();
    xyy2.zeroize();
    s_v.zeroize();
    m.zeroize();
    msq.zeroize();
    s2.zeroize();
    st.zeroize();
    mst.zeroize();
    yyyy2.zeroize();
    yyyy4.zeroize();
    yyyy8.zeroize();
    y2.zeroize();

    out
}

/// Constant-time complete Jacobian point addition (`add-2007-bl`).
///
/// Handles all exceptional cases (`a == inf`, `b == inf`, `a == b`, `a == -b`)
/// without secret-dependent branches.
fn jac_add_ct(a: &Jac, b: &Jac, c: &StaticCurve) -> Jac {
    let s = c.field.limbs;
    let p = &c.field.m;

    let mut z1z1 = fe_sqr(&a.z, c);
    let mut z2z2 = fe_sqr(&b.z, c);
    let mut u1 = fe_mul(&a.x, &z2z2, c);
    let mut u2 = fe_mul(&b.x, &z1z1, c);
    let mut bz2 = fe_mul(&b.z, &z2z2, c);
    let mut s1 = fe_mul(&a.y, &bz2, c);
    let mut az1 = fe_mul(&a.z, &z1z1, c);
    let mut s2 = fe_mul(&b.y, &az1, c);
    let mut h = mod_sub(&u2, &u1, p, s);
    let mut r = mod_sub(&s2, &s1, p, s);

    let mut h2 = fe_sqr(&h, c);
    let mut h3 = fe_mul(&h2, &h, c);
    let mut u1h2 = fe_mul(&u1, &h2, c);
    let mut r2 = fe_sqr(&r, c);
    let mut x3 = mod_sub(&r2, &h3, p, s);
    let mut u1h2_2 = mod_dbl(&u1h2, p, s);
    let x3b = mod_sub(&x3, &u1h2_2, p, s);

    let mut ux = mod_sub(&u1h2, &x3b, p, s);
    let mut rux = fe_mul(&r, &ux, c);
    let mut s1h3 = fe_mul(&s1, &h3, c);
    let y3 = mod_sub(&rux, &s1h3, p, s);

    let mut z1z2 = fe_mul(&a.z, &b.z, c);
    let z3 = fe_mul(&z1z2, &h, c);

    let mut gen_res = Jac {
        x: x3b,
        y: y3,
        z: z3,
    };
    let mut dbl_res = jac_dbl_ct(a, c);
    let inf = jac_infinity(c);

    let a_inf = jac_is_inf(a, c);
    let b_inf = jac_is_inf(b, c);
    let h_zero = limbs_is_zero(&h, s);
    let r_zero = limbs_is_zero(&r, s);

    let mut res = gen_res;
    res = jac_ct_select(&res, &inf, h_zero & !r_zero);
    res = jac_ct_select(&res, &dbl_res, h_zero & r_zero);
    res = jac_ct_select(&res, a, b_inf);
    res = jac_ct_select(&res, b, a_inf);

    z1z1.zeroize();
    z2z2.zeroize();
    u1.zeroize();
    u2.zeroize();
    bz2.zeroize();
    s1.zeroize();
    az1.zeroize();
    s2.zeroize();
    h.zeroize();
    r.zeroize();
    h2.zeroize();
    h3.zeroize();
    u1h2.zeroize();
    r2.zeroize();
    x3.zeroize();
    u1h2_2.zeroize();
    ux.zeroize();
    rux.zeroize();
    s1h3.zeroize();
    z1z2.zeroize();
    gen_res.zeroize();
    dbl_res.zeroize();

    res
}

/// Pure-stack affine point addition `a + b` on curve `c`.
pub(crate) fn point_add_affine(c: &StaticCurve, a: &AffinePoint, b: &AffinePoint) -> AffinePoint {
    let mut ja = to_jac(a, c);
    let mut jb = to_jac(b, c);
    let mut sum = jac_add_ct(&ja, &jb, c);
    let out = from_jac(&sum, c);
    ja.zeroize();
    jb.zeroize();
    sum.zeroize();
    out
}

/// Constant-time pure-stack 4-bit fixed-window scalar multiplication `k * base_jac`
/// with Brumley-Tuveri fixed-bit-length scalar masking.
fn scalar_mul_jac_soft(c: &StaticCurve, mut self_jac: Jac, k: &Limbs) -> AffinePoint {
    let bits = c.scalar.bit_len;
    debug_assert!(bits > 0 && bits < MAX_LIMBS * 64);
    debug_assert!(k[c.scalar.limbs..].iter().all(|&w| w == 0));

    let mut k_limbs = sc_reduce_limbs(k, &c.scalar);
    let n = &c.scalar.m;

    // Brumley-Tuveri fixed-bit-length scalar masking: pick k_eff in
    // {k_mod + n, k_mod + 2*n} so bit `bits` is always 1.
    let mut k1 = limbs_zero();
    let mut carry = 0u64;
    for j in 0..MAX_LIMBS {
        let (s1, c1) = k_limbs[j].overflowing_add(n[j]);
        let (s2, c2) = s1.overflowing_add(carry);
        k1[j] = s2;
        carry = (c1 as u64) | (c2 as u64);
    }

    let mut k2 = limbs_zero();
    carry = 0;
    for j in 0..MAX_LIMBS {
        let (s1, c1) = k1[j].overflowing_add(n[j]);
        let (s2, c2) = s1.overflowing_add(carry);
        k2[j] = s2;
        carry = (c1 as u64) | (c2 as u64);
    }

    let k1_has_top = (((k1[bits / 64] >> (bits % 64)) & 1) as u8).ct_eq(&1u8);
    k_limbs = limbs_ct_select(&k2, &k1, k1_has_top);
    k1.zeroize();
    k2.zeroize();

    let inf = jac_infinity(c);
    let mut table = [inf; 16];
    table[1] = self_jac;
    for idx in 2..16 {
        table[idx] = jac_add_ct(&table[idx - 1], &self_jac, c);
    }

    let mut acc = inf;
    let mut selected = inf;
    let total_bits = bits + 1;
    let first_w = match total_bits % 4 {
        0 => 4,
        r => r,
    };
    let mut i = total_bits;
    while i > 0 {
        let w = if i == total_bits { first_w } else { 4 };
        for _ in 0..w {
            acc = jac_dbl_ct(&acc, c);
        }
        let mut nib = 0u8;
        for kk in 0..w {
            let bit_idx = i - w + kk;
            let bit = ((k_limbs[bit_idx / 64] >> (bit_idx % 64)) & 1) as u8;
            nib |= bit << kk;
        }
        selected = inf;
        for (idx, entry) in table.iter().enumerate() {
            let eq = (idx as u8).ct_eq(&nib);
            selected = jac_ct_select(&selected, entry, eq);
        }
        acc = jac_add_ct(&acc, &selected, c);
        i -= w;
    }

    let res = from_jac(&acc, c);
    k_limbs.zeroize();
    self_jac.zeroize();
    table.zeroize();
    acc.zeroize();
    selected.zeroize();
    res
}

/// Constant-time pure-stack 4-bit fixed-window scalar multiplication `k * pt`
/// with Brumley-Tuveri fixed-bit-length scalar masking.
pub(crate) fn scalar_mul_soft(c: &StaticCurve, pt: &AffinePoint, k: &Limbs) -> AffinePoint {
    scalar_mul_jac_soft(c, to_jac(pt, c), k)
}

/// Scalar multiplication `k * pt` on curve `c`.
/// Routes P-256 to `nistz256` assembly when available, otherwise runs the
/// constant-time pure-stack ladder [`scalar_mul_soft`].
pub(crate) fn scalar_mul(c: &StaticCurve, pt: &AffinePoint, k: &Limbs) -> AffinePoint {
    #[cfg(any(crown_x86_64_asm_exp, crown_aarch64_asm_exp))]
    if matches!(c.id, Some(CurveId::P256)) {
        let px = [pt.x[0], pt.x[1], pt.x[2], pt.x[3]];
        let py = [pt.y[0], pt.y[1], pt.y[2], pt.y[3]];
        let mut kl = [k[0], k[1], k[2], k[3]];
        let (rx, ry, inf) = super::nistz256::driver::mul_limbs(&px, &py, pt.infinity, &kl);
        kl.zeroize();
        let mut x = limbs_zero();
        let mut y = limbs_zero();
        x[..4].copy_from_slice(&rx);
        y[..4].copy_from_slice(&ry);
        return AffinePoint {
            x,
            y,
            infinity: inf,
        };
    }
    scalar_mul_soft(c, pt, k)
}

/// Generator scalar multiplication `k * G` on curve `c`.
/// Routes P-256 to the precomputed `nistz256` generator table when available,
/// otherwise starts directly from the precomputed domain coordinates `(gx_domain, gy_domain)`.
pub(crate) fn scalar_mul_base(c: &StaticCurve, k: &Limbs) -> AffinePoint {
    #[cfg(any(crown_x86_64_asm_exp, crown_aarch64_asm_exp))]
    if matches!(c.id, Some(CurveId::P256)) {
        let mut kl = [k[0], k[1], k[2], k[3]];
        let (rx, ry, inf) = super::nistz256::driver::mul_base_limbs(&kl);
        kl.zeroize();
        let mut x = limbs_zero();
        let mut y = limbs_zero();
        x[..4].copy_from_slice(&rx);
        y[..4].copy_from_slice(&ry);
        return AffinePoint {
            x,
            y,
            infinity: inf,
        };
    }
    let g_jac = Jac {
        x: c.gx_domain,
        y: c.gy_domain,
        z: fe_one_domain(c),
    };
    scalar_mul_jac_soft(c, g_jac, k)
}

// ---------------------------------------------------------------------------
// Zero-alloc stack ASN.1 DER signature codec
// ---------------------------------------------------------------------------

fn write_der_len_stack(out: &mut [u8], pos: &mut usize, len: usize) {
    if len < 0x80 {
        out[*pos] = len as u8;
        *pos += 1;
    } else if len <= 0xff {
        out[*pos] = 0x81;
        out[*pos + 1] = len as u8;
        *pos += 2;
    } else {
        out[*pos] = 0x82;
        out[*pos + 1] = (len >> 8) as u8;
        out[*pos + 2] = len as u8;
        *pos += 3;
    }
}

fn encode_der_uint_stack(val: &Limbs, width: usize, out: &mut [u8], pos: &mut usize) {
    let w = width.clamp(1, MAX_FIELD_BYTES);
    let mut raw = [0u8; MAX_FIELD_BYTES];
    to_be_bytes_padded(val, &mut raw[..w]);
    let mut first = 0usize;
    while first + 1 < w && raw[first] == 0 {
        first += 1;
    }
    let trimmed = &raw[first..w];
    let need_zero = (trimmed[0] & 0x80) != 0;
    let body_len = trimmed.len() + usize::from(need_zero);

    out[*pos] = 0x02;
    *pos += 1;
    write_der_len_stack(out, pos, body_len);
    if need_zero {
        out[*pos] = 0x00;
        *pos += 1;
    }
    out[*pos..*pos + trimmed.len()].copy_from_slice(trimmed);
    *pos += trimmed.len();
}

/// Encode `(r, s)` as canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`
/// into a stack buffer `out`, returning the encoded byte length.
pub(crate) fn encode_der_sig_stack(
    r: &Limbs,
    s: &Limbs,
    width: usize,
    out: &mut [u8; MAX_DER_SIG_LEN],
) -> usize {
    let mut body = [0u8; MAX_DER_SIG_LEN];
    let mut body_len = 0usize;
    encode_der_uint_stack(r, width, &mut body, &mut body_len);
    encode_der_uint_stack(s, width, &mut body, &mut body_len);

    let mut pos = 0usize;
    out[pos] = 0x30;
    pos += 1;
    write_der_len_stack(out, &mut pos, body_len);
    out[pos..pos + body_len].copy_from_slice(&body[..body_len]);
    pos + body_len
}

fn read_der_tlv_stack(input: &[u8], expected_tag: u8) -> CryptoResult<(&[u8], &[u8])> {
    if input.len() < 2 || input[0] != expected_tag {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::UnexpectedTag,
        ));
    }
    let b1 = input[1] as usize;
    let (hdr_len, len) = if b1 < 0x80 {
        (2, b1)
    } else {
        let n = b1 & 0x7f;
        if n == 0 || n > 2 || input.len() < 2 + n {
            return Err(CryptoError::Asn1Error(
                crate::error::Asn1Error::InvalidLength,
            ));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 || (n == 2 && len <= 0xff) {
            return Err(CryptoError::Asn1Error(
                crate::error::Asn1Error::NonCanonical,
            ));
        }
        (2 + n, len)
    };
    if input.len() < hdr_len + len {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::UnexpectedEof,
        ));
    }
    Ok((&input[hdr_len..hdr_len + len], &input[hdr_len + len..]))
}

fn read_der_uint_stack(input: &[u8], max_width: usize) -> CryptoResult<(Limbs, &[u8])> {
    let (body, rest) = read_der_tlv_stack(input, 0x02)?;
    if body.is_empty() || (body[0] & 0x80) != 0 {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::InvalidInteger,
        ));
    }
    if body.len() > 1 && body[0] == 0x00 && (body[1] & 0x80) == 0 {
        return Err(CryptoError::InvalidSignature(
            crate::error::SignatureError::NonCanonical,
        ));
    }
    let trimmed = if body.len() > 1 && body[0] == 0x00 {
        &body[1..]
    } else {
        body
    };
    if trimmed.len() > max_width || trimmed.len() > MAX_LIMBS * 8 {
        return Err(CryptoError::InvalidSignature(
            crate::error::SignatureError::OutOfRange,
        ));
    }
    Ok((from_be_bytes(trimmed, max_width.min(MAX_LIMBS * 8)), rest))
}

/// Decode canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` onto the
/// stack, enforcing canonical DER lengths/integers and `<= max_width` bytes per
/// integer.
pub(crate) fn decode_der_sig_stack(der: &[u8], max_width: usize) -> CryptoResult<(Limbs, Limbs)> {
    let (seq, trailing) = read_der_tlv_stack(der, 0x30)?;
    if !trailing.is_empty() {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::TrailingData,
        ));
    }
    let (r, rest) = read_der_uint_stack(seq, max_width)?;
    let (s, rest) = read_der_uint_stack(rest, max_width)?;
    if !rest.is_empty() {
        return Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::TrailingData,
        ));
    }
    Ok((r, s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_curves() -> [(&'static str, &'static StaticCurve); 5] {
        [
            ("P-256", &P256),
            ("P-384", &P384),
            ("P-521", &P521),
            ("SM2", &SM2),
            ("GBT-Example", &GBT_EXAMPLE_CURVE),
        ]
    }

    fn verify_mod_params(name: &str, mp: &ModParams) {
        let s = mp.limbs;
        assert!((1..=MAX_LIMBS).contains(&s), "{name}: limbs out of range");
        assert_eq!(mp.byte_len, mp.bit_len.div_ceil(8), "{name}: byte_len");
        assert_eq!(
            mp.limbs,
            mp.bit_len.div_ceil(64),
            "{name}: limbs vs bit_len"
        );

        // Unused upper limbs must be zero.
        for i in s..MAX_LIMBS {
            assert_eq!(mp.m[i], 0, "{name}: m upper limb {i}");
            assert_eq!(mp.r[i], 0, "{name}: r upper limb {i}");
            assert_eq!(mp.r2[i], 0, "{name}: r2 upper limb {i}");
            assert_eq!(mp.m_minus_2[i], 0, "{name}: m_minus_2 upper limb {i}");
        }

        // Exact bit_len matches MSB of m.
        let top_limb = mp.m[s - 1];
        assert_ne!(top_limb, 0, "{name}: top limb must be non-zero");
        let actual_bits = (s * 64) - (top_limb.leading_zeros() as usize);
        assert_eq!(actual_bits, mp.bit_len, "{name}: bit_len");

        // m is odd and m * m_inv == -1 (mod 2^64).
        assert_eq!(mp.m[0] & 1, 1, "{name}: m must be odd");
        assert_eq!(
            mp.m[0].wrapping_mul(mp.m_inv),
            u64::MAX,
            "{name}: m * m_inv == -1 mod 2^64"
        );

        // m_minus_2 + 2 == m.
        let mut two = limbs_zero();
        two[0] = 2;
        assert_eq!(
            mod_add(&mp.m_minus_2, &two, &mp.m, s),
            limbs_zero(),
            "{name}: m_minus_2 + 2 == 0 (mod m)"
        );
        assert!(
            bool::from(limbs_lt(&mp.m_minus_2, &mp.m, s)),
            "{name}: m_minus_2 < m"
        );

        // Compute R = 2^(64 * s) mod m independently by repeated doubling from 1.
        let mut calc_r = limbs_one();
        for _ in 0..(64 * s) {
            calc_r = mod_dbl(&calc_r, &mp.m, s);
        }
        assert_eq!(mp.r, calc_r, "{name}: r == 2^(64*s) mod m");

        // Compute R^2 = R * 2^(64 * s) mod m independently by repeated doubling from R.
        let mut calc_r2 = calc_r;
        for _ in 0..(64 * s) {
            calc_r2 = mod_dbl(&calc_r2, &mp.m, s);
        }
        assert_eq!(mp.r2, calc_r2, "{name}: r2 == R^2 mod m");

        // Cross-check Montgomery identities:
        // mont_to(1) == R, mont_from(R) == 1, mont_mul(R, R) == R.
        assert_eq!(mont_to(&limbs_one(), mp), mp.r, "{name}: mont_to(1) == R");
        assert_eq!(
            mont_from(&mp.r, mp),
            limbs_one(),
            "{name}: mont_from(R) == 1"
        );
        assert_eq!(
            mont_mul(&mp.r, &mp.r, mp),
            mp.r,
            "{name}: mont_mul(R, R) == R"
        );
    }

    #[test]
    fn verify_all_precomputed_curve_constants() {
        for (name, c) in all_curves() {
            verify_mod_params(name, &c.field);
            verify_mod_params(name, &c.scalar);

            let s = c.field.limbs;
            let p = &c.field.m;

            // p ≡ 3 (mod 4) and 4 * sqrt_exp == p + 1.
            assert_eq!(p[0] & 3, 3, "{name}: p must be 3 mod 4");
            let mut four_sqrt = limbs_zero();
            let mut carry = 0u64;
            for i in 0..s {
                let shifted = (c.sqrt_exp[i] << 2) | carry;
                carry = c.sqrt_exp[i] >> 62;
                four_sqrt[i] = shifted;
            }
            // Subtract 1 from four_sqrt (with top carry) and compare to p.
            let mut p_plus_1 = limbs_zero();
            let mut p_carry = 1u64;
            for i in 0..s {
                let (v, o) = p[i].overflowing_add(p_carry);
                p_plus_1[i] = v;
                p_carry = o as u64;
            }
            assert_eq!(four_sqrt, p_plus_1, "{name}: 4 * sqrt_exp == p + 1");
            assert_eq!(carry, p_carry, "{name}: 4 * sqrt_exp carry == p + 1 carry");

            // sqrt_exp_bits matches exact bit length of sqrt_exp.
            let mut top_idx = s - 1;
            while top_idx > 0 && c.sqrt_exp[top_idx] == 0 {
                top_idx -= 1;
            }
            let calc_sqrt_bits =
                (top_idx + 1) * 64 - (c.sqrt_exp[top_idx].leading_zeros() as usize);
            assert_eq!(c.sqrt_exp_bits, calc_sqrt_bits, "{name}: sqrt_exp_bits");

            // Domain representations match fe_to_domain.
            assert_eq!(c.a_domain, fe_to_domain(&c.a, c), "{name}: a_domain");
            assert_eq!(c.b_domain, fe_to_domain(&c.b, c), "{name}: b_domain");
            assert_eq!(c.gx_domain, fe_to_domain(&c.gx, c), "{name}: gx_domain");
            assert_eq!(c.gy_domain, fe_to_domain(&c.gy, c), "{name}: gy_domain");

            // Generator lies on curve: gy^2 == gx^3 + a*gx + b (mod p).
            let g = generator_affine(c);
            assert!(is_on_curve(c, &g), "{name}: G must lie on curve");

            // Square root of gy^2 recovers gy or -gy.
            let gy_sq = fe_sqr(&c.gy_domain, c);
            let root = fe_from_domain(&fe_sqrt_ct(&gy_sq, c), c);
            let neg_gy = mod_neg(&c.gy, p, s);
            assert!(
                root == c.gy || root == neg_gy,
                "{name}: sqrt(gy^2) must be +-gy"
            );

            // Group order check: n * G == infinity and (n - 1) * G == -G.
            let ng = scalar_mul_base(c, &c.scalar.m);
            assert!(ng.is_infinity(), "{name}: n * G must be infinity");
            assert_eq!(ng, AffinePoint::infinity());

            let n_minus_1 = sc_sub(&limbs_zero(), &limbs_one(), c);
            let nm1_g = scalar_mul_base(c, &n_minus_1);
            assert!(!nm1_g.is_infinity(), "{name}: (n - 1) * G must be finite");
            assert_eq!(nm1_g.x, c.gx, "{name}: (n - 1)*G.x == G.x");
            assert_eq!(nm1_g.y, neg_gy, "{name}: (n - 1)*G.y == -G.y");

            // (n - 1)*G + G == infinity.
            assert!(
                point_add_affine(c, &nm1_g, &g).is_infinity(),
                "{name}: (n - 1)*G + G == inf"
            );
        }
    }

    #[test]
    fn field_and_scalar_arithmetic_identities() {
        for (name, c) in all_curves() {
            let s = c.field.limbs;
            let p = &c.field.m;
            let one = limbs_one();
            let zero = limbs_zero();
            let p_minus_1 = mod_sub(&zero, &one, p, s);

            // Field add/sub/neg boundaries.
            assert_eq!(mod_add(&p_minus_1, &one, p, s), zero, "{name}: (p-1)+1");
            assert_eq!(mod_sub(&zero, &one, p, s), p_minus_1, "{name}: 0-1");
            assert_eq!(mod_neg(&zero, p, s), zero, "{name}: -0");
            assert_eq!(mod_neg(&one, p, s), p_minus_1, "{name}: -1");

            // Base-field mul/sqr boundaries: (p - 1)^2 == 1 (mod p).
            let p_minus_1_d = fe_to_domain(&p_minus_1, c);
            assert_eq!(
                fe_mul(&p_minus_1_d, &p_minus_1_d, c),
                fe_one_domain(c),
                "{name}: (p-1)*(p-1) == 1"
            );
            assert_eq!(
                fe_sqr(&p_minus_1_d, c),
                fe_one_domain(c),
                "{name}: (p-1)^2 == 1"
            );

            // Field inversion: gx * gx^-1 == 1 and inv(0) == 0.
            let gx_inv_d = fe_inv_ct(&c.gx_domain, c);
            let prod_d = fe_mul(&c.gx_domain, &gx_inv_d, c);
            assert_eq!(prod_d, fe_one_domain(c), "{name}: gx * gx^-1 == 1");
            assert_eq!(fe_inv_ct(&zero, c), zero, "{name}: fe_inv(0) == 0");

            // Scalar inversion & mul: k * k^-1 == 1 mod n.
            let k = c.gx; // arbitrary 256..521-bit value
            let k_mod = sc_reduce_limbs(&k, &c.scalar);
            assert!(!bool::from(limbs_is_zero(&k_mod, c.scalar.limbs)));
            let k_inv = sc_inv_ct(&k_mod, c);
            assert_eq!(
                sc_mul(&k_mod, &k_inv, c),
                one,
                "{name}: k * k^-1 == 1 mod n"
            );
            assert_eq!(sc_inv_ct(&zero, c), zero, "{name}: sc_inv(0) == 0");

            // Scalar add/sub wraparound.
            let n_minus_1 = sc_sub(&zero, &one, c);
            assert_eq!(sc_add(&n_minus_1, &one, c), zero, "{name}: (n-1)+1 == 0");
            assert_eq!(sc_sub(&zero, &one, c), n_minus_1, "{name}: 0-1 == n-1");
            assert_eq!(
                sc_mul(&n_minus_1, &n_minus_1, c),
                one,
                "{name}: (-1)^2 == 1"
            );
        }

        // P-521 Mersenne fold reduces p = 2^521 - 1 to 0.
        assert_eq!(p521_fe_mul(&P521.field.m, &limbs_one()), limbs_zero());
    }

    #[test]
    fn sc_reduce_be_bytes_short_exact_and_overlong() {
        for (name, c) in all_curves() {
            let mp = &c.scalar;
            // Empty -> 0.
            assert_eq!(sc_reduce_be_bytes(&[], mp), limbs_zero());

            // Exact m bytes -> 0.
            let mut m_bytes = [0u8; MAX_FIELD_BYTES];
            to_be_bytes_padded(&mp.m, &mut m_bytes[..mp.byte_len]);
            assert_eq!(
                sc_reduce_be_bytes(&m_bytes[..mp.byte_len], mp),
                limbs_zero(),
                "{name}: m mod m == 0"
            );

            // Multi-chunk reduction: (1 * R + 5) mod m == (R + 5) mod m.
            let chunk = mp.limbs * 8;
            let mut wide = [0u8; MAX_LIMBS * 8 + 1];
            wide[0] = 1;
            wide[chunk] = 5;
            let got = sc_reduce_be_bytes(&wide[..chunk + 1], mp);
            let mut five = limbs_zero();
            five[0] = 5;
            let expect = mod_add(&mp.r, &five, &mp.m, mp.limbs);
            assert_eq!(got, expect, "{name}: (R + 5) mod n");

            // Exact 2-chunk length (hits `bytes.len() % chunk_bytes == 0 => chunk_bytes`).
            let mut two_chunks = [0u8; 2 * MAX_LIMBS * 8];
            two_chunks[0] = 0x12;
            two_chunks[chunk - 1] = 0x03;
            two_chunks[chunk] = 0x34;
            two_chunks[2 * chunk - 1] = 0x07;
            let hi = from_be_bytes(&two_chunks[..chunk], chunk);
            let lo = from_be_bytes(&two_chunks[chunk..2 * chunk], chunk);
            let expect_two = sc_add(&sc_mul(&hi, &mp.r, c), &sc_reduce_limbs(&lo, mp), c);
            assert_eq!(
                sc_reduce_be_bytes(&two_chunks[..2 * chunk], mp),
                expect_two,
                "{name}: exact 2 * chunk reduction"
            );

            // 3-chunk length (`2 * chunk + 3`): c0 * R^2 + c1 * R + c2 (mod n).
            let mut three_chunks = [0u8; 2 * MAX_LIMBS * 8 + 3];
            three_chunks[0] = 0x01;
            three_chunks[1] = 0x02;
            three_chunks[2] = 0x03;
            three_chunks[3] = 0x45;
            three_chunks[3 + chunk - 1] = 0x06;
            three_chunks[3 + chunk] = 0x78;
            three_chunks[2 * chunk + 2] = 0x09;
            let c0 = from_be_bytes(&three_chunks[..3], chunk);
            let c1 = from_be_bytes(&three_chunks[3..3 + chunk], chunk);
            let c2 = from_be_bytes(&three_chunks[3 + chunk..2 * chunk + 3], chunk);
            let expect_three = sc_add(
                &sc_add(&sc_mul(&c0, &mp.r2, c), &sc_mul(&c1, &mp.r, c), c),
                &sc_reduce_limbs(&c2, mp),
                c,
            );
            assert_eq!(
                sc_reduce_be_bytes(&three_chunks[..2 * chunk + 3], mp),
                expect_three,
                "{name}: 3-chunk (2 * chunk + 3) reduction"
            );
        }
    }

    #[test]
    fn sec1_compressed_and_uncompressed_roundtrip_all_curves() {
        for (name, c) in all_curves() {
            let width = c.field.byte_len;
            let g = generator_affine(c);
            let mut uncomp = [0u8; 1 + 2 * MAX_FIELD_BYTES];
            let written = encode_uncompressed(c, &g, &mut uncomp).unwrap();
            assert_eq!(written, 1 + 2 * width);
            assert_eq!(
                decode_strict_uncompressed(c, &uncomp[..written]).unwrap(),
                g,
                "{name}: uncompressed roundtrip"
            );
            assert_eq!(
                decode_strict_sec1(c, &uncomp[..written]).unwrap(),
                g,
                "{name}: sec1 uncompressed roundtrip"
            );

            // Compressed encoding of G and -G.
            let mut comp = [0u8; 1 + MAX_FIELD_BYTES];
            let y_odd = bool::from(limbs_is_odd(&g.y));
            comp[0] = if y_odd { 0x03 } else { 0x02 };
            comp[1..1 + width].copy_from_slice(&uncomp[1..1 + width]);
            assert_eq!(
                decode_strict_sec1(c, &comp[..1 + width]).unwrap(),
                g,
                "{name}: compressed G"
            );

            comp[0] = if y_odd { 0x02 } else { 0x03 };
            let neg_g = decode_strict_sec1(c, &comp[..1 + width]).unwrap();
            assert_eq!(neg_g.x, g.x);
            assert_eq!(neg_g.y, mod_neg(&g.y, &c.field.m, c.field.limbs));
            assert!(point_add_affine(c, &g, &neg_g).is_infinity());

            // BufferTooSmall check.
            assert_eq!(
                encode_uncompressed(c, &g, &mut uncomp[..written - 1]).unwrap_err(),
                CryptoError::BufferTooSmall
            );
            // Infinity rejected by encoder.
            assert_eq!(
                encode_uncompressed(c, &AffinePoint::infinity(), &mut uncomp).unwrap_err(),
                CryptoError::InvalidKey(crate::error::KeyError::IdentityPoint)
            );
        }
    }

    #[test]
    fn stack_der_sig_codec_roundtrip_and_rejects_malformed() {
        for (name, c) in all_curves() {
            let mut out = [0u8; MAX_DER_SIG_LEN];
            let len = encode_der_sig_stack(&c.gx, &c.gy, c.field.byte_len, &mut out);
            assert!(len <= MAX_DER_SIG_LEN);
            let (r, s) = decode_der_sig_stack(&out[..len], c.field.byte_len).unwrap();
            assert_eq!(r, c.gx, "{name}: DER r");
            assert_eq!(s, c.gy, "{name}: DER s");
        }

        // Exact small-component encoding: r = 1, s = 0x80.
        let r = limbs_one();
        let mut s = limbs_zero();
        s[0] = 0x80;
        let mut out = [0u8; MAX_DER_SIG_LEN];
        let len = encode_der_sig_stack(&r, &s, 32, &mut out);
        assert_eq!(
            &out[..len],
            &[0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80]
        );
        assert_eq!(decode_der_sig_stack(&out[..len], 32).unwrap(), (r, s));

        // Reject malformed DER with Asn1Error.
        assert_eq!(
            decode_der_sig_stack(&[], 32).unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::UnexpectedTag)
        );
        assert_eq!(
            decode_der_sig_stack(&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01], 32)
                .unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::InvalidInteger)
        );
        assert_eq!(
            decode_der_sig_stack(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01], 32)
                .unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::NonCanonical)
        );
        assert_eq!(
            decode_der_sig_stack(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00], 32)
                .unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::TrailingData)
        );
        // Indefinite length (0x80).
        assert_eq!(
            decode_der_sig_stack(
                &[0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00, 0x00],
                32
            )
            .unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::InvalidLength)
        );
        // Non-canonical long-form length for short payload (`0x81 0x06`).
        assert_eq!(
            decode_der_sig_stack(&[0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01], 32)
                .unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::NonCanonical)
        );
        // Non-canonical 2-byte length (`0x82 0x00 0x80` fits in 1 byte).
        let mut non_canon_len2 = [0u8; 4 + 0x80];
        non_canon_len2[0] = 0x30;
        non_canon_len2[1] = 0x82;
        non_canon_len2[2] = 0x00;
        non_canon_len2[3] = 0x80;
        assert_eq!(
            decode_der_sig_stack(&non_canon_len2, 66).unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::NonCanonical)
        );
        // Empty INTEGER (`0x02 0x00`).
        assert_eq!(
            decode_der_sig_stack(&[0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01], 32).unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::InvalidInteger)
        );
        // Truncated SEQUENCE.
        assert_eq!(
            decode_der_sig_stack(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01], 32).unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::UnexpectedEof)
        );
        // Extra 3rd INTEGER inside SEQUENCE.
        assert_eq!(
            decode_der_sig_stack(
                &[0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
                32
            )
            .unwrap_err(),
            CryptoError::Asn1Error(crate::error::Asn1Error::TrailingData)
        );
        assert_eq!(
            decode_der_sig_stack(&out[..len], 0).unwrap_err(),
            CryptoError::InvalidSignature(crate::error::SignatureError::OutOfRange)
        );
    }

    #[test]
    fn point_add_and_scalar_mul_exceptional_cases() {
        for (name, c) in all_curves() {
            let g = generator_affine(c);
            let neg_g = AffinePoint {
                x: g.x,
                y: mod_neg(&g.y, &c.field.m, c.field.limbs),
                infinity: false,
            };
            let inf = AffinePoint::infinity();

            let mut two = limbs_zero();
            two[0] = 2;
            let mut three = limbs_zero();
            three[0] = 3;

            let g2_mul = scalar_mul_soft(c, &g, &two);
            let g2_add = point_add_affine(c, &g, &g);
            assert_eq!(g2_mul, g2_add, "{name}: 2G == G+G");
            assert!(is_on_curve(c, &g2_mul));

            let g3_mul = scalar_mul_soft(c, &g, &three);
            let g3_add = point_add_affine(c, &g2_add, &g);
            assert_eq!(g3_mul, g3_add, "{name}: 3G == 2G+G");

            assert_eq!(point_add_affine(c, &g, &neg_g), inf, "{name}: G + (-G)");
            assert_eq!(point_add_affine(c, &g, &inf), g, "{name}: G + inf");
            assert_eq!(point_add_affine(c, &inf, &g), g, "{name}: inf + G");
            assert_eq!(point_add_affine(c, &inf, &inf), inf, "{name}: inf + inf");
            assert_eq!(
                scalar_mul_soft(c, &inf, &three),
                inf,
                "{name}: 3 * inf == inf"
            );
            assert_eq!(
                scalar_mul_soft(c, &g, &limbs_zero()),
                inf,
                "{name}: 0 * G == inf"
            );
            assert_eq!(
                scalar_mul_soft(c, &g, &limbs_one()),
                g,
                "{name}: 1 * G == G"
            );

            // Cross-check dispatched `scalar_mul` and `scalar_mul_base` against `scalar_mul_soft`.
            let n_minus_1 = sc_sub(&limbs_zero(), &limbs_one(), c);
            for (k_name, k) in [
                ("0", limbs_zero()),
                ("1", limbs_one()),
                ("2", two),
                ("3", three),
                ("n-1", n_minus_1),
                ("n", c.scalar.m),
            ] {
                let soft = scalar_mul_soft(c, &g, &k);
                assert_eq!(
                    scalar_mul(c, &g, &k),
                    soft,
                    "{name}: scalar_mul({k_name} * G) == soft"
                );
                assert_eq!(
                    scalar_mul_base(c, &k),
                    soft,
                    "{name}: scalar_mul_base({k_name} * G) == soft"
                );
            }
            assert_eq!(
                scalar_mul(c, &inf, &three),
                inf,
                "{name}: scalar_mul(3 * inf) == inf"
            );
        }
    }
}

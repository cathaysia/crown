use clap::{Parser, ValueEnum};
use crown::{
    envelope::EvpAeadCipher,
    error::CryptoResult,
    hazmat::{
        envelope::{EvpAeadHazmatExt, EvpBlockCipher, EvpStreamCipher, EvpXts},
        padding::{self, Padding},
    },
    legacy::envelope::{EvpAeadLegacyExt, EvpBlockLegacyExt, EvpStreamLegacyExt},
};
use strum_macros::EnumString;

#[derive(Debug, Parser)]
pub struct ArgsEnc {
    pub algorithm: EncAlgorithm,
    #[clap(long)]
    pub key: String,
    #[clap(long)]
    pub iv: String,
    #[clap(long = "aad")]
    pub aad_file: Option<String>,
    #[clap(long = "in")]
    pub in_file: String,
    #[clap(long = "out")]
    pub out_file: String,
    #[clap(long)]
    pub tagout: Option<String>,
    #[clap(long)]
    pub rounds: Option<usize>,
    #[clap(long, default_value = "pkcs7")]
    pub padding_mode: PaddingMode,
}

#[derive(Debug, Parser)]
pub struct ArgsDec {
    pub algorithm: EncAlgorithm,
    #[clap(long)]
    pub key: String,
    #[clap(long)]
    pub iv: String,
    #[clap(long = "aad")]
    pub aad_file: Option<String>,
    #[clap(long = "in")]
    pub in_file: String,
    #[clap(long = "out")]
    pub out_file: String,
    #[clap(long)]
    pub tagin: Option<String>,
    #[clap(long)]
    pub rounds: Option<usize>,
    #[clap(long, default_value = "pkcs7")]
    pub padding_mode: PaddingMode,
}

#[derive(Default, Debug, Clone, ValueEnum, EnumString)]
#[clap(rename_all = "kebab-case")]
#[strum(serialize_all = "kebab-case")]
pub enum PaddingMode {
    #[default]
    Pkcs7,
    AnsiX923,
    Iso10126,
    Iso7816,
    NoPadding,
    ZeroPadding,
}

impl From<PaddingMode> for Box<dyn Padding> {
    fn from(value: PaddingMode) -> Self {
        match value {
            PaddingMode::Pkcs7 => Box::new(padding::Pkcs7),
            PaddingMode::AnsiX923 => Box::new(padding::AnsiX923),
            PaddingMode::Iso10126 => Box::new(padding::Iso10126),
            PaddingMode::Iso7816 => Box::new(padding::Iso7816),
            PaddingMode::NoPadding => Box::new(padding::NoPadding),
            PaddingMode::ZeroPadding => Box::new(padding::ZeroPadding),
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub enum Cipher {
    Aead(EvpAeadCipher),
    Stream(EvpStreamCipher),
    Block(EvpBlockCipher),
    Xts(EvpXts),
}

macro_rules! new_ccm_cipher {
    ($method:ident, $key:expr, $iv:expr $(, $rounds:expr)?) => {
        match $iv.len() {
            7 => EvpAeadCipher::$method::<16, 7>($key $(, $rounds)?).map(Cipher::Aead),
            8 => EvpAeadCipher::$method::<16, 8>($key $(, $rounds)?).map(Cipher::Aead),
            9 => EvpAeadCipher::$method::<16, 9>($key $(, $rounds)?).map(Cipher::Aead),
            10 => EvpAeadCipher::$method::<16, 10>($key $(, $rounds)?).map(Cipher::Aead),
            11 => EvpAeadCipher::$method::<16, 11>($key $(, $rounds)?).map(Cipher::Aead),
            12 => EvpAeadCipher::$method::<16, 12>($key $(, $rounds)?).map(Cipher::Aead),
            13 => EvpAeadCipher::$method::<16, 13>($key $(, $rounds)?).map(Cipher::Aead),
            actual => Err(crown::error::CryptoError::InvalidNonceSize {
                expected: "7..=13",
                actual,
            }),
        }
    };
}

macro_rules! enc_algorithm {
    (
        aead: [$(($aead_enum:ident, $aead_new:ident)),* $(,)?],
        simple_stream: [$(($simple_enum:ident, $simple_new:ident)),* $(,)?],
        iv_stream: [$(($iv_enum:ident, $iv_new:ident)),* $(,)?],
        block_cipher: [$((
            $b_name:literal,
            $b_gcm:ident, $b_eax:ident, $b_ccm:ident, $b_cbc:ident, $b_ctr:ident, $b_cfb:ident, $b_ofb:ident;
            $fn_gcm:ident, $fn_eax:ident, $fn_ccm:ident, $fn_cbc:ident, $fn_ctr:ident, $fn_cfb:ident, $fn_ofb:ident
        )),* $(,)?],
        narrow: [$((
            $n_name:literal,
            $n_cbc:ident, $n_ctr:ident, $n_cfb:ident, $n_ofb:ident;
            $nfn_cbc:ident, $nfn_ctr:ident, $nfn_cfb:ident, $nfn_ofb:ident
        )),* $(,)?],
        rounds_cipher: [$((
            $r_name:literal,
            $r_gcm:ident, $r_eax:ident, $r_ccm:ident, $r_cbc:ident, $r_ctr:ident, $r_cfb:ident, $r_ofb:ident;
            $rfn_gcm:ident, $rfn_eax:ident, $rfn_ccm:ident, $rfn_cbc:ident, $rfn_ctr:ident, $rfn_cfb:ident, $rfn_ofb:ident
        )),* $(,)?],
        narrow_rounds: [$((
            $nr_name:literal,
            $nr_cbc:ident, $nr_ctr:ident, $nr_cfb:ident, $nr_ofb:ident;
            $nrfn_cbc:ident, $nrfn_ctr:ident, $nrfn_cfb:ident, $nrfn_ofb:ident
        )),* $(,)?],
        cbc_only: [$(($cbc_name:literal, $cbc_enum:ident, $cbc_new:ident)),* $(,)?],
        xts: [$(($xts_enum:ident, $xts_new:ident)),* $(,)?] $(,)?
    ) => {
        #[derive(Debug, Clone, Copy, ValueEnum)]
        #[clap(rename_all = "kebab-case")]
        pub enum EncAlgorithm {
            $(
                #[doc = concat!(stringify!($aead_enum), " AEAD mode")]
                $aead_enum,
            )*
            $(
                #[doc = concat!(stringify!($simple_enum), " stream mode")]
                $simple_enum,
            )*
            $(
                #[doc = concat!(stringify!($iv_enum), " stream mode")]
                $iv_enum,
            )*
            $(
                #[doc = concat!($b_name, " in Gcm mode")]
                $b_gcm,
                #[doc = concat!($b_name, " in Eax mode")]
                $b_eax,
                #[doc = concat!($b_name, " in Ccm mode")]
                $b_ccm,
                #[doc = concat!($b_name, " in Cbc mode")]
                $b_cbc,
                #[doc = concat!($b_name, " in Ctr mode")]
                $b_ctr,
                #[doc = concat!($b_name, " in Cfb mode")]
                $b_cfb,
                #[doc = concat!($b_name, " in Ofb mode")]
                $b_ofb,
            )*
            $(
                #[doc = concat!($n_name, " in Cbc mode")]
                $n_cbc,
                #[doc = concat!($n_name, " in Ctr mode")]
                $n_ctr,
                #[doc = concat!($n_name, " in Cfb mode")]
                $n_cfb,
                #[doc = concat!($n_name, " in Ofb mode")]
                $n_ofb,
            )*
            $(
                #[doc = concat!($cbc_name, " in Cbc mode")]
                $cbc_enum,
            )*
            $(
                #[doc = concat!(stringify!($xts_enum), " mode")]
                $xts_enum,
            )*
            $(
                #[doc = concat!($r_name, " in Gcm mode")]
                $r_gcm,
                #[doc = concat!($r_name, " in Eax mode")]
                $r_eax,
                #[doc = concat!($r_name, " in Ccm mode")]
                $r_ccm,
                #[doc = concat!($r_name, " in Cbc mode")]
                $r_cbc,
                #[doc = concat!($r_name, " in Ctr mode")]
                $r_ctr,
                #[doc = concat!($r_name, " in Cfb mode")]
                $r_cfb,
                #[doc = concat!($r_name, " in Ofb mode")]
                $r_ofb,
            )*
            $(
                #[doc = concat!($nr_name, " in Cbc mode")]
                $nr_cbc,
                #[doc = concat!($nr_name, " in Ctr mode")]
                $nr_ctr,
                #[doc = concat!($nr_name, " in Cfb mode")]
                $nr_cfb,
                #[doc = concat!($nr_name, " in Ofb mode")]
                $nr_ofb,
            )*
        }

        impl EncAlgorithm {
            pub fn to_cipher(
                self,
                key: &[u8],
                iv: &[u8],
                rounds: Option<usize>,
            ) -> CryptoResult<Cipher> {
                match self {
                    $(
                        EncAlgorithm::$aead_enum => EvpAeadCipher::$aead_new(key).map(Cipher::Aead),
                    )*
                    $(
                        EncAlgorithm::$b_gcm => EvpAeadCipher::$fn_gcm(key).map(Cipher::Aead),
                        EncAlgorithm::$b_eax => EvpAeadCipher::$fn_eax::<16>(key, iv.len()).map(Cipher::Aead),
                        EncAlgorithm::$b_ccm => new_ccm_cipher!($fn_ccm, key, iv),
                    )*
                    $(
                        EncAlgorithm::$r_gcm => EvpAeadCipher::$rfn_gcm(key, rounds).map(Cipher::Aead),
                        EncAlgorithm::$r_eax => EvpAeadCipher::$rfn_eax::<16>(key, iv.len(), rounds).map(Cipher::Aead),
                        EncAlgorithm::$r_ccm => new_ccm_cipher!($rfn_ccm, key, iv, rounds),
                    )*
                    $(
                        EncAlgorithm::$simple_enum => EvpStreamCipher::$simple_new(key).map(Cipher::Stream),
                    )*
                    $(
                        EncAlgorithm::$iv_enum => EvpStreamCipher::$iv_new(key, iv).map(Cipher::Stream),
                    )*
                    $(
                        EncAlgorithm::$b_cfb => EvpStreamCipher::$fn_cfb(key, iv).map(Cipher::Stream),
                        EncAlgorithm::$b_ctr => EvpStreamCipher::$fn_ctr(key, iv).map(Cipher::Stream),
                        EncAlgorithm::$b_ofb => EvpStreamCipher::$fn_ofb(key, iv).map(Cipher::Stream),
                    )*
                    $(
                        EncAlgorithm::$r_cfb => EvpStreamCipher::$rfn_cfb(key, iv, rounds).map(Cipher::Stream),
                        EncAlgorithm::$r_ctr => EvpStreamCipher::$rfn_ctr(key, iv, rounds).map(Cipher::Stream),
                        EncAlgorithm::$r_ofb => EvpStreamCipher::$rfn_ofb(key, iv, rounds).map(Cipher::Stream),
                    )*
                    $(
                        EncAlgorithm::$b_cbc => EvpBlockCipher::$fn_cbc(key, iv).map(Cipher::Block),
                    )*
                    $(
                        EncAlgorithm::$n_cfb => EvpStreamCipher::$nfn_cfb(key, iv).map(Cipher::Stream),
                        EncAlgorithm::$n_ctr => EvpStreamCipher::$nfn_ctr(key, iv).map(Cipher::Stream),
                        EncAlgorithm::$n_ofb => EvpStreamCipher::$nfn_ofb(key, iv).map(Cipher::Stream),
                        EncAlgorithm::$n_cbc => EvpBlockCipher::$nfn_cbc(key, iv).map(Cipher::Block),
                    )*
                    $(
                        EncAlgorithm::$nr_cfb => EvpStreamCipher::$nrfn_cfb(key, iv, rounds).map(Cipher::Stream),
                        EncAlgorithm::$nr_ctr => EvpStreamCipher::$nrfn_ctr(key, iv, rounds).map(Cipher::Stream),
                        EncAlgorithm::$nr_ofb => EvpStreamCipher::$nrfn_ofb(key, iv, rounds).map(Cipher::Stream),
                        EncAlgorithm::$nr_cbc => EvpBlockCipher::$nrfn_cbc(key, iv, rounds).map(Cipher::Block),
                    )*
                    $(
                        EncAlgorithm::$r_cbc => EvpBlockCipher::$rfn_cbc(key, iv, rounds).map(Cipher::Block),
                    )*
                    $(
                        EncAlgorithm::$cbc_enum => EvpBlockCipher::$cbc_new(key, iv).map(Cipher::Block),
                    )*
                    $(
                        EncAlgorithm::$xts_enum => EvpXts::$xts_new(key).map(Cipher::Xts),
                    )*
                }
            }
        }
    };
}

enc_algorithm!(
    aead: [
        (Chacha20Poly1305, new_chacha20_poly1305),
        (Xchacha20Poly1305, new_xchacha20_poly1305),
        (AesGcmSiv, new_aes_gcm_siv),
        (AsconAead128, new_ascon_aead128),
        (AesSiv, new_aes_siv),
    ],
    simple_stream: [(Rc4, new_rc4)],
    iv_stream: [
        (Salsa20, new_salsa20),
        (Chacha20, new_chacha20),
        (Rabbit, new_rabbit),
        (Sosemanuk, new_sosemanuk),
        (Sober128, new_sober128),
    ],
    block_cipher: [
        ("Aes", AesGcm, AesEax, AesCcm, AesCbc, AesCtr, AesCfb, AesOfb; new_aes_gcm, new_aes_eax, new_aes_ccm, new_aes_cbc, new_aes_ctr, new_aes_cfb, new_aes_ofb),
        ("Twofish", TwofishGcm, TwofishEax, TwofishCcm, TwofishCbc, TwofishCtr, TwofishCfb, TwofishOfb; new_twofish_gcm, new_twofish_eax, new_twofish_ccm, new_twofish_cbc, new_twofish_ctr, new_twofish_cfb, new_twofish_ofb),
        ("Rc6", Rc6Gcm, Rc6Eax, Rc6Ccm, Rc6Cbc, Rc6Ctr, Rc6Cfb, Rc6Ofb; new_rc6_gcm, new_rc6_eax, new_rc6_ccm, new_rc6_cbc, new_rc6_ctr, new_rc6_cfb, new_rc6_ofb),
        ("Sm4", Sm4Gcm, Sm4Eax, Sm4Ccm, Sm4Cbc, Sm4Ctr, Sm4Cfb, Sm4Ofb; new_sm4_gcm, new_sm4_eax, new_sm4_ccm, new_sm4_cbc, new_sm4_ctr, new_sm4_cfb, new_sm4_ofb),
        ("Kseed", KseedGcm, KseedEax, KseedCcm, KseedCbc, KseedCtr, KseedCfb, KseedOfb; new_kseed_gcm, new_kseed_eax, new_kseed_ccm, new_kseed_cbc, new_kseed_ctr, new_kseed_cfb, new_kseed_ofb),
        ("Anubis", AnubisGcm, AnubisEax, AnubisCcm, AnubisCbc, AnubisCtr, AnubisCfb, AnubisOfb; new_anubis_gcm, new_anubis_eax, new_anubis_ccm, new_anubis_cbc, new_anubis_ctr, new_anubis_cfb, new_anubis_ofb),
        ("Noekeon", NoekeonGcm, NoekeonEax, NoekeonCcm, NoekeonCbc, NoekeonCtr, NoekeonCfb, NoekeonOfb; new_noekeon_gcm, new_noekeon_eax, new_noekeon_ccm, new_noekeon_cbc, new_noekeon_ctr, new_noekeon_cfb, new_noekeon_ofb),
        ("Serpent", SerpentGcm, SerpentEax, SerpentCcm, SerpentCbc, SerpentCtr, SerpentCfb, SerpentOfb; new_serpent_gcm, new_serpent_eax, new_serpent_ccm, new_serpent_cbc, new_serpent_ctr, new_serpent_cfb, new_serpent_ofb),
    ],
    narrow: [
        ("Blowfish", BlowfishCbc, BlowfishCtr, BlowfishCfb, BlowfishOfb; new_blowfish_cbc, new_blowfish_ctr, new_blowfish_cfb, new_blowfish_ofb),
        ("Cast5", Cast5Cbc, Cast5Ctr, Cast5Cfb, Cast5Ofb; new_cast5_cbc, new_cast5_ctr, new_cast5_cfb, new_cast5_ofb),
        ("Des", DesCbc, DesCtr, DesCfb, DesOfb; new_des_cbc, new_des_ctr, new_des_cfb, new_des_ofb),
        ("TripleDes", TripleDesCbc, TripleDesCtr, TripleDesCfb, TripleDesOfb; new_tripledes_cbc, new_tripledes_ctr, new_tripledes_cfb, new_tripledes_ofb),
        ("Tea", TeaCbc, TeaCtr, TeaCfb, TeaOfb; new_tea_cbc, new_tea_ctr, new_tea_cfb, new_tea_ofb),
        ("Xtea", XteaCbc, XteaCtr, XteaCfb, XteaOfb; new_xtea_cbc, new_xtea_ctr, new_xtea_cfb, new_xtea_ofb),
        ("Skipjack", SkipjackCbc, SkipjackCtr, SkipjackCfb, SkipjackOfb; new_skipjack_cbc, new_skipjack_ctr, new_skipjack_cfb, new_skipjack_ofb),
        ("Kasumi", KasumiCbc, KasumiCtr, KasumiCfb, KasumiOfb; new_kasumi_cbc, new_kasumi_ctr, new_kasumi_cfb, new_kasumi_ofb),
        ("Khazad", KhazadCbc, KhazadCtr, KhazadCfb, KhazadOfb; new_khazad_cbc, new_khazad_ctr, new_khazad_cfb, new_khazad_ofb),
        ("Idea", IdeaCbc, IdeaCtr, IdeaCfb, IdeaOfb; new_idea_cbc, new_idea_ctr, new_idea_cfb, new_idea_ofb),
    ],
    rounds_cipher: [
        ("Camellia", CamelliaGcm, CamelliaEax, CamelliaCcm, CamelliaCbc, CamelliaCtr, CamelliaCfb, CamelliaOfb; new_camellia_gcm, new_camellia_eax, new_camellia_ccm, new_camellia_cbc, new_camellia_ctr, new_camellia_cfb, new_camellia_ofb),
    ],
    narrow_rounds: [
        ("Rc2", Rc2Cbc, Rc2Ctr, Rc2Cfb, Rc2Ofb; new_rc2_cbc, new_rc2_ctr, new_rc2_cfb, new_rc2_ofb),
        ("Rc5", Rc5Cbc, Rc5Ctr, Rc5Cfb, Rc5Ofb; new_rc5_cbc, new_rc5_ctr, new_rc5_cfb, new_rc5_ofb),
        ("Multi2", Multi2Cbc, Multi2Ctr, Multi2Cfb, Multi2Ofb; new_multi2_cbc, new_multi2_ctr, new_multi2_cfb, new_multi2_ofb),
    ],
    cbc_only: [("Desx", DesxCbc, new_desx_cbc)],
    xts: [
        (AesXts, new_aes_xts),
        (Sm4Xts, new_sm4_xts),
        (Sm4XtsGb, new_sm4_xts_gb),
    ],
);

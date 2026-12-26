use crown::rsa::{der as rsa_der, RsaPrivateKey};

/// Deterministic 2048-bit RSA PKCS#1 `RSAPrivateKey` DER test fixture
/// (`e = 65537`, generated once for test use only).
const RSA2048_PKCS1_DER_HEX: &str = concat!(
    "308204a402010002820101009879fc1d01d881390ac6e85790d2bc5a04dcffff",
    "a1c79874463ea16fcc048b4e976ed14a37b3de46f3bd56b63b9a0d64af8768ea",
    "87408a32e42a956c13f260c1b09cb0d2de131294aceff2393dc300599aeb7274",
    "ddbe8d2fc9c511269f95d092b7f20bf9d97278f8b7b8bc3760cfdd6ca380655d",
    "af9324bdf4d44beae75fe5bf14fda1463fe36f6af4cf0985f0eccefb36ac3968",
    "b2fba92d890217e8d83b9145ebc84a453cfa06271df6b2deb050205e1ca20449",
    "a51769221c88be394d3777fc05632e97f2807f86226b3be4fd5e3b77072f6609",
    "4ae6a6341629573867314336363ec82058a234c2e30432eaeb6f29d86e1050e4",
    "16191e556749a47b716261290203010001028201000ec9bf476aef3e1d33abe0",
    "a08edb0ec9d0f0998d87f9c291fdb6c3a92d9ed534a7f592012ce4da2e8478e7",
    "be35dff638e92decb6d900f69bad4b14ac8e44b2d8a63c9433bcb66f2b674315",
    "a43296c539163ae14cc4ad89fb9eb493ba176936ce3c093d85c66eabf2921303",
    "2cd5cc0de6cef6bc1e0ed21512ad4fa26b4e74710f905217e7380029ed670e4a",
    "0d27454aab91957a12486d1efc754b295ddf5edd0869854622adc65d600ace5f",
    "65817a19d3d95594bbd9b01bb09ee2fec335f22c2311119a45c7489237215c60",
    "5ae6d60834664fb8aa041f66a3975f9b65eb0a8a0687e9951c519f1e2f1a4120",
    "237b638a6c00ac91ec67fc2a8c1d37e3577cd2b25f02818100d651a3a82bc6c3",
    "45324f6025c73d2c46f396bb324b9a463273bab2f5b633c79e05d161e3f05e5c",
    "9ab31a2179e619cf1e20390af370bd3eff46c5fabd8297fe391b7fd12efbd776",
    "3240ab808b39a42bae990cac28d6bc93dadf912c03ce7fac5bece15a8d1fa929",
    "2c51d2ee4f52c2942c5a5b0eaf7955ba87a6c9ee9c1ff260ef02818100b62161",
    "0a0e2631a1e5b6517efcdc7c2f98ba8cf4d92826c754b039d543faec68d66c86",
    "ed87aa03bc910da112978c2e1075ee8bcbc0b1eff2ca1f85039ebf436b6d1b53",
    "ee0a144df3188cf9bf32c365b51e0761385669197bfdaef0c71198c88b25a475",
    "d432c26cf5a5c1ec4abdd3e5114b046c6f8a23b397a17233c26f06af67028180",
    "6a480a14b7c0d5cd56e9ae108e017417ab6cb0607cc580d23c39f5cd8c119988",
    "6ff229cd53c237c22fd7618a85e57ea4bdee0bd435b063b14c7399a8a93e9ebf",
    "cb3753912d2ae85e7b5b915f79b244474d76cf5961441b3e8b67fe9fd4a3d3e1",
    "b252ff08c50eaa7064136a42c413e24f2c6fc39499633e214f410ca737e086d9",
    "028181008be9f48c2ef6746674fbac7bab710e0dda7c6550ab8a46d0166512e8",
    "9cc2a4de9ceade749725aa9d2fa992b59faa56b0da8818e8bbed75f1c40896bc",
    "8335576bad73b2f448d5f453ede64eedece762b8d28ac4caecc6ec86ee09787a",
    "d52fd3cfe1690803adc2e2c58b43006d228b278c335f0096673ea9f6b055f521",
    "46fd91bd0281810088054951fee1a9114bf7159a4cc3eb2741ee61d0b397de79",
    "9afa2c95c1b5ca1fb75a831cd73b3dea9519de3312c84849193234ae3b87c47d",
    "025b512d32a17d9260ce4db707b8fa733bb7be492bdb4e436f06e3d7efc5038f",
    "7691cbec4214438770bb601d7d56198785d9e4e4a0f7812cdc7aebec5a07d438",
    "eefa7ae52f6d5aab",
);

pub fn rsa2048_test_key() -> (RsaPrivateKey, Vec<u8>) {
    let pkcs1_der: Vec<u8> = (0..RSA2048_PKCS1_DER_HEX.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&RSA2048_PKCS1_DER_HEX[i..i + 2], 16).unwrap())
        .collect();
    let (n, e, d, p, q, dp, dq, qinv) = rsa_der::parse_rsa_private_key(&pkcs1_der).unwrap();
    let private = RsaPrivateKey::from_components(
        &n,
        &e,
        &d,
        Some(&p),
        Some(&q),
        Some(&dp),
        Some(&dq),
        Some(&qinv),
    )
    .unwrap();
    (private, pkcs1_der)
}

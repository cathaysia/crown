mod generic;

use super::Md5;

pub(super) fn block(d: &mut Md5, p: &[u8]) {
    generic::block_generic(d, p);
}

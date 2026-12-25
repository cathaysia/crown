mod generic;

use super::{Sha1, CHUNK};

pub(super) fn block(d: &mut Sha1, p: &[u8]) {
    generic::block_generic(d, p);
}

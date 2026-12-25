use super::blamka_generic::{process_block_generic, process_block_xored_generic};
use super::Block;

pub fn process_block(out: &mut Block, in1: &Block, in2: &Block) {
    process_block_generic(out, in1, in2, false);
}

pub fn process_block_xored(out: &mut Block, xored: &Block, xor: bool) {
    process_block_xored_generic(out, xored, xor);
}

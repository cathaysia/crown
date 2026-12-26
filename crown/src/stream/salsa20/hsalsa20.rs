pub const SIGMA: [u8; 16] = *b"expand 32-byte k";

pub fn hsalsa20(inout: &mut [u8; 32], key: &[u8; 32], constant: &[u8; 16]) {
    let mut x0 = u32::from_le_bytes(constant[0..4].try_into().unwrap());
    let mut x1 = u32::from_le_bytes(key[0..4].try_into().unwrap());
    let mut x2 = u32::from_le_bytes(key[4..8].try_into().unwrap());
    let mut x3 = u32::from_le_bytes(key[8..12].try_into().unwrap());
    let mut x4 = u32::from_le_bytes(key[12..16].try_into().unwrap());
    let mut x5 = u32::from_le_bytes(constant[4..8].try_into().unwrap());
    let mut x6 = u32::from_le_bytes(inout[0..4].try_into().unwrap());
    let mut x7 = u32::from_le_bytes(inout[4..8].try_into().unwrap());
    let mut x8 = u32::from_le_bytes(inout[8..12].try_into().unwrap());
    let mut x9 = u32::from_le_bytes(inout[12..16].try_into().unwrap());
    let mut x10 = u32::from_le_bytes(constant[8..12].try_into().unwrap());
    let mut x11 = u32::from_le_bytes(key[16..20].try_into().unwrap());
    let mut x12 = u32::from_le_bytes(key[20..24].try_into().unwrap());
    let mut x13 = u32::from_le_bytes(key[24..28].try_into().unwrap());
    let mut x14 = u32::from_le_bytes(key[28..32].try_into().unwrap());
    let mut x15 = u32::from_le_bytes(constant[12..16].try_into().unwrap());

    for _ in 0..10 {
        let mut u = x0.wrapping_add(x12);
        x4 ^= u.rotate_left(7);
        u = x4.wrapping_add(x0);
        x8 ^= u.rotate_left(9);
        u = x8.wrapping_add(x4);
        x12 ^= u.rotate_left(13);
        u = x12.wrapping_add(x8);
        x0 ^= u.rotate_left(18);

        u = x5.wrapping_add(x1);
        x9 ^= u.rotate_left(7);
        u = x9.wrapping_add(x5);
        x13 ^= u.rotate_left(9);
        u = x13.wrapping_add(x9);
        x1 ^= u.rotate_left(13);
        u = x1.wrapping_add(x13);
        x5 ^= u.rotate_left(18);

        u = x10.wrapping_add(x6);
        x14 ^= u.rotate_left(7);
        u = x14.wrapping_add(x10);
        x2 ^= u.rotate_left(9);
        u = x2.wrapping_add(x14);
        x6 ^= u.rotate_left(13);
        u = x6.wrapping_add(x2);
        x10 ^= u.rotate_left(18);

        u = x15.wrapping_add(x11);
        x3 ^= u.rotate_left(7);
        u = x3.wrapping_add(x15);
        x7 ^= u.rotate_left(9);
        u = x7.wrapping_add(x3);
        x11 ^= u.rotate_left(13);
        u = x11.wrapping_add(x7);
        x15 ^= u.rotate_left(18);

        u = x0.wrapping_add(x3);
        x1 ^= u.rotate_left(7);
        u = x1.wrapping_add(x0);
        x2 ^= u.rotate_left(9);
        u = x2.wrapping_add(x1);
        x3 ^= u.rotate_left(13);
        u = x3.wrapping_add(x2);
        x0 ^= u.rotate_left(18);

        u = x5.wrapping_add(x4);
        x6 ^= u.rotate_left(7);
        u = x6.wrapping_add(x5);
        x7 ^= u.rotate_left(9);
        u = x7.wrapping_add(x6);
        x4 ^= u.rotate_left(13);
        u = x4.wrapping_add(x7);
        x5 ^= u.rotate_left(18);

        u = x10.wrapping_add(x9);
        x11 ^= u.rotate_left(7);
        u = x11.wrapping_add(x10);
        x8 ^= u.rotate_left(9);
        u = x8.wrapping_add(x11);
        x9 ^= u.rotate_left(13);
        u = x9.wrapping_add(x8);
        x10 ^= u.rotate_left(18);

        u = x15.wrapping_add(x14);
        x12 ^= u.rotate_left(7);
        u = x12.wrapping_add(x15);
        x13 ^= u.rotate_left(9);
        u = x13.wrapping_add(x12);
        x14 ^= u.rotate_left(13);
        u = x14.wrapping_add(x13);
        x15 ^= u.rotate_left(18);
    }

    inout[0..4].copy_from_slice(&x0.to_le_bytes());
    inout[4..8].copy_from_slice(&x5.to_le_bytes());
    inout[8..12].copy_from_slice(&x10.to_le_bytes());
    inout[12..16].copy_from_slice(&x15.to_le_bytes());
    inout[16..20].copy_from_slice(&x6.to_le_bytes());
    inout[20..24].copy_from_slice(&x7.to_le_bytes());
    inout[24..28].copy_from_slice(&x8.to_le_bytes());
    inout[28..32].copy_from_slice(&x9.to_le_bytes());
}

//! Minimal PNG (RGB from BGRA) encoder, split out of daemon.rs.

pub(crate) fn encode_png_rgb(bgra: &[u8], w: u32, h: u32) -> Vec<u8> {
    // Build raw scanlines: filter byte 0 + RGB triples from BGRA.
    let mut raw = Vec::with_capacity((w as usize * 3 + 1) * h as usize);
    for y in 0..h as usize {
        raw.push(0u8); // filter: none
        for x in 0..w as usize {
            let o = (y * w as usize + x) * 4;
            let (b, g, r) = if o + 2 < bgra.len() {
                (bgra[o], bgra[o + 1], bgra[o + 2])
            } else {
                (0, 0, 0)
            };
            raw.push(r);
            raw.push(g);
            raw.push(b);
        }
    }
    let idat = zlib_store(&raw);
    let mut png = Vec::new();
    png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit, colour type 2 (RGB), deflate, filter 0, no interlace
    write_chunk(&mut png, b"IHDR", &ihdr);
    write_chunk(&mut png, b"IDAT", &idat);
    write_chunk(&mut png, b"IEND", &[]);
    png
}

pub(crate) fn write_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut crc = crc32(&tag[..]);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&(crc ^ 0xffff_ffff).to_be_bytes());
}

pub(crate) fn zlib_store(data: &[u8]) -> Vec<u8> {
    // zlib header (0x78 0x01) + deflate stored blocks + adler32.
    let mut out = vec![0x78, 0x01];
    let mut i = 0;
    while i < data.len() {
        let n = (data.len() - i).min(0xffff);
        let last = i + n >= data.len();
        out.push(if last { 1 } else { 0 });
        out.extend_from_slice(&(n as u16).to_le_bytes());
        out.extend_from_slice(&(!(n as u16)).to_le_bytes());
        out.extend_from_slice(&data[i..i + n]);
        i += n;
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

pub(crate) fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

pub(crate) fn crc32(data: &[u8]) -> u32 {
    crc32_update(0xffff_ffff, data)
}
pub(crate) fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = crc;
    for &byte in data {
        c ^= byte as u32;
        for _ in 0..8 {
            let mask = (c & 1).wrapping_neg();
            c = (c >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    c
}

// ---- json/content helpers ------------------------------------------------------------------

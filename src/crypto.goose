// SHA-256 (event ids), SHA-1 (the WebSocket handshake) and hex helpers, in
// plain Goose. Signature checks go through libsecp256k1 (see native.c).
import std;

const SHA256_K: u32[64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

// Big-endian word i of a 64-byte block.
fn be32(b: u8[:], i: i64) -> u32 {
    (b[i] as u32 << 24) | (b[i + 1] as u32 << 16) | (b[i + 2] as u32 << 8) | b[i + 3]
}

fn sha256_block(h: u32[8]&, blk: u8[:]) {
    var w: u32[64] = [0; 64];
    for t in 16 { w[t] = be32(blk, t * 4); }
    for t in 16..64 {
        let s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3);
        let s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16] + s0 + w[t - 7] + s1;
    }
    var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
    var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7];
    for t in 64 {
        let S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        let ch = (e & f) ^ (~e & g);
        let t1 = hh + S1 + ch + SHA256_K[t] + w[t];
        let S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

// The final one or two blocks: the tail of the message, 0x80, zeros and the
// bit length, big-endian.
fn md_tail(tail: u8[:], total: i64, out: u8[128]&) -> i64 {
    for i in 128 { out[i] = 0; }
    for i in tail.len { out[i] = tail[i]; }
    out[tail.len] = 0x80;
    let n = if tail.len < 56 { 64 } else { 128 };
    let bits = (total as u64) * 8;
    for i in 8 { out[n - 1 - i] = ((bits >> (i as u64 * 8)) & 0xff) as! u8; }
    return n;
}

fn sha256(data: u8[:]) -> u8[32] {
    var h: u32[8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let full = data.len / 64 * 64;
    var i = 0;
    while i < full { sha256_block(h, data[i..i + 64]); i += 64; }
    var last: u8[128] = [0; 128];
    let n = md_tail(data[full..], data.len, last);
    sha256_block(h, last[..64]);
    if n == 128 { sha256_block(h, last[64..]); }
    var out: u8[32] = [0; 32];
    for k in 8 {
        for j in 4 { out[k * 4 + j] = ((h[k] >> (24 - j as u32 * 8)) & 0xff) as! u8; }
    }
    return out;
}

fn sha1_block(h: u32[5]&, blk: u8[:]) {
    var w: u32[80] = [0; 80];
    for t in 16 { w[t] = be32(blk, t * 4); }
    for t in 16..80 { w[t] = rotl(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1); }
    var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3]; var e = h[4];
    for t in 80 {
        var f: u32 = 0;
        var k: u32 = 0;
        if t < 20 { f = (b & c) | (~b & d); k = 0x5a827999; }
        else if t < 40 { f = b ^ c ^ d; k = 0x6ed9eba1; }
        else if t < 60 { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
        else { f = b ^ c ^ d; k = 0xca62c1d6; }
        let tmp = rotl(a, 5) + f + e + k + w[t];
        e = d; d = c; c = rotl(b, 30); b = a; a = tmp;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

fn sha1(data: u8[:]) -> u8[20] {
    var h: u32[5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let full = data.len / 64 * 64;
    var i = 0;
    while i < full { sha1_block(h, data[i..i + 64]); i += 64; }
    var last: u8[128] = [0; 128];
    let n = md_tail(data[full..], data.len, last);
    sha1_block(h, last[..64]);
    if n == 128 { sha1_block(h, last[64..]); }
    var out: u8[20] = [0; 20];
    for k in 5 {
        for j in 4 { out[k * 4 + j] = ((h[k] >> (24 - j as u32 * 8)) & 0xff) as! u8; }
    }
    return out;
}

fn format_hex(out: u8[>..]&, b: u8[:]) {
    let digits = "0123456789abcdef";
    for x in b {
        out.push(digits[(x >> 4) as i64]);
        out.push(digits[(x & 15) as i64]);
    }
}

// Lowercase hex of exactly n bytes, as Nostr ids, keys and signatures are.
fn is_lower_hex(s: u8[:], n: i64) -> bool {
    if s.len != n * 2 { return false; }
    for c in s {
        if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) { return false; }
    }
    return true;
}

// Decode lowercase hex into out; the caller has checked it with is_lower_hex.
fn decode_hex(s: u8[:], out: u8[:]) {
    for i in out.len {
        out[i] = ((ascii::hex_value(s[i * 2]) << 4) | ascii::hex_value(s[i * 2 + 1])) as! u8;
    }
}

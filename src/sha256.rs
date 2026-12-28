//! SHA-256, written from FIPS 180-4, HMAC with it, from FIPS 198-1, and PBKDF2 with that, from
//! RFC 8018, for the one iteration that scrypt asks for.

use crate::secret::Secret;

const BLOCK: usize = 64;
pub const DIGEST: usize = 32;

/// The first 32 bits of the fractions of the square roots of the first 8 primes (5.3.3).
#[rustfmt::skip]
const START: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// The first 32 bits of the fractions of the cube roots of the first 64 primes (4.2.2).
#[rustfmt::skip]
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: Secret<[u32; 8]>,
    block: Secret<[u8; BLOCK]>,
    /// How many bytes came in so far. Those after the last whole block are at the start of `block`.
    length: u64,
}

impl Sha256 {
    fn new() -> Self {
        Sha256 {
            state: Secret(START),
            block: Secret([0; BLOCK]),
            length: 0,
        }
    }

    /// Starts again, from the state after a first block.
    fn start_after(&mut self, state: &[u32; 8]) {
        self.state.copy_from_slice(state);
        self.length = BLOCK as u64;
    }

    fn update(&mut self, mut bytes: &[u8]) {
        let held = (self.length % BLOCK as u64) as usize;
        self.length += bytes.len() as u64;
        if held > 0 {
            let (first, rest) = bytes.split_at(bytes.len().min(BLOCK - held));
            self.block[held..held + first.len()].copy_from_slice(first);
            if held + first.len() < BLOCK {
                return;
            }
            compress(&mut self.state, &self.block);
            bytes = rest;
        }
        let (blocks, rest) = bytes.as_chunks();
        for block in blocks {
            compress(&mut self.state, block);
        }
        self.block[..rest.len()].copy_from_slice(rest);
    }

    /// Adds a 1 bit, zeros, and the message's length in bits (5.1.1), and writes the digest.
    fn finish(&mut self, digest: &mut [u8; DIGEST]) {
        let held = (self.length % BLOCK as u64) as usize;
        self.block[held] = 0x80;
        self.block[held + 1..].fill(0);
        if held + 1 + 8 > BLOCK {
            compress(&mut self.state, &self.block);
            self.block.fill(0);
        }
        self.block[BLOCK - 8..].copy_from_slice(&(self.length * 8).to_be_bytes());
        compress(&mut self.state, &self.block);
        for (bytes, word) in digest.chunks_exact_mut(4).zip(self.state.iter()) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
    }
}

/// Takes one block into the state (6.2.2).
fn compress(state: &mut [u32; 8], block: &[u8; BLOCK]) {
    let mut w = Secret([0u32; 64]);
    for (word, bytes) in w.iter_mut().zip(block.as_chunks().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for t in 16..64 {
        let (x, y) = (w[t - 15], w[t - 2]);
        let sigma0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let sigma1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[t] = sigma1
            .wrapping_add(w[t - 7])
            .wrapping_add(sigma0)
            .wrapping_add(w[t - 16]);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (&k, &w) in K.iter().zip(w.iter()) {
        let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choice = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(sum1)
            .wrapping_add(choice)
            .wrapping_add(k)
            .wrapping_add(w);
        let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let t2 = sum0.wrapping_add(majority);
        (h, g, f, e) = (g, f, e, d.wrapping_add(t1));
        (d, c, b, a) = (c, b, a, t1.wrapping_add(t2));
    }
    for (word, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *word = word.wrapping_add(add);
    }
}

pub fn sha256(message: &[u8], digest: &mut [u8; DIGEST]) {
    let mut hash = Sha256::new();
    hash.update(message);
    hash.finish(digest);
}

/// The two states of HMAC after the key, from which each message starts.
struct HmacKey {
    inner: Secret<[u32; 8]>,
    outer: Secret<[u32; 8]>,
}

impl HmacKey {
    fn new() -> Self {
        HmacKey {
            inner: Secret(START),
            outer: Secret(START),
        }
    }

    /// Takes the key into the two states. Call it once.
    fn set(&mut self, key: &[u8]) {
        let mut pad = Secret([0u8; BLOCK]);
        match pad.get_mut(..key.len()) {
            Some(start) => start.copy_from_slice(key),
            None => {
                let mut digest = Secret([0u8; DIGEST]);
                sha256(key, &mut digest);
                pad[..DIGEST].copy_from_slice(&*digest);
            }
        }
        pad.iter_mut().for_each(|byte| *byte ^= 0x36);
        compress(&mut self.inner, &pad);
        pad.iter_mut().for_each(|byte| *byte ^= 0x36 ^ 0x5c);
        compress(&mut self.outer, &pad);
    }

    /// Writes the code of the parts of a message, one after another.
    fn code(&self, message: &[&[u8]], code: &mut [u8; DIGEST]) {
        let mut digest = Secret([0u8; DIGEST]);
        let mut hash = Sha256::new();
        hash.start_after(&self.inner);
        message.iter().for_each(|part| hash.update(part));
        hash.finish(&mut digest);
        hash.start_after(&self.outer);
        hash.update(&*digest);
        hash.finish(code);
    }
}

pub fn hmac(key: &[u8], message: &[u8], code: &mut [u8; DIGEST]) {
    let mut states = HmacKey::new();
    states.set(key);
    states.code(&[message], code);
}

/// PBKDF2 with one iteration. Fills the output, of fewer than 2^32 digests.
pub fn pbkdf2(password: &[u8], salt: &[u8], output: &mut [u8]) {
    let mut key = HmacKey::new();
    key.set(password);
    let mut block = Secret([0u8; DIGEST]);
    for (number, bytes) in (1u32..).zip(output.chunks_mut(DIGEST)) {
        key.code(&[salt, &number.to_be_bytes()], &mut block);
        bytes.copy_from_slice(&block[..bytes.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn digest(message: &[u8]) -> [u8; DIGEST] {
        let mut digest = [0; DIGEST];
        sha256(message, &mut digest);
        digest
    }

    #[test]
    fn the_example_of_the_standard() {
        assert_eq!(
            hex(&digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// The digest of all the results, compared with that of Python's hashlib and hmac. The
    /// lengths go over each place where the padding, or the way to treat a key, changes.
    #[test]
    fn every_length_from_0_to_200() {
        let bytes: Vec<u8> = (0..200).map(|i| (i * 7 % 251) as u8).collect();
        let mut digests = Vec::new();
        let mut codes = Vec::new();
        for length in 0..=200 {
            digests.extend(digest(&bytes[..length]));
            let mut code = [0; DIGEST];
            hmac(&bytes[..length], &bytes[..200 - length], &mut code);
            codes.extend(code);
        }
        assert_eq!(
            hex(&digest(&digests)),
            "6c866ec73a21830a58d4d7e559a2cbf878680f37ac131969a607dcb7731cae6a"
        );
        assert_eq!(
            hex(&digest(&codes)),
            "b772b87b61e35d3323b3e51a934d8260b0571659e98c48ea73859ee29212d472"
        );
    }

    /// The first example with one iteration in section 11 of RFC 7914.
    #[test]
    fn the_example_of_rfc_7914() {
        let mut key = [0; 64];
        pbkdf2(b"passwd", b"salt", &mut key);
        assert_eq!(
            hex(&key),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
             49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
        );
    }
}

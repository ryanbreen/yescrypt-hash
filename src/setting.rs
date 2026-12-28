/*
 * A port to Rust of the parts of yescrypt-common.c, from yescrypt 1.1.0, that read a setting and
 * write a hash as text.
 * The work done here is Copyright (c) 2026 Ryan Breen <ryan@ryanbreen.com>, under the terms in
 * the file LICENSE. The notice of the original:
 *
 * Copyright 2013-2018 Alexander Peslyak
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

//! The text form of a setting and of a hash:
//!
//! ```text
//! $y$ PARAMETERS $ SALT [ $ HASH ]
//! ```
//!
//! The digits are those of crypt(3), "./0-9A-Za-z", with the lowest bits first in the salt and in
//! the hash. Nobody looks at the hash in a setting, and it may be missing or cut.

use crate::secret::Secret;
use crate::yescrypt::{Mode, Parameters, HASH};

const DIGITS: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub const LONGEST_SALT: usize = 64;

/// The digits that the 32 bytes of a hash take.
pub const HASH_DIGITS: usize = (HASH * 8).div_ceil(6);

pub struct Setting<'a> {
    pub parameters: Parameters,
    pub salt: Secret<Vec<u8>>,
    /// All of the text that a hash starts with, up to the end of the salt.
    pub text: &'a [u8],
}

impl<'a> Setting<'a> {
    /// Reads a setting. An error says what is wrong with it.
    pub fn read(setting: &'a [u8]) -> Result<Self, &'static str> {
        if !setting.iter().all(|&byte| may_be_in_a_setting(byte)) {
            return Err("the setting has a character that no setting may have");
        }
        let mut rest = setting
            .strip_prefix(b"$y$")
            .ok_or("the setting does not start with $y$")?;
        let parameters =
            read_parameters(&mut rest).ok_or("the setting's parameters are damaged")?;
        let salt = match rest.iter().rposition(|&byte| byte == b'$') {
            Some(end) => &rest[..end],
            None => rest,
        };
        let before = setting.len() - rest.len();
        Ok(Setting {
            parameters: parameters?,
            salt: read_salt(salt).ok_or("the setting's salt is damaged")?,
            text: &setting[..before + salt.len()],
        })
    }
}

/// As crypt(3) has it: printable ASCII, without the space and without these.
fn may_be_in_a_setting(byte: u8) -> bool {
    byte.is_ascii_graphic() && !b":;*!\\".contains(&byte)
}

/// Takes the parameters and the $ after them. None means damage, and an error that they are whole
/// but ask for something that this program does not have.
fn read_parameters(rest: &mut &[u8]) -> Option<Result<Parameters, &'static str>> {
    let flavor = read_number(rest, 0)?;
    let n_log2 = read_number(rest, 1)?;
    let r = read_number(rest, 1)?;
    let (mut p, mut t, mut g, mut rom) = (1, 0, 0, false);
    if rest.first() != Some(&b'$') {
        let have = read_number(rest, 1)?;
        if have & 1 != 0 {
            p = read_number(rest, 2)?;
        }
        if have & 2 != 0 {
            t = read_number(rest, 1)?;
        }
        if have & 4 != 0 {
            g = read_number(rest, 1)?;
        }
        if have & 8 != 0 {
            read_number(rest, 1).filter(|&log2| log2 <= 63)?;
            rom = true;
        }
    }
    *rest = rest.strip_prefix(b"$")?;
    let n = 1u64.checked_shl(n_log2)?;

    Some(
        match flavor {
            _ if g != 0 => Err("the setting asks for an upgraded hash, which yescrypt 1.1.0 lacks"),
            _ if rom => Err("the setting asks for a ROM, which this program lacks"),
            0 if t != 0 => Err("the setting asks for scrypt with a time, which scrypt lacks"),
            0 => Ok(Mode::Scrypt),
            1 => Ok(Mode::Worm),
            // 6 rounds of 4 times 2 multiplications, with 12 KiB of S-boxes: the only flavor of
            // read and write that yescrypt 1.1.0 computes.
            47 => Ok(Mode::ReadWrite),
            _ => Err("the setting asks for a flavor that yescrypt 1.1.0 lacks"),
        }
        .map(|mode| Parameters { mode, n, r, p, t }),
    )
}

fn read_digit(rest: &mut &[u8]) -> Option<u32> {
    let (&byte, after) = rest.split_first()?;
    *rest = after;
    Some(
        match byte {
            b'.' | b'/' => byte - b'.',
            b'0'..=b'9' => byte - b'0' + 2,
            b'A'..=b'Z' => byte - b'A' + 12,
            b'a'..=b'z' => byte - b'a' + 38,
            _ => return None,
        }
        .into(),
    )
}

/// Takes a number of at least `least`. Its first digit says how many digits it has: 48 of the 64
/// values are for numbers of one digit, 8 for two, 4 for three, 2 for four, 1 for five, and 1 for
/// six.
fn read_number(rest: &mut &[u8], least: u32) -> Option<u32> {
    let first = read_digit(rest)?;
    let (mut start, mut end, mut bits) = (0, 47, 0);
    let mut number = least;
    while first > end {
        number = number.wrapping_add((end + 1 - start) << bits);
        start = end + 1;
        end = start + (62 - end) / 2;
        bits += 6;
    }
    number = number.wrapping_add((first - start) << bits);
    while bits > 0 {
        bits -= 6;
        number = number.wrapping_add(read_digit(rest)? << bits);
    }
    Some(number)
}

/// The bytes of a salt: 3 for each 4 digits, and 1 or 2 more for 2 or 3 digits at the end, whose
/// spare bits have to be zeros.
fn read_salt(mut digits: &[u8]) -> Option<Secret<Vec<u8>>> {
    let mut salt = Secret(Vec::with_capacity(LONGEST_SALT));
    while !digits.is_empty() {
        let (mut value, mut bits) = (0, 0);
        while bits < 24 && !digits.is_empty() {
            value |= read_digit(&mut digits)? << bits;
            bits += 6;
        }
        let bytes = bits / 8;
        if bytes == 0 || value >> (bytes * 8) != 0 || salt.len() + bytes as usize > LONGEST_SALT {
            return None;
        }
        salt.extend_from_slice(&value.to_le_bytes()[..bytes as usize]);
    }
    Some(salt)
}

pub fn write_hash(hash: &[u8; HASH], digits: &mut [u8; HASH_DIGITS]) {
    for (bytes, digits) in hash.chunks(3).zip(digits.chunks_mut(4)) {
        let mut value = bytes
            .iter()
            .rev()
            .fold(0, |value, &byte| value << 8 | usize::from(byte));
        for digit in digits {
            *digit = DIGITS[value % 64];
            value /= 64;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number(text: &str, least: u32) -> Option<u32> {
        let mut rest = text.as_bytes();
        read_number(&mut rest, least).filter(|_| rest.is_empty())
    }

    /// The first and the last number of each length.
    #[test]
    fn numbers() {
        let mut next = 0;
        for (first, last, count) in [
            (".", "j", 48),
            ("k.", "rz", 8 << 6),
            ("s..", "vzz", 4 << 12),
            ("w...", "xzzz", 2 << 18),
            ("y....", "yzzzz", 1 << 24),
            ("z.....", "zzzzzz", 1 << 30),
        ] {
            assert_eq!(number(first, 0), Some(next), "{first}");
            next += count;
            assert_eq!(number(last, 0), Some(next - 1), "{last}");
            assert_eq!(number(last, 2), Some(next + 1), "{last}");
        }
        for damaged in ["", "k", "zzzzz", "$", "k$"] {
            assert_eq!(number(damaged, 0), None, "{damaged}");
        }
    }

    #[test]
    fn salts() {
        let salt = |digits: &[u8]| read_salt(digits).map(|salt| salt.0.clone());
        assert_eq!(salt(b""), Some(vec![]));
        assert_eq!(salt(b"zz/."), Some(vec![255, 31, 0]));
        assert_eq!(salt(b"z1"), Some(vec![255]));
        assert_eq!(salt(b"zzD"), Some(vec![255, 255]));
        assert_eq!(salt(&[b'.'; 86]), Some(vec![0; 64]));
        // One digit, bits to spare that are not zeros, a wrong digit, and 65 bytes.
        for damaged in [&b"z"[..], b"z2", b"zzE", b"zzzz.", b"z-", &[b'.'; 87]] {
            assert_eq!(salt(damaged), None);
        }
    }
}

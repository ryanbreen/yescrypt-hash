/*
 * A port to Rust of yescrypt-ref.c, from yescrypt 1.1.0, without its ROM.
 * The work done here is Copyright (c) 2026 Ryan Breen <ryan@ryanbreen.com>, under the terms in
 * the file LICENSE. The notice of the original:
 *
 * Copyright 2009 Colin Percival
 * Copyright 2013-2018 Alexander Peslyak
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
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
 *
 * This file was originally written by Colin Percival as part of the Tarsnap
 * online backup system.
 */

//! yescrypt, and the scrypt that it grew from. The names are those of the original: a block has
//! 128 * r bytes, V is the large table of N blocks, and B is the small one of p.
//!
//! The original works on words of 32 bits. This works on pairs of them, the first in the low half,
//! because the multiplications take them so.

use crate::secret::Secret;
use crate::sha256::{hmac, pbkdf2, sha256, DIGEST};
use std::collections::TryReserveError;

pub const HASH: usize = 32;

/// The most memory that V may take.
pub const LARGEST_V: u64 = 1 << 30;
/// The most memory that everything beside V may take.
pub const LARGEST_REST: u64 = 1 << 26;
/// The most bytes that the main hash may mix, which is what takes the time.
pub const MOST_WORK: u64 = 1 << 34;

#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    /// Classic scrypt.
    Scrypt,
    /// "Write once, read many": scrypt with a time parameter, and a hash before and after it.
    Worm,
    /// yescrypt proper.
    ReadWrite,
}

pub struct Parameters {
    pub mode: Mode,
    /// A power of 2, and at least 2.
    pub n: u64,
    pub r: u32,
    /// At least 1.
    pub p: u32,
    pub t: u32,
}

pub enum Refusal {
    /// crypt(3) refuses these parameters too.
    Impossible(&'static str),
    /// A limit of this program.
    TooMuch(&'static str),
}

pub enum Stop {
    NobodyReads,
    NoMemory,
}

impl From<TryReserveError> for Stop {
    fn from(_: TryReserveError) -> Stop {
        Stop::NoMemory
    }
}

impl Parameters {
    /// Allocates nothing. After it says yes, no size or count in this file can overflow.
    pub fn check(&self) -> Result<(), Refusal> {
        let (n, r, p) = (u128::from(self.n), u128::from(self.r), u128::from(self.p));
        if r * p >= 1 << 30 {
            return Err(Refusal::Impossible("the setting's r and p are too large"));
        }
        // The reference code would take 2 here, and 2 for N / p below. crypt(3) wants 4.
        if n < 4 {
            return Err(Refusal::Impossible("the setting's N is too small"));
        }
        let mut rest = 128 * r * (p + 2);
        if self.mode == Mode::ReadWrite {
            if n / p < 4 {
                return Err(Refusal::Impossible(
                    "the setting's p is too large for its N",
                ));
            }
            rest += SBOXES as u128 * p;
        }
        if 128 * n * r > LARGEST_V.into() || rest > LARGEST_REST.into() {
            return Err(Refusal::TooMuch("the setting asks for too much memory"));
        }
        let blocks = match self.mode {
            Mode::ReadWrite => n + p * u128::from(self.loops().all),
            _ => p * (n + u128::from(self.loops().all)),
        };
        if 128 * blocks * r > MOST_WORK.into() {
            return Err(Refusal::TooMuch("the setting asks for too much work"));
        }
        Ok(())
    }

    /// Steps 1 to 10 of SMix.
    fn loops(&self) -> Loops {
        let t = u64::from(self.t);
        let (lane, all, writing) = match self.mode {
            Mode::ReadWrite => {
                let lane = self.n / u64::from(self.p);
                let all = match t {
                    0 => lane.div_ceil(3),
                    1 => (lane * 2).div_ceil(3),
                    _ => lane.saturating_mul(t - 1),
                };
                (lane, all, all / u64::from(self.p))
            }
            _ => {
                let all = match t {
                    0 => self.n,
                    1 => self.n + self.n.div_ceil(2),
                    _ => self.n.saturating_mul(t),
                };
                (self.n, all, 0)
            }
        };
        Loops {
            lane: lane & !1,
            all: all.saturating_add(1) & !1,
            writing: (writing + 1) & !1,
        }
    }
}

struct Loops {
    /// The blocks of V that each lane but the last one fills.
    lane: u64,
    /// The steps of the second loop, for each lane.
    all: u64,
    /// Those of them that also write to V.
    writing: u64,
}

/// Makes the hash. Call `check` first. The password is wiped as soon as it is not needed. Asks
/// `go_on` often, and stops when the answer is no.
pub fn yescrypt(
    password: Secret<Vec<u8>>,
    salt: &[u8],
    parameters: &Parameters,
    hash: &mut [u8; HASH],
    go_on: &dyn Fn() -> bool,
) -> Result<(), Stop> {
    let &Parameters { mode, n, r, p, .. } = parameters;
    let mut work = Work::new(parameters, go_on)?;
    if mode == Mode::Scrypt {
        pbkdf2(&password, salt, &mut work.b);
        work.smix_each_lane(parameters)?;
        pbkdf2(&password, &work.b, hash);
        return Ok(());
    }

    let lane = n / u64::from(p);
    let hash_first = mode == Mode::ReadWrite && lane >= 0x100 && lane * u64::from(r) >= 0x20000;
    let mut key = Secret([0u8; DIGEST]);
    let name: &[u8] = if hash_first {
        b"yescrypt-prehash"
    } else {
        b"yescrypt"
    };
    hmac(name, &password, &mut key);
    drop(password);
    if hash_first {
        let first = Parameters {
            mode,
            n: n >> 6,
            r,
            p,
            t: 0,
        };
        let mut result = Secret([0u8; DIGEST]);
        work.derive(&mut key, salt, &first, &mut result)?;
        hmac(b"yescrypt", &*result, &mut key);
    }
    let mut result = Secret([0u8; HASH]);
    work.derive(&mut key, salt, parameters, &mut result)?;

    // The last steps are those of SCRAM (RFC 5802), so that a client could do the work above.
    let mut client_key = Secret([0u8; DIGEST]);
    hmac(&*result, b"Client Key", &mut client_key);
    sha256(&*client_key, hash);
    Ok(())
}

/// The memory, which both hashes use when there is one before the main one.
struct Work<'a> {
    b: Secret<Vec<u8>>,
    v: Secret<Vec<Piece>>,
    x: Secret<Vec<Piece>>,
    y: Secret<Vec<Piece>>,
    sboxes: Secret<Vec<[Sbox; 3]>>,
    go_on: &'a dyn Fn() -> bool,
}

/// Half of the smallest block: 64 bytes, as `load` arranges them.
type Piece = [u64; 8];

/// One table of S-boxes: 256 pairs of 64 bits.
type Sbox = [[u64; 2]; 256];

/// The bytes of the S-boxes of one lane.
const SBOXES: usize = 3 * 256 * 16;

impl<'a> Work<'a> {
    fn new(parameters: &Parameters, go_on: &'a dyn Fn() -> bool) -> Result<Self, Stop> {
        let &Parameters { mode, n, r, p, .. } = parameters;
        let (r, p) = (r as usize, p as usize);
        let lanes = if mode == Mode::ReadWrite { p } else { 0 };
        Ok(Work {
            v: Secret::zeros(2 * r * n as usize)?,
            b: Secret::zeros(128 * r * p)?,
            x: Secret::zeros(2 * r)?,
            y: Secret::zeros(2 * r)?,
            sboxes: Secret::zeros(lanes)?,
            go_on,
        })
    }

    /// The body of the original's function for one hash, for every mode but scrypt. Changes the key.
    fn derive(
        &mut self,
        key: &mut [u8; DIGEST],
        salt: &[u8],
        parameters: &Parameters,
        result: &mut [u8; DIGEST],
    ) -> Result<(), Stop> {
        pbkdf2(key, salt, &mut self.b);
        key.copy_from_slice(&self.b[..DIGEST]);
        if parameters.mode == Mode::ReadWrite {
            self.smix(parameters, key)?;
        } else {
            self.smix_each_lane(parameters)?;
        }
        pbkdf2(key, &self.b, result);
        Ok(())
    }

    /// SMix as scrypt has it: the lanes use all of V, one after another.
    fn smix_each_lane(&mut self, parameters: &Parameters) -> Result<(), Stop> {
        let steps = parameters.loops().all;
        let (x, y, v) = (&mut *self.x, &mut *self.y, &mut *self.v);
        for b in self.b.chunks_exact_mut(128 * parameters.r as usize) {
            load(x, b);
            smix1(x, v, false, &mut Salsa8, self.go_on)?;
            smix2(x, y, v, steps, false, &mut Salsa8, self.go_on)?;
            store(b, x);
        }
        Ok(())
    }

    /// SMix with S-boxes: the lanes share V, and first each fills its own part of it.
    fn smix(&mut self, parameters: &Parameters, key: &mut [u8; DIGEST]) -> Result<(), Stop> {
        let &Parameters { n, r, p, .. } = parameters;
        let (n, r, p) = (n as usize, r as usize, p as usize);
        let loops = parameters.loops();
        let (x, y) = (&mut *self.x, &mut *self.y);
        // The first of two hashes takes only the start of V.
        let v = &mut self.v[..2 * r * n];
        // Where the part of a lane starts, and its blocks. The last one takes what division left
        // over.
        let part = |lane: usize| {
            let start = lane * loops.lane as usize;
            let blocks = if lane < p - 1 {
                loops.lane as usize
            } else {
                n - start
            };
            (start, blocks)
        };

        let blocks_of_b = self.b.chunks_exact_mut(128 * r);
        for (lane, (b, tables)) in blocks_of_b.zip(self.sboxes.iter_mut()).enumerate() {
            fill_sboxes(&mut b[..128], tables, self.go_on)?;
            let mut pwxform = Pwxform::after(0, tables);
            if lane == 0 {
                let old = Secret(*key);
                hmac(&b[128 * r - 64..], &*old, key);
            }
            let (start, blocks) = part(lane);
            let v = &mut v[2 * r * start..][..2 * r * blocks];
            load(x, b);
            smix1(x, v, true, &mut pwxform, self.go_on)?;
            let v = &mut v[..2 * r * p2floor(blocks)];
            smix2(x, y, v, loops.writing, true, &mut pwxform, self.go_on)?;
            store(b, x);
        }
        let steps = loops.all - loops.writing;
        let blocks_of_b = self.b.chunks_exact_mut(128 * r);
        for (lane, (b, tables)) in blocks_of_b.zip(self.sboxes.iter_mut()).enumerate() {
            // Each block of the lane's part was mixed once, and so was one in each writing step.
            let mixed = part(lane).1 + loops.writing as usize;
            let mut pwxform = Pwxform::after(2 * r * mixed, tables);
            load(x, b);
            smix2(x, y, v, steps, false, &mut pwxform, self.go_on)?;
            store(b, x);
        }
        Ok(())
    }
}

/// Fills a lane's S-boxes from the first 128 bytes of its part of B, and changes those.
fn fill_sboxes(b: &mut [u8], tables: &mut [Sbox; 3], go_on: &dyn Fn() -> bool) -> Result<(), Stop> {
    let mut x = Secret([[0; 8]; 2]);
    let mut v = Secret([[0; 8]; SBOXES / 64]);
    load(&mut *x, b);
    smix1(&mut *x, &mut *v, false, &mut Salsa8, go_on)?;
    store(b, &*x);
    let pairs = tables.as_flattened_mut();
    pairs.copy_from_slice(v.as_flattened().as_chunks().0);
    Ok(())
}

/// The first loop of SMix. Fills V: its first block is x, and each other one comes from mixing the
/// one before it. When `read` is set, a still earlier one goes in too. The last result is the new x.
fn smix1(
    x: &mut [Piece],
    v: &mut [Piece],
    read: bool,
    mixer: &mut impl Mixer,
    go_on: &dyn Fn() -> bool,
) -> Result<(), Stop> {
    let size = x.len();
    let blocks = v.len() / size;
    let pause = pause(size);
    v[..size].copy_from_slice(x);
    for i in 0..blocks {
        if i % pause == 0 && !go_on() {
            return Err(Stop::NobodyReads);
        }
        let (before, rest) = v.split_at_mut(i * size);
        let (from, after) = rest.split_at_mut(size);
        let to = if i < blocks - 1 {
            &mut after[..size]
        } else {
            &mut *x
        };
        if read && i > 1 {
            // Wrap: a number below i, from i's largest power of 2 and the blocks after it.
            let n = p2floor(i);
            let j = (integerify(from) as usize & (n - 1)) + (i - n);
            mixer.mix(from, With::Block(&before[j * size..][..size]), to);
        } else {
            mixer.mix(from, With::Nothing, to);
        }
    }
    Ok(())
}

/// The second loop of SMix. Mixes x with a block of V that x chooses, again and again. When
/// `write` is set, each step changes that block. V has a power of 2 of them, and the number of
/// steps is even, so that the last result is in x and not in y.
fn smix2<'a>(
    mut x: &'a mut [Piece],
    mut y: &'a mut [Piece],
    v: &mut [Piece],
    steps: u64,
    write: bool,
    mixer: &mut impl Mixer,
    go_on: &dyn Fn() -> bool,
) -> Result<(), Stop> {
    let size = x.len();
    let blocks = v.len() / size;
    let pause = pause(size) as u64;
    for i in 0..steps {
        if i % pause == 0 && !go_on() {
            return Err(Stop::NobodyReads);
        }
        let j = integerify(x) as usize & (blocks - 1);
        let block = &mut v[j * size..][..size];
        let with = if write {
            With::Changing(block)
        } else {
            With::Block(block)
        };
        mixer.mix(x, with, y);
        std::mem::swap(&mut x, &mut y);
    }
    Ok(())
}

/// After how many blocks to ask whether to go on: every 4 MiB or so.
fn pause(size: usize) -> usize {
    (1usize << 16).div_ceil(size).next_power_of_two()
}

/// The largest power of 2 that is not greater.
fn p2floor(x: usize) -> usize {
    1 << x.ilog2()
}

/// The first 64 bits of the last 64 bytes, before `load` spread them.
fn integerify(block: &[Piece]) -> u64 {
    let last = &block[block.len() - 1];
    last[0] & 0xffff_ffff | last[6] & !0xffff_ffff
}

/// What to xor into a block when it is mixed. It happens in the same pass, because a block of V is
/// seldom in the cache.
enum With<'a> {
    Nothing,
    Block(&'a [Piece]),
    /// Gets the result of the xor.
    Changing(&'a mut [Piece]),
}

/// BlockMix, in one of its two forms.
trait Mixer {
    fn mix(&mut self, from: &[Piece], with: With, to: &mut [Piece]) {
        let last = from.len() - 1;
        match with {
            With::Nothing => self.mix_pieces(from[last], from.len(), |i| from[i], to),
            With::Block(with) => {
                let with = &with[..from.len()];
                let start = xor(&from[last], &with[last]);
                self.mix_pieces(start, from.len(), |i| xor(&from[i], &with[i]), to);
            }
            With::Changing(with) => {
                let with = &mut with[..from.len()];
                let start = xor(&from[last], &with[last]);
                let take = |i| {
                    with[i] = xor(&from[i], &with[i]);
                    with[i]
                };
                self.mix_pieces(start, from.len(), take, to);
            }
        }
    }

    /// Mixes a block, whose pieces `take` gives, starting from the state x.
    fn mix_pieces(
        &mut self,
        x: Piece,
        pieces: usize,
        take: impl FnMut(usize) -> Piece,
        to: &mut [Piece],
    );
}

fn xor(a: &Piece, b: &Piece) -> Piece {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// The BlockMix of scrypt, with Salsa20/8.
struct Salsa8;

impl Mixer for Salsa8 {
    #[inline(always)]
    fn mix_pieces(
        &mut self,
        mut x: Piece,
        pieces: usize,
        mut take: impl FnMut(usize) -> Piece,
        to: &mut [Piece],
    ) {
        for i in 0..pieces {
            x = salsa20::<8>(&xor(&x, &take(i)));
            // The even ones go to the first half, and the odd ones to the second.
            to[i % 2 * (pieces / 2) + i / 2] = x;
        }
    }
}

/// The BlockMix of yescrypt, with pwxform for each piece, and Salsa20/2 at the end. Holds the
/// S-boxes that it reads, the one that it writes, and where it writes next.
struct Pwxform<'a> {
    s0: &'a mut Sbox,
    s1: &'a mut Sbox,
    s2: &'a mut Sbox,
    w: u8,
}

impl<'a> Pwxform<'a> {
    /// The state after so many pieces. It follows from their number, so nothing has to keep it for
    /// each lane.
    fn after(pieces: usize, [s2, s1, s0]: &'a mut [Sbox; 3]) -> Self {
        let w = (pieces % 16 * 16) as u8;
        let mut state = Pwxform { s0, s1, s2, w };
        state.turn(pieces);
        state
    }

    /// Gives the S-boxes the roles that they have after so many more pieces.
    #[inline(always)]
    fn turn(&mut self, pieces: usize) {
        for _ in 0..pieces % 3 {
            std::mem::swap(&mut self.s0, &mut self.s1);
            std::mem::swap(&mut self.s0, &mut self.s2);
        }
    }
}

impl Mixer for Pwxform<'_> {
    #[inline(always)]
    fn mix_pieces(
        &mut self,
        mut x: Piece,
        pieces: usize,
        mut take: impl FnMut(usize) -> Piece,
        to: &mut [Piece],
    ) {
        let (mut s0, mut s1, mut s2) = (&mut *self.s0, &mut *self.s1, &mut *self.s2);
        let to = &mut to[..pieces];
        for (i, to) in to.iter_mut().enumerate() {
            x = pwxform(xor(&x, &take(i)), s0, s1, s2, self.w);
            *to = x;
            self.w = self.w.wrapping_add(16);
            (s0, s1, s2) = (s2, s0, s1);
        }
        self.turn(pieces);
        to[pieces - 1] = salsa20::<2>(&x);
    }
}

/// Six rounds. The third S-box gets the results of the four in the middle: 16 pairs, from w, which
/// is a multiple of 16.
#[inline(always)]
fn pwxform(mut x: Piece, s0: &Sbox, s1: &Sbox, s2: &mut Sbox, w: u8) -> Piece {
    let (places, _) = s2.as_chunks_mut::<4>();
    let first = usize::from(w / 16) * 4;
    // One line for each round, because a loop is slower.
    x = round(x, s0, s1);
    x = round(x, s0, s1);
    places[first].copy_from_slice(x.as_chunks().0);
    x = round(x, s0, s1);
    places[first + 1].copy_from_slice(x.as_chunks().0);
    x = round(x, s0, s1);
    places[first + 2].copy_from_slice(x.as_chunks().0);
    x = round(x, s0, s1);
    places[first + 3].copy_from_slice(x.as_chunks().0);
    round(x, s0, s1)
}

/// Multiplies the halves of each of 4 pairs of numbers, and adds and xors what the first number of
/// the pair picks from two S-boxes.
#[inline(always)]
fn round(mut x: Piece, s0: &Sbox, s1: &Sbox) -> Piece {
    let halves = |number: u64| (number >> 32) * (number & 0xffff_ffff);
    for pair in x.as_chunks_mut::<2>().0 {
        let from0 = &s0[usize::from((pair[0] >> 4) as u8)];
        let from1 = &s1[usize::from((pair[0] >> 36) as u8)];
        pair[0] = halves(pair[0]).wrapping_add(from0[0]) ^ from1[0];
        pair[1] = halves(pair[1]).wrapping_add(from0[1]) ^ from1[1];
    }
    x
}

/// Where in 64 bytes of B the word of 32 bits is that a piece has at i. The original calls it the
/// SIMD shuffle.
const fn unshuffled(i: usize) -> usize {
    i * 5 % 16
}

fn shuffle(words: &[u32; 16]) -> Piece {
    let word = |i| u64::from(words[unshuffled(i)]);
    std::array::from_fn(|i| word(2 * i) | word(2 * i + 1) << 32)
}

fn unshuffle(piece: &Piece) -> [u32; 16] {
    let mut words = [0; 16];
    for (i, pair) in piece.iter().enumerate() {
        words[unshuffled(2 * i)] = *pair as u32;
        words[unshuffled(2 * i + 1)] = (*pair >> 32) as u32;
    }
    words
}

/// Reads a block of B, whose words have their lowest byte first.
fn load(x: &mut [Piece], b: &[u8]) {
    let mut words = Secret([0; 16]);
    for (piece, b) in x.iter_mut().zip(b.as_chunks::<64>().0) {
        for (word, bytes) in words.iter_mut().zip(b.as_chunks().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        *piece = shuffle(&words);
    }
}

fn store(b: &mut [u8], x: &[Piece]) {
    for (b, piece) in b.as_chunks_mut::<64>().0.iter_mut().zip(x) {
        let words = Secret(unshuffle(piece));
        for (bytes, word) in b.as_chunks_mut().0.iter_mut().zip(words.iter()) {
            *bytes = word.to_le_bytes();
        }
    }
}

/// The Salsa20 core, from RFC 7914, on a piece.
fn salsa20<const ROUNDS: usize>(piece: &Piece) -> Piece {
    let before = unshuffle(piece);
    let mut x = before;
    let mut quarter = |a: usize, b: usize, c: usize, d: usize| {
        x[b] ^= x[a].wrapping_add(x[d]).rotate_left(7);
        x[c] ^= x[b].wrapping_add(x[a]).rotate_left(9);
        x[d] ^= x[c].wrapping_add(x[b]).rotate_left(13);
        x[a] ^= x[d].wrapping_add(x[c]).rotate_left(18);
    };
    for _ in 0..ROUNDS / 2 {
        quarter(0, 4, 8, 12);
        quarter(5, 9, 13, 1);
        quarter(10, 14, 2, 6);
        quarter(15, 3, 7, 11);
        quarter(0, 1, 2, 3);
        quarter(5, 6, 7, 4);
        quarter(10, 11, 8, 9);
        quarter(15, 12, 13, 14);
    }
    for (x, before) in x.iter_mut().zip(before) {
        *x = x.wrapping_add(before);
    }
    shuffle(&x)
}

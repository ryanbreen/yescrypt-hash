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

#[cfg(all(
    target_endian = "little",
    target_pointer_width = "64",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
use crate::fast;
use crate::secret::{Plain, Secret, Wipe};
use crate::sha256::{hmac, pbkdf2, sha256, DIGEST};
use crate::sys::{pieces, will_fill, zeros, NEEDS_WIPING};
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
    v: Secret<Table>,
    x: Secret<Vec<Piece>>,
    y: Secret<Vec<Piece>>,
    sboxes: Secret<Vec<[Sbox; 3]>>,
    go_on: &'a dyn Fn() -> bool,
}

/// Half of the smallest block: four pairs of numbers, which `load` arranges. A cache line has just
/// one piece.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub struct Piece([u64; 8]);

/// One table of S-boxes: 256 pairs of numbers.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub struct Sbox([u64; 512]);

impl Plain for Piece {
    const ZERO: Self = Piece([0; 8]);
}

impl Plain for Sbox {
    const ZERO: Self = Sbox([0; 512]);
}

/// The bytes of the S-boxes of one lane.
const SBOXES: usize = 3 * size_of::<Sbox>();

/// V. A large one starts where a huge page of the system can start, so that a few of those hold it.
struct Table {
    memory: &'static mut [u64],
    /// The numbers before the first piece, and those of the pieces. This program never touches
    /// the others, so they usually take no memory.
    skip: usize,
    used: usize,
}

/// The size of a huge page of x86-64, and of ARM64 where the small ones have 4 KiB.
const HUGE_PAGE: usize = 2 << 20;

impl Table {
    /// So many pieces of zeros, or None if there is no memory for them.
    fn new(pieces: usize) -> Option<Self> {
        let used = 8 * pieces;
        let align = if 8 * used < HUGE_PAGE {
            size_of::<Piece>()
        } else {
            HUGE_PAGE
        };
        let memory = zeros(used + align / 8)?;
        let skip = memory.as_ptr().cast::<u8>().align_offset(align) / 8;
        Some(Table { memory, skip, used })
    }

    fn pieces(&mut self) -> &mut [Piece] {
        pieces(&mut self.memory[self.skip..][..self.used])
    }
}

/// Wiping it takes about 1 ms of the 14 that a hash takes at cost 5, so it happens only where the
/// memory doesn't come from the system itself, which clears it before anybody else gets it.
impl Wipe for Table {
    fn wipe(&mut self) {
        if NEEDS_WIPING {
            self.memory[self.skip..][..self.used].wipe();
        }
    }
}

/// Where a table of so many pairs has the first number (0) or the second one (1) of a pair. The
/// code in fast.rs wants pairs, or all the first numbers and then all the second ones.
const fn place(pairs: usize, pair: usize, number: usize) -> usize {
    if cfg!(target_arch = "aarch64") {
        number * pairs + pair
    } else {
        pair * 2 + number
    }
}

impl<'a> Work<'a> {
    fn new(parameters: &Parameters, go_on: &'a dyn Fn() -> bool) -> Result<Self, Stop> {
        let &Parameters { mode, n, r, p, .. } = parameters;
        let (r, p) = (r as usize, p as usize);
        let lanes = if mode == Mode::ReadWrite { p } else { 0 };
        Ok(Work {
            v: Secret(Table::new(2 * r * n as usize).ok_or(Stop::NoMemory)?),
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
        let (x, y, v) = (&mut *self.x, &mut *self.y, self.v.pieces());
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
        let v = &mut self.v.pieces()[..2 * r * n];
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
    let mut x = Secret([Piece::ZERO; 2]);
    let mut v = Secret([Piece::ZERO; SBOXES / 64]);
    load(&mut *x, b);
    smix1(&mut *x, &mut *v, false, &mut Salsa8, go_on)?;
    store(b, &*x);
    for (i, piece) in v.iter().enumerate() {
        for pair in 0..4 {
            let to = (4 * i + pair) % 256;
            for number in 0..2 {
                tables[i / 64].0[place(256, to, number)] = piece.0[place(4, pair, number)];
            }
        }
    }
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
        if i % pause == 0 {
            will_fill(&mut v[i * size..blocks.min(i + pause) * size]);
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
    let Piece(last) = &block[block.len() - 1];
    last[place(4, 0, 0)] & 0xffff_ffff | last[place(4, 3, 0)] & !0xffff_ffff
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
        self.mix_in_rust(from, with, to);
    }

    /// The reference for the machine code, and what processors without any use.
    fn mix_in_rust(&mut self, from: &[Piece], with: With, to: &mut [Piece]) {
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
    Piece(std::array::from_fn(|i| a.0[i] ^ b.0[i]))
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

    #[cfg(all(
        target_endian = "little",
        target_pointer_width = "64",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    fn mix(&mut self, from: &[Piece], with: With, to: &mut [Piece]) {
        let tables = (&mut *self.s0, &mut *self.s1, &mut *self.s2);
        match with {
            // Only the first two blocks of a lane.
            With::Nothing => return self.mix_in_rust(from, with, to),
            With::Block(with) => fast::mix(from, with, to, tables, self.w),
            With::Changing(with) => fast::mix_changing(from, with, to, tables, self.w),
        }
        self.w = self.w.wrapping_add((from.len() % 16 * 16) as u8);
        self.turn(from.len());
    }
}

/// Six rounds. The third S-box gets the results of the four in the middle: 16 pairs, from w, which
/// is a multiple of 16.
#[inline(always)]
fn pwxform(mut x: Piece, s0: &Sbox, s1: &Sbox, s2: &mut Sbox, w: u8) -> Piece {
    let mut write = |x: &Piece, first: usize| {
        for pair in 0..4 {
            for number in 0..2 {
                let to = place(256, usize::from(w) + first + pair, number);
                s2.0[to] = x.0[place(4, pair, number)];
            }
        }
    };
    // One line for each round, because a loop is slower.
    x = round(x, s0, s1);
    x = round(x, s0, s1);
    write(&x, 0);
    x = round(x, s0, s1);
    write(&x, 4);
    x = round(x, s0, s1);
    write(&x, 8);
    x = round(x, s0, s1);
    write(&x, 12);
    round(x, s0, s1)
}

/// Multiplies the halves of each of 4 pairs of numbers, and adds and xors what the first number of
/// the pair picks from two S-boxes.
#[inline(always)]
fn round(mut x: Piece, s0: &Sbox, s1: &Sbox) -> Piece {
    let halves = |number: u64| (number >> 32) * (number & 0xffff_ffff);
    for pair in 0..4 {
        let first = x.0[place(4, pair, 0)];
        let from0 = usize::from((first >> 4) as u8);
        let from1 = usize::from((first >> 36) as u8);
        for number in 0..2 {
            let x = &mut x.0[place(4, pair, number)];
            *x = halves(*x).wrapping_add(s0.0[place(256, from0, number)])
                ^ s1.0[place(256, from1, number)];
        }
    }
    x
}

/// Where in 64 bytes of B the word of 32 bits is that is number i of a piece, pair by pair. The
/// original calls it the SIMD shuffle.
const fn unshuffled(i: usize) -> usize {
    i * 5 % 16
}

fn shuffle(words: &[u32; 16]) -> Piece {
    let word = |i| u64::from(words[unshuffled(i)]);
    let mut piece = Piece::ZERO;
    for i in 0..8 {
        piece.0[place(4, i / 2, i % 2)] = word(2 * i) | word(2 * i + 1) << 32;
    }
    piece
}

fn unshuffle(piece: &Piece) -> [u32; 16] {
    let mut words = [0; 16];
    for i in 0..8 {
        let number = piece.0[place(4, i / 2, i % 2)];
        words[unshuffled(2 * i)] = number as u32;
        words[unshuffled(2 * i + 1)] = (number >> 32) as u32;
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

#[cfg(all(
    test,
    target_endian = "little",
    target_pointer_width = "64",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
mod tests {
    use super::*;

    /// Everything that a call reads or writes, with something on both sides of each part of it.
    #[derive(Clone)]
    struct State {
        from: Vec<Piece>,
        with: Vec<Piece>,
        to: Vec<Piece>,
        sboxes: [Sbox; 5],
    }

    impl State {
        /// Mixes, and gives the S-boxes in the roles that they have after that, and w.
        fn mix(&mut self, changing: bool, w: u8, in_rust: bool) -> ([[u64; 512]; 3], u8) {
            let inner = 1..self.from.len() - 1;
            let with = &mut self.with[inner.clone()];
            let with = if changing {
                With::Changing(with)
            } else {
                With::Block(with)
            };
            let (from, to) = (&self.from[inner.clone()], &mut self.to[inner]);
            let [_, s0, s1, s2, _] = &mut self.sboxes;
            let mut pwxform = Pwxform { s0, s1, s2, w };
            if in_rust {
                pwxform.mix_in_rust(from, with, to);
            } else {
                pwxform.mix(from, with, to);
            }
            let Pwxform { s0, s1, s2, w } = pwxform;
            ([s0.0, s1.0, s2.0], w)
        }

        fn numbers(&self) -> Vec<u64> {
            let pieces = [&self.from, &self.with, &self.to].into_iter().flatten();
            let sboxes = self.sboxes.iter().flat_map(|sbox| sbox.0);
            pieces.flat_map(|piece| piece.0).chain(sboxes).collect()
        }
    }

    /// The same numbers each time (SplitMix64), so that a failure comes back.
    struct Random(u64);

    impl Random {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let x = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let x = (x ^ x >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
            x ^ x >> 31
        }

        /// Any number, but in some states often one whose halves are the largest or the smallest.
        fn number(&mut self, extremes: bool) -> u64 {
            match self.next() % 8 {
                0 if extremes => 0,
                1 if extremes => u64::MAX,
                2 if extremes => 0xffff_ffff,
                3 if extremes => 0xffff_ffff << 32,
                _ => self.next(),
            }
        }

        fn pieces(&mut self, count: usize, extremes: bool) -> Vec<Piece> {
            let mut piece = || Piece([0; 8].map(|_: u64| self.number(extremes)));
            (0..count).map(|_| piece()).collect()
        }
    }

    #[test]
    fn machine_code_does_what_the_rust_code_does() {
        let mut random = Random(1);
        for i in 0..6000 {
            let extremes = i % 4 == 0;
            // One piece on each side of the block shows whether anything beyond it changes.
            let pieces = 1 + random.next() as usize % 66 + 2;
            let mut one = State {
                from: random.pieces(pieces, extremes),
                with: random.pieces(pieces, extremes),
                to: random.pieces(pieces, extremes),
                sboxes: [Sbox::ZERO; 5]
                    .map(|_| Sbox([0; 512].map(|_: u64| random.number(extremes)))),
            };
            // Not With::Nothing, which has no machine code.
            let (changing, w) = (random.next() % 2 == 1, random.next() as u8 & 0xf0);
            let mut other = one.clone();
            let same = one.mix(changing, w, true) == other.mix(changing, w, false);
            assert!(
                same && one.numbers() == other.numbers(),
                "state {i}, changing: {changing}"
            );
        }
    }
}

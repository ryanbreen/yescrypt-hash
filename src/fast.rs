/*
 * BlockMix of yescrypt in machine code. It does what yescrypt.rs does in Rust, and the code for
 * x86-64 follows yescrypt-opt.c, from yescrypt 1.1.0.
 * The work done here is Copyright (c) 2026 Ryan Breen <ryan@ryanbreen.com>, under the terms in
 * the file LICENSE. The notice of the original:
 *
 * Copyright 2009 Colin Percival
 * Copyright 2012-2018 Alexander Peslyak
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

//! BlockMix of yescrypt, in machine code for ARM64 and x86-64. Other processors use the Rust code in
//! yescrypt.rs, and a test there compares the two.
//!
//! Each round needs the numbers of the round before it: they pick the places in the S-boxes, and
//! what is there goes into the next numbers. A processor can't start on a round before it has them,
//! so what counts is how long that one chain takes. The rest is done beside it.
#![allow(unsafe_code)]

use crate::yescrypt::{Piece, Sbox};
use std::arch::asm;

// The code below knows the layout of numbers in memory, and has pointers of 64 bits.
const _: () = assert!(cfg!(target_endian = "little") && size_of::<usize>() == 8);

/// Mixes a block, xored with the block `with`, and writes the result to `to`. Each piece reads the
/// S-boxes s0 and s1, and writes 16 pairs of s2, from pair w, which is a multiple of 16. After each
/// piece the three change their roles, and w moves on. The caller keeps track of both.
pub fn mix(from: &[Piece], with: &[Piece], to: &mut [Piece], s: Sboxes, w: u8) {
    let pieces = from.len();
    assert!(pieces > 0 && with.len() == pieces && to.len() == pieces && w.is_multiple_of(16));
    let (from, with, to) = (from.as_ptr(), with.as_ptr(), to.as_mut_ptr());
    // SAFETY: the first three pointers are to as many pieces as the first argument says, which is
    // not 0, and the next three to a whole S-box each. w is a multiple of 16 below 256. Nobody else
    // has what this function writes: `to` and the S-boxes. It only reads `from` and `with`.
    unsafe { mix_with(pieces, from, with, to, s.0, s.1, s.2, w.into()) }
}

/// The same, and `with` gets the result of the xor.
pub fn mix_changing(from: &[Piece], with: &mut [Piece], to: &mut [Piece], s: Sboxes, w: u8) {
    let pieces = from.len();
    assert!(pieces > 0 && with.len() == pieces && to.len() == pieces && w.is_multiple_of(16));
    let (from, with, to) = (from.as_ptr(), with.as_mut_ptr(), to.as_mut_ptr());
    // SAFETY: as above, but this function also writes to `with`, which nobody else has either.
    unsafe { mix_and_keep(pieces, from, with, to, s.0, s.1, s.2, w.into()) }
}

/// s0, s1, and s2.
pub type Sboxes<'a> = (&'a mut Sbox, &'a mut Sbox, &'a mut Sbox);

/// In a Piece the first numbers of the four pairs come first, in a, c, e, and g, and then the
/// second ones, in y0 and y1. A Sbox has the first numbers of all its pairs first too. Only the
/// first numbers pick places, so they stay in the general registers, from where that is quickest.
/// The second ones are in vectors, where one instruction multiplies two.
#[cfg(target_arch = "aarch64")]
macro_rules! function {
    ($name:ident, $pointer:ty, $keep:expr) => {
        #[allow(clippy::too_many_arguments)]
        unsafe fn $name(
            pieces: usize,
            from: *const Piece,
            with: $pointer,
            to: *mut Piece,
            s0: *mut Sbox,
            s1: *mut Sbox,
            s2: *mut Sbox,
            w: usize,
        ) {
            // SAFETY: it first reads the last piece of `from` and of `with`, which end at 64 *
            // `pieces`. Then the loop runs `pieces` times. `from`, `with`, and `to` move on by one
            // piece of 64 bytes each time, and it touches the 64 bytes from there. At the end `to`
            // is behind the last piece, and Salsa20/2 reads and writes the 64 bytes before it.
            // The S-boxes have 4096 bytes each. The loop reads 8 of them at 8 * n and at 2048 +
            // 8 * n, where n has 8 bits, so at most 255. It writes 128 bytes at w and at 2048 + w,
            // where w is a multiple of 128 that the `and` keeps below 2048.
            // It changes only registers that are named below and the flags, and uses no stack.
            unsafe {
                asm!(
                    // x = the last piece of `from` ^ that of `with`
                    "add {h}, {from}, {n}, lsl #6",
                    "add {t0}, {with}, {n}, lsl #6",
                    "ldp {a}, {c}, [{h}, #-64]",
                    "ldp {l0}, {l1}, [{t0}, #-64]",
                    "ldp {e}, {g}, [{h}, #-48]",
                    "ldp {l2}, {l3}, [{t0}, #-48]",
                    "ldp {y0:q}, {y1:q}, [{h}, #-32]",
                    "ldp {p0:q}, {q0:q}, [{t0}, #-32]",
                    "eor {a}, {a}, {l0}",
                    "eor {c}, {c}, {l1}",
                    "eor {e}, {e}, {l2}",
                    "eor {g}, {g}, {l3}",
                    "eor {y0:v}.16b, {y0:v}.16b, {p0:v}.16b",
                    "eor {y1:v}.16b, {y1:v}.16b, {q0:v}.16b",
                    "2:",
                    // x ^= from ^ with
                    "ldp {p0:q}, {q0:q}, [{with}, #32]",
                    "ldp {l0}, {l1}, [{with}]",
                    "ldp {l2}, {l3}, [{with}, #16]",
                    "ldp {p1:q}, {q1:q}, [{from}, #32]",
                    "ldp {i2}, {i3}, [{from}, #16]",
                    "ldp {i0}, {i1}, [{from}], #64",
                    "eor {p0:v}.16b, {p0:v}.16b, {p1:v}.16b",
                    "eor {q0:v}.16b, {q0:v}.16b, {q1:v}.16b",
                    "eor {l0}, {l0}, {i0}",
                    "eor {l1}, {l1}, {i1}",
                    "eor {l2}, {l2}, {i2}",
                    "eor {l3}, {l3}, {i3}",
                    $keep,
                    "add {with}, {with}, #64",
                    "eor {a}, {a}, {l0}",
                    "eor {c}, {c}, {l1}",
                    "eor {e}, {e}, {l2}",
                    "eor {g}, {g}, {l3}",
                    "eor {y0:v}.16b, {y0:v}.16b, {p0:v}.16b",
                    "eor {y1:v}.16b, {y1:v}.16b, {q0:v}.16b",
                    "add {t0}, {s0}, #2048",
                    "add {t1}, {s1}, #2048",
                    "add {o0}, {s2}, {w}",
                    "add {o1}, {o0}, #2048",
                    round!(),
                    round!(),
                    write!("0"),
                    round!(),
                    write!("32"),
                    round!(),
                    write!("64"),
                    round!(),
                    write!("96"),
                    round!(),
                    "stp {a}, {c}, [{to}]",
                    "stp {e}, {g}, [{to}, #16]",
                    "stp {y0:q}, {y1:q}, [{to}, #32]",
                    "add {to}, {to}, #64",
                    "add {w}, {w}, #128",
                    "and {w}, {w}, #2047",
                    "mov {h}, {s2}",
                    "mov {s2}, {s1}",
                    "mov {s1}, {s0}",
                    "mov {s0}, {h}",
                    "subs {n}, {n}, #1",
                    "b.ne 2b",
                    salsa!(),
                    n = inout(reg) pieces => _,
                    from = inout(reg) from => _,
                    with = inout(reg) with => _,
                    to = inout(reg) to => _,
                    s0 = inout(reg) s0 => _,
                    s1 = inout(reg) s1 => _,
                    s2 = inout(reg) s2 => _,
                    w = inout(reg) w * 8 => _,
                    a = out(reg) _,
                    c = out(reg) _, e = out(reg) _, g = out(reg) _,
                    y0 = out(vreg) _, y1 = out(vreg) _,
                    t0 = out(reg) _, t1 = out(reg) _, o0 = out(reg) _, o1 = out(reg) _,
                    h = out(reg) _, p = out(reg) _, r = out(reg) _,
                    l0 = out(reg) _, l1 = out(reg) _, l2 = out(reg) _, l3 = out(reg) _,
                    i0 = out(reg) _, i1 = out(reg) _, i2 = out(reg) _, i3 = out(reg) _,
                    p0 = out(vreg) _, p1 = out(vreg) _, p2 = out(vreg) _, p3 = out(vreg) _,
                    q0 = out(vreg) _, q1 = out(vreg) _, q2 = out(vreg) _, q3 = out(vreg) _,
                    lo = out(vreg) _, hi = out(vreg) _,
                    options(nostack),
                );
            }
        }
    };
}

#[cfg(target_arch = "aarch64")]
macro_rules! keep {
    () => {
        concat!(
            "stp {l0}, {l1}, [{with}]\n",
            "stp {l2}, {l3}, [{with}, #16]\n",
            "stp {p0:q}, {q0:q}, [{with}, #32]",
        )
    };
}

#[cfg(target_arch = "aarch64")]
macro_rules! round {
    () => {
        concat!(
            first!("a", "0"),
            first!("c", "1"),
            first!("e", "2"),
            first!("g", "3"),
            "ldr {p0:d}, [{t0}, {l0}, lsl #3]\n",
            "ldr {q0:d}, [{t1}, {i0}, lsl #3]\n",
            "ldr {p1:d}, [{t0}, {l1}, lsl #3]\n",
            "ldr {q1:d}, [{t1}, {i1}, lsl #3]\n",
            "ldr {p2:d}, [{t0}, {l2}, lsl #3]\n",
            "ldr {q2:d}, [{t1}, {i2}, lsl #3]\n",
            "ldr {p3:d}, [{t0}, {l3}, lsl #3]\n",
            "ldr {q3:d}, [{t1}, {i3}, lsl #3]\n",
            "uzp1 {lo:v}.4s, {y0:v}.4s, {y1:v}.4s\n",
            "uzp2 {hi:v}.4s, {y0:v}.4s, {y1:v}.4s\n",
            "zip1 {y0:v}.2d, {p0:v}.2d, {p1:v}.2d\n",
            "zip1 {q0:v}.2d, {q0:v}.2d, {q1:v}.2d\n",
            "zip1 {y1:v}.2d, {p2:v}.2d, {p3:v}.2d\n",
            "zip1 {q2:v}.2d, {q2:v}.2d, {q3:v}.2d\n",
            "umlal {y0:v}.2d, {lo:v}.2s, {hi:v}.2s\n",
            "umlal2 {y1:v}.2d, {lo:v}.4s, {hi:v}.4s\n",
            "eor {y0:v}.16b, {y0:v}.16b, {q0:v}.16b\n",
            "eor {y1:v}.16b, {y1:v}.16b, {q2:v}.16b",
        )
    };
}

/// Salsa20/2 on x, which is also in the last piece of `to`. Each of p0 to p3 has a diagonal of the
/// 4 by 4 words, so that one instruction does the same step of four quarter rounds.
#[cfg(target_arch = "aarch64")]
macro_rules! salsa {
    () => {
        concat!(
            "ldp {q0:q}, {q1:q}, [{to}, #-64]\n",
            "zip1 {p0:v}.2d, {q0:v}.2d, {y0:v}.2d\n",
            "zip2 {p1:v}.2d, {q0:v}.2d, {y0:v}.2d\n",
            "zip1 {p2:v}.2d, {q1:v}.2d, {y1:v}.2d\n",
            "zip2 {p3:v}.2d, {q1:v}.2d, {y1:v}.2d\n",
            step!("p1", "p0", "p3", "7", "25"),
            step!("p2", "p1", "p0", "9", "23"),
            step!("p3", "p2", "p1", "13", "19"),
            step!("p0", "p3", "p2", "18", "14"),
            "ext {p1:v}.16b, {p1:v}.16b, {p1:v}.16b, #12\n",
            "ext {p2:v}.16b, {p2:v}.16b, {p2:v}.16b, #8\n",
            "ext {p3:v}.16b, {p3:v}.16b, {p3:v}.16b, #4\n",
            step!("p3", "p0", "p1", "7", "25"),
            step!("p2", "p3", "p0", "9", "23"),
            step!("p1", "p2", "p3", "13", "19"),
            step!("p0", "p1", "p2", "18", "14"),
            "ext {p1:v}.16b, {p1:v}.16b, {p1:v}.16b, #4\n",
            "ext {p2:v}.16b, {p2:v}.16b, {p2:v}.16b, #8\n",
            "ext {p3:v}.16b, {p3:v}.16b, {p3:v}.16b, #12\n",
            "zip1 {lo:v}.2d, {p0:v}.2d, {p1:v}.2d\n",
            "zip1 {hi:v}.2d, {p2:v}.2d, {p3:v}.2d\n",
            "zip2 {p0:v}.2d, {p0:v}.2d, {p1:v}.2d\n",
            "zip2 {p2:v}.2d, {p2:v}.2d, {p3:v}.2d\n",
            "add {q0:v}.4s, {q0:v}.4s, {lo:v}.4s\n",
            "add {q1:v}.4s, {q1:v}.4s, {hi:v}.4s\n",
            "add {y0:v}.4s, {y0:v}.4s, {p0:v}.4s\n",
            "add {y1:v}.4s, {y1:v}.4s, {p2:v}.4s\n",
            "stp {q0:q}, {q1:q}, [{to}, #-64]\n",
            "stp {y0:q}, {y1:q}, [{to}, #-32]",
        )
    };
}

/// x ^= (a + b) rotated left.
#[cfg(target_arch = "aarch64")]
macro_rules! step {
    ($x:literal, $a:literal, $b:literal, $left:literal, $right:literal) => {
        concat!(
            "add {q2:v}.4s, {",
            $a,
            ":v}.4s, {",
            $b,
            ":v}.4s\n",
            "shl {q3:v}.4s, {q2:v}.4s, #",
            $left,
            "\n",
            "sri {q3:v}.4s, {q2:v}.4s, #",
            $right,
            "\n",
            "eor {",
            $x,
            ":v}.16b, {",
            $x,
            ":v}.16b, {q3:v}.16b\n",
        )
    };
}

/// The first number of a pair: its places in the S-boxes, and its next value.
#[cfg(target_arch = "aarch64")]
macro_rules! first {
    ($x:literal, $n:literal) => {
        concat!(
            "ubfx {l",
            $n,
            "}, {",
            $x,
            "}, #4, #8\n",
            "ubfx {i",
            $n,
            "}, {",
            $x,
            "}, #36, #8\n",
            "lsr {h}, {",
            $x,
            "}, #32\n",
            "ldr {p}, [{s0}, {l",
            $n,
            "}, lsl #3]\n",
            "ldr {r}, [{s1}, {i",
            $n,
            "}, lsl #3]\n",
            "umaddl {",
            $x,
            "}, {",
            $x,
            ":w}, {h:w}, {p}\n",
            "eor {",
            $x,
            "}, {",
            $x,
            "}, {r}\n",
        )
    };
}

#[cfg(target_arch = "aarch64")]
macro_rules! write {
    ($at:literal) => {
        concat!(
            "stp {a}, {c}, [{o0}, #",
            $at,
            "]\n",
            "stp {e}, {g}, [{o0}, #",
            $at,
            " + 16]\n",
            "stp {y0:q}, {y1:q}, [{o1}, #",
            $at,
            "]",
        )
    };
}

/// The two numbers of a pair are in one register here, and next to each other in a Sbox, so that
/// one instruction reads both and adds or xors them. The mask picks two places at once.
#[cfg(target_arch = "x86_64")]
macro_rules! function {
    ($name:ident, $pointer:ty, $keep:expr) => {
        #[allow(clippy::too_many_arguments)]
        unsafe fn $name(
            pieces: usize,
            from: *const Piece,
            with: $pointer,
            to: *mut Piece,
            s0: *mut Sbox,
            s1: *mut Sbox,
            s2: *mut Sbox,
            w: usize,
        ) {
            // SAFETY: it first reads the last piece of `from` and of `with`, which end at 64 *
            // `pieces`. Then the loop runs `pieces` times. `from`, `with`, and `to` move on by one
            // piece of 64 bytes each time, and it touches the 64 bytes from there. Only the hint
            // goes further, and a hint may name any address. At the end `to` is behind the last
            // piece, and the last four lines write the 64 bytes before it.
            // The S-boxes have 4096 bytes each. The loop reads 16 of them at n, which the mask makes
            // a multiple of 16 that is at most 4080. It writes 256 bytes at w, a multiple of 256
            // that the `and` keeps below 4096.
            // A Piece and a Sbox start at a multiple of 64, so all of this is aligned to 16 bytes, as
            // these instructions want it. They are part of SSE2, which every x86-64 processor has.
            // It changes only registers that are named below and the flags, and uses no stack.
            unsafe {
                asm!(
                    // x = the last piece of `from` ^ that of `with`
                    "mov {o}, {n}",
                    "shl {o}, 6",
                    "movdqa {x0}, [{from} + {o} - 64]",
                    "movdqa {x1}, [{from} + {o} - 48]",
                    "movdqa {x2}, [{from} + {o} - 32]",
                    "movdqa {x3}, [{from} + {o} - 16]",
                    "pxor {x0}, [{with} + {o} - 64]",
                    "pxor {x1}, [{with} + {o} - 48]",
                    "pxor {x2}, [{with} + {o} - 32]",
                    "pxor {x3}, [{with} + {o} - 16]",
                    "2:",
                    // Without this hint the first pieces of a block come late.
                    "prefetcht0 [{with} + 192]",
                    // x ^= from ^ with
                    "movdqa {y0}, [{with}]",
                    "movdqa {y1}, [{with} + 16]",
                    "movdqa {y2}, [{with} + 32]",
                    "movdqa {y3}, [{with} + 48]",
                    "pxor {y0}, [{from}]",
                    "pxor {y1}, [{from} + 16]",
                    "pxor {y2}, [{from} + 32]",
                    "pxor {y3}, [{from} + 48]",
                    $keep,
                    "pxor {x0}, {y0}",
                    "pxor {x1}, {y1}",
                    "pxor {x2}, {y2}",
                    "pxor {x3}, {y3}",
                    "lea {o}, [{s2} + {w}]",
                    round!(),
                    round!(),
                    write!("0"),
                    round!(),
                    write!("64"),
                    round!(),
                    write!("128"),
                    round!(),
                    write!("192"),
                    round!(),
                    "movdqa [{to}], {x0}",
                    "movdqa [{to} + 16], {x1}",
                    "movdqa [{to} + 32], {x2}",
                    "movdqa [{to} + 48], {x3}",
                    "add {from}, 64",
                    "add {with}, 64",
                    "add {to}, 64",
                    "add {w:e}, 256",
                    "and {w:e}, 4095",
                    "mov {o}, {s2}",
                    "mov {s2}, {s1}",
                    "mov {s1}, {s0}",
                    "mov {s0}, {o}",
                    "dec {n}",
                    "jne 2b",
                    salsa!(),
                    "movdqa [{to} - 64], {x0}",
                    "movdqa [{to} - 48], {x1}",
                    "movdqa [{to} - 32], {x2}",
                    "movdqa [{to} - 16], {x3}",
                    n = inout(reg) pieces => _,
                    from = inout(reg) from => _,
                    with = inout(reg) with => _,
                    to = inout(reg) to => _,
                    s0 = inout(reg) s0 => _,
                    s1 = inout(reg) s1 => _,
                    s2 = inout(reg) s2 => _,
                    w = inout(reg) w * 16 => _,
                    mask = in(reg) 0xff0_0000_0ff0_u64,
                    o = out(reg) _,
                    l = out(reg) _, i = out(reg) _,
                    x0 = out(xmm_reg) _, x1 = out(xmm_reg) _,
                    x2 = out(xmm_reg) _, x3 = out(xmm_reg) _,
                    y0 = out(xmm_reg) _, y1 = out(xmm_reg) _,
                    y2 = out(xmm_reg) _, y3 = out(xmm_reg) _,
                    t = out(xmm_reg) _, u = out(xmm_reg) _,
                    options(nostack),
                );
            }
        }
    };
}

#[cfg(target_arch = "x86_64")]
macro_rules! keep {
    () => {
        concat!(
            "movdqa [{with}], {y0}\n",
            "movdqa [{with} + 16], {y1}\n",
            "movdqa [{with} + 32], {y2}\n",
            "movdqa [{with} + 48], {y3}",
        )
    };
}

#[cfg(target_arch = "x86_64")]
macro_rules! round {
    () => {
        concat!(pair!("x0"), pair!("x1"), pair!("x2"), pair!("x3"))
    };
}

#[cfg(target_arch = "x86_64")]
macro_rules! pair {
    ($x:literal) => {
        concat!(
            "movq {i}, {",
            $x,
            "}\n",
            "pshufd {y0}, {",
            $x,
            "}, 0xb1\n",
            "and {i}, {mask}\n",
            "pmuludq {",
            $x,
            "}, {y0}\n",
            "mov {l:e}, {i:e}\n",
            "shr {i}, 32\n",
            "paddq {",
            $x,
            "}, [{s0} + {l}]\n",
            "pxor {",
            $x,
            "}, [{s1} + {i}]\n",
        )
    };
}

/// Salsa20/2 on x. Each register has a diagonal of the 4 by 4 words, so that one instruction does
/// the same step of four quarter rounds.
#[cfg(target_arch = "x86_64")]
macro_rules! salsa {
    () => {
        concat!(
            "movdqa {y0}, {x0}\n",
            "movdqa {y1}, {x1}\n",
            "movdqa {y2}, {x2}\n",
            "movdqa {y3}, {x3}\n",
            step!("x1", "x0", "x3", "7", "25"),
            step!("x2", "x1", "x0", "9", "23"),
            step!("x3", "x2", "x1", "13", "19"),
            step!("x0", "x3", "x2", "18", "14"),
            "pshufd {x1}, {x1}, 0x93\n",
            "pshufd {x2}, {x2}, 0x4e\n",
            "pshufd {x3}, {x3}, 0x39\n",
            step!("x3", "x0", "x1", "7", "25"),
            step!("x2", "x3", "x0", "9", "23"),
            step!("x1", "x2", "x3", "13", "19"),
            step!("x0", "x1", "x2", "18", "14"),
            "pshufd {x1}, {x1}, 0x39\n",
            "pshufd {x2}, {x2}, 0x4e\n",
            "pshufd {x3}, {x3}, 0x93\n",
            "paddd {x0}, {y0}\n",
            "paddd {x1}, {y1}\n",
            "paddd {x2}, {y2}\n",
            "paddd {x3}, {y3}",
        )
    };
}

/// x ^= (a + b) rotated left.
#[cfg(target_arch = "x86_64")]
macro_rules! step {
    ($x:literal, $a:literal, $b:literal, $left:literal, $right:literal) => {
        concat!(
            "movdqa {t}, {",
            $a,
            "}\n",
            "paddd {t}, {",
            $b,
            "}\n",
            "movdqa {u}, {t}\n",
            "pslld {t}, ",
            $left,
            "\n",
            "psrld {u}, ",
            $right,
            "\n",
            "pxor {",
            $x,
            "}, {t}\n",
            "pxor {",
            $x,
            "}, {u}\n",
        )
    };
}

#[cfg(target_arch = "x86_64")]
macro_rules! write {
    ($at:literal) => {
        concat!(
            "movdqa [{o} + ",
            $at,
            "], {x0}\n",
            "movdqa [{o} + ",
            $at,
            " + 16], {x1}\n",
            "movdqa [{o} + ",
            $at,
            " + 32], {x2}\n",
            "movdqa [{o} + ",
            $at,
            " + 48], {x3}",
        )
    };
}

function!(mix_with, *const Piece, "");
function!(mix_and_keep, *mut Piece, keep!());

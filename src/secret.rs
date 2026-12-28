//! Buffers that are wiped when they go out of use. They are filled in place, never returned by
//! value once they hold a secret, so that no copy stays behind. The state of the mixing, which is
//! in registers and on the stack, is the exception.

use crate::sys::call_surely;
use std::collections::TryReserveError;
use std::hint::black_box;
use std::ops::{Deref, DerefMut};
use std::slice::from_mut;

pub struct Secret<T: Wipe>(pub T);

pub trait Wipe {
    fn wipe(&mut self);
}

/// Integers, and arrays of them.
pub trait Plain: Copy {
    const ZERO: Self;
}

macro_rules! plain_integers {
    ($($integer:ty)*) => {
        $(impl Plain for $integer {
            const ZERO: Self = 0;
        })*
    };
}
plain_integers!(u8 u32 u64);

impl<T: Plain, const N: usize> Plain for [T; N] {
    const ZERO: Self = [T::ZERO; N];
}

fn overwrite<T: Plain>(items: &mut [T]) {
    call_surely(|items| items.fill(T::ZERO), items);
}

impl<T: Plain> Wipe for T {
    fn wipe(&mut self) {
        overwrite(from_mut(self));
    }
}

/// A vector must have its final size from the start: one that grows leaves its old bytes behind.
impl<T: Plain> Wipe for Vec<T> {
    fn wipe(&mut self) {
        overwrite(self);
    }
}

impl<T: Plain> Secret<Vec<T>> {
    /// A vector of this many zeros.
    pub fn zeros(items: usize) -> Result<Self, TryReserveError> {
        // `vec!` gets memory that the system has already filled with zeros, and never touches it,
        // but it ends the program when there is none. So ask first in the way that can say no.
        let mut room = Vec::<T>::new();
        room.try_reserve_exact(items)?;
        // Without this, the compiler may leave out an allocation that nobody uses.
        drop(black_box(room));
        Ok(Secret(vec![T::ZERO; items]))
    }
}

impl<T: Wipe> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl<T: Wipe> Deref for Secret<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Wipe> DerefMut for Secret<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wiping_leaves_only_zeros() {
        let mut bytes = vec![7u8; 100];
        bytes.wipe();
        assert_eq!(bytes, [0; 100]);
        let mut tables = vec![[[7u64; 2]; 256]; 3];
        tables.wipe();
        assert_eq!(tables, [[[0; 2]; 256]; 3]);
    }
}

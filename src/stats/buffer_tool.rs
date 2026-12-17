// SPDX-License-Identifier: MIT

use std::mem::size_of;

use zerocopy::{FromBytes, IntoBytes};

/// Copy a fixed size kernel stats struct from the start of `payload`.
///
/// The payload size is the struct size of the kernel which sent it. Fields
/// missing from a shorter payload are zero filled instead of failing the
/// whole message decoding. Bytes beyond the struct are returned so they can
/// be emitted back unchanged.
pub(crate) fn parse_stats_struct<T: FromBytes + IntoBytes>(
    payload: &[u8],
) -> (T, Vec<u8>) {
    let mut buffer = T::new_zeroed();
    let len = payload.len().min(size_of::<T>());
    buffer.as_mut_bytes()[..len].copy_from_slice(&payload[..len]);
    (buffer, payload[len..].to_vec())
}

// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The rules of §8.2 Z9 for a deflated member (RFC 1951).
//!
//! [`crate::zip`] decompresses with a library that is more lenient than RFC 1951
//! in a few places: it accepts an incomplete code of one long code word and a
//! distance that reaches before the first octet. This module walks the same
//! stream without producing output and refuses what Z9 refuses. A member is read
//! only if both agree on it.

/// Code word lengths in transmission order (RFC 1951 §3.2.7).
const LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
/// Base length and extra bits of the symbols 257–285 (§3.2.5).
const LENGTHS: [(u64, u32); 29] = [
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 1),
    (13, 1),
    (15, 1),
    (17, 1),
    (19, 2),
    (23, 2),
    (27, 2),
    (31, 2),
    (35, 3),
    (43, 3),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 4),
    (115, 4),
    (131, 5),
    (163, 5),
    (195, 5),
    (227, 5),
    (258, 0),
];
/// Base distance and extra bits of the symbols 0–29 (§3.2.5).
const DISTANCES: [(u64, u32); 30] = [
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 1),
    (7, 1),
    (9, 2),
    (13, 2),
    (17, 3),
    (25, 3),
    (33, 4),
    (49, 4),
    (65, 5),
    (97, 5),
    (129, 6),
    (193, 6),
    (257, 7),
    (385, 7),
    (513, 8),
    (769, 8),
    (1025, 9),
    (1537, 9),
    (2049, 10),
    (3073, 10),
    (4097, 11),
    (6145, 11),
    (8193, 12),
    (12289, 12),
    (16385, 13),
    (24577, 13),
];
const FAST_BITS: u32 = 9;
const FAST_SIZE: usize = 1 << FAST_BITS;
const MAX_BITS: usize = 15;
const END_OF_BLOCK: u16 = 256;

/// The bits of a stream, least significant bit of each octet first.
struct Bits<'a> {
    rest: std::slice::Iter<'a, u8>,
    held: u64,
    count: u32,
}

impl Bits<'_> {
    /// Holds at least 56 bits, or all that are left.
    fn fill(&mut self) {
        while self.count <= 56 {
            let Some(&octet) = self.rest.next() else {
                return;
            };
            self.held |= u64::from(octet) << self.count;
            self.count += 8;
        }
    }

    fn drop_bits(&mut self, count: u32) -> Option<()> {
        self.count = self.count.checked_sub(count)?;
        self.held >>= count;
        Some(())
    }

    /// The next `count` bits (at most 16) as a number.
    fn take(&mut self, count: u32) -> Option<u64> {
        if self.count < count {
            self.fill();
        }
        let value = self.held & ((1u64 << count) - 1);
        self.drop_bits(count)?;
        Some(value)
    }
}

/// Which incomplete codes are allowed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The code of the code word lengths: none.
    CodeLength,
    /// Literals and lengths: one code word of one bit.
    Literal,
    /// Distances: one code word of one bit, or no code word.
    Distance,
}

/// A canonical Huffman code (§3.2.2).
struct Code {
    /// Number of code words by length.
    counts: [u16; MAX_BITS + 1],
    /// Symbols in the order of their code words.
    symbols: Vec<u16>,
    /// Symbol and length for the next [`FAST_BITS`] bits; length 0 if the code
    /// word is longer or does not exist.
    fast: [(u16, u8); FAST_SIZE],
}

impl Code {
    fn new(lengths: &[u8], kind: Kind) -> Option<Self> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &length in lengths {
            *counts.get_mut(usize::from(length))? += 1;
        }
        counts[0] = 0;
        let mut free = 1i32;
        for &count in &counts[1..] {
            free = free * 2 - i32::from(count);
            if free < 0 {
                return None;
            }
        }
        let words: u16 = counts.iter().sum();
        let allowed = match kind {
            _ if free == 0 => true,
            Kind::CodeLength => false,
            Kind::Literal => words == 1 && counts[1] == 1,
            Kind::Distance => words == 0 || (words == 1 && counts[1] == 1),
        };
        if !allowed {
            return None;
        }
        let mut symbols = Vec::with_capacity(usize::from(words));
        let mut fast = [(0u16, 0u8); FAST_SIZE];
        let mut word = 0usize;
        for bits in 1..=MAX_BITS {
            for (symbol, _) in (0u16..)
                .zip(lengths)
                .filter(|(_, &l)| usize::from(l) == bits)
            {
                symbols.push(symbol);
                if bits <= FAST_BITS as usize {
                    // A code word is packed with its first bit lowest.
                    let first = word.reverse_bits() >> (usize::BITS as usize - bits);
                    for slot in fast.iter_mut().skip(first).step_by(1 << bits) {
                        *slot = (symbol, bits as u8);
                    }
                }
                word += 1;
            }
            word <<= 1;
        }
        Some(Self {
            counts,
            symbols,
            fast,
        })
    }

    fn symbol(&self, bits: &mut Bits<'_>) -> Option<u16> {
        if bits.count < MAX_BITS as u32 {
            bits.fill();
        }
        let (symbol, length) = self.fast[bits.held as usize & (FAST_SIZE - 1)];
        if length != 0 {
            bits.drop_bits(u32::from(length))?;
            return Some(symbol);
        }
        let (mut word, mut first, mut index) = (0usize, 0usize, 0usize);
        for length in 1..=MAX_BITS {
            word |= (bits.held >> (length - 1)) as usize & 1;
            let count = usize::from(self.counts[length]);
            if word < first + count {
                bits.drop_bits(length as u32)?;
                return self.symbols.get(index + word - first).copied();
            }
            index += count;
            first = (first + count) << 1;
            word <<= 1;
        }
        None
    }
}

/// The codes of a block with fixed codes (§3.2.6).
fn fixed_codes() -> Option<(Code, Code)> {
    let mut lengths = [8u8; 288];
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    Some((
        Code::new(&lengths, Kind::Literal)?,
        Code::new(&[5; 32], Kind::Distance)?,
    ))
}

/// The codes at the start of a block with dynamic codes (§3.2.7).
fn dynamic_codes(bits: &mut Bits<'_>) -> Option<(Code, Code)> {
    let literals = usize::try_from(bits.take(5)?).ok()? + 257;
    let distances = usize::try_from(bits.take(5)?).ok()? + 1;
    let used = usize::try_from(bits.take(4)?).ok()? + 4;
    if literals > 286 || distances > 30 {
        return None;
    }
    let mut lengths = [0u8; 19];
    for &position in LENGTH_ORDER.iter().take(used) {
        lengths[position] = bits.take(3)? as u8;
    }
    let code = Code::new(&lengths, Kind::CodeLength)?;
    let total = literals + distances;
    let mut lengths: Vec<u8> = Vec::with_capacity(total);
    while lengths.len() < total {
        let (length, repeat) = match code.symbol(bits)? {
            16 => (*lengths.last()?, 3 + bits.take(2)?),
            17 => (0, 3 + bits.take(3)?),
            18 => (0, 11 + bits.take(7)?),
            length => (length as u8, 1),
        };
        lengths.extend((0..repeat).map(|_| length));
    }
    // A repetition must not go beyond the last length, and the end of the block
    // must have a code word.
    if lengths.len() != total || lengths[usize::from(END_OF_BLOCK)] == 0 {
        return None;
    }
    let (literals, distances) = lengths.split_at(literals);
    Some((
        Code::new(literals, Kind::Literal)?,
        Code::new(distances, Kind::Distance)?,
    ))
}

/// Whether `data` is one complete stream under Z9 that ends in its last octet
/// and produces exactly `size` octets.
#[must_use]
pub fn is_strict(data: &[u8], size: u64) -> bool {
    walk(data, size) == Some(size)
}

fn walk(data: &[u8], size: u64) -> Option<u64> {
    let mut bits = Bits {
        rest: data.iter(),
        held: 0,
        count: 0,
    };
    let mut fixed: Option<(Code, Code)> = None;
    let mut produced = 0u64;
    loop {
        let last = bits.take(1)? == 1;
        match bits.take(2)? {
            0 => {
                bits.drop_bits(bits.count % 8)?;
                let length = bits.take(16)?;
                if length ^ 0xFFFF != bits.take(16)? {
                    return None;
                }
                produced += length;
                // The octets already held, then the rest.
                let held = u64::from(bits.count / 8).min(length);
                bits.drop_bits(u32::try_from(held * 8).ok()?)?;
                if length > held {
                    bits.rest.nth(usize::try_from(length - held - 1).ok()?)?;
                }
            }
            kind @ (1 | 2) => {
                let dynamic;
                let (literals, distances) = if kind == 1 {
                    if fixed.is_none() {
                        fixed = fixed_codes();
                    }
                    fixed.as_ref()?
                } else {
                    dynamic = dynamic_codes(&mut bits)?;
                    &dynamic
                };
                produced = block(&mut bits, literals, distances, produced, size)?;
            }
            _ => return None,
        }
        if produced > size {
            return None;
        }
        if last {
            break;
        }
    }
    (bits.count < 8 && bits.rest.len() == 0).then_some(produced)
}

/// The symbols of one block; returns the octets produced so far.
fn block(
    bits: &mut Bits<'_>,
    literals: &Code,
    distances: &Code,
    mut produced: u64,
    size: u64,
) -> Option<u64> {
    loop {
        let symbol = literals.symbol(bits)?;
        if symbol < END_OF_BLOCK {
            produced += 1;
        } else if symbol == END_OF_BLOCK {
            return Some(produced);
        } else {
            let (base, extra) = *LENGTHS.get(usize::from(symbol - 257))?;
            let length = base + bits.take(extra)?;
            let (base, extra) = *DISTANCES.get(usize::from(distances.symbol(bits)?))?;
            if base + bits.take(extra)? > produced {
                return None;
            }
            produced += length;
        }
        if produced > size {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_strict;

    /// Bits as written in RFC 1951: numbers lowest bit first, code words highest
    /// bit first.
    #[derive(Default)]
    struct Writer(Vec<bool>);

    impl Writer {
        fn number(mut self, value: u32, bits: u32) -> Self {
            self.0.extend((0..bits).map(|bit| value >> bit & 1 == 1));
            self
        }
        fn word(mut self, value: u32, bits: u32) -> Self {
            self.0
                .extend((0..bits).rev().map(|bit| value >> bit & 1 == 1));
            self
        }
        fn bytes(&self) -> Vec<u8> {
            self.0
                .chunks(8)
                .map(|chunk| {
                    (0u8..)
                        .zip(chunk)
                        .map(|(bit, &set)| u8::from(set) << bit)
                        .sum()
                })
                .collect()
        }
    }

    fn fixed() -> Writer {
        Writer::default().number(1, 1).number(1, 2)
    }

    /// A dynamic block without literals: `literal` and `distance` are the lengths
    /// of the end-of-block and of the only distance code word.
    fn dynamic(literal: u32, distance: u32) -> Vec<u8> {
        // Code lengths 0–15 have the 4-bit words 0–15; 16–18 are unused.
        let mut out = Writer::default()
            .number(1, 1)
            .number(2, 2)
            .number(0, 5)
            .number(0, 5)
            .number(15, 4);
        for symbol in [
            16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
        ] {
            out = out.number(if symbol < 16 { 4 } else { 0 }, 3);
        }
        for _ in 0..256 {
            out = out.word(0, 4);
        }
        out.word(literal, 4)
            .word(distance, 4)
            .word(0, literal)
            .bytes()
    }

    #[test]
    fn stored_and_empty_streams() {
        assert!(is_strict(&[1, 0, 0, 0xff, 0xff], 0));
        assert!(is_strict(&[1, 2, 0, 0xfd, 0xff, 7, 7], 2));
        assert!(is_strict(&[3, 0], 0));
        assert!(!is_strict(&[], 0));
        assert!(!is_strict(&[3, 0, 0], 0), "an octet after the stream");
        assert!(!is_strict(&[1, 2, 0, 0xfd, 0xff, 7], 2), "truncated");
        assert!(!is_strict(&[1, 2, 0, 0xfc, 0xff, 7, 7], 2), "complement");
        assert!(!is_strict(&[1, 2, 0, 0xfd, 0xff, 7, 7], 1), "size");
        assert!(!is_strict(&[7, 0], 0), "block type 3");
        let long = [&[1u8, 0, 1, 0xff, 0xfe][..], &[9; 256][..]].concat();
        assert!(is_strict(&long, 256));
        assert!(!is_strict(&long[..260], 256));
    }

    #[test]
    fn distances_stay_inside_the_output() {
        // One literal, then length 3 at distance 1 or 2.
        let copy = |distance| {
            fixed()
                .word(0x30, 8)
                .word(1, 7)
                .word(distance, 5)
                .word(0, 7)
                .bytes()
        };
        assert!(is_strict(&copy(0), 4));
        assert!(!is_strict(&copy(1), 4));
        assert!(!is_strict(&copy(30), 4), "symbol 30");
        // Length symbol 286 exists only in the fixed code.
        let symbol = fixed().word(0b1100_0110, 8).word(0, 5).word(0, 7).bytes();
        assert!(!is_strict(&symbol, 258));
    }

    #[test]
    fn incomplete_codes() {
        assert!(is_strict(&dynamic(1, 1), 0));
        assert!(is_strict(&dynamic(1, 0), 0));
        assert!(
            !is_strict(&dynamic(1, 2), 0),
            "one distance word of two bits"
        );
        assert!(
            !is_strict(&dynamic(2, 1), 0),
            "one literal word of two bits"
        );
        assert!(!is_strict(&dynamic(0, 1), 0), "no end of block");
    }

    #[test]
    fn long_code_words_are_found() {
        // Literal lengths 1, 2, …, 14, 15, 15: symbols 0–14 and the end of block.
        let mut out = Writer::default()
            .number(1, 1)
            .number(2, 2)
            .number(0, 5)
            .number(0, 5)
            .number(15, 4);
        for symbol in [
            16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
        ] {
            out = out.number(if symbol < 16 { 4 } else { 0 }, 3);
        }
        for symbol in 0..257 {
            let length = match symbol {
                0..=14 => symbol + 1,
                256 => 15,
                _ => 0,
            };
            out = out.word(length, 4);
        }
        out = out.word(1, 4);
        for symbol in 0..15u32 {
            out = out.word((1 << (symbol + 1)) - 2, symbol + 1);
        }
        assert!(is_strict(&out.word(0x7fff, 15).bytes(), 15));
    }
}

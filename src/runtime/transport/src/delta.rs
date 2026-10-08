//! Lossless byte deltas against bounded, ordered session-local history.
//!
//! References never escape a direction and traffic lane. Reliable ordered
//! delivery keeps both dictionaries identical; reconnect starts with literals.
//! Decoded bytes still pass every ordinary wire, hash and signature check.

use std::collections::VecDeque;

use prost::bytes::Bytes;

use crate::TransportError;

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 8;
const MAX_INDEX_ENTRIES: usize = 32 * 1024;
const INDEX_ENTRIES_PER_BODY: usize = MAX_INDEX_ENTRIES / MAX_ENTRIES;
const MIN_MATCH: usize = 64;
const INDEX_SLOTS: usize = 1 << 16;
const COPY: u32 = 1 << 31;

#[derive(Debug, Default)]
pub(crate) struct Dictionary {
    entries: VecDeque<(u64, Bytes)>,
    bytes: usize,
    next_id: u64,
}

impl Dictionary {
    pub(crate) fn remember(
        &mut self,
        bytes: Bytes,
        frame_limit: usize,
    ) -> Result<(), TransportError> {
        let id = self.next_id;
        self.next_id = id
            .checked_add(1)
            .ok_or(TransportError::Limit("delta sequence"))?;
        let capacity = frame_limit.saturating_mul(2).min(MAX_BYTES);
        if bytes.len() > capacity {
            return Ok(());
        }
        while self.entries.len() >= MAX_ENTRIES || self.bytes + bytes.len() > capacity {
            let (_, oldest) = self.entries.pop_front().expect("occupied dictionary");
            self.bytes -= oldest.len();
        }
        self.bytes += bytes.len();
        self.entries.push_back((id, bytes));
        Ok(())
    }

    pub(crate) fn decode(&self, packed: &[u8], length: usize) -> Result<Bytes, TransportError> {
        let mut input = packed;
        let mut output = Vec::with_capacity(length);
        while !input.is_empty() {
            let command = u32::from_le_bytes(take::<4>(&mut input)?);
            let count = (command & !COPY) as usize;
            if count == 0 || count > length.saturating_sub(output.len()) {
                return Err(TransportError::Domain("delta output length"));
            }
            let bytes = if command & COPY == 0 {
                let bytes = input
                    .get(..count)
                    .ok_or(TransportError::Domain("delta literal"))?;
                input = &input[count..];
                bytes
            } else {
                let id = u64::from_le_bytes(take::<8>(&mut input)?);
                let offset = u32::from_le_bytes(take::<4>(&mut input)?) as usize;
                self.entries
                    .iter()
                    .find(|(candidate, _)| *candidate == id)
                    .and_then(|(_, bytes)| {
                        offset
                            .checked_add(count)
                            .and_then(|end| bytes.get(offset..end))
                    })
                    .ok_or(TransportError::Domain("delta reference"))?
            };
            output.extend_from_slice(bytes);
        }
        if output.len() != length {
            return Err(TransportError::Domain("incomplete delta"));
        }
        Ok(Bytes::from(output))
    }
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], TransportError> {
    let bytes = input
        .get(..N)
        .ok_or(TransportError::Domain("delta command"))?;
    *input = &input[N..];
    Ok(bytes.try_into().expect("fixed command width"))
}

#[derive(Debug, Default)]
pub(crate) struct Encoder {
    dictionary: Dictionary,
    // A bounded direct index avoids hashing every byte of cold transaction data.
    // Compact tags reject misses before touching the larger reference table.
    tags: Vec<u16>,
    index: Vec<IndexEntry>,
}

#[derive(Clone, Copy, Debug, Default)]
struct IndexEntry {
    id: u64,
    offset: u32,
}

impl Encoder {
    fn has_sampled_match(&self, bytes: &[u8]) -> bool {
        if self.index.is_empty() || bytes.len() < MIN_MATCH || bytes.len() > MAX_BYTES {
            return false;
        }
        // ponytail: require one run covering at least 1/64 of the body; scattered
        // shorter repeats stay literal until wire measurements justify more work.
        // A shared header must not trigger a bytewise scan of a large cold body.
        let required = MIN_MATCH.max(bytes.len().div_ceil(64));
        let mut probes = 0;
        let end = bytes.len() - required;
        let mut strides = [0; MAX_ENTRIES];
        let mut stride_count = 0;
        for (_, base) in self.dictionary.entries.iter().rev() {
            let stride = MIN_MATCH.max(base.len().div_ceil(INDEX_ENTRIES_PER_BODY));
            if !strides[..stride_count].contains(&stride) {
                strides[stride_count] = stride;
                stride_count += 1;
            }
        }
        (0..=1024)
            .flat_map(|sample| {
                // Start in the body so short shared headers cannot spend the probe
                // budget first. Align to retained bodies' actual index grids:
                // growing a frame can change its stride and miss every old slot.
                let offset = end * ((sample + 512) % 1025) / 1024;
                strides[..stride_count]
                    .iter()
                    .map(move |stride| offset / stride * stride)
                    .chain(std::iter::once(offset))
            })
            .any(|offset| {
                let (slot, tag) = fingerprint(&bytes[offset..]);
                if self.tags[slot] != tag || probes == 8 {
                    return false;
                }
                // At most eight slice comparisons bound speculative byte work to
                // about 1/8 of a large body, even with adversarial near-matches.
                probes += 1;
                let candidate = &bytes[offset..offset + required];
                let entry = self.index[slot];
                self.dictionary.entries.iter().any(|(id, base)| {
                    *id == entry.id
                        && base.get(entry.offset as usize..entry.offset as usize + required)
                            == Some(candidate)
                })
            })
    }

    pub(crate) fn encode(
        &mut self,
        bytes: Bytes,
        limit: usize,
    ) -> Result<(Bytes, u32), TransportError> {
        let mut packed = Vec::new();
        let mut cursor = 0;
        let mut literal = 0;
        // Bound both indexing work and retained bytes, even for a much larger
        // legal frame. Small or incompressible frames keep their literal form.
        if self.has_sampled_match(&bytes) {
            while cursor + MIN_MATCH <= bytes.len() {
                let (slot, tag) = fingerprint(&bytes[cursor..]);
                let matched =
                    (self.tags[slot] == tag)
                        .then(|| self.index[slot])
                        .and_then(|entry| {
                            let IndexEntry { id, offset } = entry;
                            let offset = offset as usize;
                            let (_, base) = self
                                .dictionary
                                .entries
                                .iter()
                                .find(|(candidate, _)| *candidate == id)?;
                            let count = bytes[cursor..]
                                .iter()
                                .zip(&base[offset..])
                                .take_while(|(a, b)| a == b)
                                .count();
                            (count >= MIN_MATCH).then_some((id, offset, count))
                        });
                if let Some((id, offset, count)) = matched {
                    write_literal(&mut packed, &bytes[literal..cursor]);
                    packed.extend_from_slice(
                        &(COPY | u32::try_from(count).expect("bounded delta match")).to_le_bytes(),
                    );
                    packed.extend_from_slice(&id.to_le_bytes());
                    packed.extend_from_slice(
                        &u32::try_from(offset)
                            .expect("bounded dictionary offset")
                            .to_le_bytes(),
                    );
                    cursor += count;
                    literal = cursor;
                } else {
                    cursor += 1;
                }
            }
            write_literal(&mut packed, &bytes[literal..]);
        }
        let decoded_bytes = if !packed.is_empty() && packed.len().saturating_add(32) < bytes.len() {
            u32::try_from(bytes.len()).map_err(|_| TransportError::Limit("delta output bytes"))?
        } else {
            0
        };
        self.dictionary.remember(bytes.clone(), limit)?;
        self.index.resize(INDEX_SLOTS, IndexEntry::default());
        self.tags.resize(INDEX_SLOTS, 0);
        // Index only the newly retained body. Old slots can remain: every COPY
        // lookup checks that its dictionary ID is still retained before use.
        if let Some((id, base)) = self.dictionary.entries.back()
            && *id + 1 == self.dictionary.next_id
        {
            let stride = MIN_MATCH.max(base.len().div_ceil(INDEX_ENTRIES_PER_BODY));
            for offset in (0..base.len().saturating_sub(MIN_MATCH - 1)).step_by(stride) {
                let (slot, tag) = fingerprint(&base[offset..]);
                // Prefer the first occurrence in the newest body. Keeping the
                // final occurrence would break long repeated runs into tiny copies.
                if self.tags[slot] != tag || self.index[slot].id != *id {
                    self.tags[slot] = tag;
                    self.index[slot] = IndexEntry {
                        id: *id,
                        offset: u32::try_from(offset).expect("bounded dictionary"),
                    };
                }
            }
        }
        Ok(if decoded_bytes == 0 {
            (bytes, 0)
        } else {
            (Bytes::from(packed), decoded_bytes)
        })
    }
}

fn fingerprint(bytes: &[u8]) -> (usize, u16) {
    let key = u64::from_le_bytes(bytes[..8].try_into().expect("minimum match length"));
    // Signed historical records often share their kind/slot prefix. Include
    // their body so those records do not all overwrite the same index entry.
    let middle = u64::from_le_bytes(bytes[24..32].try_into().expect("minimum match length"));
    let tail = u64::from_le_bytes(bytes[56..64].try_into().expect("minimum match length"));
    let mixed = key.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ middle.rotate_left(21).wrapping_mul(0xbf58_476d_1ce4_e5b9)
        ^ tail.rotate_left(43);
    let slot = usize::try_from(mixed & 0xffff).expect("bounded index");
    let tag = u16::try_from(mixed >> 48).expect("16-bit fingerprint") | 1;
    (slot, tag)
}

fn write_literal(output: &mut Vec<u8>, bytes: &[u8]) {
    if !bytes.is_empty() {
        output.extend_from_slice(
            &u32::try_from(bytes.len())
                .expect("bounded delta literal")
                .to_le_bytes(),
        );
        output.extend_from_slice(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content(seed: u64, length: usize) -> Vec<u8> {
        let mut state = seed;
        (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect()
    }

    #[test]
    fn deltas_preserve_inserted_history_and_repeated_bodies_with_bounded_eviction() {
        for size in [128 * 1024, 250_188] {
            let mut encoder = Encoder::default();
            let mut decoder = Dictionary::default();
            let base = content(42, size);
            let mut wire_bytes = 0;
            for round in 0..24 {
                let mut raw = base.clone();
                raw.splice(701..701, content(round + 1, 317));
                let raw = Bytes::from(raw);
                let (packed, length) = encoder.encode(raw.clone(), 256 * 1024).unwrap();
                wire_bytes += packed.len();
                let restored = if length == 0 {
                    packed
                } else {
                    decoder.decode(&packed, length as usize).unwrap()
                };
                assert_eq!(restored, raw);
                decoder.remember(restored, 256 * 1024).unwrap();
                assert!(decoder.bytes <= 512 * 1024);
                assert!(decoder.entries.len() <= MAX_ENTRIES);
            }
            assert!(
                wire_bytes < base.len() * 2,
                "historical insertion must not resend the whole view"
            );
        }
    }

    #[test]
    fn shared_record_prefixes_keep_distinct_history_matches() {
        let mut encoder = Encoder::default();
        let mut decoder = Dictionary::default();
        let mut records = Vec::new();
        for record in 0..1024 {
            let mut bytes = content(record + 1, 256);
            bytes[..8].copy_from_slice(&[1; 8]);
            records.extend_from_slice(&bytes);
        }
        let mut wire_bytes = 0;
        for round in 0..24 {
            let mut bytes = records.clone();
            bytes.splice(4096..4096, content(round + 2000, 317));
            let raw = Bytes::from(bytes);
            let (packed, length) = encoder.encode(raw.clone(), 512 * 1024).unwrap();
            wire_bytes += packed.len();
            let restored = if length == 0 {
                packed
            } else {
                decoder.decode(&packed, length as usize).unwrap()
            };
            assert_eq!(restored, raw);
            decoder.remember(restored, 512 * 1024).unwrap();
        }
        assert!(wire_bytes < records.len() * 2);
        println!(
            "historical_views=24 encoded_bytes={wire_bytes} literal_bytes={}",
            24 * (records.len() + 317)
        );
    }

    #[test]
    fn shared_headers_do_not_scan_or_compress_cold_bodies() {
        let mut encoder = Encoder::default();
        let header = content(42, 96);
        for round in 0..8 {
            let mut raw = content(round + 200, 250_188);
            raw[..header.len()].copy_from_slice(&header);
            assert!(!encoder.has_sampled_match(&raw));
            let raw = Bytes::from(raw);
            let (packed, length) = encoder.encode(raw.clone(), 4 * 1024 * 1024).unwrap();
            assert_eq!(length, 0);
            assert_eq!(packed, raw);
        }
    }

    #[test]
    fn incremental_index_retains_live_history_and_never_copies_evicted_bodies() {
        let mut encoder = Encoder::default();
        let base = Bytes::from(content(71, 128 * 1024));
        encoder.encode(base.clone(), 4 * 1024 * 1024).unwrap();
        encoder
            .encode(Bytes::from(content(72, 4 * 1024)), 4 * 1024 * 1024)
            .unwrap();
        let (packed, length) = encoder.encode(base.clone(), 4 * 1024 * 1024).unwrap();
        assert_ne!(length, 0, "a retained older body remains indexed");
        assert!(packed.len() < base.len() / 16);
        for seed in 100..100 + MAX_ENTRIES {
            encoder
                .encode(Bytes::from(content(seed as u64, 4 * 1024)), 4 * 1024 * 1024)
                .unwrap();
        }
        let (packed, length) = encoder.encode(base.clone(), 4 * 1024 * 1024).unwrap();
        assert_eq!(
            length, 0,
            "stale index slots cannot reference evicted history"
        );
        assert_eq!(packed, base);
    }

    #[test]
    fn growing_large_frames_probe_retained_index_grids() {
        for newer_body in [false, true] {
            let mut encoder = Encoder::default();
            let mut decoder = Dictionary::default();
            let base = Bytes::from(content(42, 8 * 1024 * 1024));
            encoder.encode(base.clone(), MAX_BYTES).unwrap();
            decoder.remember(base.clone(), MAX_BYTES).unwrap();
            if newer_body {
                let newer = Bytes::from(content(43, 4 * 1024));
                encoder.encode(newer.clone(), MAX_BYTES).unwrap();
                decoder.remember(newer, MAX_BYTES).unwrap();
            }
            let mut raw = base.to_vec();
            raw[..96].copy_from_slice(&content(44, 96));
            raw.extend_from_slice(&content(45, 317));
            let raw = Bytes::from(raw);
            let (packed, length) = encoder.encode(raw.clone(), MAX_BYTES).unwrap();
            assert_eq!(length as usize, raw.len());
            assert!(packed.len() < 16 * 1024, "growing history stays compressed");
            assert_eq!(decoder.decode(&packed, length as usize).unwrap(), raw);
        }
    }

    #[test]
    fn missing_references_and_invalid_expansion_fail_closed() {
        let mut encoder = Encoder::default();
        let bytes = Bytes::from(content(72, 32768));
        encoder.encode(bytes.clone(), 65536).unwrap();
        let (packed, length) = encoder.encode(bytes, 65536).unwrap();
        assert_ne!(length, 0);
        assert!(
            Dictionary::default()
                .decode(&packed, length as usize)
                .is_err()
        );
        let dictionary = &encoder.dictionary;
        assert!(dictionary.decode(&packed, length as usize - 1).is_err());
        assert!(dictionary.decode(&packed, length as usize + 1).is_err());
        for end in 1..packed.len() {
            assert!(dictionary.decode(&packed[..end], length as usize).is_err());
        }
    }

    #[test]
    #[ignore = "manual release-mode network byte and CPU measurement"]
    fn network_delta_measurement() {
        for size in [250_188, 1_250_188] {
            let base = content(91, size);
            for scenario in ["cold", "cold_header", "repeated", "history_insert"] {
                let mut encoder = Encoder::default();
                let mut decoder = Dictionary::default();
                let mut encoded_bytes = 0;
                let mut encode_ns = 0;
                let mut decode_ns = 0;
                for round in 0..32 {
                    let mut bytes = if scenario.starts_with("cold") {
                        content(round + 200, size)
                    } else {
                        base.clone()
                    };
                    if scenario == "cold_header" {
                        bytes[..96].copy_from_slice(&base[..96]);
                    }
                    if scenario == "history_insert" {
                        bytes.splice(901..901, content(round + 1, 317));
                    }
                    let raw = Bytes::from(bytes);
                    let started = std::time::Instant::now();
                    let (packed, length) = encoder.encode(raw.clone(), 4 * 1024 * 1024).unwrap();
                    encode_ns += started.elapsed().as_nanos();
                    encoded_bytes += packed.len();
                    let started = std::time::Instant::now();
                    let restored = if length == 0 {
                        packed
                    } else {
                        decoder.decode(&packed, length as usize).unwrap()
                    };
                    decoder.remember(restored.clone(), 4 * 1024 * 1024).unwrap();
                    decode_ns += started.elapsed().as_nanos();
                    assert_eq!(restored, raw);
                }
                println!(
                    "{{\"scenario\":\"{scenario}\",\"bytes\":{size},\"messages\":32,\"encoded_bytes\":{encoded_bytes},\"encode_ns\":{encode_ns},\"decode_ns\":{decode_ns}}}"
                );
                if matches!(scenario, "repeated" | "history_insert") {
                    assert!(
                        encoded_bytes < size * 2,
                        "{scenario} must retain compression"
                    );
                }
            }
        }
    }
}

//! Lossless byte deltas against bounded, ordered session-local history.
//!
//! References never escape a direction and traffic lane. Reliable ordered
//! delivery keeps both dictionaries identical; reconnect starts with literals.
//! Decoded bytes still pass every ordinary wire, hash and signature check.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, OnceLock, Weak};

use prost::bytes::Bytes;

use crate::TransportError;

const MAX_BYTES: usize = 16 * 1024 * 1024;
// Retain small evidence partitions without increasing the dictionary byte budget.
const MAX_ENTRIES: usize = 256;
const MAX_SAMPLE_STRIDES: usize = 8;
const INDEX_ENTRIES_PER_BODY: usize = 4096;
const MIN_MATCH: usize = 64;
const INDEX_SLOTS: usize = 1 << 16;
const COPY: u32 = 1 << 31;

#[derive(Debug, Default)]
pub(crate) struct Dictionary {
    entries: VecDeque<(u64, Arc<Bytes>)>,
    bytes: usize,
    next_id: u64,
}

impl Dictionary {
    fn get(&self, id: u64) -> Option<&Bytes> {
        self.entries
            .binary_search_by_key(&id, |(id, _)| *id)
            .ok()
            .map(|index| self.entries[index].1.as_ref())
    }
    pub(crate) fn remember(
        &mut self,
        bytes: Bytes,
        frame_limit: usize,
    ) -> Result<(), TransportError> {
        self.remember_shared(Arc::new(bytes), frame_limit)
    }

    fn remember_shared(
        &mut self,
        bytes: Arc<Bytes>,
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
                self.get(id)
                    .and_then(|bytes| {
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
    small_payloads: BTreeMap<(usize, u64, u64), u64>,
    // A bounded direct index avoids hashing every byte of cold transaction data.
    // Compact tags reject misses before touching the larger reference table.
    tags: Vec<u16>,
    index: Vec<IndexEntry>,
    #[cfg(test)]
    shared_hits: usize,
}

/// A recipe keeps no history alive and remaps COPY IDs for each recipient.
#[derive(Debug)]
pub(crate) struct DeltaTemplate {
    packed: Bytes,
    references: Vec<(u64, Weak<Bytes>)>,
}

impl DeltaTemplate {
    fn for_dictionary(&self, dictionary: &Dictionary) -> Option<Vec<u8>> {
        let mut ids = BTreeMap::new();
        for (id, reference) in &self.references {
            let reference = reference.upgrade()?;
            let (local, _) = dictionary
                .entries
                .iter()
                .rev()
                .find(|(_, bytes)| Arc::ptr_eq(bytes, &reference))?;
            ids.insert(*id, *local);
        }
        let mut packed = self.packed.to_vec();
        let mut offset = 0;
        while offset < packed.len() {
            let command = u32::from_le_bytes(packed[offset..offset + 4].try_into().ok()?);
            offset += 4;
            if command & COPY == 0 {
                offset += (command & !COPY) as usize;
            } else {
                let id = u64::from_le_bytes(packed[offset..offset + 8].try_into().ok()?);
                packed[offset..offset + 8].copy_from_slice(&ids.get(&id)?.to_le_bytes());
                offset += 12;
            }
        }
        Some(packed)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct IndexEntry {
    id: u64,
    offset: u32,
}

impl Encoder {
    pub(crate) fn remember_small(
        &mut self,
        payload: Bytes,
        limit: usize,
    ) -> Result<(), TransportError> {
        let key = small_payload_key(&payload);
        let id = self.dictionary.next_id;
        self.dictionary.remember(payload, limit)?;
        if self.small_payloads.len() >= MAX_ENTRIES {
            self.small_payloads
                .retain(|_, id| self.dictionary.get(*id).is_some());
        }
        if self.dictionary.get(id).is_some() {
            self.small_payloads.insert(key, id);
        }
        Ok(())
    }

    /// Sparse small-message lookup: candidate keys never replace exact byte checks.
    pub(crate) fn small_reference(&self, payload: &[u8]) -> Option<u64> {
        let id = *self.small_payloads.get(&small_payload_key(payload))?;
        (self.dictionary.get(id)?.as_ref() == payload).then_some(id)
    }

    fn has_sampled_match(&self, bytes: &[u8]) -> bool {
        if self.index.is_empty() || bytes.len() < MIN_MATCH || bytes.len() > MAX_BYTES {
            return false;
        }
        // shortcut: require one run covering at least 1/64 of the body; scattered
        // shorter repeats stay literal until wire measurements justify more work.
        // A shared header must not trigger a bytewise scan of a large cold body.
        let required = MIN_MATCH.max(bytes.len().div_ceil(64));
        let mut probes = 0;
        let end = bytes.len() - required;
        let mut strides = [0; MAX_SAMPLE_STRIDES];
        let mut stride_count = 0;
        for (_, base) in self.dictionary.entries.iter().rev() {
            let stride = MIN_MATCH.max(base.len().div_ceil(INDEX_ENTRIES_PER_BODY));
            if stride_count < MAX_SAMPLE_STRIDES && !strides[..stride_count].contains(&stride) {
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
                self.dictionary.get(entry.id).is_some_and(|base| {
                    base.get(entry.offset as usize..entry.offset as usize + required)
                        == Some(candidate)
                })
            })
    }

    #[cfg(test)]
    pub(crate) fn encode(
        &mut self,
        bytes: Bytes,
        limit: usize,
    ) -> Result<(Bytes, u32), TransportError> {
        self.encode_shared(&Arc::new(bytes), limit, None)
    }

    pub(crate) fn literal_shared(
        &mut self,
        bytes: &Arc<Bytes>,
        limit: usize,
    ) -> Result<(Bytes, u32), TransportError> {
        self.dictionary.remember_shared(Arc::clone(bytes), limit)?;
        Ok((bytes.as_ref().clone(), 0))
    }

    pub(crate) fn encode_shared(
        &mut self,
        bytes: &Arc<Bytes>,
        limit: usize,
        template: Option<&OnceLock<DeltaTemplate>>,
    ) -> Result<(Bytes, u32), TransportError> {
        let reused = template
            .and_then(OnceLock::get)
            .and_then(|template| template.for_dictionary(&self.dictionary));
        let reused_recipe = reused.is_some();
        #[cfg(test)]
        if reused_recipe {
            self.shared_hits += 1;
        }
        let mut references = BTreeMap::new();
        let mut packed = reused.unwrap_or_default();
        let mut cursor = 0;
        let mut literal = 0;
        // Bound both indexing work and retained bytes, even for a much larger
        // legal frame. Small or incompressible frames keep their literal form.
        if !reused_recipe && self.has_sampled_match(bytes) {
            while cursor + MIN_MATCH <= bytes.len() {
                let (slot, tag) = fingerprint(&bytes[cursor..]);
                let matched =
                    (self.tags[slot] == tag)
                        .then(|| self.index[slot])
                        .and_then(|entry| {
                            let IndexEntry { id, offset } = entry;
                            let offset = offset as usize;
                            let base = self.dictionary.get(id)?;
                            let count = bytes[cursor..]
                                .iter()
                                .zip(&base[offset..])
                                .take_while(|(a, b)| a == b)
                                .count();
                            (count >= MIN_MATCH).then_some((id, offset, count))
                        });
                if let Some((id, offset, count)) = matched {
                    if let Some((_, base)) =
                        self.dictionary.entries.iter().find(|(key, _)| *key == id)
                    {
                        references.entry(id).or_insert_with(|| Arc::downgrade(base));
                    }
                    write_literal(&mut packed, &bytes[literal..cursor]);
                    write_copy(&mut packed, id, offset, count);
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
        if decoded_bytes != 0
            && !reused_recipe
            && let Some(template) = template
        {
            let _ = template.set(DeltaTemplate {
                packed: Bytes::copy_from_slice(&packed),
                references: references.into_iter().collect(),
            });
        }
        self.dictionary.remember_shared(bytes.clone(), limit)?;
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
            (bytes.as_ref().clone(), 0)
        } else {
            (Bytes::from(packed), decoded_bytes)
        })
    }
}

fn small_payload_key(bytes: &[u8]) -> (usize, u64, u64) {
    (
        bytes.len(),
        u64::from_le_bytes(bytes[..8].try_into().expect("small payload prefix")),
        u64::from_le_bytes(
            bytes[bytes.len() - 8..]
                .try_into()
                .expect("small payload suffix"),
        ),
    )
}

pub(crate) fn write_copy(output: &mut Vec<u8>, id: u64, offset: usize, count: usize) {
    output.extend_from_slice(
        &(COPY | u32::try_from(count).expect("bounded delta match")).to_le_bytes(),
    );
    output.extend_from_slice(&id.to_le_bytes());
    output.extend_from_slice(
        &u32::try_from(offset)
            .expect("bounded dictionary offset")
            .to_le_bytes(),
    );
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

pub(crate) fn write_literal(output: &mut Vec<u8>, bytes: &[u8]) {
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
    #[test]
    fn literals_skip_indexing_and_preserve_later_history_references() {
        let mut encoder = Encoder::default();
        let mut decoder = Dictionary::default();
        let cold = Arc::new(Bytes::from(content(71, 32 * 1024)));
        let (packed, length) = encoder.literal_shared(&cold, 128 * 1024).unwrap();
        assert_eq!(length, 0);
        assert_eq!(packed, *cold);
        assert!(encoder.index.is_empty());
        assert_eq!(encoder.tags, [] as [u16; 0]);
        decoder.remember(packed, 128 * 1024).unwrap();
        let hot = Bytes::from(content(72, 32 * 1024));
        for round in 0..2 {
            let (packed, length) = encoder.encode(hot.clone(), 128 * 1024).unwrap();
            if round == 1 {
                assert_ne!(length, 0);
            }
            let restored = if length == 0 {
                packed
            } else {
                decoder.decode(&packed, length as usize).unwrap()
            };
            assert_eq!(restored, hot);
            decoder.remember(restored, 128 * 1024).unwrap();
        }
    }

    #[test]
    fn broadcast_recipe_remaps_peer_ids_without_retaining_evicted_history() {
        let limit = 512 * 1024;
        let base = Arc::new(Bytes::from(content(71, 128 * 1024)));
        let mut raw = base.to_vec();
        raw[..96].copy_from_slice(&content(72, 96));
        raw.extend_from_slice(&content(73, 317));
        let raw = Arc::new(Bytes::from(raw));
        let template = OnceLock::new();
        let mut encoders = Vec::new();
        let mut total = 0;
        for peer in 0..20 {
            let mut encoder = Encoder::default();
            let mut decoder = Dictionary::default();
            for extra in 0..peer {
                let padding = Bytes::from(content(100 + extra, 1024));
                encoder.remember_small(padding.clone(), limit).unwrap();
                decoder.remember(padding, limit).unwrap();
            }
            encoder.encode_shared(&base, limit, None).unwrap();
            decoder.remember(base.as_ref().clone(), limit).unwrap();
            let (packed, length) = encoder.encode_shared(&raw, limit, Some(&template)).unwrap();
            assert_eq!(length as usize, raw.len());
            assert!(packed.len() < 2048);
            assert_eq!(decoder.decode(&packed, length as usize).unwrap(), **raw);
            assert_eq!(encoder.shared_hits, usize::from(peer != 0));
            total += packed.len();
            encoders.push(encoder);
        }
        eprintln!(
            "shared broadcast: peers=20 analyses=1 recipe_hits=19 raw_bytes={} wire_bytes={total}",
            raw.len() * 20
        );
        let mut fresh = Encoder::default();
        let (packed, length) = fresh.encode_shared(&raw, limit, Some(&template)).unwrap();
        assert_eq!(
            length, 0,
            "reconnect must not borrow another session's dictionary"
        );
        assert_eq!(packed, **raw);
        let mut equal_but_independent = Encoder::default();
        equal_but_independent
            .encode(base.as_ref().clone(), limit)
            .unwrap();
        let (packed, length) = equal_but_independent
            .encode_shared(&raw, limit, Some(&template))
            .unwrap();
        assert_eq!(equal_but_independent.shared_hits, 0);
        assert_eq!(
            equal_but_independent
                .dictionary
                .decode(&packed, length as usize)
                .unwrap()
                .len(),
            length as usize
        );
        drop(encoders);
        drop(base);
        assert!(
            template
                .get()
                .unwrap()
                .references
                .iter()
                .all(|(_, bytes)| bytes.upgrade().is_none())
        );
    }

    #[test]
    fn small_history_is_sparse_exact_and_bounded_without_large_index_allocation() {
        let mut encoder = Encoder::default();
        let base = Bytes::from(content(72, 3072));
        encoder.remember_small(base.clone(), 65536).unwrap();
        assert_eq!(encoder.small_reference(&base), Some(0));
        let mut collision = base.to_vec();
        collision[42] ^= 1;
        assert_eq!(small_payload_key(&collision), small_payload_key(&base));
        assert!(encoder.small_reference(&collision).is_none());
        for seed in 200..200 + MAX_ENTRIES {
            encoder
                .remember_small(Bytes::from(content(seed as u64, 3072)), 65536)
                .unwrap();
            assert!(encoder.small_payloads.len() <= MAX_ENTRIES);
            assert!(encoder.dictionary.bytes <= 131_072);
        }
        assert!(encoder.small_reference(&base).is_none());
        assert!(encoder.index.is_empty() && encoder.tags.is_empty());
    }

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
    fn small_partitioned_evidence_remains_reusable_within_byte_budget() {
        let mut encoder = Encoder::default();
        let mut decoder = Dictionary::default();
        let bodies: Vec<_> = (1..=32)
            .map(|seed| Bytes::from(content(seed, 3072)))
            .collect();
        let limit = 128 * 1024;
        let mut repeated_bytes = 0;
        for round in 0..2 {
            for body in &bodies {
                let (packed, length) = encoder.encode(body.clone(), limit).unwrap();
                if round == 1 {
                    assert_ne!(length, 0, "a retained evidence partition stays reusable");
                    repeated_bytes += packed.len();
                }
                let restored = if length == 0 {
                    packed
                } else {
                    decoder.decode(&packed, length as usize).unwrap()
                };
                assert_eq!(&restored, body);
                decoder.remember(restored, limit).unwrap();
                assert!(decoder.bytes <= limit * 2);
                assert!(decoder.entries.len() <= MAX_ENTRIES);
            }
        }
        assert!(repeated_bytes < bodies.iter().map(Bytes::len).sum::<usize>() / 10);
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

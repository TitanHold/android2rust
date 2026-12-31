use super::{
    ArtifactKind, ForensicEntry, ForensicReport, TimelineEvent, collect_permissions_from_str, encode_hex_lower,
    epoch_ms_to_rfc3339,
};
use crate::model::ForensicOptions;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

const MAX_ABX_INTERNED: usize = 65_535;
const MAX_ABX_TOKENS: usize = 200_000;
const MAX_ABX_DEPTH: usize = 128;
const MAX_ABX_DECODED_BYTES: usize = 64 * 1024 * 1024;

struct AbxCursor<'a> {
    buf: &'a [u8],
    pos: usize,
    interned: Vec<Arc<str>>,
    decoded_bytes: usize,
    budget_exceeded: bool,
}

impl<'a> AbxCursor<'a> {
    fn new(buf: &'a [u8], start: usize) -> Self {
        Self {
            buf,
            pos: start,
            interned: Vec::new(),
            decoded_bytes: 0,
            budget_exceeded: false,
        }
    }

    fn charge_bytes(&mut self, amount: usize) -> Option<()> {
        let next = self.decoded_bytes.saturating_add(amount);
        if next > MAX_ABX_DECODED_BYTES {
            self.budget_exceeded = true;
            return None;
        }
        self.decoded_bytes = next;
        Some(())
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let s = self.buf.get(self.pos..self.pos.checked_add(2)?)?;
        self.pos += 2;
        Some(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Option<u32> {
        let s = self.buf.get(self.pos..self.pos.checked_add(4)?)?;
        self.pos += 4;
        Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_i32(&mut self) -> Option<i32> {
        self.read_u32().map(|v| v as i32)
    }

    fn read_u64(&mut self) -> Option<u64> {
        let s = self.buf.get(self.pos..self.pos.checked_add(8)?)?;
        self.pos += 8;
        Some(u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }

    fn read_i64(&mut self) -> Option<i64> {
        self.read_u64().map(|v| v as i64)
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn read_utf8_len_u16(&mut self) -> Option<String> {
        let len = usize::from(self.read_u16()?);
        let raw = self.read_bytes(len)?;
        self.charge_bytes(len)?;
        Some(String::from_utf8_lossy(raw).into_owned())
    }

    /// Returns `(value, is_newly_defined)` so callers only scan interned strings once.
    fn read_interned(&mut self) -> Option<(Arc<str>, bool)> {
        let idx = self.read_u16()?;
        if idx == 0xFFFF {
            let s: Arc<str> = Arc::from(self.read_utf8_len_u16()?);
            if self.interned.len() < MAX_ABX_INTERNED {
                self.interned.push(Arc::clone(&s));
            }
            Some((s, true))
        } else {
            let s = Arc::clone(self.interned.get(usize::from(idx))?);
            self.charge_bytes(s.len())?;
            Some((s, false))
        }
    }

    /// Returns `(value, optional_i64, should_scan_permissions)`.
    fn decode_typed_value(&mut self, dtype: u8) -> Option<(Arc<str>, Option<i64>, bool)> {
        match dtype {
            0x10 => Some((Arc::from("null"), None, false)),
            0x20 => Some((Arc::from(self.read_utf8_len_u16()?), None, true)),
            0x30 => {
                let (s, is_new) = self.read_interned()?;
                Some((s, None, is_new))
            }
            0x40 => {
                let len = usize::from(self.read_u16()?);
                let raw = self.read_bytes(len)?;
                let hex = encode_hex_lower(&raw[..raw.len().min(64)]);
                let s = if raw.len() > 64 {
                    format!("{hex}... ({} B)", raw.len())
                } else {
                    hex
                };
                self.charge_bytes(s.len())?;
                Some((Arc::from(s), None, false))
            }
            0x50 => {
                let len = usize::from(self.read_u16()?);
                let raw = self.read_bytes(len)?;
                let hex = encode_hex_lower(&raw[..raw.len().min(32)]);
                let s = format!("base64-bytes({} B): {hex}", raw.len());
                self.charge_bytes(s.len())?;
                Some((Arc::from(s), None, false))
            }
            0x60 => Some((Arc::from(self.read_i32()?.to_string()), None, false)),
            0x70 => Some((Arc::from(format!("0x{:x}", self.read_u32()?)), None, false)),
            0x80 => {
                let v = self.read_i64()?;
                Some((Arc::from(v.to_string()), Some(v), false))
            }
            0x90 => Some((Arc::from(format!("0x{:x}", self.read_u64()?)), None, false)),
            0xA0 => Some((Arc::from(f32::from_bits(self.read_u32()?).to_string()), None, false)),
            0xB0 => Some((Arc::from(f64::from_bits(self.read_u64()?).to_string()), None, false)),
            0xC0 => Some((Arc::from("true"), None, false)),
            0xD0 => Some((Arc::from("false"), None, false)),
            _ => None,
        }
    }
}

pub(super) fn inspect_abx_bytes(
    path: &Path,
    bytes: &[u8],
    sha256: String,
    sha512: String,
    opts: &ForensicOptions,
) -> ForensicReport {
    let mut entries = Vec::new();
    let mut permissions = BTreeSet::new();
    let mut timeline = Vec::new();
    let mut warnings = Vec::new();

    let mut cur = AbxCursor::new(bytes, 4);
    let mut tag_stack: Vec<Arc<str>> = Vec::new();
    let mut element_count = 0usize;
    let mut attr_count = 0usize;
    let mut tokens = 0usize;

    while cur.pos < bytes.len() && tokens < MAX_ABX_TOKENS {
        let Some(tok) = cur.read_u8() else {
            break;
        };
        tokens += 1;
        let event = tok & 0x0f;
        let dtype = tok & 0xf0;

        match event {
            0 => {}     // START_DOCUMENT
            1 => break, // END_DOCUMENT
            2 => {
                // START_TAG
                let Some((tag, _)) = cur.read_interned() else {
                    if cur.budget_exceeded {
                        warnings.push(format!(
                            "ABX decoded output exceeded safety budget ({} MiB); stopping parse safely.",
                            MAX_ABX_DECODED_BYTES / (1024 * 1024)
                        ));
                    } else {
                        warnings.push(format!(
                            "Truncated or invalid ABX START_TAG at byte offset {}.",
                            cur.pos
                        ));
                    }
                    break;
                };
                if tag_stack.len() >= MAX_ABX_DEPTH {
                    warnings.push(format!(
                        "ABX element nesting exceeded safety cap ({MAX_ABX_DEPTH} levels); stopping parse safely."
                    ));
                    break;
                }
                element_count += 1;
                tag_stack.push(Arc::clone(&tag));
                if entries.len() < opts.max_entries {
                    let elem_path = tag_stack.iter().map(Arc::as_ref).collect::<Vec<_>>().join("/");
                    entries.push(ForensicEntry {
                        category: "ABX Element".to_string(),
                        name: elem_path,
                        detail: format!("<{tag}>"),
                        size_bytes: None,
                    });
                }
            }
            3 => {
                // END_TAG
                if cur.read_interned().is_none() {
                    if cur.budget_exceeded {
                        warnings.push(format!(
                            "ABX decoded output exceeded safety budget ({} MiB); stopping parse safely.",
                            MAX_ABX_DECODED_BYTES / (1024 * 1024)
                        ));
                    } else {
                        warnings.push(format!("Truncated or invalid ABX END_TAG at byte offset {}.", cur.pos));
                    }
                    break;
                }
                let _ = tag_stack.pop();
            }
            15 => {
                // ATTRIBUTE (0x0F)
                let Some((attr_name, _)) = cur.read_interned() else {
                    if cur.budget_exceeded {
                        warnings.push(format!(
                            "ABX decoded output exceeded safety budget ({} MiB); stopping parse safely.",
                            MAX_ABX_DECODED_BYTES / (1024 * 1024)
                        ));
                    } else {
                        warnings.push(format!(
                            "Truncated or invalid ABX ATTRIBUTE name at byte offset {}.",
                            cur.pos
                        ));
                    }
                    break;
                };
                let Some((val_str, long_val, scan_perms)) = cur.decode_typed_value(dtype) else {
                    if cur.budget_exceeded {
                        warnings.push(format!(
                            "ABX decoded output exceeded safety budget ({} MiB); stopping parse safely.",
                            MAX_ABX_DECODED_BYTES / (1024 * 1024)
                        ));
                    } else {
                        warnings.push(format!(
                            "Unsupported or truncated ABX value type 0x{dtype:02x} for attribute '{attr_name}' at offset {}.",
                            cur.pos
                        ));
                    }
                    break;
                };
                attr_count += 1;
                if scan_perms && opts.extract_manifest_permissions {
                    collect_permissions_from_str(&val_str, &mut permissions);
                }
                let want_entry = entries.len() < opts.max_entries;
                let timeline_ts = if timeline.len() < opts.max_entries {
                    long_val.and_then(epoch_ms_to_rfc3339)
                } else {
                    None
                };
                if want_entry || timeline_ts.is_some() {
                    let elem_path = if tag_stack.is_empty() {
                        "<root>".to_string()
                    } else {
                        tag_stack.iter().map(Arc::as_ref).collect::<Vec<_>>().join("/")
                    };
                    let full_name = format!("{elem_path}@{attr_name}");
                    let val_owned = val_str.to_string();
                    match (want_entry, timeline_ts) {
                        (true, Some(ts)) => {
                            timeline.push(TimelineEvent {
                                timestamp: ts,
                                source: "ABX".to_string(),
                                category: "ABX Timestamp".to_string(),
                                target: full_name.clone(),
                                detail: val_owned.clone(),
                            });
                            entries.push(ForensicEntry {
                                category: "ABX Attribute".to_string(),
                                name: full_name,
                                detail: val_owned,
                                size_bytes: None,
                            });
                        }
                        (false, Some(ts)) => {
                            timeline.push(TimelineEvent {
                                timestamp: ts,
                                source: "ABX".to_string(),
                                category: "ABX Timestamp".to_string(),
                                target: full_name,
                                detail: val_owned,
                            });
                        }
                        (true, None) => {
                            entries.push(ForensicEntry {
                                category: "ABX Attribute".to_string(),
                                name: full_name,
                                detail: val_owned,
                                size_bytes: None,
                            });
                        }
                        (false, None) => {}
                    }
                }
            }
            4..=10 => {
                // TEXT (4), CDSECT (5), ENTITY_REF (6), IGNORABLE_WHITESPACE (7), PI (8), COMMENT (9), DOCDECL (10)
                let Some((txt, _, scan_perms)) = cur.decode_typed_value(dtype) else {
                    if cur.budget_exceeded {
                        warnings.push(format!(
                            "ABX decoded output exceeded safety budget ({} MiB); stopping parse safely.",
                            MAX_ABX_DECODED_BYTES / (1024 * 1024)
                        ));
                    } else {
                        warnings.push(format!(
                            "Unsupported or truncated ABX event {event} (type 0x{dtype:02x}) at offset {}.",
                            cur.pos
                        ));
                    }
                    break;
                };
                if event == 4 {
                    let trimmed = txt.trim();
                    if !trimmed.is_empty() {
                        if scan_perms && opts.extract_manifest_permissions {
                            collect_permissions_from_str(trimmed, &mut permissions);
                        }
                        if entries.len() < opts.max_entries {
                            let elem_path = if tag_stack.is_empty() {
                                "<root>".to_string()
                            } else {
                                tag_stack.iter().map(Arc::as_ref).collect::<Vec<_>>().join("/")
                            };
                            entries.push(ForensicEntry {
                                category: "ABX Text".to_string(),
                                name: elem_path,
                                detail: trimmed.to_string(),
                                size_bytes: None,
                            });
                        }
                    }
                }
            }
            other => {
                warnings.push(format!(
                    "Unknown ABX event nibble 0x{other:02x} at offset {}; stopping parse safely.",
                    cur.pos.saturating_sub(1)
                ));
                break;
            }
        }
    }

    if tokens >= MAX_ABX_TOKENS && cur.pos < bytes.len() {
        warnings.push(format!(
            "ABX token stream exceeded safety cap ({MAX_ABX_TOKENS} tokens); truncated remaining bytes."
        ));
    }

    ForensicReport {
        path: path.display().to_string(),
        kind: ArtifactKind::AndroidBinaryXml,
        total_bytes: bytes.len() as u64,
        sha256,
        sha512,
        metadata: vec![
            (
                "ABX Protocol Version".to_string(),
                "0 (Android 12+ Binary XML)".to_string(),
            ),
            ("Elements Parsed".to_string(), element_count.to_string()),
            ("Attributes Extracted".to_string(), attr_count.to_string()),
            ("Interned Strings".to_string(), cur.interned.len().to_string()),
            ("Permissions Found".to_string(), permissions.len().to_string()),
            ("Timeline Events".to_string(), timeline.len().to_string()),
        ],
        permissions_or_tables: permissions.into_iter().collect(),
        entries,
        warnings,
        timeline,
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    fn push_interned(buf: &mut Vec<u8>, s: &str) {
        buf.extend_from_slice(&0xFFFFu16.to_be_bytes());
        buf.extend_from_slice(&(s.len() as u16).to_be_bytes());
        buf.extend_from_slice(s.as_bytes());
    }

    #[test]
    #[cfg_attr(miri, ignore = "wall-clock latency assertion under Miri interpreter")]
    fn abx_lazy_tag_path_avoids_quadratic_joins_past_entry_cap() {
        let mut abx = b"ABX\0".to_vec();
        abx.push(0x00); // START_DOCUMENT
        let long_tag = "segment_".repeat(32); // 256 bytes per level
        abx.push(0x32); // START_TAG interned[0]
        push_interned(&mut abx, &long_tag);
        for _ in 0..99 {
            abx.push(0x32);
            abx.extend_from_slice(&0u16.to_be_bytes());
        }
        // Define attribute name at interned[1]
        abx.push(0xCF); // ATTRIBUTE | TYPE_BOOLEAN_TRUE
        push_interned(&mut abx, "flag");
        for _ in 0..50_000 {
            abx.push(0xCF);
            abx.extend_from_slice(&1u16.to_be_bytes());
        }
        abx.push(0x01); // END_DOCUMENT

        let opts = ForensicOptions {
            max_entries: 10,
            ..Default::default()
        };
        let start = std::time::Instant::now();
        let rep = inspect_abx_bytes(Path::new("deep_attrs.abx"), &abx, String::new(), String::new(), &opts);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "ABX parse past entry cap took too long: {:?}",
            start.elapsed()
        );
        assert_eq!(rep.entries.len(), 10);
        assert!(
            rep.metadata
                .contains(&("Attributes Extracted".to_string(), "50001".to_string()))
        );
    }
}

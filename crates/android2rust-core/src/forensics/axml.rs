use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone, Default)]
pub(super) struct ManifestSecurityInfo {
    pub package: Option<String>,
    pub version_code: Option<String>,
    pub version_name: Option<String>,
    pub min_sdk: Option<String>,
    pub target_sdk: Option<String>,
    pub debuggable: Option<bool>,
    pub allow_backup: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    pub test_only: Option<bool>,
    pub has_network_security_config: bool,
    pub exported_components: usize,
    pub permissions: BTreeSet<String>,
}

const MAX_AXML_STRINGS: usize = 200_000;
const MAX_AXML_POOL_BYTES: usize = 32 * 1024 * 1024;
const MAX_AXML_ATTRS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PoolBudgetExceeded;

fn resolve_pool_str<'a>(idx: usize, indices: &[Option<usize>], unique: &'a [String]) -> Option<&'a str> {
    indices
        .get(idx)
        .and_then(|opt| *opt)
        .and_then(|uid| unique.get(uid))
        .map(String::as_str)
}

pub(super) fn parse_manifest_security(bytes: &[u8]) -> ManifestSecurityInfo {
    if bytes.len() >= 8 && bytes.starts_with(&[0x03, 0x00, 0x08, 0x00]) {
        parse_binary_axml(bytes)
    } else {
        parse_plaintext_manifest(bytes)
    }
}

pub(super) fn append_manifest_security(
    info: &ManifestSecurityInfo,
    metadata: &mut Vec<(String, String)>,
    warnings: &mut Vec<String>,
) {
    if let Some(pkg) = &info.package {
        metadata.push(("Package Name".to_string(), pkg.clone()));
    }
    if let Some(vn) = &info.version_name {
        metadata.push(("Version Name".to_string(), vn.clone()));
    }
    if let Some(vc) = &info.version_code {
        metadata.push(("Version Code".to_string(), vc.clone()));
    }
    if let Some(min) = &info.min_sdk {
        metadata.push(("Min SDK".to_string(), min.clone()));
    }
    if let Some(tgt) = &info.target_sdk {
        metadata.push(("Target SDK".to_string(), tgt.clone()));
    }
    if let Some(dbg) = info.debuggable {
        metadata.push(("Debuggable".to_string(), dbg.to_string()));
        if dbg {
            warnings.push(
                "Manifest sets android:debuggable=\"true\" — permits ADB debugging and JDWP attachment on release devices."
                    .to_string(),
            );
        }
    }
    if let Some(ab) = info.allow_backup {
        metadata.push(("Allow Backup".to_string(), ab.to_string()));
        if ab {
            warnings.push(
                "Manifest sets android:allowBackup=\"true\" — app data may be eligible for ADB backup extraction."
                    .to_string(),
            );
        }
    }
    if let Some(ct) = info.uses_cleartext_traffic {
        metadata.push(("Cleartext Traffic".to_string(), ct.to_string()));
        if ct {
            warnings.push(
                "Manifest sets android:usesCleartextTraffic=\"true\" — permits unencrypted HTTP network traffic."
                    .to_string(),
            );
        }
    }
    if let Some(to) = info.test_only {
        metadata.push(("Test Only".to_string(), to.to_string()));
        if to {
            warnings.push(
                "Manifest sets android:testOnly=\"true\" — restricted test build requiring `adb install -t`."
                    .to_string(),
            );
        }
    }
    if info.has_network_security_config {
        metadata.push(("Network Security Config".to_string(), "Configured".to_string()));
    }
    if info.exported_components > 0 {
        metadata.push(("Exported Components".to_string(), info.exported_components.to_string()));
    }
}

fn parse_bool_str(s: &str) -> Option<bool> {
    let t = s.trim().to_ascii_lowercase();
    match t.as_str() {
        "true" | "1" | "-1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn record_tag_attr(info: &mut ManifestSecurityInfo, tag: &str, attr: &str, val: String) {
    match (tag, attr) {
        ("manifest", "package") if info.package.is_none() && !val.is_empty() => {
            info.package = Some(val);
        }
        ("manifest", "versionCode") if info.version_code.is_none() => {
            info.version_code = Some(val);
        }
        ("manifest", "versionName") if info.version_name.is_none() && !val.is_empty() => {
            info.version_name = Some(val);
        }
        ("uses-sdk", "minSdkVersion") if info.min_sdk.is_none() => {
            info.min_sdk = Some(val);
        }
        ("uses-sdk", "targetSdkVersion") if info.target_sdk.is_none() => {
            info.target_sdk = Some(val);
        }
        ("application", "debuggable") => {
            info.debuggable = parse_bool_str(&val);
        }
        ("application", "allowBackup") => {
            info.allow_backup = parse_bool_str(&val);
        }
        ("application", "usesCleartextTraffic") => {
            info.uses_cleartext_traffic = parse_bool_str(&val);
        }
        ("application", "testOnly") => {
            info.test_only = parse_bool_str(&val);
        }
        ("application", "networkSecurityConfig") if !val.trim().is_empty() => {
            info.has_network_security_config = true;
        }
        ("activity" | "activity-alias" | "service" | "receiver" | "provider", "exported")
            if parse_bool_str(&val) == Some(true) =>
        {
            info.exported_components += 1;
        }
        ("uses-permission" | "uses-permission-sdk-23", "name") if !val.is_empty() => {
            info.permissions.insert(val);
        }
        _ => {}
    }
}

fn parse_binary_axml(bytes: &[u8]) -> ManifestSecurityInfo {
    let mut info = ManifestSecurityInfo::default();
    let mut unique_strings: Vec<String> = Vec::new();
    let mut string_indices: Vec<Option<usize>> = Vec::new();
    let mut res_ids: Vec<u32> = Vec::new();
    let mut pos = 8usize;

    while pos.saturating_add(8) <= bytes.len() {
        let ctype = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        let hsize = u16::from_le_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        let csize = u32::from_le_bytes([bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7]]) as usize;
        if csize < 8 {
            break;
        }
        let Some(end) = pos.checked_add(csize) else {
            break;
        };
        if end > bytes.len() {
            break;
        }
        let chunk = &bytes[pos..end];

        match ctype {
            0x0001 => {
                // RES_STRING_POOL_TYPE
                if chunk.len() >= 28 && hsize >= 28 {
                    let string_count =
                        (u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]) as usize).min(MAX_AXML_STRINGS);
                    let flags = u32::from_le_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]);
                    let strings_start = u32::from_le_bytes([chunk[20], chunk[21], chunk[22], chunk[23]]) as usize;
                    let is_utf8 = (flags & 0x0100) != 0;

                    unique_strings.clear();
                    string_indices.clear();
                    string_indices.reserve(string_count.min(4096));
                    let mut pos_cache: HashMap<usize, usize> = HashMap::new();
                    let mut remaining_pool_bytes = MAX_AXML_POOL_BYTES;

                    for i in 0..string_count {
                        let Some(off_pos) = i.checked_mul(4).and_then(|d| hsize.checked_add(d)) else {
                            break;
                        };
                        let Some(off_end) = off_pos.checked_add(4) else {
                            break;
                        };
                        let Some(off_bytes) = chunk.get(off_pos..off_end) else {
                            break;
                        };
                        let rel_off =
                            u32::from_le_bytes([off_bytes[0], off_bytes[1], off_bytes[2], off_bytes[3]]) as usize;
                        let Some(s_pos) = strings_start.checked_add(rel_off) else {
                            string_indices.push(None);
                            continue;
                        };
                        if let Some(&cached_uid) = pos_cache.get(&s_pos) {
                            string_indices.push(Some(cached_uid));
                            continue;
                        }
                        let decoded = if is_utf8 {
                            decode_pool_utf8_capped(chunk, s_pos, remaining_pool_bytes)
                        } else {
                            decode_pool_utf16_capped(chunk, s_pos, remaining_pool_bytes)
                        };
                        match decoded {
                            Ok(Some(s)) => {
                                let cost = s.len().max(1);
                                if cost > remaining_pool_bytes {
                                    break;
                                }
                                remaining_pool_bytes -= cost;
                                let uid = unique_strings.len();
                                unique_strings.push(s);
                                pos_cache.insert(s_pos, uid);
                                string_indices.push(Some(uid));
                            }
                            Ok(None) => {
                                string_indices.push(None);
                            }
                            Err(PoolBudgetExceeded) => {
                                break;
                            }
                        }
                    }
                }
            }
            0x0180 => {
                // RES_XML_RESOURCE_MAP_TYPE
                let start = hsize.max(8);
                if start <= chunk.len() {
                    res_ids.clear();
                    for slot in chunk[start..].as_chunks::<4>().0.iter().take(MAX_AXML_STRINGS) {
                        res_ids.push(u32::from_le_bytes(*slot));
                    }
                }
            }
            0x0102 if hsize <= chunk.len() && chunk.len() - hsize >= 20 => {
                // RES_XML_START_ELEMENT_TYPE
                let ext = &chunk[hsize..];
                let elem_idx = i32::from_le_bytes([ext[4], ext[5], ext[6], ext[7]]);
                let tag_name = usize::try_from(elem_idx)
                    .ok()
                    .and_then(|i| resolve_pool_str(i, &string_indices, &unique_strings))
                    .unwrap_or("");
                let attr_start = u16::from_le_bytes([ext[8], ext[9]]) as usize;
                let attr_size = u16::from_le_bytes([ext[10], ext[11]]) as usize;
                let attr_count = (u16::from_le_bytes([ext[12], ext[13]]) as usize).min(MAX_AXML_ATTRS);

                if attr_size >= 20 {
                    for i in 0..attr_count {
                        let Some(aoff) = i.checked_mul(attr_size).and_then(|d| attr_start.checked_add(d)) else {
                            break;
                        };
                        let Some(attr_bytes) = ext.get(aoff..aoff + 20) else {
                            break;
                        };
                        let attr_name_idx =
                            i32::from_le_bytes([attr_bytes[4], attr_bytes[5], attr_bytes[6], attr_bytes[7]]);
                        let attr_res_id = usize::try_from(attr_name_idx)
                            .ok()
                            .and_then(|u| res_ids.get(u).copied());
                        let pool_attr_name = usize::try_from(attr_name_idx)
                            .ok()
                            .and_then(|u| resolve_pool_str(u, &string_indices, &unique_strings))
                            .unwrap_or("");
                        let canonical_attr = match attr_res_id {
                            Some(0x0101_0003) => "name",
                            Some(0x0101_000f) => "debuggable",
                            Some(0x0101_0010) => "exported",
                            Some(0x0101_020c) => "minSdkVersion",
                            Some(0x0101_021b) => "versionCode",
                            Some(0x0101_021c) => "versionName",
                            Some(0x0101_0270) => "targetSdkVersion",
                            Some(0x0101_0272) => "testOnly",
                            Some(0x0101_0280) => "allowBackup",
                            Some(0x0101_04ec) => "usesCleartextTraffic",
                            Some(0x0101_0527) => "networkSecurityConfig",
                            _ => pool_attr_name,
                        };

                        let raw_val_idx =
                            i32::from_le_bytes([attr_bytes[8], attr_bytes[9], attr_bytes[10], attr_bytes[11]]);
                        let data_type = attr_bytes[15];
                        let data = u32::from_le_bytes([attr_bytes[16], attr_bytes[17], attr_bytes[18], attr_bytes[19]]);

                        let raw_val = usize::try_from(raw_val_idx)
                            .ok()
                            .and_then(|u| resolve_pool_str(u, &string_indices, &unique_strings))
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let resolved = raw_val.or_else(|| match data_type {
                            0x01 => Some(format!("@0x{data:08x}")),
                            0x03 => {
                                resolve_pool_str(data as usize, &string_indices, &unique_strings).map(str::to_string)
                            }
                            0x10 => Some((data as i32).to_string()),
                            0x11 => Some(format!("0x{data:x}")),
                            0x12 => Some((data != 0).to_string()),
                            _ => None,
                        });

                        if let Some(val) = resolved {
                            record_tag_attr(&mut info, tag_name, canonical_attr, val);
                        }
                    }
                }
            }
            _ => {}
        }

        pos = end;
    }

    info
}

fn read_utf8_pool_len(chunk: &[u8], pos: &mut usize) -> Option<usize> {
    let b0 = *chunk.get(*pos)?;
    *pos += 1;
    if (b0 & 0x80) != 0 {
        let b1 = *chunk.get(*pos)?;
        *pos += 1;
        Some((usize::from(b0 & 0x7f) << 8) | usize::from(b1))
    } else {
        Some(usize::from(b0))
    }
}

fn decode_pool_utf8_capped(
    chunk: &[u8],
    mut pos: usize,
    max_bytes: usize,
) -> Result<Option<String>, PoolBudgetExceeded> {
    let Some(_char_len) = read_utf8_pool_len(chunk, &mut pos) else {
        return Ok(None);
    };
    let Some(byte_len) = read_utf8_pool_len(chunk, &mut pos) else {
        return Ok(None);
    };
    if byte_len > max_bytes {
        return Err(PoolBudgetExceeded);
    }
    let Some(raw) = pos.checked_add(byte_len).and_then(|end| chunk.get(pos..end)) else {
        return Ok(None);
    };
    let decoded = String::from_utf8_lossy(raw).into_owned();
    if decoded.len() > max_bytes {
        return Err(PoolBudgetExceeded);
    }
    Ok(Some(decoded))
}

fn decode_pool_utf16_capped(
    chunk: &[u8],
    mut pos: usize,
    max_bytes: usize,
) -> Result<Option<String>, PoolBudgetExceeded> {
    let Some(w0_bytes) = pos.checked_add(2).and_then(|end| chunk.get(pos..end)) else {
        return Ok(None);
    };
    pos += 2;
    let w0 = u16::from_le_bytes([w0_bytes[0], w0_bytes[1]]);
    let char_len = if (w0 & 0x8000) != 0 {
        let Some(w1_bytes) = pos.checked_add(2).and_then(|end| chunk.get(pos..end)) else {
            return Ok(None);
        };
        pos += 2;
        let w1 = u16::from_le_bytes([w1_bytes[0], w1_bytes[1]]);
        (usize::from(w0 & 0x7fff) << 16) | usize::from(w1)
    } else {
        usize::from(w0)
    };
    let Some(byte_len) = char_len.checked_mul(2) else {
        return Ok(None);
    };
    if byte_len > max_bytes {
        return Err(PoolBudgetExceeded);
    }
    let Some(raw) = pos.checked_add(byte_len).and_then(|end| chunk.get(pos..end)) else {
        return Ok(None);
    };
    let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let decoded = String::from_utf16_lossy(&units);
    if decoded.len() > max_bytes {
        return Err(PoolBudgetExceeded);
    }
    Ok(Some(decoded))
}

fn parse_plaintext_manifest(bytes: &[u8]) -> ManifestSecurityInfo {
    let mut info = ManifestSecurityInfo::default();
    let text = String::from_utf8_lossy(bytes);

    if let Some(tag) = extract_tag_slice(&text, "<manifest") {
        if let Some(pkg) = super::extract_xml_attr(tag, "package") {
            record_tag_attr(&mut info, "manifest", "package", pkg);
        }
        if let Some(vc) =
            super::extract_xml_attr(tag, "android:versionCode").or_else(|| super::extract_xml_attr(tag, "versionCode"))
        {
            record_tag_attr(&mut info, "manifest", "versionCode", vc);
        }
        if let Some(vn) =
            super::extract_xml_attr(tag, "android:versionName").or_else(|| super::extract_xml_attr(tag, "versionName"))
        {
            record_tag_attr(&mut info, "manifest", "versionName", vn);
        }
    }
    if let Some(tag) = extract_tag_slice(&text, "<uses-sdk") {
        if let Some(min) = super::extract_xml_attr(tag, "android:minSdkVersion")
            .or_else(|| super::extract_xml_attr(tag, "minSdkVersion"))
        {
            record_tag_attr(&mut info, "uses-sdk", "minSdkVersion", min);
        }
        if let Some(tgt) = super::extract_xml_attr(tag, "android:targetSdkVersion")
            .or_else(|| super::extract_xml_attr(tag, "targetSdkVersion"))
        {
            record_tag_attr(&mut info, "uses-sdk", "targetSdkVersion", tgt);
        }
    }
    if let Some(tag) = extract_tag_slice(&text, "<application") {
        if let Some(v) =
            super::extract_xml_attr(tag, "android:debuggable").or_else(|| super::extract_xml_attr(tag, "debuggable"))
        {
            record_tag_attr(&mut info, "application", "debuggable", v);
        }
        if let Some(v) =
            super::extract_xml_attr(tag, "android:allowBackup").or_else(|| super::extract_xml_attr(tag, "allowBackup"))
        {
            record_tag_attr(&mut info, "application", "allowBackup", v);
        }
        if let Some(v) = super::extract_xml_attr(tag, "android:usesCleartextTraffic")
            .or_else(|| super::extract_xml_attr(tag, "usesCleartextTraffic"))
        {
            record_tag_attr(&mut info, "application", "usesCleartextTraffic", v);
        }
        if let Some(v) =
            super::extract_xml_attr(tag, "android:testOnly").or_else(|| super::extract_xml_attr(tag, "testOnly"))
        {
            record_tag_attr(&mut info, "application", "testOnly", v);
        }
        if let Some(v) = super::extract_xml_attr(tag, "android:networkSecurityConfig")
            .or_else(|| super::extract_xml_attr(tag, "networkSecurityConfig"))
        {
            record_tag_attr(&mut info, "application", "networkSecurityConfig", v);
        }
    }

    for comp in ["<activity", "<activity-alias", "<service", "<receiver", "<provider"] {
        let mut cidx = 0usize;
        while let Some(pos) = text[cidx..].find(comp) {
            let start = cidx + pos;
            let rest = &text[start..];
            let Some(end_rel) = rest.find('>') else {
                break;
            };
            let tag = &rest[..=end_rel];
            let tag_name = tag[1..]
                .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .next()
                .unwrap_or("");
            if tag_name == &comp[1..]
                && let Some(exp) = super::extract_xml_attr(tag, "android:exported")
                    .or_else(|| super::extract_xml_attr(tag, "exported"))
            {
                record_tag_attr(&mut info, tag_name, "exported", exp);
            }
            cidx = start + end_rel + 1;
        }
    }

    let mut idx = 0usize;
    while let Some(pos) = text[idx..].find("<uses-permission") {
        let start = idx + pos;
        let rest = &text[start..];
        let Some(end_rel) = rest.find('>') else {
            break;
        };
        let tag = &rest[..=end_rel];
        if let Some(perm) =
            super::extract_xml_attr(tag, "android:name").or_else(|| super::extract_xml_attr(tag, "name"))
        {
            record_tag_attr(&mut info, "uses-permission", "name", perm);
        }
        idx = start + end_rel + 1;
    }

    info
}

fn extract_tag_slice<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    let start = text.find(marker)?;
    let rest = &text[start..];
    let end = rest.find('>')?;
    Some(&rest[..=end])
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(miri, ignore = "wall-clock latency assertion under Miri interpreter")]
    fn binary_axml_string_pool_aliasing_and_overlapping_bombs_stay_bounded() {
        // 1. Aliasing bomb: 50,000 entries all pointing to a single 32 KiB UTF-16 string
        // Naive decoding would allocate 50,000 * 32 KiB = 1.6 GiB; s_pos dedup decodes it once.
        let alias_count = 50_000usize;
        let big_chars = 16_384u16; // 32 KiB UTF-16LE -> 16 KiB UTF-8
        let mut pool_data = Vec::new();
        // String at offset 0: 16,384 ASCII 'A' chars in UTF-16LE
        pool_data.extend_from_slice(&big_chars.to_le_bytes());
        for _ in 0..big_chars {
            pool_data.extend_from_slice(&(b'A' as u16).to_le_bytes());
        }
        pool_data.extend_from_slice(&0u16.to_le_bytes());

        // Add normal strings after the big string: "manifest", "package", "com.safe.dedup"
        let mut extra_offsets = Vec::new();
        for s in ["manifest", "package", "com.safe.dedup"] {
            extra_offsets.push(pool_data.len() as u32);
            pool_data.extend_from_slice(&(s.len() as u16).to_le_bytes());
            for b in s.bytes() {
                pool_data.extend_from_slice(&u16::from(b).to_le_bytes());
            }
            pool_data.extend_from_slice(&0u16.to_le_bytes());
        }
        while !pool_data.len().is_multiple_of(4) {
            pool_data.push(0);
        }

        let total_strings = alias_count + extra_offsets.len();
        let header_size = 28u16;
        let strings_start = u32::from(header_size) + (total_strings as u32) * 4;
        let pool_size = strings_start + pool_data.len() as u32;

        let mut chunks = Vec::new();
        chunks.extend_from_slice(&0x0001u16.to_le_bytes());
        chunks.extend_from_slice(&header_size.to_le_bytes());
        chunks.extend_from_slice(&pool_size.to_le_bytes());
        chunks.extend_from_slice(&(total_strings as u32).to_le_bytes());
        chunks.extend_from_slice(&0u32.to_le_bytes()); // styleCount
        chunks.extend_from_slice(&0u32.to_le_bytes()); // UTF-16 flags
        chunks.extend_from_slice(&strings_start.to_le_bytes());
        chunks.extend_from_slice(&0u32.to_le_bytes());
        for _ in 0..alias_count {
            chunks.extend_from_slice(&0u32.to_le_bytes());
        }
        for off in extra_offsets {
            chunks.extend_from_slice(&off.to_le_bytes());
        }
        chunks.extend_from_slice(&pool_data);

        // StartElement <manifest package="com.safe.dedup"> using indices at end of aliased table
        let elem_idx = alias_count as u32;
        let attr_name_idx = (alias_count + 1) as i32;
        let attr_val_idx = (alias_count + 2) as i32;
        let elem_size = 16u32 + 20 + 20;
        chunks.extend_from_slice(&0x0102u16.to_le_bytes());
        chunks.extend_from_slice(&16u16.to_le_bytes());
        chunks.extend_from_slice(&elem_size.to_le_bytes());
        chunks.extend_from_slice(&1u32.to_le_bytes());
        chunks.extend_from_slice(&(-1i32).to_le_bytes());
        chunks.extend_from_slice(&(-1i32).to_le_bytes());
        chunks.extend_from_slice(&elem_idx.to_le_bytes());
        chunks.extend_from_slice(&20u16.to_le_bytes());
        chunks.extend_from_slice(&20u16.to_le_bytes());
        chunks.extend_from_slice(&1u16.to_le_bytes());
        chunks.extend_from_slice(&0u16.to_le_bytes());
        chunks.extend_from_slice(&0u16.to_le_bytes());
        chunks.extend_from_slice(&0u16.to_le_bytes());
        chunks.extend_from_slice(&(-1i32).to_le_bytes());
        chunks.extend_from_slice(&attr_name_idx.to_le_bytes());
        chunks.extend_from_slice(&attr_val_idx.to_le_bytes());
        chunks.extend_from_slice(&8u16.to_le_bytes());
        chunks.push(0);
        chunks.push(0x03);
        chunks.extend_from_slice(&(attr_val_idx as u32).to_le_bytes());

        let mut axml = Vec::new();
        axml.extend_from_slice(&[0x03, 0x00, 0x08, 0x00]);
        axml.extend_from_slice(&(8 + chunks.len() as u32).to_le_bytes());
        axml.extend_from_slice(&chunks);

        let start = std::time::Instant::now();
        let info = parse_manifest_security(&axml);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(info.package.as_deref(), Some("com.safe.dedup"));

        // 2. Overlapping distinct-offset sliding-window bomb:
        // 3,000 distinct s_pos offsets each encoding a 16 KiB UTF-8 string (~48 MiB > 32 MiB cap)
        let overlap_count = 3_000usize;
        let mut slide_data = Vec::new();
        // Each 4-byte step has length header [0xBF, 0xFF, 0xBF, 0xFF] (16383 bytes) overlapping into shared tail
        for _ in 0..overlap_count {
            slide_data.extend_from_slice(&[0xBF, 0xFF, 0xBF, 0xFF]);
        }
        slide_data.resize(slide_data.len() + 20_000, b'B');
        while !slide_data.len().is_multiple_of(4) {
            slide_data.push(0);
        }

        let s_start = u32::from(header_size) + (overlap_count as u32) * 4;
        let s_pool_size = s_start + slide_data.len() as u32;
        let mut bomb = Vec::new();
        bomb.extend_from_slice(&[0x03, 0x00, 0x08, 0x00]);
        bomb.extend_from_slice(&(8 + s_pool_size).to_le_bytes());
        bomb.extend_from_slice(&0x0001u16.to_le_bytes());
        bomb.extend_from_slice(&header_size.to_le_bytes());
        bomb.extend_from_slice(&s_pool_size.to_le_bytes());
        bomb.extend_from_slice(&(overlap_count as u32).to_le_bytes());
        bomb.extend_from_slice(&0u32.to_le_bytes());
        bomb.extend_from_slice(&0x0100u32.to_le_bytes()); // UTF-8 flag
        bomb.extend_from_slice(&s_start.to_le_bytes());
        bomb.extend_from_slice(&0u32.to_le_bytes());
        for i in 0..overlap_count {
            bomb.extend_from_slice(&((i * 4) as u32).to_le_bytes());
        }
        bomb.extend_from_slice(&slide_data);

        let start2 = std::time::Instant::now();
        let _ = parse_manifest_security(&bomb);
        assert!(start2.elapsed() < std::time::Duration::from_secs(2));
    }
}

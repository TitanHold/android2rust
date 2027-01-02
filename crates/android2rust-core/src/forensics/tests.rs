#![allow(clippy::cast_possible_truncation)]

use super::*;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use std::io::Write;
use tempfile::TempDir;

#[test]
fn inspects_unencrypted_ab_backup_and_sqlite_header() {
    let tmp = TempDir::new().unwrap();

    // Build synthetic SQLite 3 file with CREATE TABLE schema
    let mut db = vec![0u8; 4096];
    db[..16].copy_from_slice(b"SQLite format 3\0");
    db[16..18].copy_from_slice(&4096u16.to_be_bytes());
    db[18] = 2; // WAL
    db[19] = 2;
    db[56..60].copy_from_slice(&1u32.to_be_bytes());
    let schema = b"CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, body TEXT)";
    db[120..120 + schema.len()].copy_from_slice(schema);

    // Build synthetic 512-byte TAR header + 4096-byte SQLite payload + 1024-byte trailer
    let mut tar = vec![0u8; 512 + db.len() + 1024];
    let name = b"apps/com.example.chat/db/msgstore.db";
    tar[..name.len()].copy_from_slice(name);
    let size_octal = format!("{:011o}\0", db.len());
    tar[124..124 + size_octal.len()].copy_from_slice(size_octal.as_bytes());
    tar[156] = b'0';
    tar[512..512 + db.len()].copy_from_slice(&db);

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&tar).unwrap();
    let compressed_tar = enc.finish().unwrap();

    let mut ab_bytes = b"ANDROID BACKUP\n5\n1\nnone\n".to_vec();
    ab_bytes.extend_from_slice(&compressed_tar);
    let ab_path = tmp.path().join("evidence.ab");
    std::fs::write(&ab_path, &ab_bytes).unwrap();

    let ab_report = inspect_artifact(&ab_path, &ForensicOptions::default()).unwrap();
    assert_eq!(ab_report.kind, ArtifactKind::AndroidBackupAb);
    assert!(
        ab_report
            .entries
            .iter()
            .any(|e| e.name.contains("msgstore.db") && e.detail.contains("SQLite 3"))
    );
    assert!(ab_report.permissions_or_tables.contains(&"messages".to_string()));

    let db_path = tmp.path().join("msgstore.db");
    std::fs::write(&db_path, &db).unwrap();

    let db_report = inspect_artifact(&db_path, &ForensicOptions::default()).unwrap();
    assert_eq!(db_report.kind, ArtifactKind::SqliteDatabase);
    assert!(db_report.permissions_or_tables.contains(&"messages".to_string()));
    assert!(!db_report.warnings.is_empty());
}

#[test]
fn inspects_minimal_apk_zip_manifest_permissions() {
    let tmp = TempDir::new().unwrap();
    let manifest_payload = b"<manifest package=\"com.demo\"><uses-permission android:name=\"android.permission.READ_CONTACTS\"/></manifest>";
    let name = b"AndroidManifest.xml";
    let mut zip = Vec::new();
    // Local File Header
    zip.extend_from_slice(b"PK\x03\x04");
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // stored
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&(manifest_payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(manifest_payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(name);
    zip.extend_from_slice(manifest_payload);

    let apk_path = tmp.path().join("sample.apk");
    std::fs::write(&apk_path, &zip).unwrap();

    let rep = inspect_artifact(&apk_path, &ForensicOptions::default()).unwrap();
    assert_eq!(rep.kind, ArtifactKind::ApkPackage);
    assert!(
        rep.permissions_or_tables
            .contains(&"android.permission.READ_CONTACTS".to_string())
    );
}

fn push_zip_entry_and_cd(zip: &mut Vec<u8>, cd: &mut Vec<u8>, local_name: &[u8], cd_name: &[u8], payload: &[u8]) {
    let local_offset = zip.len() as u32;
    zip.extend_from_slice(b"PK\x03\x04");
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(local_name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(local_name);
    zip.extend_from_slice(payload);

    cd.extend_from_slice(b"PK\x01\x02");
    cd.extend_from_slice(&20u16.to_le_bytes());
    cd.extend_from_slice(&20u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    cd.extend_from_slice(&(cd_name.len() as u16).to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(&local_offset.to_le_bytes());
    cd.extend_from_slice(cd_name);
}

fn finish_zip_with_cd(zip: &mut Vec<u8>, cd: &[u8], entries: u16) {
    let cd_offset = zip.len() as u32;
    zip.extend_from_slice(cd);
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&entries.to_le_bytes());
    zip.extend_from_slice(&entries.to_le_bytes());
    zip.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
}

#[test]
fn detects_zip_slip_bidi_and_local_central_mismatch() {
    assert!(detect_suspicious_entry_name("a\0b").is_some());
    assert!(detect_suspicious_entry_name(r"C:\Windows\bad.dll").is_some());

    let tmp = TempDir::new().unwrap();
    let mut zip = Vec::new();
    let mut cd = Vec::new();
    push_zip_entry_and_cd(&mut zip, &mut cd, b"safe.txt", b"../evil.txt", b"hi");
    let bidi_name = "invoice_\u{202E}gpj.exe";
    push_zip_entry_and_cd(&mut zip, &mut cd, bidi_name.as_bytes(), bidi_name.as_bytes(), b"hi");
    finish_zip_with_cd(&mut zip, &cd, 2);

    let apk_path = tmp.path().join("tampered.zip");
    std::fs::write(&apk_path, &zip).unwrap();

    let rep = inspect_artifact(&apk_path, &ForensicOptions::default()).unwrap();
    let joined = rep.warnings.join("\n");
    assert!(joined.contains("traversal"), "expected Zip-Slip warning in: {joined}");
    assert!(joined.contains("BiDi"), "expected BiDi warning in: {joined}");
    assert!(
        joined.contains("Local-vs-Central filename mismatch"),
        "expected Local-vs-Central mismatch warning in: {joined}"
    );
}

#[test]
fn detects_apk_sig_block_v2_without_false_unsigned_warning() {
    let tmp = TempDir::new().unwrap();
    let mut zip = Vec::new();
    let mut cd = Vec::new();
    let manifest_payload =
        b"<manifest package=\"com.v2demo\"><uses-permission android:name=\"android.permission.CAMERA\"/></manifest>";
    push_zip_entry_and_cd(
        &mut zip,
        &mut cd,
        b"AndroidManifest.xml",
        b"AndroidManifest.xml",
        manifest_payload,
    );

    // Append valid APK Signing Block immediately before Central Directory
    let pair_value = b"sig2";
    let pair_len: u64 = 4 + pair_value.len() as u64;
    let block_body_len: u64 = (8 + pair_len) + 8 + 16;
    zip.extend_from_slice(&block_body_len.to_le_bytes());
    zip.extend_from_slice(&pair_len.to_le_bytes());
    zip.extend_from_slice(&0x7109_871au32.to_le_bytes());
    zip.extend_from_slice(pair_value);
    zip.extend_from_slice(&block_body_len.to_le_bytes());
    zip.extend_from_slice(b"APK Sig Block 42");

    finish_zip_with_cd(&mut zip, &cd, 1);

    let apk_path = tmp.path().join("signed_v2.apk");
    std::fs::write(&apk_path, &zip).unwrap();

    let rep = inspect_artifact(&apk_path, &ForensicOptions::default()).unwrap();
    let sig_meta = rep
        .metadata
        .iter()
        .find(|(k, _)| k == "Signature Schemes")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert!(
        sig_meta.contains("v2"),
        "expected v2 scheme in metadata, got {sig_meta:?}"
    );
    assert!(
        !rep.warnings.iter().any(|w| w.contains("unsigned")),
        "unexpected unsigned warning: {:?}",
        rep.warnings
    );
}

#[test]
fn inspects_sqlite_freelist_and_companion_wal_stream() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("messages.db");
    let mut db = vec![0u8; 4096];
    db[..16].copy_from_slice(b"SQLite format 3\0");
    db[16..18].copy_from_slice(&4096u16.to_be_bytes());
    db[18] = 2; // WAL write version
    db[19] = 2; // WAL read version
    db[28..32].copy_from_slice(&1u32.to_be_bytes());
    db[36..40].copy_from_slice(&3u32.to_be_bytes()); // freelist pages
    db[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
    db[60..64].copy_from_slice(&42u32.to_be_bytes()); // user_version
    db[68..72].copy_from_slice(&0x4142_4344u32.to_be_bytes()); // application_id
    std::fs::write(&db_path, &db).unwrap();

    let wal_path = tmp.path().join("messages.db-wal");
    let mut wal = vec![0u8; 32 + 24 + 4096];
    wal[0..4].copy_from_slice(&0x377f_0682u32.to_be_bytes());
    wal[4..8].copy_from_slice(&3007000u32.to_be_bytes());
    wal[8..12].copy_from_slice(&4096u32.to_be_bytes());
    std::fs::write(&wal_path, &wal).unwrap();

    let rep = inspect_artifact(&db_path, &ForensicOptions::default()).unwrap();
    assert_eq!(rep.kind, ArtifactKind::SqliteDatabase);
    assert!(rep.metadata.contains(&("Freelist Pages".to_string(), "3".to_string())));
    assert!(rep.metadata.contains(&("User Version".to_string(), "42".to_string())));
    assert!(
        rep.metadata
            .contains(&("Application ID".to_string(), "0x41424344".to_string()))
    );
    assert!(rep.entries.iter().any(|e| {
        e.category == "SQLite Companion"
            && e.name == "messages.db-wal"
            && e.detail.contains("1 frame(s)")
            && e.detail.contains("sha256=")
    }));
    let joined = rep.warnings.join("\n");
    assert!(joined.contains("freelist"), "expected freelist warning in: {joined}");
    assert!(
        joined.contains("companion -wal detected"),
        "expected WAL companion note in: {joined}"
    );
}

#[test]
fn read_bounded_truncates_large_deflate_payload() {
    let mut compressed = Vec::new();
    {
        let mut enc = flate2::write::ZlibEncoder::new(&mut compressed, flate2::Compression::fast());
        std::io::Write::write_all(&mut enc, &vec![b'A'; 128 * 1024]).unwrap();
        enc.finish().unwrap();
    }

    let (capped, truncated) = read_bounded(ZlibDecoder::new(compressed.as_slice()), 4096).unwrap();
    assert!(truncated);
    assert_eq!(capped.len(), 4096);

    let (full, full_trunc) = read_bounded(ZlibDecoder::new(compressed.as_slice()), 256 * 1024).unwrap();
    assert!(!full_trunc);
    assert_eq!(full.len(), 128 * 1024);
}

fn push_abx_new_interned(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&0xFFFFu16.to_be_bytes());
    buf.extend_from_slice(&(s.len() as u16).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

#[test]
fn parses_abx_binary_xml_and_extracts_timeline() {
    let tmp = TempDir::new().unwrap();
    let mut abx = b"ABX\0".to_vec();
    abx.push(0x00); // START_DOCUMENT
    abx.push(0x32); // START_TAG
    push_abx_new_interned(&mut abx, "packages");
    abx.push(0x32); // START_TAG
    push_abx_new_interned(&mut abx, "package");
    abx.push(0x3F); // ATTRIBUTE | TYPE_STRING_INTERNED
    push_abx_new_interned(&mut abx, "name");
    push_abx_new_interned(&mut abx, "com.example.chat");
    abx.push(0x8F); // ATTRIBUTE | TYPE_LONG
    push_abx_new_interned(&mut abx, "itTimestamp");
    abx.extend_from_slice(&1_700_000_000_000i64.to_be_bytes());
    abx.push(0xCF); // ATTRIBUTE | TYPE_BOOLEAN_TRUE
    push_abx_new_interned(&mut abx, "system");
    abx.push(0x33); // END_TAG "package" (interned idx 1)
    abx.extend_from_slice(&1u16.to_be_bytes());
    abx.push(0x33); // END_TAG "packages" (interned idx 0)
    abx.extend_from_slice(&0u16.to_be_bytes());
    abx.push(0x01); // END_DOCUMENT

    let path = tmp.path().join("packages.abx");
    std::fs::write(&path, &abx).unwrap();

    let rep = inspect_artifact(&path, &ForensicOptions::default()).unwrap();
    assert_eq!(rep.kind, ArtifactKind::AndroidBinaryXml);
    assert!(rep.entries.iter().any(|e| {
        e.category == "ABX Attribute" && e.name == "packages/package@name" && e.detail == "com.example.chat"
    }));
    assert!(
        rep.entries
            .iter()
            .any(|e| e.name == "packages/package@system" && e.detail == "true")
    );
    assert!(
        rep.timeline
            .iter()
            .any(|t| t.source == "ABX" && t.target == "packages/package@itTimestamp"),
        "expected ABX epoch timestamp in timeline: {:?}",
        rep.timeline
    );
}

type TestAxmlAttr = (i32, i32, u8, u32);
type TestAxmlElement = (u32, Vec<TestAxmlAttr>);

fn build_test_axml_bytes(strings: &[&str], res_ids: &[u32], elements: &[TestAxmlElement]) -> Vec<u8> {
    // Build UTF-8 RES_STRING_POOL_TYPE chunk
    let mut pool_data = Vec::new();
    let mut offsets = Vec::new();
    for s in strings {
        offsets.push(pool_data.len() as u32);
        let char_len = s.chars().count() as u8;
        let byte_len = s.len() as u8;
        pool_data.push(char_len);
        pool_data.push(byte_len);
        pool_data.extend_from_slice(s.as_bytes());
        pool_data.push(0);
    }
    while !pool_data.len().is_multiple_of(4) {
        pool_data.push(0);
    }

    let header_size = 28u16;
    let strings_start = u32::from(header_size) + (strings.len() as u32) * 4;
    let pool_size = strings_start + pool_data.len() as u32;
    let mut chunks = Vec::new();

    // StringPool chunk
    chunks.extend_from_slice(&0x0001u16.to_le_bytes());
    chunks.extend_from_slice(&header_size.to_le_bytes());
    chunks.extend_from_slice(&pool_size.to_le_bytes());
    chunks.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    chunks.extend_from_slice(&0u32.to_le_bytes()); // styleCount
    chunks.extend_from_slice(&0x0100u32.to_le_bytes()); // UTF8_FLAG
    chunks.extend_from_slice(&strings_start.to_le_bytes());
    chunks.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
    for off in offsets {
        chunks.extend_from_slice(&off.to_le_bytes());
    }
    chunks.extend_from_slice(&pool_data);

    // ResourceMap chunk
    let rmap_size = 8 + (res_ids.len() as u32) * 4;
    chunks.extend_from_slice(&0x0180u16.to_le_bytes());
    chunks.extend_from_slice(&8u16.to_le_bytes());
    chunks.extend_from_slice(&rmap_size.to_le_bytes());
    for id in res_ids {
        chunks.extend_from_slice(&id.to_le_bytes());
    }

    // StartElement chunks
    for (elem_idx, attrs) in elements {
        let elem_size = 16 + 20 + (attrs.len() as u32) * 20;
        chunks.extend_from_slice(&0x0102u16.to_le_bytes());
        chunks.extend_from_slice(&16u16.to_le_bytes());
        chunks.extend_from_slice(&elem_size.to_le_bytes());
        chunks.extend_from_slice(&1u32.to_le_bytes()); // lineNumber
        chunks.extend_from_slice(&(-1i32).to_le_bytes()); // comment
        chunks.extend_from_slice(&(-1i32).to_le_bytes()); // ns
        chunks.extend_from_slice(&elem_idx.to_le_bytes());
        chunks.extend_from_slice(&20u16.to_le_bytes()); // attributeStart
        chunks.extend_from_slice(&20u16.to_le_bytes()); // attributeSize
        chunks.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        chunks.extend_from_slice(&0u16.to_le_bytes());
        chunks.extend_from_slice(&0u16.to_le_bytes());
        chunks.extend_from_slice(&0u16.to_le_bytes());
        for (name_idx, raw_val_idx, data_type, data) in attrs {
            chunks.extend_from_slice(&(-1i32).to_le_bytes());
            chunks.extend_from_slice(&name_idx.to_le_bytes());
            chunks.extend_from_slice(&raw_val_idx.to_le_bytes());
            chunks.extend_from_slice(&8u16.to_le_bytes());
            chunks.push(0);
            chunks.push(*data_type);
            chunks.extend_from_slice(&data.to_le_bytes());
        }
    }

    let mut axml = Vec::new();
    axml.extend_from_slice(&[0x03, 0x00, 0x08, 0x00]);
    axml.extend_from_slice(&(8 + chunks.len() as u32).to_le_bytes());
    axml.extend_from_slice(&chunks);
    axml
}

#[test]
fn parses_binary_axml_manifest_security_and_warnings() {
    let tmp = TempDir::new().unwrap();
    let strings = [
        "name",
        "debuggable",
        "minSdkVersion",
        "versionCode",
        "versionName",
        "targetSdkVersion",
        "allowBackup",
        "package",
        "manifest",
        "uses-sdk",
        "application",
        "uses-permission",
        "com.example.bank",
        "2.4.1",
        "android.permission.RECORD_AUDIO",
    ];
    let res_ids = [
        0x0101_0003,
        0x0101_000f,
        0x0101_020c,
        0x0101_021b,
        0x0101_021c,
        0x0101_0270,
        0x0101_0280,
    ];
    let axml = build_test_axml_bytes(
        &strings,
        &res_ids,
        &[
            (8, vec![(7, 12, 0x03, 12), (3, -1, 0x10, 42), (4, 13, 0x03, 13)]),
            (9, vec![(2, -1, 0x10, 26), (5, -1, 0x10, 35)]),
            (10, vec![(1, -1, 0x12, 1), (6, -1, 0x12, 1)]),
            (11, vec![(0, 14, 0x03, 14)]),
        ],
    );

    let mut zip = Vec::new();
    let mut cd = Vec::new();
    push_zip_entry_and_cd(&mut zip, &mut cd, b"AndroidManifest.xml", b"AndroidManifest.xml", &axml);
    // Patch non-zero DOS time/date into CD entry to exercise ZIP timeline extraction
    // 2025-06-15 -> ((2025-1980)<<9)|(6<<5)|15 = 0x5ACF, 12:30:00 -> (12<<11)|(30<<5)|0 = 0x63C0
    cd[12..14].copy_from_slice(&0x63C0u16.to_le_bytes());
    cd[14..16].copy_from_slice(&0x5ACFu16.to_le_bytes());
    finish_zip_with_cd(&mut zip, &cd, 1);

    let apk_path = tmp.path().join("axml_app.apk");
    std::fs::write(&apk_path, &zip).unwrap();

    let rep = inspect_artifact(&apk_path, &ForensicOptions::default()).unwrap();
    assert_eq!(rep.kind, ArtifactKind::ApkPackage);
    assert!(
        rep.metadata
            .contains(&("Package Name".to_string(), "com.example.bank".to_string()))
    );
    assert!(
        rep.metadata
            .contains(&("Version Name".to_string(), "2.4.1".to_string()))
    );
    assert!(rep.metadata.contains(&("Version Code".to_string(), "42".to_string())));
    assert!(rep.metadata.contains(&("Min SDK".to_string(), "26".to_string())));
    assert!(rep.metadata.contains(&("Target SDK".to_string(), "35".to_string())));
    assert!(rep.metadata.contains(&("Debuggable".to_string(), "true".to_string())));
    assert!(rep.metadata.contains(&("Allow Backup".to_string(), "true".to_string())));
    assert!(
        rep.permissions_or_tables
            .contains(&"android.permission.RECORD_AUDIO".to_string())
    );
    let joined = rep.warnings.join("\n");
    assert!(
        joined.contains("debuggable=\"true\""),
        "expected debuggable warning: {joined}"
    );
    assert!(
        joined.contains("allowBackup=\"true\""),
        "expected allowBackup warning: {joined}"
    );
    assert!(
        rep.timeline
            .iter()
            .any(|t| t.source == "APK/ZIP DOS" && t.target == "AndroidManifest.xml"),
        "expected DOS timestamp timeline event"
    );
}

#[test]
fn inspects_adb_bugreport_zip_tombstones_and_usagestats_timeline() {
    let tmp = TempDir::new().unwrap();
    let mut zip = Vec::new();
    let mut cd = Vec::new();
    let main_txt = "\
== dumpstate: 2025-02-01 10:15:30
Build: AP2A.240905.003
Build fingerprint: 'google/panther/panther:15/AP2A'
DUMP OF SERVICE package:
  Package [com.demo.messenger] (12345):
DUMP OF SERVICE usagestats:
  time=\"2025-02-01 10:14:00\" type=MOVE_TO_FOREGROUND package=com.demo.messenger
DUMP OF SERVICE account:
  Account {name=alice@example.com, type=com.google}
DUMP OF SERVICE battery:
  level: 84
";
    push_zip_entry_and_cd(&mut zip, &mut cd, b"version.txt", b"version.txt", b"bugreport-v1");
    push_zip_entry_and_cd(
        &mut zip,
        &mut cd,
        b"main_entry.txt",
        b"main_entry.txt",
        b"bugreport-panther.txt",
    );
    push_zip_entry_and_cd(
        &mut zip,
        &mut cd,
        b"bugreport-panther.txt",
        b"bugreport-panther.txt",
        main_txt.as_bytes(),
    );
    push_zip_entry_and_cd(
        &mut zip,
        &mut cd,
        b"FS/data/tombstones/tombstone_00",
        b"FS/data/tombstones/tombstone_00",
        b"Build fingerprint: crash",
    );
    finish_zip_with_cd(&mut zip, &cd, 4);

    let zip_path = tmp.path().join("bugreport.zip");
    std::fs::write(&zip_path, &zip).unwrap();

    let rep = inspect_artifact(&zip_path, &ForensicOptions::default()).unwrap();
    assert_eq!(rep.kind, ArtifactKind::BugreportZip);
    assert!(
        rep.metadata
            .contains(&("Build ID".to_string(), "AP2A.240905.003".to_string()))
    );
    assert!(
        rep.metadata
            .contains(&("Native Tombstones".to_string(), "1".to_string()))
    );
    assert!(
        rep.metadata
            .contains(&("Packages Enumerated".to_string(), "1".to_string()))
    );
    assert!(
        rep.metadata
            .contains(&("Accounts Discovered".to_string(), "1".to_string()))
    );
    assert!(rep.metadata.contains(&("Battery Level".to_string(), "84%".to_string())));
    assert!(rep.permissions_or_tables.contains(&"com.demo.messenger".to_string()));
    assert!(rep.warnings.iter().any(|w| w.contains("tombstone")));
    assert!(
        rep.timeline.iter().any(|t| t.source == "UsageStats"
            && t.target == "com.demo.messenger"
            && t.timestamp == "2025-02-01T10:14:00")
    );
}

#[test]
fn inspects_and_decrypts_password_protected_ab_backup() {
    let tmp = TempDir::new().unwrap();

    let xml_payload = b"<map><long name=\"last_sync\" value=\"1700000000000\"/></map>";
    let mut tar = vec![0u8; 512 + 512 + 1024];
    let tar_name = b"apps/com.secret/sp/prefs.xml";
    tar[..tar_name.len()].copy_from_slice(tar_name);
    let sz_oct = format!("{:011o}\0", xml_payload.len());
    tar[124..124 + sz_oct.len()].copy_from_slice(sz_oct.as_bytes());
    tar[136..148].copy_from_slice(b"14500000000\0");
    tar[156] = b'0';
    tar[512..512 + xml_payload.len()].copy_from_slice(xml_payload);

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&tar).unwrap();
    let compressed_tar = enc.finish().unwrap();

    const DETERMINISTIC_SEED: &[u8] = b"android2rust-ab-crypto-deterministic-seed-v1";
    let mut pw_hasher = Sha256::new();
    pw_hasher.update(DETERMINISTIC_SEED);
    let pw_digest = encode_hex_lower(&pw_hasher.finalize());
    let good_pass = pw_digest[..24].to_string();
    let wrong_pass: String = good_pass.bytes().map(|b| if b == b'0' { '1' } else { '0' }).collect();

    let ab_bytes = ab_crypto::encrypt_ab_v5_for_test(&compressed_tar, &good_pass, 100, DETERMINISTIC_SEED);
    let ab_path = tmp.path().join("encrypted.ab");
    std::fs::write(&ab_path, &ab_bytes).unwrap();

    // 1. No password -> metadata exposes PBKDF2 rounds + warning
    let rep_locked = inspect_artifact(&ab_path, &ForensicOptions::default()).unwrap();
    assert!(
        rep_locked
            .metadata
            .contains(&("PBKDF2 Rounds".to_string(), "100".to_string()))
    );
    assert!(rep_locked.warnings.iter().any(|w| w.contains("--password")));

    // 2. Wrong password -> verification error warning
    let wrong_opts = ForensicOptions {
        ab_password: Some(wrong_pass),
        ..Default::default()
    };
    let rep_wrong = inspect_artifact(&ab_path, &wrong_opts).unwrap();
    assert!(rep_wrong.warnings.iter().any(|w| w.contains("password")));

    // 3. Correct password + serde skip verification
    let good_opts = ForensicOptions {
        ab_password: Some(good_pass.clone()),
        case_meta: crate::model::CaseMetadata {
            case_id: Some("CASE-42".to_string()),
            evidence_id: Some("EV-01".to_string()),
            examiner: Some("A. Examiner".to_string()),
        },
        ..Default::default()
    };
    let serialized_opts = serde_json::to_string(&good_opts).unwrap();
    assert!(!serialized_opts.contains(&good_pass));

    let rep_ok = inspect_artifact(&ab_path, &good_opts).unwrap();
    assert_eq!(rep_ok.sha256.len(), 64);
    assert_eq!(rep_ok.sha512.len(), 128);
    assert_eq!(rep_ok.metadata[0], ("Case ID".to_string(), "CASE-42".to_string()));
    assert!(
        rep_ok
            .metadata
            .contains(&("Decryption Status".to_string(), "Verified & Decrypted".to_string()))
    );
    assert!(rep_ok.entries.iter().any(|e| e.name == "apps/com.secret/sp/prefs.xml"));
    assert!(
        rep_ok
            .timeline
            .iter()
            .any(|t| t.source == "TAR mtime" && t.target == "apps/com.secret/sp/prefs.xml")
    );
}

#[test]
fn abx_deep_nesting_stops_at_depth_cap() {
    let tmp = TempDir::new().unwrap();
    let mut abx = b"ABX\0".to_vec();
    abx.push(0x00); // START_DOCUMENT
    abx.push(0x32); // START_TAG
    push_abx_new_interned(&mut abx, "node");
    for _ in 0..140 {
        abx.push(0x32);
        abx.extend_from_slice(&0u16.to_be_bytes());
    }
    abx.push(0x01); // END_DOCUMENT

    let path = tmp.path().join("deep.abx");
    std::fs::write(&path, &abx).unwrap();

    let rep = inspect_artifact(&path, &ForensicOptions::default()).unwrap();
    assert_eq!(rep.kind, ArtifactKind::AndroidBinaryXml);
    assert!(
        rep.warnings.iter().any(|w| w.contains("nesting exceeded")),
        "expected nesting cap warning, got: {:?}",
        rep.warnings
    );
}

#[test]
fn bugreport_utf8_timestamp_and_bootloader_radio_do_not_panic() {
    let tmp = TempDir::new().unwrap();
    let mut zip = Vec::new();
    let mut cd = Vec::new();
    let main_txt = "Bootloader: slider-1.2\nRadio: g5300q-2501\nDUMP OF SERVICE usagestats:\n  time=\"2025-02-01 \u{1F600}\u{1F600}\u{1F600}\" type=TEST package=com.utf8.test\n";
    push_zip_entry_and_cd(
        &mut zip,
        &mut cd,
        b"bugreport-utf8.txt",
        b"bugreport-utf8.txt",
        main_txt.as_bytes(),
    );
    finish_zip_with_cd(&mut zip, &cd, 1);

    let zip_path = tmp.path().join("bugreport_utf8.zip");
    std::fs::write(&zip_path, &zip).unwrap();

    let rep = inspect_artifact(&zip_path, &ForensicOptions::default()).unwrap();
    assert_eq!(rep.kind, ArtifactKind::BugreportZip);
    assert!(
        rep.metadata
            .contains(&("Bootloader".to_string(), "slider-1.2".to_string()))
    );
    assert!(rep.metadata.contains(&("Radio".to_string(), "g5300q-2501".to_string())));
}

#[test]
fn extract_xml_attr_ignores_attribute_suffix_collisions() {
    assert_eq!(
        extract_xml_attr(r#"<string foo_name="wrong" name="right">"#, "name"),
        Some("right".to_string())
    );
    assert_eq!(
        extract_xml_attr(
            r#"<uses-permission custom_name="wrong" android:name="android.permission.CAMERA"/>"#,
            "name"
        ),
        Some("android.permission.CAMERA".to_string())
    );
}

#[test]
fn malformed_sqlite_and_logcat_utf8_boundaries_do_not_panic() {
    let tmp = TempDir::new().unwrap();

    // Binary SQLite with non-UTF8 (0xFF -> U+FFFD) bytes inside CREATE TABLE payloads
    let mut sqlite = vec![0u8; 4096];
    sqlite[..16].copy_from_slice(b"SQLite format 3\0");
    sqlite[16..18].copy_from_slice(&4096u16.to_be_bytes());
    sqlite[56..60].copy_from_slice(&1u32.to_be_bytes());
    let p1 = b"CREATE TABLE ";
    sqlite[120..120 + p1.len()].copy_from_slice(p1);
    sqlite[120 + p1.len()..120 + p1.len() + 6].fill(0xFF);
    let p2 = b"CREATE TABLE long_tbl(";
    sqlite[200..200 + p2.len()].copy_from_slice(p2);
    sqlite[200 + p2.len()..460].fill(0xFE);
    let db_path = tmp.path().join("fuzzed.db");
    std::fs::write(&db_path, &sqlite).unwrap();
    let db_rep = inspect_artifact(&db_path, &ForensicOptions::default()).unwrap();
    assert_eq!(db_rep.kind, ArtifactKind::SqliteDatabase);

    // Logcat timestamp with multibyte UTF-8 immediately after dot must not panic
    assert_eq!(parse_logcat_timestamp("01-02 03:04:05.\u{00E9}\u{00E9}"), None);
    assert_eq!(
        parse_logcat_timestamp("2025-05-01 09:00:00.123456  1000  1001 E Tag: msg"),
        Some("2025-05-01T09:00:00.123456".to_string())
    );

    // Error line number reflects actual file line index (line 3)
    let log_path = tmp.path().join("lines.log");
    std::fs::write(
        &log_path,
        "info one\ninfo two\n11-19 12:00:01.123  1000  1001 E Tag: boom\n",
    )
    .unwrap();
    let log_rep = inspect_artifact(&log_path, &ForensicOptions::default()).unwrap();
    assert!(log_rep.entries.iter().any(|e| e.name == "Line 3"));
}

#[test]
fn manifest_detects_test_only_network_config_exported_and_caps_abx_timeline() {
    let tmp = TempDir::new().unwrap();
    let manifest = br#"<manifest package="com.sec.test">
        <application android:testOnly="true" android:networkSecurityConfig="@xml/nsc">
            <activity android:name=".Main" android:exported="true"/>
            <service android:name=".Svc" android:exported="true"/>
        </application>
    </manifest>"#;
    let xml_path = tmp.path().join("AndroidManifest.xml");
    std::fs::write(&xml_path, manifest).unwrap();
    let rep = inspect_artifact(&xml_path, &ForensicOptions::default()).unwrap();
    assert!(rep.metadata.contains(&("Test Only".to_string(), "true".to_string())));
    assert!(
        rep.metadata
            .contains(&("Network Security Config".to_string(), "Configured".to_string()))
    );
    assert!(
        rep.metadata
            .contains(&("Exported Components".to_string(), "2".to_string()))
    );
    assert!(rep.warnings.iter().any(|w| w.contains("testOnly=\"true\"")));

    // ABX timeline is bounded by max_entries
    let mut abx = b"ABX\0".to_vec();
    abx.push(0x00);
    abx.push(0x32);
    push_abx_new_interned(&mut abx, "root");
    for i in 0..20 {
        abx.push(0x8F);
        push_abx_new_interned(&mut abx, &format!("ts{i}"));
        abx.extend_from_slice(&(1_700_000_000_000i64 + i).to_be_bytes());
    }
    abx.push(0x33);
    abx.extend_from_slice(&0u16.to_be_bytes());
    abx.push(0x01);
    let abx_path = tmp.path().join("many_ts.abx");
    std::fs::write(&abx_path, &abx).unwrap();
    let opts = ForensicOptions {
        max_entries: 5,
        ..Default::default()
    };
    let abx_rep = inspect_artifact(&abx_path, &opts).unwrap();
    assert_eq!(abx_rep.timeline.len(), 5);
}

#[test]
fn parse_zip_central_directory_and_inspect_short_zip_do_not_panic() {
    for len in 0..=21 {
        let mut buf = vec![0u8; len];
        if len >= 4 {
            buf[0..4].copy_from_slice(b"PK\x05\x06");
        }
        assert!(
            parse_zip_central_directory(&buf).is_none(),
            "short buffer of len {len} must return None without panicking"
        );
    }

    let tmp = TempDir::new().unwrap();
    for (name, bytes) in [
        ("empty.apk", &b""[..]),
        ("tiny.apk", &b"PK\x05\x06"[..]),
        ("short21.zip", &b"PK\x03\x0412345678901234567"[..]),
    ] {
        let p = tmp.path().join(name);
        std::fs::write(&p, bytes).unwrap();
        let rep = inspect_artifact(&p, &ForensicOptions::default()).unwrap();
        assert_eq!(rep.total_bytes, bytes.len() as u64);
    }
}

#[test]
fn wrong_password_ab_backup_always_emits_password_warning_across_512_attempts() {
    let tmp = TempDir::new().unwrap();
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&[0u8; 1024]).unwrap();
    let compressed_tar = enc.finish().unwrap();

    const STRESS_SEED: &[u8] = b"android2rust-ab-crypto-512-wrong-pass-stress-v1";
    let mut pw_hasher = Sha256::new();
    pw_hasher.update(STRESS_SEED);
    let good_pass = encode_hex_lower(&pw_hasher.finalize())[..24].to_string();

    let ab_bytes = ab_crypto::encrypt_ab_v5_for_test(&compressed_tar, &good_pass, 1, STRESS_SEED);
    let ab_path = tmp.path().join("stress.ab");
    std::fs::write(&ab_path, &ab_bytes).unwrap();

    // Miri runs 8 iterations (~18s) to verify memory/UB safety within the 30m CI budget;
    // native builds run all 512 attempts to cover >99.9% of 1/256 PKCS#7 padding collisions.
    const ATTEMPTS: u32 = if cfg!(miri) { 8 } else { 512 };
    for i in 0..ATTEMPTS {
        let wrong = format!("wrong-password-{i:04}");
        let opts = ForensicOptions {
            ab_password: Some(wrong.clone()),
            ..Default::default()
        };
        let rep = inspect_artifact(&ab_path, &opts).unwrap();
        assert!(
            rep.warnings.iter().any(|w| w.contains("password")),
            "attempt {i} ({wrong}) lacked 'password' warning: {:?}",
            rep.warnings
        );
    }
}

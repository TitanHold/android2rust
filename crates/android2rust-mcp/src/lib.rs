#![forbid(unsafe_code)]

use android2rust_core::{
    AndroidJob, AndroidOperation, CaseMetadata, ForensicOptions, ProfileStore, SavedProfile, ScheduleCadence,
    ScheduleSpec, ToolFamily, ValidationSeverity, build_args, build_batch_script, build_powershell_script,
    build_shell_script, builtin_presets, decode_status_code, find_preset, format_command_line, inspect_artifact,
    parse_command_line, parse_recipe, serialize_recipe, try_build_schtasks_command, validate_job,
};
use android2rust_report::{ReportFormat, parse_log_file_with_options, write_report, write_timeline};
use android2rust_runner::{CancelToken, detect_environment, run_job_blocking};
use android2rust_wpd::{
    CopyOutOptions, DirectoryMtpSource, LiveWpdSource, MobileFileQuery, MobileFileSearchProvider, MtpDeviceSource,
    WpdDevicesProvider, WpdError, copy_out, safe_relative_copy_path, search_devices, write_wpd_entries_export,
};
use chrono::{DateTime, NaiveDate, Utc};
use guap_export::{ExportFormat, ExportOptions, custody_sidecar_path};
pub use guap_mcp::PolicyMode;
use guap_mcp::{
    ActionCommand, ActionRiskLevel, JsonRpcError, MAX_JSONRPC_LINE_BYTES, McpServerRegistry, McpToolError,
    RollbackSnapshot, validate_against_schema,
};
use guap_table::{GuapQuery, SortDirection, TableData, TableProvider, TableQuery, TableSchema};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, error, info};

const MAX_FORENSIC_ENTRIES: usize = 50_000;
const MAX_ROLLBACK_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ROLLBACK_RECEIPT_BYTES: usize = 10 * 1024 * 1024;
const MAX_SNAPSHOT_ID_LEN: usize = 128;
const ROLLBACK_FILE_SUFFIX: &str = ".rollback.json";
static ROLLBACK_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const UNIX_O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0x20000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

fn apply_open_no_symlink(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if UNIX_O_NOFOLLOW != 0 {
            opts.custom_flags(UNIX_O_NOFOLLOW);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn same_file_identity(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        true
    }
}

fn write_bytes_atomic_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed creating parent directory for '{}': {e}", path.display()))?;
    let seq = ROLLBACK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("restore");
    let tmp_path = parent.join(format!(".{fname}.{}.{nanos}.{seq}.tmp", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        apply_open_no_symlink(&mut opts);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed staging restore file for '{}': {e}", path.display()));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed restoring '{}': {e}", path.display()));
    }
    Ok(())
}

fn check_protected_roots(path_str: &str, protected_roots: &[PathBuf]) -> Result<(), Value> {
    if protected_roots.is_empty() {
        return Ok(());
    }
    let candidate = Path::new(path_str);
    for root in protected_roots {
        if guap_table::try_is_inside_root(candidate, root).unwrap_or(true) {
            return Err(json!({
                "code": -32003,
                "message": format!(
                    "SAFETY REFUSAL: path '{path_str}' falls inside protected root '{}' (or could not be safely validated)",
                    root.display()
                )
            }));
        }
    }
    Ok(())
}

fn validate_snapshot_id(snapshot_id: &str) -> bool {
    !snapshot_id.is_empty()
        && snapshot_id.len() <= MAX_SNAPSHOT_ID_LEN
        && !snapshot_id.starts_with('.')
        && !snapshot_id.contains("..")
        && snapshot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn ensure_rollback_dir(dir: &Path) -> std::io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "rollback directory path must not be empty",
        ));
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("rollback directory '{}' must not be a symlink", dir.display()),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("rollback path '{}' is not a directory", dir.display()),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            let meta = fs::symlink_metadata(dir)?;
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("rollback directory '{}' must be a real directory", dir.display()),
                ));
            }
        }
        Err(e) => return Err(e),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }

    Ok(())
}

fn verify_existing_rollback_dir(dir: &Path) -> Result<(), JsonRpcError> {
    let meta = fs::symlink_metadata(dir).map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback directory '{}' is unavailable",
            dir.display()
        ))
    })?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback directory '{}' must be a non-symlink directory",
            dir.display()
        )));
    }
    Ok(())
}

fn rollback_snapshot_path(dir: &Path, snapshot_id: &str) -> Result<PathBuf, JsonRpcError> {
    if !validate_snapshot_id(snapshot_id) {
        return Err(JsonRpcError::policy_denied(
            "SAFETY REFUSAL: invalid rollback snapshot_id",
        ));
    }
    Ok(dir.join(format!("{snapshot_id}{ROLLBACK_FILE_SUFFIX}")))
}

fn persist_snapshot_atomic(dir: &Path, snapshot: &RollbackSnapshot) -> std::io::Result<()> {
    if !validate_snapshot_id(&snapshot.snapshot_id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid rollback snapshot_id",
        ));
    }
    let dir_meta = fs::symlink_metadata(dir)?;
    if is_symlink_or_reparse(&dir_meta) || !dir_meta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("rollback directory '{}' must be a non-symlink directory", dir.display()),
        ));
    }

    let bytes =
        serde_json::to_vec_pretty(snapshot).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if bytes.len() > MAX_ROLLBACK_RECEIPT_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "rollback snapshot '{}' exceeds {} byte limit",
                snapshot.snapshot_id, MAX_ROLLBACK_RECEIPT_BYTES
            ),
        ));
    }

    let seq = ROLLBACK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = dir.join(format!(
        ".{}.{}.{nanos}.{seq}.tmp",
        snapshot.snapshot_id,
        std::process::id()
    ));
    let dst_path = dir.join(format!("{}{ROLLBACK_FILE_SUFFIX}", snapshot.snapshot_id));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        apply_open_no_symlink(&mut opts);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Ok(meta) = fs::symlink_metadata(&dst_path)
        && (is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to overwrite symlink or non-regular rollback file '{}'",
                dst_path.display()
            ),
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, &dst_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn read_verified_snapshot_file(
    dir: &Path,
    snapshot: &RollbackSnapshot,
) -> Result<(PathBuf, RollbackSnapshot), JsonRpcError> {
    verify_existing_rollback_dir(dir)?;
    let path = rollback_snapshot_path(dir, &snapshot.snapshot_id)?;
    let meta = fs::symlink_metadata(&path).map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' was not issued by this server or was already consumed",
            snapshot.snapshot_id
        ))
    })?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' is not a regular file",
            snapshot.snapshot_id
        )));
    }
    if meta.len() > MAX_ROLLBACK_RECEIPT_BYTES as u64 {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' exceeds maximum allowed size",
            snapshot.snapshot_id
        )));
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    apply_open_no_symlink(&mut open_opts);
    let file = open_opts.open(&path).map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' could not be opened",
            snapshot.snapshot_id
        ))
    })?;
    let open_meta = file.metadata().map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' metadata unavailable",
            snapshot.snapshot_id
        ))
    })?;
    if is_symlink_or_reparse(&open_meta)
        || !open_meta.file_type().is_file()
        || !same_file_identity(&meta, &open_meta)
        || open_meta.len() > MAX_ROLLBACK_RECEIPT_BYTES as u64
    {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' is not a valid bounded regular file",
            snapshot.snapshot_id
        )));
    }
    let mut bytes = Vec::new();
    file.take((MAX_ROLLBACK_RECEIPT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            JsonRpcError::policy_denied(format!(
                "SAFETY REFUSAL: rollback snapshot '{}' could not be read",
                snapshot.snapshot_id
            ))
        })?;
    if bytes.len() > MAX_ROLLBACK_RECEIPT_BYTES {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' exceeds maximum allowed size",
            snapshot.snapshot_id
        )));
    }
    let recorded: RollbackSnapshot = serde_json::from_slice(&bytes).map_err(|_| {
        JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' is malformed",
            snapshot.snapshot_id
        ))
    })?;
    if recorded.snapshot_id != snapshot.snapshot_id || recorded != *snapshot {
        return Err(JsonRpcError::policy_denied(format!(
            "SAFETY REFUSAL: rollback snapshot '{}' does not match server-issued state",
            snapshot.snapshot_id
        )));
    }
    Ok((path, recorded))
}

#[derive(Debug, Default)]
struct IssuedSnapshotRegistry {
    entries: BTreeMap<String, RollbackSnapshot>,
    storage_dir: Option<PathBuf>,
}

impl IssuedSnapshotRegistry {
    fn with_dir(dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let dir = dir.into();
        ensure_rollback_dir(&dir)?;
        Ok(Self {
            entries: BTreeMap::new(),
            storage_dir: Some(dir),
        })
    }

    fn record(&mut self, snapshot: RollbackSnapshot) {
        if !snapshot.restorable || !validate_snapshot_id(&snapshot.snapshot_id) {
            return;
        }
        if let Some(ref dir) = self.storage_dir
            && let Err(e) = persist_snapshot_atomic(dir, &snapshot)
        {
            error!(
                snapshot_id = %snapshot.snapshot_id,
                error = %e,
                "Failed persisting live rollback snapshot"
            );
            return;
        }
        self.entries.insert(snapshot.snapshot_id.clone(), snapshot);
    }

    fn verify_and_consume(&mut self, snapshot: &RollbackSnapshot) -> Result<RollbackSnapshot, JsonRpcError> {
        if let Some(ref dir) = self.storage_dir {
            let (path, recorded) = read_verified_snapshot_file(dir, snapshot)?;
            fs::remove_file(&path).map_err(|_| {
                JsonRpcError::policy_denied(format!(
                    "SAFETY REFUSAL: rollback snapshot '{}' could not be consumed or was already used",
                    snapshot.snapshot_id
                ))
            })?;
            self.entries.remove(&snapshot.snapshot_id);
            return Ok(recorded);
        }

        let Some(recorded) = self.entries.get(&snapshot.snapshot_id) else {
            return Err(JsonRpcError::policy_denied(format!(
                "SAFETY REFUSAL: rollback snapshot '{}' was not issued by this server or was modified",
                snapshot.snapshot_id
            )));
        };
        if recorded.snapshot_id != snapshot.snapshot_id || recorded != snapshot {
            return Err(JsonRpcError::policy_denied(format!(
                "SAFETY REFUSAL: rollback snapshot '{}' was not issued by this server or was modified",
                snapshot.snapshot_id
            )));
        }
        Ok(self.entries.remove(&snapshot.snapshot_id).expect("checked above"))
    }
}

static ISSUED_ROLLBACK_SNAPSHOTS: OnceLock<Mutex<IssuedSnapshotRegistry>> = OnceLock::new();

fn issued_snapshots_store() -> &'static Mutex<IssuedSnapshotRegistry> {
    ISSUED_ROLLBACK_SNAPSHOTS.get_or_init(|| Mutex::new(IssuedSnapshotRegistry::default()))
}

fn record_issued_snapshot(registry: &Mutex<IssuedSnapshotRegistry>, snapshot: RollbackSnapshot) {
    let mut guard = registry.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.record(snapshot);
}

fn record_issued_snapshot_from_value(registry: &Mutex<IssuedSnapshotRegistry>, val: &Value) {
    let candidate = val
        .get("rollback_snapshot")
        .or_else(|| val.pointer("/structuredContent/rollback_snapshot"));
    if let Some(snap_val) = candidate
        && let Ok(snap) = serde_json::from_value::<RollbackSnapshot>(snap_val.clone())
    {
        record_issued_snapshot(registry, snap);
    }
}

fn record_issued_snapshot_from_rpc_response(registry: &Mutex<IssuedSnapshotRegistry>, resp: &Value) {
    if resp.get("error").is_some() {
        return;
    }
    let Some(result) = resp.get("result") else {
        return;
    };
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        return;
    }
    if let Some(structured) = result.get("structuredContent") {
        record_issued_snapshot_from_value(registry, structured);
        return;
    }
    if let Some(text) = result.pointer("/content/0/text").and_then(Value::as_str)
        && let Ok(parsed) = serde_json::from_str::<Value>(text)
    {
        record_issued_snapshot_from_value(registry, &parsed);
    }
}

fn verify_and_consume_issued_snapshot(
    registry: &Mutex<IssuedSnapshotRegistry>,
    snapshot: &RollbackSnapshot,
) -> Result<RollbackSnapshot, JsonRpcError> {
    let mut guard = registry.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.verify_and_consume(snapshot)
}

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const SERVER_NAME: &str = "android2rust-mcp";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const WPD_TOOL_NAMES: &[&str] = &[
    "android2rust_wpd_devices",
    "android2rust_mobile_file_search",
    "android2rust_wpd_delete",
];

const LEGACY_TOOL_NAMES: &[&str] = &[
    "android2rust_environment",
    "android2rust_presets",
    "android2rust_build_command",
    "android2rust_parse_command",
    "android2rust_decode_status",
    "android2rust_profiles",
    "android2rust_inspect_artifact",
    "android2rust_dry_run",
    "android2rust_run",
    "android2rust_report",
];

fn get_legacy_tools_manifest() -> Value {
    json!([
        {
            "name": "android2rust_environment",
            "description": "Detect host OS, adb and fastboot binary availability, versions, and configuration directory.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "android2rust_presets",
            "description": "List all 8 built-in ADB, Fastboot, and offline Android forensic inspection presets.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "android2rust_build_command",
            "description": "Build a validated ADB/Fastboot/Forensics command line plus optional .a2r, .bat, .ps1, .sh, and schtasks commands.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job": { "type": "object", "description": "Optional full AndroidJob JSON object" },
                    "command": { "type": "string", "description": "Optional raw adb or fastboot command-line string" },
                    "op": { "type": "string", "description": "Optional operation slug (e.g. devices, install, pull, fastboot-flash, inspect)" },
                    "preset": { "type": "string", "description": "Optional built-in preset ID or name" },
                    "source": { "type": "string", "description": "Local file/artifact/APK/image or remote pull path" },
                    "target": { "type": "string", "description": "Destination path, package ID, partition, or shell cmd" },
                    "serial": { "type": "string", "description": "Target Android device serial (-s)" },
                    "slot": { "type": "string", "description": "Optional Fastboot A/B slot (--slot a | b | all)" },
                    "dry_run": { "type": "boolean", "description": "Enable non-destructive dry-run mode" },
                    "include_scripts": { "type": "boolean", "description": "Include .a2r, .bat, .ps1, and .sh outputs" },
                    "task_name": { "type": "string", "description": "Optional Task Scheduler task name to generate schtasks command" },
                    "cadence": { "type": "string", "description": "Schedule cadence: daily, weekly, hourly, onstart, onlogon" },
                    "days": { "type": "string", "description": "Optional weekly schedule days (* or MON..SUN)" },
                    "start_time": { "type": "string", "description": "HH:MM start time (default 02:00)" }
                }
            }
        },
        {
            "name": "android2rust_parse_command",
            "description": "Parse a raw adb/fastboot command line or an .a2r recipe file path into a structured AndroidJob and validation diagnostics.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Raw adb or fastboot command-line string" },
                    "recipe_path": { "type": "string", "description": "Path to an .a2r Android2Rust recipe file" }
                }
            }
        },
        {
            "name": "android2rust_decode_status",
            "description": "Decode an Android/ADB/Fastboot exit code or status string (e.g., INSTALL_FAILED_*, DEVICE_UNAUTHORIZED, FASTBOOT_LOCKED).",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "code": { "type": ["string", "integer"], "description": "Exit code integer or status string" }
                },
                "required": ["code"]
            }
        },
        {
            "name": "android2rust_profiles",
            "description": "Manage saved persistent Android2Rust job profiles (list, get, save, delete). Mutating actions (save, delete) require AllowMutating policy and confirm_destructive=true.",
            "annotations": { "readOnlyHint": false, "destructiveHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "get", "save", "delete"] },
                    "name": { "type": "string", "description": "Profile name or ID" },
                    "description": { "type": "string", "description": "Profile description for save" },
                    "job": { "type": "object", "description": "AndroidJob JSON object for save" },
                    "store_dir": { "type": "string", "description": "Optional custom profile storage directory" },
                    "dry_run": { "type": "boolean", "description": "Preview mutating profile action without modifying disk" },
                    "confirm_destructive": { "type": "boolean", "description": "Must be true for save/delete under AllowMutating policy" }
                },
                "required": ["action"]
            }
        },
        {
            "name": "android2rust_inspect_artifact",
            "description": "Run pure-Rust offline forensic inspection on a local .apk, .ab (optionally decrypted), SQLite .db, ABX, bugreport .zip, XML, directory, or log dump.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Local path to artifact or extracted Android directory" },
                    "max_entries": { "type": "integer", "description": "Maximum entries to emit (default 2000)" },
                    "ab_password": { "type": "string", "description": "Optional passphrase to lawfully decrypt encrypted .ab backup payloads" },
                    "case_id": { "type": "string", "description": "Optional case identifier for chain-of-custody metadata" },
                    "evidence_id": { "type": "string", "description": "Optional evidence/exhibit identifier" },
                    "examiner": { "type": "string", "description": "Optional examiner name" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "android2rust_dry_run",
            "description": "Run a safe non-destructive pre-flight simulation (plus local artifact verification) without modifying connected Android devices.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job": { "type": "object" },
                    "op": { "type": "string", "description": "Optional operation slug (e.g. devices, install, pull, fastboot-flash, inspect)" },
                    "command": { "type": "string" },
                    "source": { "type": "string" },
                    "target": { "type": "string" },
                    "serial": { "type": "string" },
                    "slot": { "type": "string", "description": "Optional Fastboot A/B slot (--slot a | b | all)" },
                    "preset": { "type": "string" },
                    "ab_password": { "type": "string", "description": "Optional passphrase for encrypted .ab pre-verification" },
                    "case_id": { "type": "string", "description": "Optional case identifier for chain-of-custody metadata" },
                    "evidence_id": { "type": "string", "description": "Optional evidence/exhibit identifier" },
                    "examiner": { "type": "string", "description": "Optional examiner name" }
                }
            }
        },
        {
            "name": "android2rust_run",
            "description": "Execute an ADB, Fastboot, or forensic job. Mutating tool: requires AllowMutating policy and confirm_destructive=true (or dry_run=true preview).",
            "annotations": { "readOnlyHint": false, "destructiveHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job": { "type": "object" },
                    "op": { "type": "string", "description": "Optional operation slug (e.g. devices, install, pull, fastboot-flash, inspect)" },
                    "command": { "type": "string" },
                    "source": { "type": "string" },
                    "target": { "type": "string" },
                    "serial": { "type": "string" },
                    "slot": { "type": "string", "description": "Optional Fastboot A/B slot (--slot a | b | all)" },
                    "preset": { "type": "string" },
                    "ab_password": { "type": "string", "description": "Optional passphrase for encrypted .ab inspection" },
                    "case_id": { "type": "string", "description": "Optional case identifier for chain-of-custody metadata" },
                    "evidence_id": { "type": "string", "description": "Optional evidence/exhibit identifier" },
                    "examiner": { "type": "string", "description": "Optional examiner name" },
                    "dry_run": { "type": "boolean", "description": "Preview command plan without live execution" },
                    "confirm_destructive": { "type": "boolean", "description": "Explicitly confirm live/destructive ADB/Fastboot execution under AllowMutating policy" }
                }
            }
        },
        {
            "name": "android2rust_report",
            "description": "Generate an air-gapped offline HTML, JSON, Markdown, or timeline audit report on disk from an artifact, log file, or dry-run job. Requires AllowMutating policy and confirm_destructive=true.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "log_path": { "type": "string", "description": "Path to existing log file or Android artifact (.apk/.ab/.db/ABX/bugreport .zip/.xml)" },
                    "output": { "type": "string", "description": "Output file path or directory when format is 'all'" },
                    "format": { "type": "string", "description": "html, json, markdown, timeline-csv, timeline-jsonl, or all" },
                    "timeline_output": { "type": "string", "description": "Optional secondary output file for chronological CSV or JSONL timeline export" },
                    "max_entries": { "type": "integer", "minimum": 0, "description": "Maximum forensic entries to emit (default 2000)" },
                    "ab_password": { "type": "string", "description": "Optional passphrase for encrypted .ab backups" },
                    "case_id": { "type": "string", "description": "Optional case identifier for chain-of-custody header" },
                    "evidence_id": { "type": "string", "description": "Optional evidence identifier" },
                    "examiner": { "type": "string", "description": "Optional examiner name" },
                    "job": { "type": "object", "description": "Optional job to dry-run if log_path is omitted" },
                    "op": { "type": "string", "description": "Optional operation slug (e.g. devices, install, pull, fastboot-flash, inspect)" },
                    "command": { "type": "string", "description": "Optional raw adb or fastboot command-line string" },
                    "preset": { "type": "string", "description": "Optional built-in preset ID or name" },
                    "source": { "type": "string" },
                    "target": { "type": "string" },
                    "serial": { "type": "string", "description": "Target Android device serial (-s)" },
                    "slot": { "type": "string", "description": "Optional Fastboot A/B slot (--slot a | b | all)" },
                    "dry_run": { "type": "boolean", "description": "Preview report plan without writing files" },
                    "confirm_destructive": { "type": "boolean", "description": "Must be true to write report files under AllowMutating policy" }
                },
                "required": ["output"]
            }
        }
    ])
}

mod wpd_actions;
pub use wpd_actions::build_wpd_registry;
#[allow(unused_imports)]
use wpd_actions::*;

pub fn get_tools_manifest() -> Value {
    let mut list = get_legacy_tools_manifest().as_array().cloned().unwrap_or_default();
    if let Value::Array(wpd_tools) = build_wpd_registry(PolicyMode::ReadOnlyOnly).list_tools() {
        list.extend(wpd_tools);
    }
    Value::Array(list)
}

fn resolve_job_from_args(args: &Value) -> Result<AndroidJob, String> {
    let mut job = if args.get("job").is_some_and(Value::is_object) {
        serde_json::from_value::<AndroidJob>(args["job"].clone()).map_err(|e| format!("Invalid job JSON: {e}"))?
    } else if let Some(cmd) = args["command"].as_str() {
        parse_command_line(cmd).job
    } else if let Some(preset_name) = args["preset"].as_str() {
        find_preset(preset_name)
            .ok_or_else(|| format!("Unknown preset: {preset_name}"))?
            .job
    } else {
        AndroidJob::default()
    };

    if let Some(op_slug) = args["op"].as_str()
        && !op_slug.trim().is_empty()
    {
        let op = AndroidOperation::from_slug(op_slug).ok_or_else(|| format!("Unknown operation slug: {op_slug}"))?;
        job.operation = op;
        job.tool = op.default_tool();
    }
    if let Some(src) = args["source"].as_str()
        && !src.trim().is_empty()
    {
        job.source_path = src.trim().to_string();
    }
    if let Some(dst) = args["target"].as_str()
        && !dst.trim().is_empty()
    {
        job.target_path = dst.trim().to_string();
        if job.tool == ToolFamily::Fastboot {
            job.fastboot_opts.partition = dst.trim().to_string();
        }
    }
    if let Some(serial) = args["serial"].as_str()
        && !serial.trim().is_empty()
    {
        job.serial = serial.trim().to_string();
    }
    if let Some(slot) = args["slot"].as_str()
        && !slot.trim().is_empty()
    {
        job.fastboot_opts.slot = Some(slot.trim().to_string());
    }
    if let Some(dry) = args["dry_run"].as_bool()
        && dry
    {
        job = job.with_dry_run();
    }
    Ok(job)
}

pub fn call_tool(name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "android2rust_environment" => {
            let env = detect_environment();
            serde_json::to_value(env).map_err(|e| e.to_string())
        }
        "android2rust_presets" => {
            let presets = builtin_presets();
            serde_json::to_value(presets).map_err(|e| e.to_string())
        }
        "android2rust_build_command" => {
            let job = resolve_job_from_args(args)?;
            let findings = validate_job(&job);
            let cmd = format_command_line(&job);
            let (bin, argv) = build_args(&job);
            let include_scripts = args["include_scripts"].as_bool().unwrap_or(false);
            let recipe = include_scripts.then(|| serialize_recipe(&job));
            let bat = include_scripts.then(|| build_batch_script(&job));
            let ps1 = include_scripts.then(|| build_powershell_script(&job));
            let sh = include_scripts.then(|| build_shell_script(&job));
            let schtasks = match args["task_name"].as_str() {
                Some(tn) => {
                    let cadence = match args["cadence"]
                        .as_str()
                        .unwrap_or("daily")
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "weekly" => ScheduleCadence::Weekly,
                        "hourly" => ScheduleCadence::Hourly,
                        "onstart" => ScheduleCadence::OnStart,
                        "onlogon" => ScheduleCadence::OnLogon,
                        _ => ScheduleCadence::Daily,
                    };
                    let spec = ScheduleSpec {
                        cadence,
                        start_time: args["start_time"].as_str().unwrap_or("02:00").to_string(),
                        days: args["days"].as_str().map(str::to_string),
                        run_highest: true,
                    };
                    Some(try_build_schtasks_command(tn, &cmd, &spec)?)
                }
                None => None,
            };

            Ok(json!({
                "binary": bin,
                "command_line": cmd,
                "args": argv,
                "destructive": job.is_destructive(),
                "destructive_reasons": job.destructive_reasons(),
                "findings": findings,
                "job": job,
                "recipe": recipe,
                "batch_script": bat,
                "powershell_script": ps1,
                "shell_script": sh,
                "schtasks": schtasks,
            }))
        }
        "android2rust_parse_command" => {
            if let Some(recipe_path) = args["recipe_path"].as_str() {
                const MAX_RECIPE_BYTES: usize = 4 * 1024 * 1024;
                let file = std::fs::File::open(recipe_path)
                    .map_err(|e| format!("Failed reading .a2r recipe '{recipe_path}': {e}"))?;
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(
                    &mut std::io::Read::take(file, (MAX_RECIPE_BYTES + 1) as u64),
                    &mut bytes,
                )
                .map_err(|e| format!("Failed reading .a2r recipe '{recipe_path}': {e}"))?;
                if bytes.len() > MAX_RECIPE_BYTES {
                    return Err(format!(
                        ".a2r recipe '{recipe_path}' exceeds maximum allowed size ({} MiB).",
                        MAX_RECIPE_BYTES / (1024 * 1024)
                    ));
                }
                let (job, warnings) = parse_recipe(&bytes).map_err(|e| e.to_string())?;
                let findings = validate_job(&job);
                return Ok(json!({
                    "command_line": format_command_line(&job),
                    "warnings": warnings,
                    "findings": findings,
                    "job": job,
                }));
            }
            let raw = args["command"]
                .as_str()
                .ok_or("Provide either 'command' or 'recipe_path'")?;
            let parsed = parse_command_line(raw);
            let findings = validate_job(&parsed.job);
            Ok(json!({
                "command_line": format_command_line(&parsed.job),
                "unrecognized_tokens": parsed.unrecognized_tokens,
                "findings": findings,
                "job": parsed.job,
            }))
        }
        "android2rust_decode_status" => {
            let code_str = args["code"]
                .as_str()
                .map(str::to_string)
                .or_else(|| args["code"].as_i64().map(|n| n.to_string()))
                .ok_or("Missing required 'code'")?;
            let info = decode_status_code(&code_str);
            serde_json::to_value(info).map_err(|e| e.to_string())
        }
        "android2rust_profiles" => {
            let action = args["action"].as_str().ok_or("Missing required string 'action'")?;
            let store = match args["store_dir"].as_str() {
                Some(dir) if !dir.trim().is_empty() => ProfileStore::with_dir(dir),
                _ => ProfileStore::default_store(),
            };
            match action {
                "list" => {
                    let profiles = store.load_profiles().map_err(|e| e.to_string())?;
                    serde_json::to_value(profiles).map_err(|e| e.to_string())
                }
                "get" => {
                    let name = args["name"].as_str().ok_or("Missing 'name' for get")?;
                    let profile = store
                        .find_profile(name)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("Profile not found: {name}"))?;
                    serde_json::to_value(profile).map_err(|e| e.to_string())
                }
                "save" => {
                    let name = args["name"].as_str().ok_or("Missing 'name' for save")?;
                    let desc = args["description"].as_str().unwrap_or("");
                    let job = if args.get("job").is_some_and(Value::is_object) {
                        serde_json::from_value::<AndroidJob>(args["job"].clone())
                            .map_err(|e| format!("Invalid job JSON: {e}"))?
                    } else {
                        AndroidJob::default()
                    };
                    let snapshot = build_profiles_rollback_snapshot(&store, "save", name)?;
                    let profiles = store.upsert_profile(name, desc, job).map_err(|e| e.to_string())?;
                    Ok(json!({
                        "profiles": profiles,
                        "rollback_snapshot": snapshot,
                    }))
                }
                "delete" => {
                    let name = args["name"].as_str().ok_or("Missing 'name' for delete")?;
                    let snapshot = build_profiles_rollback_snapshot(&store, "delete", name)?;
                    let (removed, profiles) = store.delete_profile(name).map_err(|e| e.to_string())?;
                    Ok(json!({
                        "removed": removed,
                        "profiles": profiles,
                        "rollback_snapshot": snapshot,
                    }))
                }
                other => Err(format!("Unsupported profiles action: {other}")),
            }
        }
        "android2rust_inspect_artifact" => {
            let path_str = args["path"].as_str().ok_or("Missing required string 'path'")?;
            let opts = forensic_opts_from_args(args);
            let report = inspect_artifact(Path::new(path_str), &opts).map_err(|e| e.to_string())?;
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        "android2rust_dry_run" => {
            let mut job = resolve_job_from_args(args)?.with_dry_run();
            merge_forensic_args(&mut job, args);
            let errors: Vec<_> = validate_job(&job)
                .into_iter()
                .filter(|f| f.severity == ValidationSeverity::Error)
                .collect();
            if !errors.is_empty() {
                return Err(format!(
                    "Job validation errors prevented dry-run: {}",
                    serde_json::to_string(&errors).unwrap_or_default()
                ));
            }
            let res = run_job_blocking(&job, None, &CancelToken::new()).map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "android2rust_run" => {
            let mut job = resolve_job_from_args(args)?;
            merge_forensic_args(&mut job, args);
            let errors: Vec<_> = validate_job(&job)
                .into_iter()
                .filter(|f| f.severity == ValidationSeverity::Error)
                .collect();
            if !errors.is_empty() {
                return Err(format!(
                    "Job validation errors prevented execution: {}",
                    serde_json::to_string(&errors).unwrap_or_default()
                ));
            }
            let confirm_destructive = args["confirm_destructive"].as_bool().unwrap_or(false);
            if !job.dry_run && job.is_destructive() && !confirm_destructive {
                let reasons = job.destructive_reasons().join(", ");
                return Err(format!(
                    "SAFETY REFUSAL: Job includes destructive operation(s) ({reasons}). Re-run with android2rust_dry_run first or set confirm_destructive=true."
                ));
            }
            let res = run_job_blocking(&job, None, &CancelToken::new()).map_err(|e| e.to_string())?;
            let target_label = if !res.destination.is_empty() {
                res.destination.clone()
            } else if !res.source.is_empty() {
                res.source.clone()
            } else {
                res.command_line.clone()
            };
            let snapshot = RollbackSnapshot::non_restorable(
                "android2rust_run",
                target_label,
                json!({
                    "command_line": res.command_line,
                    "dry_run": res.dry_run,
                    "exit_code": res.exit_code,
                }),
                "ADB/Fastboot command execution is not automatically reversible",
            );
            let mut val = serde_json::to_value(res).map_err(|e| e.to_string())?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "rollback_snapshot".to_string(),
                    serde_json::to_value(snapshot).map_err(|e| e.to_string())?,
                );
            }
            Ok(val)
        }
        "android2rust_report" => {
            let out_str = args["output"].as_str().ok_or("Missing required string 'output'")?;
            let fmt_str = args["format"].as_str().unwrap_or("html");
            let format = ReportFormat::parse(fmt_str).map_err(|e| e.to_string())?;
            let opts = forensic_opts_from_args(args);

            let result = if let Some(log_path) = args["log_path"].as_str() {
                parse_log_file_with_options(Path::new(log_path), opts).map_err(|e| e.to_string())?
            } else {
                let mut job = resolve_job_from_args(args)?;
                merge_forensic_args(&mut job, args);
                if job.operation != AndroidOperation::InspectArtifact {
                    job = job.with_dry_run();
                }
                let errors: Vec<_> = validate_job(&job)
                    .into_iter()
                    .filter(|f| f.severity == ValidationSeverity::Error)
                    .collect();
                if !errors.is_empty() {
                    return Err(format!(
                        "Job validation errors prevented report generation: {}",
                        serde_json::to_string(&errors).unwrap_or_default()
                    ));
                }
                run_job_blocking(&job, None, &CancelToken::new()).map_err(|e| e.to_string())?
            };

            let tl_opt = args["timeline_output"].as_str().filter(|s| !s.trim().is_empty());
            let snapshot = build_report_rollback_snapshot(out_str, format, tl_opt, false);
            let written = write_report(&result, format, Path::new(out_str)).map_err(|e| e.to_string())?;
            let timeline_written = if let Some(tl_str) = tl_opt {
                Some(write_timeline(&result, Path::new(tl_str)).map_err(|e| e.to_string())?)
            } else {
                None
            };
            Ok(json!({
                "status": "success",
                "files_written": written,
                "timeline_written": timeline_written,
                "exit_code": result.exit_code,
                "log_sha256": result.log_sha256,
                "log_sha512": result.log_sha512,
                "rollback_snapshot": snapshot,
            }))
        }
        other => Err(format!("Unknown android2rust MCP tool: {other}")),
    }
}

fn forensic_opts_from_args(args: &Value) -> ForensicOptions {
    let mut opts = ForensicOptions::default();
    if let Some(m) = args["max_entries"].as_u64() {
        opts.max_entries = usize::try_from(m)
            .unwrap_or(MAX_FORENSIC_ENTRIES)
            .min(MAX_FORENSIC_ENTRIES);
    }
    opts.case_meta = CaseMetadata {
        case_id: args["case_id"].as_str().map(str::to_string),
        evidence_id: args["evidence_id"].as_str().map(str::to_string),
        examiner: args["examiner"].as_str().map(str::to_string),
    };
    opts.ab_password = args["ab_password"]
        .as_str()
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("ANDROID2RUST_AB_PASSWORD").ok().filter(|s| !s.is_empty()));
    opts
}

fn merge_forensic_args(job: &mut AndroidJob, args: &Value) {
    if let Some(cid) = args["case_id"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        job.forensic_opts.case_meta.case_id = Some(cid.to_string());
    }
    if let Some(eid) = args["evidence_id"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        job.forensic_opts.case_meta.evidence_id = Some(eid.to_string());
    }
    if let Some(ex) = args["examiner"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        job.forensic_opts.case_meta.examiner = Some(ex.to_string());
    }
    if let Some(pw) = args["ab_password"]
        .as_str()
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("ANDROID2RUST_AB_PASSWORD").ok().filter(|s| !s.is_empty()))
    {
        job.forensic_opts.ab_password = Some(pw);
    }
}

fn is_legacy_mutating_call(tool_name: &str, args: &Value) -> bool {
    match tool_name {
        "android2rust_run" | "android2rust_report" => true,
        "android2rust_profiles" => matches!(args["action"].as_str(), Some("save" | "delete")),
        _ => false,
    }
}

fn ensure_legacy_schema_properties(schema: &mut Value, is_mutating: bool) {
    let Some(obj) = schema.as_object_mut() else {
        return;
    };
    let props = obj.entry("properties").or_insert_with(|| Value::Object(Map::new()));
    let Some(props_map) = props.as_object_mut() else {
        return;
    };
    props_map.entry("dry_run").or_insert_with(|| {
        json!({
            "type": "boolean",
            "description": "Preview action without applying changes"
        })
    });
    if is_mutating {
        props_map.entry("confirm_destructive").or_insert_with(|| {
            json!({
                "type": "boolean",
                "description": "Must be true to permit mutating or destructive execution"
            })
        });
    }
}

fn legacy_tool_input_schema(tool_name: &str, is_mutating: bool) -> Option<Value> {
    let manifest = get_legacy_tools_manifest();
    let arr = manifest.as_array()?;
    let mut schema = arr
        .iter()
        .find(|t| t["name"].as_str() == Some(tool_name))?
        .get("inputSchema")?
        .clone();
    ensure_legacy_schema_properties(&mut schema, is_mutating);
    Some(schema)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("invalid hex byte length".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let s = std::str::from_utf8(chunk).map_err(|e| format!("invalid hex string: {e}"))?;
        let val = u8::from_str_radix(s, 16).map_err(|e| format!("invalid hex byte '{s}': {e}"))?;
        out.push(val);
    }
    Ok(out)
}

fn read_prior_bytes_hex(path: &Path) -> (Option<String>, bool) {
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_ROLLBACK_FILE_BYTES as u64 => (None, true),
        Ok(_) => match std::fs::read(path) {
            Ok(bytes) => (Some(encode_hex_lower(&bytes)), false),
            Err(_) => (None, true),
        },
        Err(_) => (None, true),
    }
}

fn capture_path_state(kind: &str, path: &Path, include_bytes: bool) -> (Value, bool) {
    if path.is_file() {
        let (hex, non_restorable) = if include_bytes {
            read_prior_bytes_hex(path)
        } else {
            (None, true)
        };
        (
            json!({
                "kind": kind,
                "path": path.display().to_string(),
                "existed_before": true,
                "prior_bytes_hex": hex,
            }),
            non_restorable,
        )
    } else if path.exists() {
        (
            json!({
                "kind": kind,
                "path": path.display().to_string(),
                "existed_before": true,
                "prior_bytes_hex": Value::Null,
            }),
            true,
        )
    } else {
        (
            json!({
                "kind": kind,
                "path": path.display().to_string(),
                "existed_before": false,
                "prior_bytes_hex": Value::Null,
            }),
            false,
        )
    }
}

fn apply_file_entries_rollback(files: &[Value]) -> Result<(Vec<String>, Vec<String>), String> {
    let mut deleted = Vec::new();
    let mut restored = Vec::new();
    for item in files {
        let path_str = item
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "rollback file entry missing 'path'".to_string())?;
        let existed_before = item.get("existed_before").and_then(Value::as_bool).unwrap_or(false);
        let path = Path::new(path_str);
        if existed_before {
            let hex = item
                .get("prior_bytes_hex")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing prior_bytes_hex for pre-existing file '{path_str}'"))?;
            let bytes = decode_hex(hex)?;
            write_bytes_atomic_no_symlink(path, &bytes)?;
            restored.push(path_str.to_string());
        } else if let Ok(meta) = fs::symlink_metadata(path) {
            if is_symlink_or_reparse(&meta) || meta.file_type().is_file() {
                fs::remove_file(path).map_err(|e| format!("failed removing created file '{path_str}': {e}"))?;
                deleted.push(path_str.to_string());
            } else {
                return Err(format!(
                    "refusing to remove non-regular path '{path_str}' during rollback"
                ));
            }
        }
    }
    Ok((deleted, restored))
}

fn prune_empty_dirs_under(root: &Path, remove_root_if_empty: bool) {
    if !root.is_dir() {
        return;
    }
    let mut dirs = Vec::new();
    collect_subdirs_postorder(root, &mut dirs);
    for d in dirs {
        let _ = std::fs::remove_dir(&d);
    }
    if remove_root_if_empty {
        let _ = std::fs::remove_dir(root);
    }
}

fn collect_subdirs_postorder(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_subdirs_postorder(&path, out);
            out.push(path);
        }
    }
}

fn build_profiles_rollback_snapshot(
    store: &ProfileStore,
    operation: &str,
    name: &str,
) -> Result<RollbackSnapshot, String> {
    let prior = store.find_profile(name).map_err(|e| e.to_string())?;
    let profiles_file_existed = store.profiles_path().is_file();
    let store_dir_existed = store.root_dir().is_dir();
    let restorable = match operation {
        "save" => true,
        "delete" => prior.is_some(),
        _ => false,
    };
    let hint = match operation {
        "save" if prior.is_some() => format!("Restore previous definition of profile '{name}'"),
        "save" => format!("Remove newly created profile '{name}'"),
        "delete" if prior.is_some() => format!("Restore deleted profile '{name}'"),
        _ => format!("No-op: profile '{name}' did not exist before delete"),
    };
    Ok(RollbackSnapshot::new(
        "android2rust_profiles",
        name,
        json!({
            "operation": operation,
            "store_dir": store.root_dir().display().to_string(),
            "store_dir_existed": store_dir_existed,
            "profiles_path": store.profiles_path().display().to_string(),
            "profiles_file_existed": profiles_file_existed,
            "name": name,
            "existed": prior.is_some(),
            "previous_profile": prior,
        }),
        hint,
        restorable,
    ))
}

fn planned_report_output_paths(out_str: &str, format: ReportFormat, timeline_output: Option<&str>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let output = Path::new(out_str);
    match format {
        ReportFormat::All => {
            let dir = if output.extension().is_some() {
                output.parent().unwrap_or_else(|| Path::new("."))
            } else {
                output
            };
            let stem = output
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|_| output.extension().is_some())
                .unwrap_or("android2rust_report");
            paths.push(dir.join(format!("{stem}.html")));
            paths.push(dir.join(format!("{stem}.json")));
            paths.push(dir.join(format!("{stem}.md")));
        }
        _ => paths.push(output.to_path_buf()),
    }
    if let Some(tl) = timeline_output.map(str::trim).filter(|s| !s.is_empty()) {
        paths.push(PathBuf::from(tl));
    }
    paths
}

fn collect_missing_parent_dirs(paths: &[PathBuf]) -> Vec<String> {
    let mut missing = BTreeSet::new();
    for p in paths {
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            let mut cur = parent;
            while !cur.as_os_str().is_empty() && !cur.exists() {
                missing.insert(cur.display().to_string());
                match cur.parent() {
                    Some(next) if next != cur => cur = next,
                    _ => break,
                }
            }
        }
    }
    let mut list: Vec<String> = missing.into_iter().collect();
    list.sort_by_key(|b| std::cmp::Reverse(b.len()));
    list
}

fn build_report_rollback_snapshot(
    out_str: &str,
    format: ReportFormat,
    timeline_output: Option<&str>,
    dry_run_preview: bool,
) -> RollbackSnapshot {
    let paths = planned_report_output_paths(out_str, format, timeline_output);
    let missing_dirs = collect_missing_parent_dirs(&paths);
    let mut file_snaps = Vec::with_capacity(paths.len());
    let mut any_non_restorable = false;
    for p in &paths {
        let (snap, non_restorable) = capture_path_state("report", p, !dry_run_preview);
        if non_restorable {
            any_non_restorable = true;
        }
        file_snaps.push(snap);
    }
    let hint = if dry_run_preview && any_non_restorable {
        "Dry-run preview omitted prior file contents for pre-existing target(s)"
    } else {
        "Remove newly written report/timeline files and restore any overwritten files"
    };
    RollbackSnapshot::new(
        "android2rust_report",
        out_str,
        json!({
            "dry_run_preview": dry_run_preview,
            "files": file_snaps,
            "missing_dirs": missing_dirs,
        }),
        hint,
        !any_non_restorable,
    )
}

fn parse_optional_bool_param(obj: &Map<String, Value>, field: &str) -> Result<bool, JsonRpcError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(JsonRpcError::invalid_params(format!("'{field}' must be a boolean"))),
    }
}

fn rollback_legacy_tool(snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, JsonRpcError> {
    match snapshot.action.as_str() {
        "android2rust_profiles" => {
            let op = snapshot
                .before_state
                .get("operation")
                .and_then(Value::as_str)
                .ok_or_else(|| JsonRpcError::invalid_params("profiles snapshot missing 'operation'"))?;
            let store_dir = snapshot
                .before_state
                .get("store_dir")
                .and_then(Value::as_str)
                .ok_or_else(|| JsonRpcError::invalid_params("profiles snapshot missing 'store_dir'"))?;
            let name = snapshot
                .before_state
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| JsonRpcError::invalid_params("profiles snapshot missing 'name'"))?;
            let existed = snapshot
                .before_state
                .get("existed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let profiles_file_existed = snapshot
                .before_state
                .get("profiles_file_existed")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let store_dir_existed = snapshot
                .before_state
                .get("store_dir_existed")
                .and_then(Value::as_bool)
                .unwrap_or(true);

            if !matches!(op, "save" | "delete") {
                return Err(JsonRpcError::invalid_params(format!(
                    "unsupported profiles rollback operation '{op}'"
                )));
            }
            if dry_run {
                return Ok(json!({
                    "rolled_back": false,
                    "dry_run": true,
                    "action": "android2rust_profiles",
                    "operation": op,
                    "name": name,
                    "will_restore_prior": existed,
                }));
            }

            let store = ProfileStore::with_dir(store_dir);
            match op {
                "save" => {
                    if existed {
                        let prev_val = snapshot
                            .before_state
                            .get("previous_profile")
                            .filter(|v| !v.is_null())
                            .ok_or_else(|| {
                                JsonRpcError::invalid_params("profiles snapshot missing 'previous_profile'")
                            })?;
                        let prev: SavedProfile = serde_json::from_value(prev_val.clone()).map_err(|e| {
                            JsonRpcError::invalid_params(format!("invalid 'previous_profile' in snapshot: {e}"))
                        })?;
                        let mut list = store
                            .load_profiles()
                            .map_err(|e| JsonRpcError::internal_error(e.to_string()))?;
                        list.retain(|p| !p.id.eq_ignore_ascii_case(&prev.id) && !p.name.eq_ignore_ascii_case(name));
                        list.push(prev);
                        list.sort_by_key(|a| a.name.to_ascii_lowercase());
                        store
                            .save_profiles(&list)
                            .map_err(|e| JsonRpcError::internal_error(e.to_string()))?;
                    } else {
                        let (_, remaining) = store
                            .delete_profile(name)
                            .map_err(|e| JsonRpcError::internal_error(e.to_string()))?;
                        if remaining.is_empty() && !profiles_file_existed {
                            let _ = std::fs::remove_file(store.profiles_path());
                            if !store_dir_existed {
                                let _ = std::fs::remove_dir(store.root_dir());
                            }
                        }
                    }
                }
                "delete" => {
                    if !existed {
                        return Err(JsonRpcError::invalid_params(
                            "profiles delete snapshot has existed=false and cannot restore a missing profile",
                        ));
                    }
                    let prev_val = snapshot
                        .before_state
                        .get("previous_profile")
                        .filter(|v| !v.is_null())
                        .ok_or_else(|| JsonRpcError::invalid_params("profiles snapshot missing 'previous_profile'"))?;
                    let prev: SavedProfile = serde_json::from_value(prev_val.clone()).map_err(|e| {
                        JsonRpcError::invalid_params(format!("invalid 'previous_profile' in snapshot: {e}"))
                    })?;
                    let mut list = store
                        .load_profiles()
                        .map_err(|e| JsonRpcError::internal_error(e.to_string()))?;
                    list.retain(|p| !p.id.eq_ignore_ascii_case(&prev.id) && !p.name.eq_ignore_ascii_case(name));
                    list.push(prev);
                    list.sort_by_key(|a| a.name.to_ascii_lowercase());
                    store
                        .save_profiles(&list)
                        .map_err(|e| JsonRpcError::internal_error(e.to_string()))?;
                }
                _ => unreachable!(),
            }

            Ok(json!({
                "rolled_back": true,
                "dry_run": false,
                "action": "android2rust_profiles",
                "operation": op,
                "name": name,
                "restored_prior": existed,
            }))
        }
        "android2rust_report" => {
            let files = snapshot
                .before_state
                .get("files")
                .and_then(Value::as_array)
                .ok_or_else(|| JsonRpcError::invalid_params("report snapshot missing 'files' array"))?;
            if dry_run {
                let mut to_delete = Vec::new();
                let mut to_restore = Vec::new();
                for item in files {
                    let path = item
                        .get("path")
                        .and_then(Value::as_str)
                        .ok_or_else(|| JsonRpcError::invalid_params("report file entry missing 'path'"))?;
                    if item.get("existed_before").and_then(Value::as_bool).unwrap_or(false) {
                        to_restore.push(path.to_string());
                    } else {
                        to_delete.push(path.to_string());
                    }
                }
                return Ok(json!({
                    "rolled_back": false,
                    "dry_run": true,
                    "action": "android2rust_report",
                    "files_to_delete": to_delete,
                    "files_to_restore": to_restore,
                }));
            }

            let (deleted_files, restored_files) =
                apply_file_entries_rollback(files).map_err(JsonRpcError::internal_error)?;
            if let Some(missing_dirs) = snapshot.before_state.get("missing_dirs").and_then(Value::as_array) {
                for d in missing_dirs.iter().filter_map(Value::as_str) {
                    let _ = std::fs::remove_dir(Path::new(d));
                }
            }
            Ok(json!({
                "rolled_back": true,
                "dry_run": false,
                "action": "android2rust_report",
                "deleted_files": deleted_files,
                "restored_files": restored_files,
            }))
        }
        other => Err(JsonRpcError::internal_error(format!(
            "action '{other}' does not implement automated rollback"
        ))),
    }
}

fn enforce_legacy_policy(tool_name: &str, args: &Value, policy: PolicyMode) -> Result<(), Value> {
    let is_mutating_call = is_legacy_mutating_call(tool_name, args);
    if !is_mutating_call {
        return Ok(());
    }
    let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
    match policy {
        PolicyMode::ReadOnlyOnly => Err(json!({
            "code": -32003,
            "message": format!("SAFETY REFUSAL: tool '{tool_name}' is mutating and blocked under ReadOnlyOnly policy")
        })),
        PolicyMode::DryRunOnly => {
            if dry_run {
                Ok(())
            } else {
                Err(json!({
                    "code": -32003,
                    "message": format!("SAFETY REFUSAL: tool '{tool_name}' requires dry_run=true under DryRunOnly policy")
                }))
            }
        }
        PolicyMode::AllowMutating => {
            if dry_run {
                return Ok(());
            }
            if args
                .get("confirm_destructive")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                Ok(())
            } else {
                Err(json!({
                    "code": -32003,
                    "message": format!("SAFETY REFUSAL: tool '{tool_name}' requires confirm_destructive=true under AllowMutating policy")
                }))
            }
        }
    }
}

fn has_non_empty_string_arg(args: &Value, key: &str) -> bool {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
}

fn enforce_conditional_wpd_policy(tool_name: &str, args: &Value, policy: PolicyMode) -> Result<(), Value> {
    if tool_name != "android2rust_mobile_file_search" {
        return Ok(());
    }
    let wants_write = has_non_empty_string_arg(args, "copy_out_dir") || has_non_empty_string_arg(args, "export_path");
    if !wants_write {
        return Ok(());
    }
    let dry_run = args.get("dry_run").and_then(Value::as_bool) == Some(true);
    match policy {
        PolicyMode::ReadOnlyOnly => Err(json!({
            "code": -32003,
            "message": "SAFETY REFUSAL: copy_out_dir/export_path write files to disk and are denied under ReadOnlyOnly policy"
        })),
        PolicyMode::DryRunOnly => {
            if dry_run {
                Ok(())
            } else {
                Err(json!({
                    "code": -32003,
                    "message": "SAFETY REFUSAL: copy_out_dir/export_path require dry_run=true under DryRunOnly policy"
                }))
            }
        }
        PolicyMode::AllowMutating => {
            if dry_run {
                return Ok(());
            }
            if args.get("confirm_destructive").and_then(Value::as_bool) == Some(true) {
                Ok(())
            } else {
                Err(json!({
                    "code": -32003,
                    "message": "SAFETY REFUSAL: copy_out_dir/export_path require confirm_destructive=true under AllowMutating policy"
                }))
            }
        }
    }
}

pub fn handle_jsonrpc_request(req: &Value) -> Option<Value> {
    handle_jsonrpc_request_with_policy(req, PolicyMode::ReadOnlyOnly)
}

pub fn handle_jsonrpc_request_with_policy(req: &Value, policy: PolicyMode) -> Option<Value> {
    handle_jsonrpc_request_with_registry(req, policy, issued_snapshots_store())
}

fn handle_jsonrpc_request_with_registry(
    req: &Value,
    policy: PolicyMode,
    registry: &Mutex<IssuedSnapshotRegistry>,
) -> Option<Value> {
    handle_jsonrpc_request_with_registry_and_roots(req, policy, registry, &[])
}

fn validate_legacy_protected_roots(tool_name: &str, args: &Value, protected_roots: &[PathBuf]) -> Result<(), Value> {
    if protected_roots.is_empty() {
        return Ok(());
    }
    match tool_name {
        "android2rust_report" => {
            for key in ["output", "timeline_output"] {
                if let Some(p) = args
                    .get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    check_protected_roots(p, protected_roots)?;
                }
            }
        }
        "android2rust_profiles" if matches!(args["action"].as_str(), Some("save" | "delete")) => {
            let store_dir = args
                .get("store_dir")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| ProfileStore::default_store().root_dir().to_path_buf());
            check_protected_roots(&store_dir.display().to_string(), protected_roots)?;
        }
        "android2rust_run" => {
            if let Ok(job) = resolve_job_from_args(args) {
                for p in [
                    job.target_path.as_str(),
                    job.wpd_opts.copy_out_dir.as_deref().unwrap_or(""),
                ] {
                    if !p.trim().is_empty() {
                        check_protected_roots(p.trim(), protected_roots)?;
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn handle_jsonrpc_request_with_registry_and_roots(
    req: &Value,
    policy: PolicyMode,
    registry: &Mutex<IssuedSnapshotRegistry>,
    protected_roots: &[PathBuf],
) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    debug!(method, "Received MCP JSON-RPC request");

    match method {
        m if m.starts_with("notifications/") => None,
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {},
                    "experimental": {
                        "guapRollback": true
                    }
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION
                }
            }
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": get_tools_manifest()
            }
        })),
        "guap/rollback" => {
            let req_id = id?;
            let err_resp = |err: JsonRpcError| {
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": err,
                }))
            };
            if policy == PolicyMode::ReadOnlyOnly {
                return err_resp(JsonRpcError::policy_denied(
                    "SAFETY REFUSAL: guap/rollback is blocked under ReadOnlyOnly policy",
                ));
            }
            if policy == PolicyMode::DryRunOnly
                && req
                    .get("params")
                    .and_then(|p| p.get("dry_run"))
                    .and_then(Value::as_bool)
                    != Some(true)
            {
                return err_resp(JsonRpcError::policy_denied(
                    "SAFETY REFUSAL: guap/rollback requires dry_run=true under DryRunOnly policy",
                ));
            }
            if policy == PolicyMode::AllowMutating
                && req
                    .get("params")
                    .and_then(|p| p.get("dry_run"))
                    .and_then(Value::as_bool)
                    != Some(true)
                && req
                    .get("params")
                    .and_then(|p| p.get("confirm_destructive"))
                    .and_then(Value::as_bool)
                    != Some(true)
            {
                return err_resp(JsonRpcError::policy_denied(
                    "SAFETY REFUSAL: guap/rollback requires confirm_destructive=true under AllowMutating policy",
                ));
            }
            let Some(params) = req.get("params").and_then(Value::as_object) else {
                return err_resp(JsonRpcError::invalid_params("guap/rollback requires a 'params' object"));
            };
            let Some(snapshot_val) = params.get("snapshot") else {
                return err_resp(JsonRpcError::invalid_params("guap/rollback requires 'params.snapshot'"));
            };
            let snapshot: RollbackSnapshot = match serde_json::from_value(snapshot_val.clone()) {
                Ok(s) => s,
                Err(e) => {
                    return err_resp(JsonRpcError::invalid_params(format!("invalid rollback snapshot: {e}")));
                }
            };
            if snapshot.action.trim().is_empty() {
                return err_resp(JsonRpcError::invalid_params(
                    "rollback snapshot 'action' must not be empty",
                ));
            }
            if !snapshot.restorable {
                return err_resp(JsonRpcError::invalid_params(format!(
                    "rollback snapshot '{}' for action '{}' is marked non-restorable",
                    snapshot.snapshot_id, snapshot.action
                )));
            }
            let dry_run = match parse_optional_bool_param(params, "dry_run") {
                Ok(b) => b,
                Err(e) => return err_resp(e),
            };
            match policy {
                PolicyMode::ReadOnlyOnly => {
                    return err_resp(JsonRpcError::policy_denied(
                        "SAFETY REFUSAL: guap/rollback is blocked under ReadOnlyOnly policy",
                    ));
                }
                PolicyMode::DryRunOnly => {
                    if !dry_run {
                        return err_resp(JsonRpcError::policy_denied(format!(
                            "SAFETY REFUSAL: guap/rollback for '{}' requires dry_run=true under DryRunOnly policy",
                            snapshot.action
                        )));
                    }
                }
                PolicyMode::AllowMutating => {
                    if !dry_run {
                        let confirmed = match parse_optional_bool_param(params, "confirm_destructive") {
                            Ok(b) => b,
                            Err(e) => return err_resp(e),
                        };
                        if !confirmed {
                            return err_resp(JsonRpcError::policy_denied(format!(
                                "SAFETY REFUSAL: guap/rollback for '{}' requires confirm_destructive=true under AllowMutating policy",
                                snapshot.action
                            )));
                        }
                    }
                }
            }

            if WPD_TOOL_NAMES.contains(&snapshot.action.as_str()) {
                let wpd_reg = build_wpd_registry(policy);
                if !dry_run && snapshot.action == "android2rust_mobile_file_search" {
                    let verified = match verify_and_consume_issued_snapshot(registry, &snapshot) {
                        Ok(v) => v,
                        Err(e) => return err_resp(e),
                    };
                    wpd_reg.register_issued_snapshot(verified);
                }
                return wpd_reg.handle_jsonrpc_request(req);
            }
            if !LEGACY_TOOL_NAMES.contains(&snapshot.action.as_str()) {
                return err_resp(JsonRpcError::method_not_found(format!(
                    "unknown rollback action '{}'",
                    snapshot.action
                )));
            }
            if !dry_run
                && matches!(
                    snapshot.action.as_str(),
                    "android2rust_profiles" | "android2rust_report"
                )
                && let Err(err) = verify_and_consume_issued_snapshot(registry, &snapshot)
            {
                return err_resp(err);
            }

            match rollback_legacy_tool(&snapshot, dry_run) {
                Ok(val) => {
                    let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{ "type": "text", "text": pretty }],
                            "structuredContent": val,
                            "isError": false
                        }
                    }))
                }
                Err(err) => err_resp(err),
            }
        }
        "tools/call" => {
            let Some(params) = req.get("params").and_then(Value::as_object) else {
                return id.map(|req_id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32602,
                            "message": "Invalid params: params must be a JSON object"
                        }
                    })
                });
            };
            let Some(tool_name) = params.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                return id.map(|req_id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32602,
                            "message": "Invalid params: missing tool 'name'"
                        }
                    })
                });
            };
            if WPD_TOOL_NAMES.contains(&tool_name) {
                if let Some(args) = params.get("arguments").filter(|v| v.is_object()) {
                    if let Err(err_obj) = enforce_conditional_wpd_policy(tool_name, args, policy) {
                        return id.map(|req_id| {
                            json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": err_obj
                            })
                        });
                    }
                    if !protected_roots.is_empty() {
                        for key in ["copy_out_dir", "export_path"] {
                            if let Some(p) = args
                                .get(key)
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                && let Err(err_obj) = check_protected_roots(p, protected_roots)
                            {
                                return id.map(|req_id| {
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": req_id,
                                        "error": err_obj
                                    })
                                });
                            }
                        }
                    }
                }
                let wpd_dry_run = params
                    .get("arguments")
                    .and_then(|a| a.get("dry_run"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let resp = build_wpd_registry(policy)
                    .with_protected_roots(protected_roots.to_vec())
                    .handle_jsonrpc_request(req);
                if !wpd_dry_run && let Some(ref r) = resp {
                    record_issued_snapshot_from_rpc_response(registry, r);
                }
                return resp;
            }
            if !LEGACY_TOOL_NAMES.contains(&tool_name) {
                return id.map(|req_id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32601,
                            "message": format!("Unknown tool: {tool_name}")
                        }
                    })
                });
            }
            let raw_args = params.get("arguments");
            if let Some(a) = raw_args
                && !a.is_object()
                && !a.is_null()
            {
                return id.map(|req_id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32602,
                            "message": "Invalid params: arguments must be a JSON object"
                        }
                    })
                });
            }
            let default_args = json!({});
            let args = raw_args.filter(|v| v.is_object()).unwrap_or(&default_args);
            if let Err(err_obj) = enforce_legacy_policy(tool_name, args, policy) {
                return id.map(|req_id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": err_obj
                    })
                });
            }
            if !protected_roots.is_empty()
                && args.get("dry_run").and_then(Value::as_bool) != Some(true)
                && let Err(err_obj) = validate_legacy_protected_roots(tool_name, args, protected_roots)
            {
                return id.map(|req_id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": err_obj
                    })
                });
            }
            if let Some(schema) = legacy_tool_input_schema(tool_name, is_legacy_mutating_call(tool_name, args))
                && let Err(err) = validate_against_schema(&schema, args)
            {
                let rpc_err = JsonRpcError::from(err);
                return id.map(|req_id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": rpc_err
                    })
                });
            }
            let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
            let mut exec_args = args.clone();
            if dry_run && let Some(obj) = exec_args.as_object_mut() {
                obj.remove("confirm_destructive");
            }
            let is_mutating_preview = dry_run
                && (tool_name == "android2rust_report"
                    || (tool_name == "android2rust_profiles"
                        && matches!(exec_args["action"].as_str(), Some("save" | "delete"))));
            let call_res = if is_mutating_preview {
                if tool_name == "android2rust_profiles" {
                    let action = exec_args["action"].as_str().unwrap_or("");
                    let store = match exec_args["store_dir"].as_str() {
                        Some(dir) if !dir.trim().is_empty() => ProfileStore::with_dir(dir),
                        _ => ProfileStore::default_store(),
                    };
                    match exec_args["name"].as_str() {
                        Some(name) => build_profiles_rollback_snapshot(&store, action, name).map(|snapshot| {
                            json!({
                                "dry_run": true,
                                "tool": tool_name,
                                "applied": false,
                                "arguments": exec_args,
                                "rollback_snapshot": snapshot,
                            })
                        }),
                        None => Err(format!("Missing 'name' for {action}")),
                    }
                } else {
                    let out_str = exec_args["output"].as_str().unwrap_or("");
                    let fmt_str = exec_args["format"].as_str().unwrap_or("html");
                    let tl_opt = exec_args["timeline_output"].as_str().filter(|s| !s.trim().is_empty());
                    ReportFormat::parse(fmt_str).map_err(|e| e.to_string()).map(|format| {
                        let snapshot = build_report_rollback_snapshot(out_str, format, tl_opt, true);
                        json!({
                            "dry_run": true,
                            "tool": tool_name,
                            "applied": false,
                            "arguments": exec_args,
                            "rollback_snapshot": snapshot,
                        })
                    })
                }
            } else {
                call_tool(tool_name, &exec_args)
            };
            let (text, is_err) = match call_res {
                Ok(val) => {
                    if !dry_run && !is_mutating_preview {
                        record_issued_snapshot_from_value(registry, &val);
                    }
                    (serde_json::to_string_pretty(&val).unwrap_or_default(), false)
                }
                Err(msg) => (msg, true),
            };
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": is_err
                }
            }))
        }
        _ => id.map(|req_id| {
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {method}")
                }
            })
        }),
    }
}

enum BoundedLine {
    Eof,
    TooLong,
    Line(String),
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut exceeded = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() && !exceeded {
                return Ok(BoundedLine::Eof);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..pos];
            if !exceeded {
                if buf.len() + chunk.len() > max_bytes {
                    exceeded = true;
                    buf = Vec::new();
                } else {
                    buf.extend_from_slice(chunk);
                }
            }
            reader.consume(pos + 1);
            break;
        } else {
            let len = available.len();
            if !exceeded {
                if buf.len() + len > max_bytes {
                    exceeded = true;
                    buf = Vec::new();
                } else {
                    buf.extend_from_slice(available);
                }
            }
            reader.consume(len);
        }
    }
    if exceeded {
        return Ok(BoundedLine::TooLong);
    }
    if buf.ends_with(b"\r") {
        buf.pop();
    }
    let line = String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(BoundedLine::Line(line))
}

#[cfg(test)]
fn serve_reader_writer_with_limit<R: BufRead, W: Write>(
    reader: R,
    writer: W,
    policy: PolicyMode,
    max_line_bytes: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    serve_reader_writer_with_limit_and_registry(reader, writer, policy, max_line_bytes, issued_snapshots_store(), &[])
}

fn serve_reader_writer_with_limit_and_registry<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    policy: PolicyMode,
    max_line_bytes: usize,
    registry: &Mutex<IssuedSnapshotRegistry>,
    protected_roots: &[PathBuf],
) -> Result<(), Box<dyn std::error::Error>> {
    loop {
        let line = match read_bounded_line(&mut reader, max_line_bytes) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::TooLong) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": JsonRpcError::invalid_request(format!(
                        "JSON-RPC request line exceeds maximum allowed length of {max_line_bytes} bytes"
                    ))
                });
                writeln!(writer, "{}", serde_json::to_string(&err_resp)?)?;
                writer.flush()?;
                continue;
            }
            Ok(BoundedLine::Line(l)) => l,
            Err(e) => {
                error!(error = %e, "Failed reading MCP stdin line");
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => {
                if let Some(resp) =
                    handle_jsonrpc_request_with_registry_and_roots(&req, policy, registry, protected_roots)
                {
                    let out = serde_json::to_string(&resp)?;
                    writeln!(writer, "{out}")?;
                    writer.flush()?;
                }
            }
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(writer, "{}", serde_json::to_string(&err_resp)?)?;
                writer.flush()?;
            }
        }
    }
    Ok(())
}

pub fn run_stdio_server() -> Result<(), Box<dyn std::error::Error>> {
    run_stdio_server_with_policy_and_rollback_dir(PolicyMode::ReadOnlyOnly, None)
}

pub fn run_stdio_server_with_policy(policy: PolicyMode) -> Result<(), Box<dyn std::error::Error>> {
    run_stdio_server_with_policy_and_rollback_dir(policy, None)
}

pub fn run_stdio_server_with_policy_and_rollback_dir(
    policy: PolicyMode,
    rollback_dir: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    run_stdio_server_with_policy_and_options(policy, rollback_dir, &[])
}

pub fn run_stdio_server_with_policy_and_options(
    policy: PolicyMode,
    rollback_dir: Option<&Path>,
    protected_roots: &[PathBuf],
) -> Result<(), Box<dyn std::error::Error>> {
    let registry = match rollback_dir {
        Some(dir) => Mutex::new(IssuedSnapshotRegistry::with_dir(dir)?),
        None => Mutex::new(IssuedSnapshotRegistry::default()),
    };
    info!(
        server = SERVER_NAME,
        version = SERVER_VERSION,
        ?policy,
        rollback_dir = ?rollback_dir,
        protected_root_count = protected_roots.len(),
        "Starting android2rust MCP stdio server"
    );
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    serve_reader_writer_with_limit_and_registry(
        stdin.lock(),
        stdout.lock(),
        policy,
        MAX_JSONRPC_LINE_BYTES,
        &registry,
        protected_roots,
    )
}

#[cfg(test)]
mod tests;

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
    ActionCommand, ActionRiskLevel, JsonRpcError, McpServerRegistry, McpToolError, RollbackSnapshot,
    validate_against_schema,
};
use guap_table::{GuapQuery, SortDirection, TableData, TableProvider, TableQuery, TableSchema};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{debug, error, info};

const MAX_ROLLBACK_FILE_BYTES: usize = 4 * 1024 * 1024;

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

pub fn build_wpd_registry(policy: PolicyMode) -> McpServerRegistry {
    let mut reg = McpServerRegistry::new(policy).with_server_info(SERVER_NAME, SERVER_VERSION);
    reg.register_action(Arc::new(WpdDevicesAction));
    reg.register_action(Arc::new(MobileFileSearchAction { policy }));
    reg.register_action(Arc::new(WpdDeleteAction));
    reg
}

pub fn get_tools_manifest() -> Value {
    let mut list = get_legacy_tools_manifest().as_array().cloned().unwrap_or_default();
    if let Value::Array(wpd_tools) = build_wpd_registry(PolicyMode::ReadOnlyOnly).list_tools() {
        list.extend(wpd_tools);
    }
    Value::Array(list)
}

struct WpdDevicesAction;

impl ActionCommand for WpdDevicesAction {
    fn command_id(&self) -> &'static str {
        "android2rust_wpd_devices"
    }

    fn description(&self) -> &'static str {
        "Enumerate connected Windows Portable Devices (WPD/MTP) or an offline synthetic directory fixture and their storages."
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::ReadOnly
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "source_dir": { "type": "string", "description": "Optional offline synthetic MTP directory fixture path" },
                "filter": { "type": "string", "description": "Optional tabular query filter expression over device columns" },
                "sort": { "type": "string", "description": "Optional tabular query sort spec (e.g. 'friendly_name:asc')" },
                "columns": { "type": "array", "items": { "type": "string" }, "description": "Optional projected column IDs" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1 }
            }
        })
    }

    fn execute(&self, args: &Value, _dry_run: bool) -> Result<Value, McpToolError> {
        let source = select_wpd_source(args);
        match source.list_devices() {
            Ok(devices) => {
                let provider = WpdDevicesProvider::new(&devices);
                let tq = parse_mcp_table_query(&provider.schema(), args)?;
                let data = provider.query(&tq)?;
                Ok(json!({
                    "status": if devices.is_empty() { "no_devices" } else { "ok" },
                    "device_count": devices.len(),
                    "table": table_data_to_json(&data),
                    "devices": devices,
                }))
            }
            Err(err @ (WpdError::NoDevices | WpdError::UnsupportedPlatform | WpdError::AccessDenied(_))) => Ok(json!({
                "status": "unavailable",
                "error": err.to_string(),
                "device_count": 0,
                "devices": [],
            })),
            Err(err) => Err(McpToolError::ExecutionFailed(err.to_string())),
        }
    }
}

struct MobileFileSearchAction {
    policy: PolicyMode,
}

impl ActionCommand for MobileFileSearchAction {
    fn command_id(&self) -> &'static str {
        "android2rust_mobile_file_search"
    }

    fn description(&self) -> &'static str {
        "Search files across connected WPD/MTP devices or an offline synthetic directory fixture by wildcard/regex, size, date range, MIME/extension, with optional path-safe copy_out and Merkle-signed export."
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::ReadOnly
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "source_dir": { "type": "string", "description": "Optional offline synthetic MTP directory fixture path" },
                "pattern": { "type": "string", "description": "Wildcard (*, ?) or regex pattern" },
                "regex": { "type": "boolean", "default": false },
                "min_size": { "type": "integer", "minimum": 0 },
                "max_size": { "type": "integer", "minimum": 0 },
                "created_after": { "type": "string", "description": "RFC3339 or YYYY-MM-DD" },
                "created_before": { "type": "string", "description": "RFC3339 or YYYY-MM-DD" },
                "modified_after": { "type": "string", "description": "RFC3339 or YYYY-MM-DD" },
                "modified_before": { "type": "string", "description": "RFC3339 or YYYY-MM-DD" },
                "mime": { "type": "string", "description": "MIME type filter (e.g. image/jpeg or image/*)" },
                "ext": { "type": "string", "description": "Extension filter (e.g. jpg or .jpg)" },
                "device": { "type": "string", "description": "Device ID or friendly name substring" },
                "storage": { "type": "string", "description": "Storage name substring" },
                "path_prefix": { "type": "string", "description": "MTP folder path prefix" },
                "include_folders": { "type": "boolean", "default": false },
                "max_results": { "type": "integer", "minimum": 0 },
                "copy_out_dir": { "type": "string", "description": "Optional local destination directory for path-traversal-safe copy_out" },
                "preserve_tree": { "type": "boolean", "default": true },
                "overwrite": { "type": "boolean", "default": false },
                "export_path": { "type": "string", "description": "Optional path for guap-export output" },
                "export_format": { "type": "string", "description": "csv, tsv, json, jsonl, html, html-vertical, or markdown" },
                "filter": { "type": "string", "description": "Optional tabular query filter over WPD/MTP File Search columns" },
                "sort": { "type": "string", "description": "Optional tabular query sort spec (e.g. 'size_bytes desc')" },
                "columns": { "type": "array", "items": { "type": "string" } },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1 },
                "confirm_destructive": { "type": "boolean", "description": "Must be true when copy_out_dir or export_path is specified under AllowMutating policy", "default": false }
            }
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let wants_copy_out = args["copy_out_dir"]
            .as_str()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let wants_export = args["export_path"]
            .as_str()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if wants_copy_out || wants_export {
            match self.policy {
                PolicyMode::ReadOnlyOnly => {
                    return Err(McpToolError::PolicyDenied(
                        "SAFETY REFUSAL: copy_out_dir/export_path write files to disk and are denied under ReadOnlyOnly policy".to_string(),
                    ));
                }
                PolicyMode::DryRunOnly => {
                    if !dry_run {
                        return Err(McpToolError::PolicyDenied(
                            "SAFETY REFUSAL: copy_out_dir/export_path require dry_run=true under DryRunOnly policy"
                                .to_string(),
                        ));
                    }
                }
                PolicyMode::AllowMutating => {
                    if !dry_run && !args["confirm_destructive"].as_bool().unwrap_or(false) {
                        return Err(McpToolError::PolicyDenied(
                            "SAFETY REFUSAL: copy_out_dir/export_path require confirm_destructive=true under AllowMutating policy".to_string(),
                        ));
                    }
                }
            }
        }

        let query = MobileFileQuery {
            device_filter: args["device"].as_str().map(str::to_string),
            storage_filter: args["storage"].as_str().map(str::to_string),
            path_prefix: args["path_prefix"].as_str().map(str::to_string),
            pattern: args["pattern"].as_str().map(str::to_string),
            use_regex: args["regex"].as_bool().unwrap_or(false),
            min_size: args["min_size"].as_u64(),
            max_size: args["max_size"].as_u64(),
            created_after: parse_mcp_dt(args["created_after"].as_str())?,
            created_before: parse_mcp_dt(args["created_before"].as_str())?,
            modified_after: parse_mcp_dt(args["modified_after"].as_str())?,
            modified_before: parse_mcp_dt(args["modified_before"].as_str())?,
            content_type: args["mime"].as_str().map(str::to_string),
            extension: args["ext"].as_str().map(str::to_string),
            include_folders: args["include_folders"].as_bool().unwrap_or(false),
            max_results: args["max_results"].as_u64().map(|n| n as usize),
        };
        query
            .validate()
            .map_err(|e| McpToolError::InvalidParams(e.to_string()))?;

        let source = select_wpd_source(args);
        let entries = match search_devices(source.as_ref(), &query) {
            Ok(list) => list,
            Err(err @ (WpdError::NoDevices | WpdError::UnsupportedPlatform | WpdError::AccessDenied(_))) => {
                return Ok(json!({
                    "status": "unavailable",
                    "error": err.to_string(),
                    "matched_count": 0,
                    "entries": [],
                }));
            }
            Err(WpdError::InvalidQuery(msg)) => return Err(McpToolError::InvalidParams(msg)),
            Err(err) => return Err(McpToolError::ExecutionFailed(err.to_string())),
        };

        let provider = MobileFileSearchProvider::new(&entries);
        let tq = parse_mcp_table_query(&provider.schema(), args)?;
        let table_data = provider.query(&tq)?;

        let copy_out_dir_str = args["copy_out_dir"].as_str().map(str::trim).filter(|s| !s.is_empty());
        let export_path_str = args["export_path"].as_str().map(str::trim).filter(|s| !s.is_empty());
        let preserve_tree = args["preserve_tree"].as_bool().unwrap_or(true);
        let overwrite = args["overwrite"].as_bool().unwrap_or(false);

        let mut rollback_files: Vec<Value> = Vec::new();
        let mut any_too_large = false;

        let copy_out_dir_existed = copy_out_dir_str.map(|d| Path::new(d).exists()).unwrap_or(false);
        let mut pre_copy_snapshots: BTreeMap<PathBuf, (Option<String>, bool)> = BTreeMap::new();
        if !dry_run
            && overwrite
            && let Some(dest) = copy_out_dir_str
            && Path::new(dest).is_dir()
            && let Ok(canon_dest) = std::fs::canonicalize(dest)
        {
            for entry in &entries {
                if entry.is_folder {
                    continue;
                }
                if let Ok(rel) = safe_relative_copy_path(entry, preserve_tree) {
                    let candidate = canon_dest.join(rel);
                    if candidate.is_file() && !pre_copy_snapshots.contains_key(&candidate) {
                        let (hex, too_large) = read_prior_bytes_hex(&candidate);
                        if too_large {
                            any_too_large = true;
                        }
                        pre_copy_snapshots.insert(candidate, (hex, too_large));
                    }
                }
            }
        }

        let export_parent_dir = export_path_str.and_then(|out_str| {
            Path::new(out_str)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.display().to_string())
        });
        let export_parent_existed = export_path_str.is_some_and(|out_str| {
            Path::new(out_str)
                .parent()
                .is_none_or(|p| p.as_os_str().is_empty() || p.exists())
        });
        let export_pre_snapshot = export_path_str.map(|out_str| {
            let out_path = Path::new(out_str);
            let sidecar_path = custody_sidecar_path(out_path);
            let main_snap = capture_path_state("export", out_path);
            let sidecar_snap = capture_path_state("custody_sidecar", &sidecar_path);
            if main_snap.1 || sidecar_snap.1 {
                any_too_large = true;
            }
            (main_snap.0, sidecar_snap.0)
        });

        let copied = if !dry_run && let Some(dest) = copy_out_dir_str {
            let opts = CopyOutOptions {
                preserve_tree,
                overwrite,
                max_copy_bytes: None,
            };
            let records = copy_out(source.as_ref(), &entries, Path::new(dest), &opts).map_err(|e| match e {
                WpdError::PathTraversal(m) | WpdError::InvalidQuery(m) => McpToolError::InvalidParams(m),
                other => McpToolError::ExecutionFailed(other.to_string()),
            })?;
            for rec in &records {
                if let Some((prior_hex, _)) = pre_copy_snapshots.get(&rec.destination_path) {
                    rollback_files.push(json!({
                        "kind": "copy_out",
                        "path": rec.destination_path.display().to_string(),
                        "existed_before": true,
                        "prior_bytes_hex": prior_hex,
                    }));
                } else {
                    rollback_files.push(json!({
                        "kind": "copy_out",
                        "path": rec.destination_path.display().to_string(),
                        "existed_before": false,
                        "prior_bytes_hex": Value::Null,
                    }));
                }
            }
            Some(records)
        } else {
            if dry_run && let Some(dest) = copy_out_dir_str {
                let dest_path = Path::new(dest);
                for entry in &entries {
                    if entry.is_folder {
                        continue;
                    }
                    if let Ok(rel) = safe_relative_copy_path(entry, preserve_tree) {
                        let planned = dest_path.join(rel);
                        let (snap, too_large) = if overwrite && planned.is_file() {
                            capture_path_state("copy_out", &planned)
                        } else {
                            (
                                json!({
                                    "kind": "copy_out",
                                    "path": planned.display().to_string(),
                                    "existed_before": false,
                                    "prior_bytes_hex": Value::Null,
                                }),
                                false,
                            )
                        };
                        if too_large {
                            any_too_large = true;
                        }
                        rollback_files.push(snap);
                    }
                }
            }
            None
        };

        let custody = if !dry_run && let Some(out_str) = export_path_str {
            let fmt_str = args["export_format"].as_str().unwrap_or("csv");
            let fmt = ExportFormat::parse(fmt_str).map_err(|e| McpToolError::InvalidParams(e.to_string()))?;
            let manifest = write_wpd_entries_export(&entries, Path::new(out_str), fmt, &ExportOptions::default())
                .map_err(|e| McpToolError::ExecutionFailed(e.to_string()))?;
            Some(manifest)
        } else {
            None
        };

        if let Some((main_snap, sidecar_snap)) = export_pre_snapshot {
            rollback_files.push(main_snap);
            rollback_files.push(sidecar_snap);
        }

        let rollback_snapshot = if wants_copy_out || wants_export {
            let target_label = match (copy_out_dir_str, export_path_str) {
                (Some(c), Some(e)) => format!("{c} | {e}"),
                (Some(c), None) => c.to_string(),
                (None, Some(e)) => e.to_string(),
                (None, None) => String::new(),
            };
            Some(RollbackSnapshot::new(
                "android2rust_mobile_file_search",
                target_label,
                json!({
                    "dry_run_preview": dry_run,
                    "copy_out_dir": copy_out_dir_str,
                    "copy_out_dir_existed": copy_out_dir_existed,
                    "export_path": export_path_str,
                    "export_parent_dir": export_parent_dir,
                    "export_parent_existed": export_parent_existed,
                    "files": rollback_files,
                }),
                "Remove newly copied/exported files (including .custody.json sidecar) and restore any overwritten files",
                !any_too_large,
            ))
        } else {
            None
        };

        let mut response = json!({
            "status": "ok",
            "dry_run": dry_run,
            "matched_count": entries.len(),
            "table": table_data_to_json(&table_data),
            "copied": copied,
            "custody_manifest": custody,
        });
        if let (Some(snap), Some(obj)) = (rollback_snapshot, response.as_object_mut()) {
            obj.insert(
                "rollback_snapshot".to_string(),
                serde_json::to_value(snap).map_err(McpToolError::Serialization)?,
            );
        }
        Ok(response)
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        if snapshot.action != self.command_id() {
            return Err(McpToolError::InvalidParams(format!(
                "rollback snapshot action '{}' does not match '{}'",
                snapshot.action,
                self.command_id()
            )));
        }
        if !snapshot.restorable {
            return Err(McpToolError::InvalidParams(format!(
                "rollback snapshot '{}' for '{}' is marked non-restorable",
                snapshot.snapshot_id, snapshot.action
            )));
        }
        let files = snapshot
            .before_state
            .get("files")
            .and_then(Value::as_array)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot.before_state missing 'files' array".to_string()))?;

        let copy_out_dir = snapshot.before_state.get("copy_out_dir").and_then(Value::as_str);
        let copy_out_dir_existed = snapshot
            .before_state
            .get("copy_out_dir_existed")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let export_parent_dir = snapshot.before_state.get("export_parent_dir").and_then(Value::as_str);
        let export_parent_existed = snapshot
            .before_state
            .get("export_parent_existed")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        if dry_run {
            let mut to_delete = Vec::new();
            let mut to_restore = Vec::new();
            for item in files {
                let path = item
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| McpToolError::InvalidParams("file entry missing 'path'".to_string()))?;
                let existed = item.get("existed_before").and_then(Value::as_bool).unwrap_or(false);
                if existed {
                    to_restore.push(path.to_string());
                } else {
                    to_delete.push(path.to_string());
                }
            }
            return Ok(json!({
                "rolled_back": false,
                "dry_run": true,
                "action": self.command_id(),
                "files_to_delete": to_delete,
                "files_to_restore": to_restore,
            }));
        }

        let (deleted_files, restored_files) =
            apply_file_entries_rollback(files).map_err(McpToolError::ExecutionFailed)?;

        if let Some(dir) = copy_out_dir {
            prune_empty_dirs_under(Path::new(dir), !copy_out_dir_existed);
        }
        if let Some(parent) = export_parent_dir
            && !export_parent_existed
        {
            let _ = std::fs::remove_dir(Path::new(parent));
        }

        Ok(json!({
            "rolled_back": true,
            "dry_run": false,
            "action": self.command_id(),
            "deleted_files": deleted_files,
            "restored_files": restored_files,
        }))
    }
}

struct WpdDeleteAction;

impl ActionCommand for WpdDeleteAction {
    fn command_id(&self) -> &'static str {
        "android2rust_wpd_delete"
    }

    fn description(&self) -> &'static str {
        "Delete an object on a connected WPD/MTP device. Mutating operation: requires AllowMutating policy and confirm_destructive=true."
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "device_id": { "type": "string", "description": "Target WPD device identifier" },
                "object_id": { "type": "string", "description": "Target WPD object identifier" }
            },
            "required": ["device_id", "object_id"]
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let device_id = args["device_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| McpToolError::InvalidParams("missing required string 'device_id'".to_string()))?;
        let object_id = args["object_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| McpToolError::InvalidParams("missing required string 'object_id'".to_string()))?;

        let snapshot = RollbackSnapshot::non_restorable(
            self.command_id(),
            format!("{device_id}:{object_id}"),
            json!({
                "device_id": device_id,
                "object_id": object_id,
                "dry_run": dry_run,
            }),
            "WPD/MTP object deletion is permanent and not automatically reversible",
        );

        if dry_run {
            return Ok(json!({
                "status": "dry_run",
                "device_id": device_id,
                "object_id": object_id,
                "deleted": false,
                "rollback_snapshot": snapshot,
            }));
        }

        let live = LiveWpdSource::new();
        live.delete_object(device_id, object_id)
            .map_err(|e| McpToolError::ExecutionFailed(e.to_string()))?;
        Ok(json!({
            "status": "ok",
            "device_id": device_id,
            "object_id": object_id,
            "deleted": true,
            "rollback_snapshot": snapshot,
        }))
    }
}

fn select_wpd_source(args: &Value) -> Box<dyn MtpDeviceSource> {
    if let Some(dir) = args["source_dir"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        Box::new(DirectoryMtpSource::new(dir))
    } else {
        Box::new(LiveWpdSource::new())
    }
}

fn parse_mcp_dt(raw: Option<&str>) -> Result<Option<DateTime<Utc>>, McpToolError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(Some(dt.with_timezone(&Utc)));
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d")
        && let Some(ndt) = d.and_hms_opt(0, 0, 0)
    {
        return Ok(Some(ndt.and_utc()));
    }
    Err(McpToolError::InvalidParams(format!(
        "invalid timestamp '{s}'; expected RFC3339 or YYYY-MM-DD"
    )))
}

fn parse_mcp_table_query(schema: &TableSchema, args: &Value) -> Result<TableQuery, McpToolError> {
    let filter = match args["filter"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        Some(f) => Some(GuapQuery::parse_filter(f)?),
        None => None,
    };
    let sort = match args["sort"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        Some(spec) => {
            let parsed = GuapQuery::parse_sort(spec)?;
            let mut out = Vec::with_capacity(parsed.len());
            for (col, dir) in parsed {
                let idx = schema
                    .column_index(&col)
                    .ok_or_else(|| McpToolError::InvalidParams(format!("invalid sort column '{col}'")))?;
                out.push((idx, dir));
            }
            out
        }
        None => Vec::new(),
    };
    let columns = args["columns"].as_array().map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect::<Vec<_>>()
    });
    let offset = args["offset"].as_u64().unwrap_or(0) as usize;
    let limit = args["limit"].as_u64().map(|n| n as usize);
    let _ = SortDirection::Asc;
    Ok(TableQuery {
        filter,
        sort,
        columns,
        offset,
        limit,
    })
}

fn table_data_to_json(data: &TableData) -> Value {
    let rows: Vec<Value> = data
        .rows
        .iter()
        .map(|row| {
            let mut obj = Map::new();
            obj.insert("row_id".to_string(), json!(row.id));
            for (idx, col) in data.schema.columns.iter().enumerate() {
                let val = row.cells.get(idx).map(|c| c.to_json_value()).unwrap_or(Value::Null);
                obj.insert(col.id.clone(), val);
            }
            Value::Object(obj)
        })
        .collect();
    json!({
        "tool_id": data.schema.tool_id,
        "title": data.schema.title,
        "total_rows": data.total_rows,
        "returned_rows": rows.len(),
        "columns": data.schema.columns,
        "rows": rows,
    })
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
        opts.max_entries = m as usize;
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

fn capture_path_state(kind: &str, path: &Path) -> (Value, bool) {
    if path.is_file() {
        let (hex, too_large) = read_prior_bytes_hex(path);
        (
            json!({
                "kind": kind,
                "path": path.display().to_string(),
                "existed_before": true,
                "prior_bytes_hex": hex,
            }),
            too_large,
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
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating parent directory for '{path_str}': {e}"))?;
            }
            std::fs::write(path, bytes).map_err(|e| format!("failed restoring '{path_str}': {e}"))?;
            restored.push(path_str.to_string());
        } else if path.exists() {
            std::fs::remove_file(path).map_err(|e| format!("failed removing created file '{path_str}': {e}"))?;
            deleted.push(path_str.to_string());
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
    let mut any_too_large = false;
    for p in &paths {
        let (snap, too_large) = capture_path_state("report", p);
        if too_large {
            any_too_large = true;
        }
        file_snaps.push(snap);
    }
    RollbackSnapshot::new(
        "android2rust_report",
        out_str,
        json!({
            "dry_run_preview": dry_run_preview,
            "files": file_snaps,
            "missing_dirs": missing_dirs,
        }),
        "Remove newly written report/timeline files and restore any overwritten files",
        !any_too_large,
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
                return build_wpd_registry(policy).handle_jsonrpc_request(req);
            }
            if !LEGACY_TOOL_NAMES.contains(&snapshot.action.as_str()) {
                return err_resp(JsonRpcError::method_not_found(format!(
                    "unknown rollback action '{}'",
                    snapshot.action
                )));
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
                if let Some(args) = params.get("arguments").filter(|v| v.is_object())
                    && let Err(err_obj) = enforce_conditional_wpd_policy(tool_name, args, policy)
                {
                    return id.map(|req_id| {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": err_obj
                        })
                    });
                }
                return build_wpd_registry(policy).handle_jsonrpc_request(req);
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
                    let format = ReportFormat::parse(fmt_str).unwrap_or(ReportFormat::Html);
                    let tl_opt = exec_args["timeline_output"].as_str().filter(|s| !s.trim().is_empty());
                    let snapshot = build_report_rollback_snapshot(out_str, format, tl_opt, true);
                    Ok(json!({
                        "dry_run": true,
                        "tool": tool_name,
                        "applied": false,
                        "arguments": exec_args,
                        "rollback_snapshot": snapshot,
                    }))
                }
            } else {
                call_tool(tool_name, &exec_args)
            };
            let (text, is_err) = match call_res {
                Ok(val) => (serde_json::to_string_pretty(&val).unwrap_or_default(), false),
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

pub fn run_stdio_server() -> Result<(), Box<dyn std::error::Error>> {
    run_stdio_server_with_policy(PolicyMode::ReadOnlyOnly)
}

pub fn run_stdio_server_with_policy(policy: PolicyMode) -> Result<(), Box<dyn std::error::Error>> {
    info!(
        server = SERVER_NAME,
        version = SERVER_VERSION,
        ?policy,
        "Starting android2rust MCP stdio server"
    );
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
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
                if let Some(resp) = handle_jsonrpc_request_with_policy(&req, policy) {
                    let out = serde_json::to_string(&resp)?;
                    writeln!(stdout, "{out}")?;
                    stdout.flush()?;
                }
            }
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(stdout, "{}", serde_json::to_string(&err_resp)?)?;
                stdout.flush()?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn mcp_initialize_and_tools_list_return_all_tools() {
        let init_resp = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize"
        }))
        .unwrap();
        assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

        let list_resp = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }))
        .unwrap();
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 13);
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        for expected in [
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
            "android2rust_wpd_devices",
            "android2rust_mobile_file_search",
            "android2rust_wpd_delete",
        ] {
            assert!(names.contains(&expected), "missing tool {expected}");
        }
        let search_tool = tools
            .iter()
            .find(|t| t["name"] == "android2rust_mobile_file_search")
            .unwrap();
        assert_eq!(search_tool["annotations"]["readOnlyHint"], true);
        assert_eq!(search_tool["annotations"]["destructiveHint"], false);

        let del_tool = tools.iter().find(|t| t["name"] == "android2rust_wpd_delete").unwrap();
        assert_eq!(del_tool["annotations"]["readOnlyHint"], false);
        assert_eq!(del_tool["annotations"]["destructiveHint"], true);

        let ro_count = tools
            .iter()
            .filter(|t| t["annotations"]["readOnlyHint"].as_bool() == Some(true))
            .count();
        let mut_count = tools
            .iter()
            .filter(|t| t["annotations"]["readOnlyHint"].as_bool() == Some(false))
            .count();
        assert_eq!(ro_count, 9);
        assert_eq!(mut_count, 4);
        for t in tools {
            assert!(t["annotations"]["readOnlyHint"].is_boolean());
            assert!(t["annotations"]["destructiveHint"].is_boolean());
        }

        let bad_args = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 90,
            "method": "tools/call",
            "params": {
                "name": "android2rust_presets",
                "arguments": "not_object"
            }
        }))
        .unwrap();
        assert_eq!(bad_args["error"]["code"], -32602);

        let unknown_tool = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 91,
            "method": "tools/call",
            "params": {
                "name": "__nonexistent_android_tool",
                "arguments": {}
            }
        }))
        .unwrap();
        assert_eq!(unknown_tool["error"]["code"], -32601);
    }

    #[test]
    fn mcp_wpd_search_and_mutating_policy_gate_work() {
        let tmp = TempDir::new().unwrap();
        let dcim = tmp.path().join("DCIM").join("Camera");
        std::fs::create_dir_all(&dcim).unwrap();
        std::fs::write(dcim.join("IMG_001.jpg"), b"fakejpg").unwrap();
        std::fs::write(dcim.join("notes.txt"), b"hello").unwrap();

        let search_resp = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "android2rust_mobile_file_search",
                "arguments": {
                    "source_dir": tmp.path().display().to_string(),
                    "pattern": "*.jpg"
                }
            }
        }))
        .unwrap();
        assert_eq!(search_resp["result"]["isError"], false);
        let text = search_resp["result"]["content"][0]["text"].as_str().unwrap();
        let payload: Value = serde_json::from_str(text).unwrap();
        assert_eq!(payload["matched_count"], 1);
        assert_eq!(payload["table"]["rows"][0]["filename"], "IMG_001.jpg");

        // ReadOnlyOnly policy blocks mutating delete with JSON-RPC -32003
        let blocked_ro = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_wpd_delete",
                    "arguments": { "device_id": "dev0", "object_id": "obj0", "confirm_destructive": true }
                }
            }),
            PolicyMode::ReadOnlyOnly,
        )
        .unwrap();
        assert_eq!(blocked_ro["error"]["code"], -32003);

        // AllowMutating still blocks if confirm_destructive is false/omitted
        let blocked_unconfirmed = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_wpd_delete",
                    "arguments": { "device_id": "dev0", "object_id": "obj0" }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(blocked_unconfirmed["error"]["code"], -32003);
        // ReadOnlyOnly blocks mobile_file_search disk writes (copy_out_dir / export_path) with -32003
        let blocked_copy = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_mobile_file_search",
                    "arguments": {
                        "source_dir": tmp.path().display().to_string(),
                        "copy_out_dir": tmp.path().join("out").display().to_string()
                    }
                }
            }),
            PolicyMode::ReadOnlyOnly,
        )
        .unwrap();
        assert_eq!(blocked_copy["error"]["code"], -32003);

        // ReadOnlyOnly blocks profiles save/delete and report with -32003
        let blocked_save = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_profiles",
                    "arguments": {
                        "action": "save",
                        "name": "p1",
                        "store_dir": tmp.path().display().to_string()
                    }
                }
            }),
            PolicyMode::ReadOnlyOnly,
        )
        .unwrap();
        assert_eq!(blocked_save["error"]["code"], -32003);
    }

    #[test]
    fn mcp_blocks_destructive_run_without_explicit_confirmation() {
        // Default ReadOnlyOnly blocks android2rust_run with -32003
        let ro_resp = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "android2rust_run",
                "arguments": {
                    "preset": "fastboot-flash-image",
                    "source": "boot.img",
                    "target": "boot",
                    "confirm_destructive": true
                }
            }
        }))
        .unwrap();
        assert_eq!(ro_resp["error"]["code"], -32003);

        // AllowMutating without confirm_destructive also blocks with -32003
        let resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_run",
                    "arguments": {
                        "preset": "fastboot-flash-image",
                        "source": "boot.img",
                        "target": "boot"
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32003);
        let msg = resp["error"]["message"].as_str().unwrap();
        assert!(msg.contains("confirm_destructive=true"));
    }

    #[test]
    fn mcp_inspects_artifact_and_writes_report() {
        let tmp = TempDir::new().unwrap();
        let xml = tmp.path().join("prefs.xml");
        std::fs::write(
            &xml,
            r#"<?xml version="1.0"?><map><string name="token">abc</string></map>"#,
        )
        .unwrap();

        let inspect_resp = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "android2rust_inspect_artifact",
                "arguments": {
                    "path": xml.display().to_string()
                }
            }
        }))
        .unwrap();
        assert_eq!(inspect_resp["result"]["isError"], false);

        let out_html = tmp.path().join("audit.html");
        let out_tl = tmp.path().join("timeline.csv");
        // Under default ReadOnlyOnly, android2rust_report must be refused with -32003
        let denied_rep = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 50,
            "method": "tools/call",
            "params": {
                "name": "android2rust_report",
                "arguments": {
                    "log_path": xml.display().to_string(),
                    "output": out_html.display().to_string(),
                    "format": "html"
                }
            }
        }))
        .unwrap();
        assert_eq!(denied_rep["error"]["code"], -32003);
        assert!(!out_html.exists());

        // Under AllowMutating + confirm_destructive=true, report generation succeeds
        let rep_resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_report",
                    "arguments": {
                        "log_path": xml.display().to_string(),
                        "output": out_html.display().to_string(),
                        "format": "html",
                        "timeline_output": out_tl.display().to_string(),
                        "case_id": "CASE-MCP-1",
                        "evidence_id": "EV-99",
                        "examiner": "MCP-Audit",
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(rep_resp["result"]["isError"], false);
        assert!(out_html.is_file());
        assert!(out_tl.is_file());
        let html = std::fs::read_to_string(&out_html).unwrap();
        assert!(html.contains("CASE-MCP-1"));
        let text = rep_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("log_sha512"));
    }

    #[test]
    fn mcp_build_command_supports_op_and_slot_arguments() {
        let resp = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "android2rust_build_command",
                "arguments": {
                    "op": "fastboot-flash",
                    "slot": "b",
                    "target": "init_boot",
                    "source": "init_boot.img"
                }
            }
        }))
        .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            parsed["command_line"],
            "fastboot --slot b flash init_boot init_boot.img"
        );
        assert_eq!(parsed["destructive"], true);
    }

    #[test]
    fn mcp_dry_run_forwards_provenance_and_report_validates_jobs() {
        let tmp = TempDir::new().unwrap();
        let resp = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "android2rust_dry_run",
                "arguments": {
                    "op": "devices",
                    "case_id": "CASE-DRY-7",
                    "evidence_id": "EV-7",
                    "examiner": "Audit Bot"
                }
            }
        }))
        .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let dry_val: Value = serde_json::from_str(text).unwrap();
        assert_eq!(dry_val["case_meta"]["case_id"], "CASE-DRY-7");

        // android2rust_report rejects invalid job lacking required target (under AllowMutating)
        let invalid_rep = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_report",
                    "arguments": {
                        "op": "install",
                        "output": tmp.path().join("bad.html").display().to_string(),
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(invalid_rep["result"]["isError"], true);
    }

    #[test]
    fn mcp_policy_modes_and_dry_run_previews_enforce_strict_guards() {
        let tmp = TempDir::new().unwrap();
        let dcim = tmp.path().join("DCIM");
        std::fs::create_dir_all(&dcim).unwrap();
        std::fs::write(dcim.join("photo.jpg"), b"jpeg-bytes").unwrap();
        let copy_out_dir = tmp.path().join("copied");
        let export_csv = tmp.path().join("export.csv");
        let report_html = tmp.path().join("report.html");
        let profile_dir = tmp.path().join("profiles");

        // 1. ReadOnlyOnly blocks every mutating action even if dry_run=true or confirm_destructive=true
        for (id, tool, args) in [
            (
                101,
                "android2rust_run",
                json!({ "op": "devices", "dry_run": true, "confirm_destructive": true }),
            ),
            (
                102,
                "android2rust_profiles",
                json!({ "action": "delete", "name": "p1", "store_dir": profile_dir.display().to_string(), "confirm_destructive": true }),
            ),
            (
                103,
                "android2rust_report",
                json!({ "output": report_html.display().to_string(), "dry_run": true }),
            ),
            (
                104,
                "android2rust_mobile_file_search",
                json!({ "source_dir": tmp.path().display().to_string(), "export_path": export_csv.display().to_string(), "dry_run": true }),
            ),
            (
                105,
                "android2rust_mobile_file_search",
                json!({ "source_dir": tmp.path().display().to_string(), "copy_out_dir": copy_out_dir.display().to_string(), "confirm_destructive": true }),
            ),
            (
                106,
                "android2rust_wpd_delete",
                json!({ "device_id": "d1", "object_id": "o1", "dry_run": true }),
            ),
        ] {
            let resp = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": args }
                }),
                PolicyMode::ReadOnlyOnly,
            )
            .unwrap();
            assert_eq!(resp["error"]["code"], -32003, "tool {tool} id={id} must return -32003");
        }

        // ReadOnlyOnly still permits profiles list
        let list_ok = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 107,
            "method": "tools/call",
            "params": {
                "name": "android2rust_profiles",
                "arguments": { "action": "list", "store_dir": profile_dir.display().to_string() }
            }
        }))
        .unwrap();
        assert_eq!(list_ok["result"]["isError"], false);

        // 2. DryRunOnly blocks non-dry-run mutating calls with -32003 and allows dry_run=true previews without disk writes
        let dry_blocked = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 108,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_report",
                    "arguments": { "output": report_html.display().to_string() }
                }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_blocked["error"]["code"], -32003);

        // Destructive android2rust_run preview works under DryRunOnly & AllowMutating with dry_run=true and no confirm_destructive
        for (id, policy) in [(109, PolicyMode::DryRunOnly), (110, PolicyMode::AllowMutating)] {
            let run_preview = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": {
                        "name": "android2rust_run",
                        "arguments": {
                            "preset": "fastboot-flash-image",
                            "source": "boot.img",
                            "target": "boot",
                            "dry_run": true
                        }
                    }
                }),
                policy,
            )
            .unwrap();
            assert_eq!(run_preview["result"]["isError"], false, "resp: {run_preview}");
            let payload: Value =
                serde_json::from_str(run_preview["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(payload["dry_run"], true);
        }

        // Dry-run previews on profiles save, report, mobile_file_search copy_out/export, and wpd_delete do NOT mutate disk
        let prof_preview = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 111,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_profiles",
                    "arguments": {
                        "action": "save",
                        "name": "preview_only",
                        "store_dir": profile_dir.display().to_string(),
                        "dry_run": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(prof_preview["result"]["isError"], false);
        assert!(!profile_dir.exists(), "dry_run profile save must not create files");

        let search_preview = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 112,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_mobile_file_search",
                    "arguments": {
                        "source_dir": tmp.path().display().to_string(),
                        "copy_out_dir": copy_out_dir.display().to_string(),
                        "export_path": export_csv.display().to_string(),
                        "dry_run": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(search_preview["result"]["isError"], false);
        assert!(!copy_out_dir.exists(), "dry_run copy_out_dir must not create files");
        assert!(!export_csv.exists(), "dry_run export_path must not create files");

        // 3. AllowMutating blocks mobile_file_search disk writes without confirm_destructive=true
        let search_unconfirmed = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 113,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_mobile_file_search",
                    "arguments": {
                        "source_dir": tmp.path().display().to_string(),
                        "export_path": export_csv.display().to_string()
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(search_unconfirmed["error"]["code"], -32003);
        assert!(!export_csv.exists());

        // 4. Remote ADB shell injection is blocked by validation even under AllowMutating + confirm_destructive=true
        let inj_resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 114,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_run",
                    "arguments": {
                        "op": "disable",
                        "target": "com.foo; rm -rf /sdcard/*",
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(inj_resp["result"]["isError"], true);
        let err_txt = inj_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(err_txt.contains("INVALID_PACKAGE_ID"), "got: {err_txt}");

        // 5. P1-33: Logcat -c and arbitrary Shell are flagged destructive; unsafe Logcat/BackupAb options rejected
        let logcat_clear_build = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 115,
            "method": "tools/call",
            "params": {
                "name": "android2rust_build_command",
                "arguments": { "command": "adb logcat -c" }
            }
        }))
        .unwrap();
        let lc_val: Value =
            serde_json::from_str(logcat_clear_build["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(lc_val["destructive"], true);

        let shell_arb_build = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 116,
            "method": "tools/call",
            "params": {
                "name": "android2rust_build_command",
                "arguments": { "op": "shell", "target": "rm -f /sdcard/file.txt" }
            }
        }))
        .unwrap();
        let sh_val: Value =
            serde_json::from_str(shell_arb_build["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(sh_val["destructive"], true);

        // Logcat filter flag injection blocked by validation even under AllowMutating + confirm_destructive=true
        let bad_logcat_run = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 117,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_run",
                    "arguments": {
                        "job": {
                            "name": "Bad Logcat",
                            "description": "",
                            "tool": "Adb",
                            "operation": "Logcat",
                            "serial": "",
                            "transport": "Auto",
                            "source_path": "",
                            "target_path": "",
                            "reboot_target": "System",
                            "package_opts": {
                                "third_party_only": false, "system_only": false, "show_apk_path": false,
                                "show_installer": false, "show_uid": false, "reinstall": false,
                                "allow_downgrade": false, "grant_permissions": false, "keep_data": false,
                                "user_id": null
                            },
                            "transfer_opts": { "preserve_timestamps": false, "sync_only_newer": false, "compression": null },
                            "logcat_opts": {
                                "buffers": ["main; id"],
                                "dump_and_exit": true,
                                "clear_first": false,
                                "format": "threadtime",
                                "filter_specs": [],
                                "max_lines": 100
                            },
                            "backup_opts": {
                                "include_apk": false, "include_obb": false, "include_shared": false,
                                "all_apps": false, "include_system": false, "packages": []
                            },
                            "fastboot_opts": {
                                "partition": "", "slot": null, "skip_reboot": false,
                                "wipe_userdata": false, "disable_verity": false, "disable_verification": false
                            },
                            "forensic_opts": {
                                "compute_sha256": true, "extract_manifest_permissions": true,
                                "inspect_sqlite_tables": true, "inspect_ab_tar_entries": true,
                                "max_entries": 2000, "case_meta": {}
                            },
                            "dry_run": false,
                            "extra_args": []
                        },
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(bad_logcat_run["result"]["isError"], true);
        assert!(
            bad_logcat_run["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("INVALID_LOGCAT_OPTION")
        );

        // Arbitrary shell command without confirm_destructive returns -32003 under AllowMutating
        let shell_unconfirmed = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 118,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_run",
                    "arguments": { "op": "shell", "target": "settings put global test 1" }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(shell_unconfirmed["error"]["code"], -32003);
    }

    fn parse_tool_text(resp: &Value) -> Value {
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn mcp_phase1c_schema_validation_precedence_and_parity_fixes() {
        // initialize advertises experimental.guapRollback = true and tools/list preserves 13 tools (9 RO + 4 Mut)
        let init = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 200,
            "method": "initialize"
        }))
        .unwrap();
        assert_eq!(init["result"]["capabilities"]["experimental"]["guapRollback"], true);

        let tools = get_tools_manifest();
        let arr = tools.as_array().unwrap();
        assert_eq!(arr.len(), 13);
        let ro_count = arr
            .iter()
            .filter(|t| t["annotations"]["readOnlyHint"].as_bool() == Some(true))
            .count();
        let mut_count = arr
            .iter()
            .filter(|t| t["annotations"]["readOnlyHint"].as_bool() == Some(false))
            .count();
        assert_eq!(ro_count, 9);
        assert_eq!(mut_count, 4);

        // -32003 PolicyDenied must precede -32602 InvalidParams on legacy tools
        let ro_missing_output = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 201,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_report",
                    "arguments": { "max_entries": -5 }
                }
            }),
            PolicyMode::ReadOnlyOnly,
        )
        .unwrap();
        assert_eq!(ro_missing_output["error"]["code"], -32003);

        let unconfirmed_missing_output = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 202,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_report",
                    "arguments": {}
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(unconfirmed_missing_output["error"]["code"], -32003);

        // dry_run=true preview does NOT bypass schema validation (-32602 for missing required 'output')
        let dry_missing_output = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 203,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_report",
                    "arguments": { "dry_run": true }
                }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_missing_output["error"]["code"], -32602);

        // Negative max_entries on android2rust_report fails schema validation (-32602)
        let bad_max_entries = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 204,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_report",
                    "arguments": { "output": "out.html", "max_entries": -1, "dry_run": true }
                }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(bad_max_entries["error"]["code"], -32602);

        // android2rust_decode_status accepts both string and integer code, rejects boolean
        for (req_id, code_val) in [(205, json!(1)), (206, json!("DEVICE_UNAUTHORIZED"))] {
            let ok = handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_decode_status",
                    "arguments": { "code": code_val }
                }
            }))
            .unwrap();
            assert_eq!(ok["result"]["isError"], false, "code={code_val}: {ok}");
        }
        let bad_code = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 207,
            "method": "tools/call",
            "params": {
                "name": "android2rust_decode_status",
                "arguments": { "code": true }
            }
        }))
        .unwrap();
        assert_eq!(bad_code["error"]["code"], -32602);

        // android2rust_build_command accepts command + days
        let build_cmd = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 208,
            "method": "tools/call",
            "params": {
                "name": "android2rust_build_command",
                "arguments": {
                    "command": "adb devices",
                    "task_name": "AndroidDaily",
                    "cadence": "weekly",
                    "days": "MON,WED"
                }
            }
        }))
        .unwrap();
        assert_eq!(build_cmd["result"]["isError"], false, "build_cmd: {build_cmd}");

        // android2rust_report accepts command/preset/op/serial/slot/max_entries
        let rep_schema_ok = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 209,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_report",
                    "arguments": {
                        "output": "out.html",
                        "op": "devices",
                        "preset": "adb-devices",
                        "command": "adb devices",
                        "serial": "SER123",
                        "slot": "a",
                        "max_entries": 50,
                        "dry_run": true
                    }
                }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(
            rep_schema_ok["result"]["isError"], false,
            "rep_schema_ok: {rep_schema_ok}"
        );

        // WpdDevicesAction accepts sort and columns
        let tmp = TempDir::new().unwrap();
        let dcim = tmp.path().join("DCIM");
        std::fs::create_dir_all(&dcim).unwrap();
        std::fs::write(dcim.join("a.jpg"), b"123").unwrap();
        let wpd_dev = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 210,
            "method": "tools/call",
            "params": {
                "name": "android2rust_wpd_devices",
                "arguments": {
                    "source_dir": tmp.path().display().to_string(),
                    "sort": "friendly_name:asc",
                    "columns": ["device_id", "friendly_name"]
                }
            }
        }))
        .unwrap();
        assert_eq!(wpd_dev["result"]["isError"], false, "wpd_dev: {wpd_dev}");
    }

    #[test]
    fn mcp_phase2d_rollback_policy_matrix_and_non_restorable_rejection() {
        let tmp = TempDir::new().unwrap();
        let report_path = tmp.path().join("r.html");

        // Emit non-restorable snapshots for android2rust_run (dry_run) and android2rust_wpd_delete (dry_run)
        let run_resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 301,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_run",
                    "arguments": { "op": "devices", "dry_run": true }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        let run_snap = parse_tool_text(&run_resp)["rollback_snapshot"].clone();
        assert_eq!(run_snap["action"], "android2rust_run");
        assert_eq!(run_snap["restorable"], false);

        let wpd_del_resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 302,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_wpd_delete",
                    "arguments": { "device_id": "d1", "object_id": "o1", "dry_run": true }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        let wpd_del_snap = parse_tool_text(&wpd_del_resp)["rollback_snapshot"].clone();
        assert_eq!(wpd_del_snap["action"], "android2rust_wpd_delete");
        assert_eq!(wpd_del_snap["restorable"], false);

        // Non-restorable snapshots must be blocked with -32003 under ReadOnlyOnly and DryRunOnly (when dry_run != Some(true)), and rejected with -32602 under AllowMutating (or DryRunOnly with dry_run=true)
        for snap in [run_snap, wpd_del_snap] {
            let ro_block = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 303,
                    "method": "guap/rollback",
                    "params": { "snapshot": snap, "confirm_destructive": true }
                }),
                PolicyMode::ReadOnlyOnly,
            )
            .unwrap();
            assert_eq!(ro_block["error"]["code"], -32003);

            let dry_no_flag_block = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 3031,
                    "method": "guap/rollback",
                    "params": { "snapshot": snap }
                }),
                PolicyMode::DryRunOnly,
            )
            .unwrap();
            assert_eq!(dry_no_flag_block["error"]["code"], -32003);

            let dry_with_flag_nr = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 3032,
                    "method": "guap/rollback",
                    "params": { "snapshot": snap, "dry_run": true }
                }),
                PolicyMode::DryRunOnly,
            )
            .unwrap();
            assert_eq!(dry_with_flag_nr["error"]["code"], -32602);

            let nr_reject = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 304,
                    "method": "guap/rollback",
                    "params": { "snapshot": snap, "confirm_destructive": true }
                }),
                PolicyMode::AllowMutating,
            )
            .unwrap();
            assert_eq!(nr_reject["error"]["code"], -32602);
        }

        // Malformed/missing params under ReadOnlyOnly and DryRunOnly (dry_run != Some(true)) must yield -32003 before -32602
        let ro_malformed_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3041,
                "method": "guap/rollback",
                "params": { "snapshot": "malformed", "dry_run": "bad" }
            }),
            PolicyMode::ReadOnlyOnly,
        )
        .unwrap();
        assert_eq!(ro_malformed_rb["error"]["code"], -32003);

        let dry_empty_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3042,
                "method": "guap/rollback",
                "params": {}
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_empty_rb["error"]["code"], -32003);

        let dry_malformed_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3043,
                "method": "guap/rollback",
                "params": { "snapshot": "malformed", "dry_run": "bad" }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_malformed_rb["error"]["code"], -32003);

        let dry_missing_snap_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3044,
                "method": "guap/rollback",
                "params": { "dry_run": true }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_missing_snap_rb["error"]["code"], -32602);

        // Restorable snapshot policy matrix
        let rep_preview = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 305,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_report",
                    "arguments": { "output": report_path.display().to_string(), "dry_run": true }
                }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        let restorable_snap = parse_tool_text(&rep_preview)["rollback_snapshot"].clone();
        assert_eq!(restorable_snap["restorable"], true);

        let ro_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 306,
                "method": "guap/rollback",
                "params": { "snapshot": restorable_snap, "dry_run": true }
            }),
            PolicyMode::ReadOnlyOnly,
        )
        .unwrap();
        assert_eq!(ro_rb["error"]["code"], -32003);

        let dry_mode_live_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 307,
                "method": "guap/rollback",
                "params": { "snapshot": restorable_snap }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_mode_live_rb["error"]["code"], -32003);

        let dry_mode_dry_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 308,
                "method": "guap/rollback",
                "params": { "snapshot": restorable_snap, "dry_run": true }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_mode_dry_rb["result"]["isError"], false);
        assert_eq!(dry_mode_dry_rb["result"]["structuredContent"]["dry_run"], true);

        let unconfirmed_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 309,
                "method": "guap/rollback",
                "params": { "snapshot": restorable_snap }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(unconfirmed_rb["error"]["code"], -32003);

        let unknown_snap = json!({
            "snapshot_id": "rb-unknown-1",
            "action": "android2rust_nonexistent",
            "target": "t",
            "captured_at_utc": "2026-12-01T00:00:00Z",
            "before_state": {},
            "restore_hint": "none",
            "restorable": true
        });
        let unknown_rb = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 310,
                "method": "guap/rollback",
                "params": { "snapshot": unknown_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(unknown_rb["error"]["code"], -32601);
    }

    #[test]
    fn mcp_phase2d_roundtrip_rollback_profiles_report_and_mobile_file_search() {
        let tmp = TempDir::new().unwrap();

        // 1. android2rust_profiles save(new) -> overwrite -> rollback overwrite -> rollback delete -> delete -> rollback
        let profile_dir = tmp.path().join("profiles");
        let job_v1 = AndroidJob {
            operation: AndroidOperation::Pull,
            source_path: "/sdcard/DCIM".to_string(),
            target_path: "out_v1".to_string(),
            ..Default::default()
        };
        let save_new = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 401,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_profiles",
                    "arguments": {
                        "action": "save",
                        "name": "cam_pull",
                        "description": "v1",
                        "store_dir": profile_dir.display().to_string(),
                        "job": job_v1,
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(save_new["result"]["isError"], false, "save_new: {save_new}");
        let save_new_payload = parse_tool_text(&save_new);
        let snap_new = save_new_payload["rollback_snapshot"].clone();
        assert_eq!(snap_new["restorable"], true);
        let v1_saved = ProfileStore::with_dir(&profile_dir)
            .find_profile("cam_pull")
            .unwrap()
            .unwrap();
        assert_eq!(v1_saved.description, "v1");

        // Overwrite profile
        let save_v2 = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 402,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_profiles",
                    "arguments": {
                        "action": "save",
                        "name": "cam_pull",
                        "description": "v2",
                        "store_dir": profile_dir.display().to_string(),
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        let snap_v2 = parse_tool_text(&save_v2)["rollback_snapshot"].clone();
        assert_eq!(
            ProfileStore::with_dir(&profile_dir)
                .find_profile("cam_pull")
                .unwrap()
                .unwrap()
                .description,
            "v2"
        );

        // Rollback v2 overwrite restores exact v1 profile (including updated_at & description)
        let rb_v2_dry = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 403,
                "method": "guap/rollback",
                "params": { "snapshot": snap_v2, "dry_run": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(rb_v2_dry["result"]["structuredContent"]["dry_run"], true);
        assert_eq!(
            ProfileStore::with_dir(&profile_dir)
                .find_profile("cam_pull")
                .unwrap()
                .unwrap()
                .description,
            "v2"
        );

        let rb_v2 = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 404,
                "method": "guap/rollback",
                "params": { "snapshot": snap_v2, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(rb_v2["result"]["structuredContent"]["rolled_back"], true);
        let restored_v1 = ProfileStore::with_dir(&profile_dir)
            .find_profile("cam_pull")
            .unwrap()
            .unwrap();
        assert_eq!(restored_v1, v1_saved);

        // Delete profile then rollback delete
        let del_resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 405,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_profiles",
                    "arguments": {
                        "action": "delete",
                        "name": "cam_pull",
                        "store_dir": profile_dir.display().to_string(),
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        let snap_del = parse_tool_text(&del_resp)["rollback_snapshot"].clone();
        assert!(
            ProfileStore::with_dir(&profile_dir)
                .find_profile("cam_pull")
                .unwrap()
                .is_none()
        );

        let rb_del = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 406,
                "method": "guap/rollback",
                "params": { "snapshot": snap_del, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(rb_del["result"]["structuredContent"]["rolled_back"], true);
        assert_eq!(
            ProfileStore::with_dir(&profile_dir)
                .find_profile("cam_pull")
                .unwrap()
                .unwrap(),
            v1_saved
        );

        // Rollback initial save deletes profile and removes newly created profiles.json / dir
        let rb_new = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 407,
                "method": "guap/rollback",
                "params": { "snapshot": snap_new, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(rb_new["result"]["structuredContent"]["rolled_back"], true);
        assert!(!profile_dir.join("profiles.json").exists());

        // 2. android2rust_report (format="all" + timeline_output + pre-existing file restore)
        let xml = tmp.path().join("prefs.xml");
        std::fs::write(&xml, r#"<?xml version="1.0"?><map><string name="k">v</string></map>"#).unwrap();
        let rep_dir = tmp.path().join("reports");
        let rep_stem = rep_dir.join("case.html");
        let tl_path = tmp.path().join("tl_dir").join("timeline.csv");
        std::fs::create_dir_all(&rep_dir).unwrap();
        let pre_json = rep_dir.join("case.json");
        std::fs::write(&pre_json, b"{\"prior\":true}").unwrap();

        let rep_resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 408,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_report",
                    "arguments": {
                        "log_path": xml.display().to_string(),
                        "output": rep_stem.display().to_string(),
                        "format": "all",
                        "timeline_output": tl_path.display().to_string(),
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(rep_resp["result"]["isError"], false);
        let rep_snap = parse_tool_text(&rep_resp)["rollback_snapshot"].clone();
        assert!(rep_dir.join("case.html").is_file());
        assert!(rep_dir.join("case.md").is_file());
        assert!(tl_path.is_file());

        let rb_rep_dry = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 409,
                "method": "guap/rollback",
                "params": { "snapshot": rep_snap, "dry_run": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(rb_rep_dry["result"]["structuredContent"]["dry_run"], true);
        assert!(tl_path.is_file());

        let rb_rep = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 410,
                "method": "guap/rollback",
                "params": { "snapshot": rep_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(rb_rep["result"]["structuredContent"]["rolled_back"], true);
        assert!(!rep_dir.join("case.html").exists());
        assert!(!rep_dir.join("case.md").exists());
        assert!(!tl_path.exists());
        assert_eq!(std::fs::read_to_string(&pre_json).unwrap(), "{\"prior\":true}");

        // 3. android2rust_mobile_file_search round-trip rollback (copy_out_dir + export_path + .custody.json sidecar)
        let mtp_src = tmp.path().join("mtp_src");
        std::fs::create_dir_all(mtp_src.join("DCIM")).unwrap();
        std::fs::write(mtp_src.join("DCIM").join("pic.jpg"), b"jpgdata").unwrap();
        let copy_dest = tmp.path().join("copied_out");
        let export_csv = tmp.path().join("exports").join("wpd.csv");
        let export_sidecar = custody_sidecar_path(&export_csv);

        let search_live = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 411,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_mobile_file_search",
                    "arguments": {
                        "source_dir": mtp_src.display().to_string(),
                        "copy_out_dir": copy_dest.display().to_string(),
                        "export_path": export_csv.display().to_string(),
                        "export_format": "csv",
                        "confirm_destructive": true
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(search_live["result"]["isError"], false, "search_live: {search_live}");
        let search_snap = parse_tool_text(&search_live)["rollback_snapshot"].clone();
        assert_eq!(search_snap["restorable"], true);
        assert!(copy_dest.join("DCIM").join("pic.jpg").is_file());
        assert!(export_csv.is_file());
        assert!(export_sidecar.is_file());

        let rb_search_dry = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 412,
                "method": "guap/rollback",
                "params": { "snapshot": search_snap, "dry_run": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(rb_search_dry["result"]["structuredContent"]["dry_run"], true);
        assert!(export_sidecar.is_file());

        let rb_search = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 413,
                "method": "guap/rollback",
                "params": { "snapshot": search_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(rb_search["result"]["structuredContent"]["rolled_back"], true);
        assert!(!copy_dest.exists(), "copied directory should be cleaned up");
        assert!(!export_csv.exists(), "export CSV should be deleted");
        assert!(!export_sidecar.exists(), ".custody.json sidecar must be deleted");
    }

    #[test]
    fn mcp_conditional_write_policy_precedes_schema_validation() {
        let tmp = TempDir::new().unwrap();
        let dcim = tmp.path().join("DCIM");
        std::fs::create_dir_all(&dcim).unwrap();
        std::fs::write(dcim.join("a.jpg"), b"jpg").unwrap();
        let copy_out = tmp.path().join("copy_out");
        let export_csv = tmp.path().join("export.csv");

        // Under ReadOnlyOnly, supplying copy_out_dir or export_path + invalid schema (limit: 0) must return -32003 BEFORE -32602
        for (req_id, args) in [
            (
                501,
                json!({
                    "source_dir": tmp.path().display().to_string(),
                    "copy_out_dir": copy_out.display().to_string(),
                    "limit": 0
                }),
            ),
            (
                502,
                json!({
                    "source_dir": tmp.path().display().to_string(),
                    "export_path": export_csv.display().to_string(),
                    "limit": 0
                }),
            ),
            (
                503,
                json!({
                    "source_dir": tmp.path().display().to_string(),
                    "copy_out_dir": copy_out.display().to_string(),
                    "dry_run": true,
                    "limit": 0
                }),
            ),
            (
                504,
                json!({
                    "source_dir": tmp.path().display().to_string(),
                    "export_path": export_csv.display().to_string(),
                    "dry_run": "false",
                    "limit": 0
                }),
            ),
        ] {
            let resp = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": "android2rust_mobile_file_search",
                        "arguments": args
                    }
                }),
                PolicyMode::ReadOnlyOnly,
            )
            .unwrap();
            assert_eq!(resp["error"]["code"], -32003, "id={req_id}: {resp}");
        }

        // Read-only calls without write paths (absent, empty, whitespace, or null) still pass ReadOnlyOnly and return -32602 on invalid schema
        for (req_id, args) in [
            (
                505,
                json!({
                    "source_dir": tmp.path().display().to_string(),
                    "limit": 0
                }),
            ),
            (
                506,
                json!({
                    "source_dir": tmp.path().display().to_string(),
                    "copy_out_dir": "",
                    "export_path": null,
                    "limit": 0
                }),
            ),
            (
                507,
                json!({
                    "source_dir": tmp.path().display().to_string(),
                    "copy_out_dir": "   ",
                    "limit": 0
                }),
            ),
        ] {
            let resp = handle_jsonrpc_request_with_policy(
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": "android2rust_mobile_file_search",
                        "arguments": args
                    }
                }),
                PolicyMode::ReadOnlyOnly,
            )
            .unwrap();
            assert_eq!(resp["error"]["code"], -32602, "id={req_id}: {resp}");
        }

        // Valid read-only call with null/empty write paths still succeeds under ReadOnlyOnly
        let ro_ok = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 508,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_mobile_file_search",
                    "arguments": {
                        "source_dir": tmp.path().display().to_string(),
                        "copy_out_dir": "",
                        "export_path": null
                    }
                }
            }),
            PolicyMode::ReadOnlyOnly,
        )
        .unwrap();
        assert_eq!(ro_ok["result"]["isError"], false, "ro_ok: {ro_ok}");

        // Under DryRunOnly: without dry_run=true -> -32003 even with limit=0; with dry_run=true -> -32602
        let dry_blocked = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 509,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_mobile_file_search",
                    "arguments": {
                        "source_dir": tmp.path().display().to_string(),
                        "copy_out_dir": copy_out.display().to_string(),
                        "dry_run": "false",
                        "limit": 0
                    }
                }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_blocked["error"]["code"], -32003);

        let dry_schema_err = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 510,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_mobile_file_search",
                    "arguments": {
                        "source_dir": tmp.path().display().to_string(),
                        "copy_out_dir": copy_out.display().to_string(),
                        "dry_run": true,
                        "limit": 0
                    }
                }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(dry_schema_err["error"]["code"], -32602);

        // Under AllowMutating: without confirm_destructive=true (or non-bool "false") -> -32003 even with limit=0; with confirm_destructive=true -> -32602
        let allow_blocked = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 511,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_mobile_file_search",
                    "arguments": {
                        "source_dir": tmp.path().display().to_string(),
                        "export_path": export_csv.display().to_string(),
                        "confirm_destructive": "false",
                        "limit": 0
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(allow_blocked["error"]["code"], -32003);

        let allow_schema_err = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 512,
                "method": "tools/call",
                "params": {
                    "name": "android2rust_mobile_file_search",
                    "arguments": {
                        "source_dir": tmp.path().display().to_string(),
                        "export_path": export_csv.display().to_string(),
                        "confirm_destructive": true,
                        "limit": 0
                    }
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(allow_schema_err["error"]["code"], -32602);
    }
}

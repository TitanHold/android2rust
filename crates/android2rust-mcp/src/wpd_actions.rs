use super::*;

pub fn build_wpd_registry(policy: PolicyMode) -> McpServerRegistry {
    let mut reg = McpServerRegistry::new(policy).with_server_info(SERVER_NAME, SERVER_VERSION);
    reg.register_action(Arc::new(WpdDevicesAction));
    reg.register_action(Arc::new(MobileFileSearchAction { policy }));
    reg.register_action(Arc::new(WpdDeleteAction));
    reg
}

pub(super) struct WpdDevicesAction;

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

pub(super) struct MobileFileSearchAction {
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
            max_results: args["max_results"]
                .as_u64()
                .map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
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
            let main_snap = capture_path_state("export", out_path, !dry_run);
            let sidecar_snap = capture_path_state("custody_sidecar", &sidecar_path, !dry_run);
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
                        let (snap, non_restorable) = if overwrite && planned.exists() {
                            capture_path_state("copy_out", &planned, false)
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
                        if non_restorable {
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
            let hint = if dry_run && any_too_large {
                "Dry-run preview omitted prior file contents for pre-existing target(s)"
            } else {
                "Remove newly copied/exported files (including .custody.json sidecar) and restore any overwritten files"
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
                hint,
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

pub(super) struct WpdDeleteAction;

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

pub(super) fn select_wpd_source(args: &Value) -> Box<dyn MtpDeviceSource> {
    if let Some(dir) = args["source_dir"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        Box::new(DirectoryMtpSource::new(dir))
    } else {
        Box::new(LiveWpdSource::new())
    }
}

pub(super) fn parse_mcp_dt(raw: Option<&str>) -> Result<Option<DateTime<Utc>>, McpToolError> {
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

pub(super) fn parse_mcp_table_query(schema: &TableSchema, args: &Value) -> Result<TableQuery, McpToolError> {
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
    let offset = args["offset"]
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);
    let limit = args["limit"].as_u64().map(|n| usize::try_from(n).unwrap_or(usize::MAX));
    let _ = SortDirection::Asc;
    Ok(TableQuery {
        filter,
        sort,
        columns,
        offset,
        limit,
    })
}

pub(super) fn table_data_to_json(data: &TableData) -> Value {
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

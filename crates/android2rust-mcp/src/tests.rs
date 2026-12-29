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

#[test]
fn mcp_live_rollback_rejects_forged_snapshots_for_legacy_and_wpd_actions() {
    let tmp = TempDir::new().unwrap();
    let victim = tmp.path().join("victim.txt");
    std::fs::write(&victim, b"precious").unwrap();

    for (req_id, action, before_state) in [
        (
            601,
            "android2rust_report",
            json!({
                "files": [{
                    "path": victim.display().to_string(),
                    "existed": false
                }]
            }),
        ),
        (
            602,
            "android2rust_mobile_file_search",
            json!({
                "files": [{
                    "path": victim.display().to_string(),
                    "existed": false
                }]
            }),
        ),
    ] {
        let forged = RollbackSnapshot::new(action, victim.display().to_string(), before_state, "forged", true);
        let resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "guap/rollback",
                "params": {
                    "snapshot": forged,
                    "dry_run": false,
                    "confirm_destructive": true
                }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32003, "action={action}: {resp}");
        assert!(victim.is_file(), "forged rollback must not delete victim file");
    }
}

#[test]
fn mcp_dry_run_never_reads_existing_target_file_bytes() {
    let tmp = TempDir::new().unwrap();

    // 1. Existing android2rust_report target file: metadata only, prior_bytes_hex null, restorable false
    let report_secret = b"ANDROID_SECRET_REPORT_BYTES_1234";
    let report_secret_hex = encode_hex_lower(report_secret);
    let existing_report = tmp.path().join("existing.html");
    std::fs::write(&existing_report, report_secret).unwrap();

    let rep_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 701,
            "method": "tools/call",
            "params": {
                "name": "android2rust_report",
                "arguments": {
                    "output": existing_report.to_string_lossy(),
                    "format": "html",
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    assert_eq!(rep_resp["result"]["isError"], false);
    let rep_text = rep_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!rep_text.contains(&report_secret_hex));
    assert!(!rep_text.contains("ANDROID_SECRET_REPORT_BYTES_1234"));
    let rep_payload: Value = serde_json::from_str(rep_text).unwrap();
    assert_eq!(rep_payload["rollback_snapshot"]["restorable"], false);
    assert_eq!(
        rep_payload["rollback_snapshot"]["before_state"]["files"][0]["existed_before"],
        true
    );
    assert!(rep_payload["rollback_snapshot"]["before_state"]["files"][0]["prior_bytes_hex"].is_null());

    // 2. Existing mobile_file_search copy_out overwrite, export, and .custody.json sidecar targets
    let mtp_src = tmp.path().join("mtp_src");
    std::fs::create_dir_all(mtp_src.join("DCIM")).unwrap();
    std::fs::write(mtp_src.join("DCIM").join("pic.jpg"), b"newjpg").unwrap();

    let copy_dest = tmp.path().join("copy_dest");
    std::fs::create_dir_all(copy_dest.join("DCIM")).unwrap();
    let copy_secret = b"ANDROID_SECRET_COPYOUT_BYTES_5678";
    let copy_secret_hex = encode_hex_lower(copy_secret);
    std::fs::write(copy_dest.join("DCIM").join("pic.jpg"), copy_secret).unwrap();

    let export_csv = tmp.path().join("export.csv");
    let export_secret = b"ANDROID_SECRET_EXPORT_BYTES_9012";
    let export_secret_hex = encode_hex_lower(export_secret);
    std::fs::write(&export_csv, export_secret).unwrap();

    let sidecar_path = custody_sidecar_path(&export_csv);
    let sidecar_secret = b"ANDROID_SECRET_SIDECAR_BYTES_3456";
    let sidecar_secret_hex = encode_hex_lower(sidecar_secret);
    std::fs::write(&sidecar_path, sidecar_secret).unwrap();

    let search_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 702,
            "method": "tools/call",
            "params": {
                "name": "android2rust_mobile_file_search",
                "arguments": {
                    "source_dir": mtp_src.to_string_lossy(),
                    "copy_out_dir": copy_dest.to_string_lossy(),
                    "overwrite": true,
                    "export_path": export_csv.to_string_lossy(),
                    "export_format": "csv",
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    assert_eq!(search_resp["result"]["isError"], false);
    let search_text = search_resp["result"]["content"][0]["text"].as_str().unwrap();
    for (label, raw, hex) in [
        ("copy_out", "ANDROID_SECRET_COPYOUT_BYTES_5678", &copy_secret_hex),
        ("export", "ANDROID_SECRET_EXPORT_BYTES_9012", &export_secret_hex),
        ("sidecar", "ANDROID_SECRET_SIDECAR_BYTES_3456", &sidecar_secret_hex),
    ] {
        assert!(!search_text.contains(hex), "{label} hex leaked in dry_run");
        assert!(!search_text.contains(raw), "{label} raw leaked in dry_run");
    }
    let search_payload: Value = serde_json::from_str(search_text).unwrap();
    assert_eq!(search_payload["rollback_snapshot"]["restorable"], false);
    let files = search_payload["rollback_snapshot"]["before_state"]["files"]
        .as_array()
        .unwrap();
    assert_eq!(files.len(), 3);
    for f in files {
        assert_eq!(f["existed_before"], true);
        assert!(f["prior_bytes_hex"].is_null());
    }

    // 3. Export-only dry_run (without copy_out_dir) also emits metadata only and marks non-restorable
    let export_only = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 703,
            "method": "tools/call",
            "params": {
                "name": "android2rust_mobile_file_search",
                "arguments": {
                    "source_dir": mtp_src.to_string_lossy(),
                    "export_path": export_csv.to_string_lossy(),
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    assert_eq!(export_only["result"]["isError"], false);
    let eo_text = export_only["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!eo_text.contains(&export_secret_hex));
    assert!(!eo_text.contains(&sidecar_secret_hex));
    let eo_payload: Value = serde_json::from_str(eo_text).unwrap();
    assert_eq!(eo_payload["rollback_snapshot"]["restorable"], false);

    // 4. Non-existent report target remains restorable=true with existed_before=false
    let fresh_report = tmp.path().join("fresh.html");
    let fresh_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 704,
            "method": "tools/call",
            "params": {
                "name": "android2rust_report",
                "arguments": {
                    "output": fresh_report.to_string_lossy(),
                    "format": "html",
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    let fresh_payload = parse_tool_text(&fresh_resp);
    assert_eq!(fresh_payload["rollback_snapshot"]["restorable"], true);
    assert_eq!(
        fresh_payload["rollback_snapshot"]["before_state"]["files"][0]["existed_before"],
        false
    );
    assert!(fresh_payload["rollback_snapshot"]["before_state"]["files"][0]["prior_bytes_hex"].is_null());
}

#[test]
fn mcp_bounded_stdio_line_reader_rejects_oversized_and_drains() {
    let input = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\"}}\r\n{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}\r\n",
        "x".repeat(256)
    );
    let reader = std::io::BufReader::with_capacity(16, std::io::Cursor::new(input.as_bytes()));
    let mut out_buf = Vec::new();
    serve_reader_writer_with_limit(reader, &mut out_buf, PolicyMode::ReadOnlyOnly, 128).unwrap();

    let out_str = String::from_utf8(out_buf).unwrap();
    let lines: Vec<Value> = out_str.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["id"], json!(null));
    assert_eq!(lines[0]["error"]["code"], json!(-32600));
    assert_eq!(lines[1]["id"], json!(2));
    assert_eq!(lines[1]["result"], json!({}));
}

#[test]
fn mcp_persistent_rollback_dir_cross_instance_auth_replay_tamper_and_dry_run() {
    let tmp = TempDir::new().unwrap();
    let rb_dir = tmp.path().join("rollback_store");
    let profile_dir = tmp.path().join("profiles");
    let job = AndroidJob {
        operation: AndroidOperation::Pull,
        source_path: "/sdcard/DCIM".to_string(),
        target_path: "out_v1".to_string(),
        ..Default::default()
    };

    let reg_a = Mutex::new(IssuedSnapshotRegistry::with_dir(&rb_dir).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&rb_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    // Dry-run preview must never persist a file to rollback_dir.
    let dry_resp = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 701,
            "method": "tools/call",
            "params": {
                "name": "android2rust_profiles",
                "arguments": {
                    "action": "save",
                    "name": "persist_prof",
                    "description": "v1",
                    "store_dir": profile_dir.display().to_string(),
                    "job": &job,
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
        &reg_a,
    )
    .unwrap();
    assert_eq!(dry_resp["result"]["isError"], false);
    assert_eq!(std::fs::read_dir(&rb_dir).unwrap().count(), 0);

    // Live action persists <snapshot_id>.rollback.json atomically.
    let live_resp = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 702,
            "method": "tools/call",
            "params": {
                "name": "android2rust_profiles",
                "arguments": {
                    "action": "save",
                    "name": "persist_prof",
                    "description": "v1",
                    "store_dir": profile_dir.display().to_string(),
                    "job": &job,
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
        &reg_a,
    )
    .unwrap();
    assert_eq!(live_resp["result"]["isError"], false);
    assert!(
        ProfileStore::with_dir(&profile_dir)
            .find_profile("persist_prof")
            .unwrap()
            .is_some()
    );
    let snap = parse_tool_text(&live_resp)["rollback_snapshot"].clone();
    let snap_id = snap["snapshot_id"].as_str().unwrap();
    let snap_file = rb_dir.join(format!("{snap_id}.rollback.json"));
    assert!(snap_file.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&snap_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Fresh registry B (empty memory, same rollback_dir) verifies from disk.
    let reg_b = Mutex::new(IssuedSnapshotRegistry::with_dir(&rb_dir).unwrap());

    // Tampered snapshot is rejected with -32003 and leaves the stored file intact.
    let mut tampered = snap.clone();
    tampered["restore_hint"] = json!("tampered");
    let tampered_resp = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 703,
            "method": "guap/rollback",
            "params": { "snapshot": tampered, "confirm_destructive": true }
        }),
        PolicyMode::AllowMutating,
        &reg_b,
    )
    .unwrap();
    assert_eq!(tampered_resp["error"]["code"], -32003);
    assert!(snap_file.is_file());
    assert!(
        ProfileStore::with_dir(&profile_dir)
            .find_profile("persist_prof")
            .unwrap()
            .is_some()
    );

    // Authentic snapshot succeeds once on fresh registry B and deletes the file.
    let ok_rb = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 704,
            "method": "guap/rollback",
            "params": { "snapshot": &snap, "confirm_destructive": true }
        }),
        PolicyMode::AllowMutating,
        &reg_b,
    )
    .unwrap();
    assert_eq!(ok_rb["result"]["structuredContent"]["rolled_back"], true);
    assert!(
        ProfileStore::with_dir(&profile_dir)
            .find_profile("persist_prof")
            .unwrap()
            .is_none()
    );
    assert!(!snap_file.exists());

    // Replay fails with -32003 on both B and A.
    for (req_id, reg) in [(705, &reg_b), (706, &reg_a)] {
        let replay = handle_jsonrpc_request_with_registry(
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "guap/rollback",
                "params": { "snapshot": &snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
            reg,
        )
        .unwrap();
        assert_eq!(replay["error"]["code"], -32003);
    }

    // Reject invalid snapshot IDs and oversized files.
    for bad_id in [
        "",
        "../escape",
        "a/b",
        "a\\b",
        "a\0b",
        "a\nb",
        ".hidden",
        "a..b",
        "bad!id",
    ] {
        assert!(!validate_snapshot_id(bad_id), "expected invalid id: {bad_id:?}");
    }
    let long_id = "a".repeat(MAX_SNAPSHOT_ID_LEN + 1);
    assert!(!validate_snapshot_id(&long_id));

    let oversized_snap =
        RollbackSnapshot::new("android2rust_profiles", "p", json!({}), "rm", true).with_snapshot_id("rb-oversized-1");
    let oversized_path = rb_dir.join("rb-oversized-1.rollback.json");
    let oversized_file = std::fs::File::create(&oversized_path).unwrap();
    oversized_file.set_len((MAX_ROLLBACK_RECEIPT_BYTES + 1) as u64).unwrap();
    drop(oversized_file);
    let oversized_res = reg_b.lock().unwrap().verify_and_consume(&oversized_snap);
    assert_eq!(oversized_res.unwrap_err().code, -32003);
    assert!(oversized_path.is_file());

    // Reject symlinked rollback directory and symlinked snapshot file on Unix.
    #[cfg(unix)]
    {
        let real_dir = tmp.path().join("real_rb");
        std::fs::create_dir(&real_dir).unwrap();
        let sym_dir = tmp.path().join("sym_rb");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        assert!(IssuedSnapshotRegistry::with_dir(&sym_dir).is_err());

        let sym_snap =
            RollbackSnapshot::new("android2rust_profiles", "p", json!({}), "rm", true).with_snapshot_id("rb-symlink-1");
        let target_file = tmp.path().join("target_snap.json");
        std::fs::write(&target_file, serde_json::to_vec(&sym_snap).unwrap()).unwrap();
        let sym_file = rb_dir.join("rb-symlink-1.rollback.json");
        std::os::unix::fs::symlink(&target_file, &sym_file).unwrap();
        let sym_res = reg_b.lock().unwrap().verify_and_consume(&sym_snap);
        assert_eq!(sym_res.unwrap_err().code, -32003);
        assert!(target_file.is_file());
    }
}

#[test]
fn mcp_allow_mutating_rollback_policy_precedes_params_and_rejects_bad_preview_format() {
    let malformed = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 901,
            "method": "guap/rollback",
            "params": { "snapshot": "malformed" }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert_eq!(malformed["error"]["code"], -32003);

    let bad_fmt_preview = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 902,
            "method": "tools/call",
            "params": {
                "name": "android2rust_report",
                "arguments": {
                    "output": "out.html",
                    "format": "bogus-format",
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    assert_eq!(bad_fmt_preview["result"]["isError"], true);
}

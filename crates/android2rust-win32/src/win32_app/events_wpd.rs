use super::*;

impl Win32App {
    pub(super) fn register_events(&self) {
        let self2 = self.clone();
        self.wnd.on().wm_create(move |_| {
            {
                let op_labels: Vec<String> = AndroidOperation::ALL.iter().map(|o| o.label().to_string()).collect();
                let _ = self2.op_combo.items().add(&op_labels);

                let st = self2.state.lock().unwrap_or_else(|e| e.into_inner());
                let preset_names: Vec<String> = st.presets.iter().map(|p| p.name.clone()).collect();
                let _ = self2.preset_combo.items().add(&preset_names);
                self2.preset_combo.items().select(Some(0));
            }
            self2.suppress_sync.store(true, Ordering::SeqCst);
            let _ = self2.designer.sch_name.set_text("Android2Rust_DailyPull");
            let _ = self2.designer.sch_time.set_text("02:00");
            let _ = self2.designer.sch_days.set_text("MON,WED,FRI");
            self2.designer.sch_highest.set_check(true);
            let _ = self2.batch_pg.code_edit.set_text("DEVICE_UNAUTHORIZED");
            self2.batch_pg.chk_stop_err.set_check(true);
            let _ = self2.mobile_pg.max_results_edit.set_text("2000");
            self2.suppress_sync.store(false, Ordering::SeqCst);

            self2.refresh_profile_combo();
            self2.sync_job_to_controls();
            self2.refresh_batch_and_history_lists();
            self2.layout_active_tab_page(0);
            Ok(0)
        });

        let self2 = self.clone();
        self.wnd.on().wm_size(move |_| {
            let idx = self2.tab.items().selected().map(|i| i.index()).unwrap_or(0);
            self2.layout_active_tab_page(idx);
            Ok(())
        });

        let self2 = self.clone();
        self.tab.on().tcn_sel_change(move || {
            let idx = self2.tab.items().selected().map(|i| i.index()).unwrap_or(0);
            self2.layout_active_tab_page(idx);
            Ok(())
        });

        let wire_edit = |ed: &gui::Edit| {
            let app = self.clone();
            ed.on().en_change(move || {
                app.sync_controls_to_job();
                Ok(())
            });
        };
        let wire_chk = |cb: &gui::CheckBox| {
            let app = self.clone();
            cb.on().bn_clicked(move || {
                app.sync_controls_to_job();
                Ok(())
            });
        };
        let wire_cmb = |cm: &gui::ComboBox| {
            let app = self.clone();
            cm.on().cbn_sel_change(move || {
                app.sync_controls_to_job();
                Ok(())
            });
        };

        wire_cmb(&self.op_combo);
        wire_cmb(&self.adb_pg.reboot_combo);
        wire_edit(&self.serial_edit);
        wire_edit(&self.src_edit);
        {
            let app = self.clone();
            self.tgt_edit.on().en_change(move || {
                if app.suppress_sync.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let is_fastboot = app
                    .op_combo
                    .items()
                    .selected_index()
                    .and_then(|idx| AndroidOperation::ALL.get(idx as usize))
                    .is_some_and(|op| op.default_tool() == android2rust_core::ToolFamily::Fastboot);
                if is_fastboot {
                    let val = app.tgt_edit.text().unwrap_or_default();
                    app.suppress_sync.store(true, Ordering::SeqCst);
                    let _ = app.fastboot_pg.partition.set_text(&val);
                    app.suppress_sync.store(false, Ordering::SeqCst);
                }
                app.sync_controls_to_job();
                Ok(())
            });
        }
        wire_edit(&self.designer.job_name);
        wire_edit(&self.designer.job_desc);

        for ed in [
            &self.designer.sch_name,
            &self.designer.sch_time,
            &self.designer.sch_days,
        ] {
            let app = self.clone();
            ed.on().en_change(move || {
                let cmd = app
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .cached_command
                    .clone();
                app.update_schtasks_preview(&cmd);
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.designer.sch_cadence.on().cbn_sel_change(move || {
                let cmd = app
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .cached_command
                    .clone();
                app.update_schtasks_preview(&cmd);
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.designer.sch_highest.on().bn_clicked(move || {
                let cmd = app
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .cached_command
                    .clone();
                app.update_schtasks_preview(&cmd);
                Ok(())
            });
        }

        for ed in [
            &self.adb_pg.user_id,
            &self.transfer_pg.compression,
            &self.transfer_pg.bak_packages,
            &self.transfer_pg.log_buffers,
            &self.transfer_pg.log_format,
            &self.transfer_pg.log_max_lines,
            &self.transfer_pg.log_filters,
            &self.fastboot_pg.slot,
            &self.forensics_pg.max_entries,
            &self.forensics_pg.extra_args,
            &self.forensics_pg.case_id,
            &self.forensics_pg.evidence_id,
            &self.forensics_pg.examiner,
            &self.forensics_pg.ab_password,
        ] {
            wire_edit(ed);
        }
        {
            let app = self.clone();
            self.fastboot_pg.partition.on().en_change(move || {
                if app.suppress_sync.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let is_fastboot = app
                    .op_combo
                    .items()
                    .selected_index()
                    .and_then(|idx| AndroidOperation::ALL.get(idx as usize))
                    .is_some_and(|op| op.default_tool() == android2rust_core::ToolFamily::Fastboot);
                if is_fastboot {
                    let val = app.fastboot_pg.partition.text().unwrap_or_default();
                    app.suppress_sync.store(true, Ordering::SeqCst);
                    let _ = app.tgt_edit.set_text(&val);
                    app.suppress_sync.store(false, Ordering::SeqCst);
                }
                app.sync_controls_to_job();
                Ok(())
            });
        }

        {
            let app = self.clone();
            self.adb_pg.third_party.on().bn_clicked(move || {
                if app.adb_pg.third_party.is_checked() && app.adb_pg.system_only.is_checked() {
                    app.suppress_sync.store(true, Ordering::SeqCst);
                    app.adb_pg.system_only.set_check(false);
                    app.suppress_sync.store(false, Ordering::SeqCst);
                }
                app.sync_controls_to_job();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.adb_pg.system_only.on().bn_clicked(move || {
                if app.adb_pg.system_only.is_checked() && app.adb_pg.third_party.is_checked() {
                    app.suppress_sync.store(true, Ordering::SeqCst);
                    app.adb_pg.third_party.set_check(false);
                    app.suppress_sync.store(false, Ordering::SeqCst);
                }
                app.sync_controls_to_job();
                Ok(())
            });
        }

        for cb in [
            &self.adb_pg.show_apk_path,
            &self.adb_pg.show_installer,
            &self.adb_pg.show_uid,
            &self.adb_pg.reinstall,
            &self.adb_pg.allow_downgrade,
            &self.adb_pg.grant_perms,
            &self.adb_pg.keep_data,
            &self.transfer_pg.preserve_ts,
            &self.transfer_pg.sync_newer,
            &self.transfer_pg.bak_apk,
            &self.transfer_pg.bak_obb,
            &self.transfer_pg.bak_shared,
            &self.transfer_pg.bak_all,
            &self.transfer_pg.bak_system,
            &self.transfer_pg.log_dump,
            &self.transfer_pg.log_clear,
            &self.fastboot_pg.skip_reboot,
            &self.fastboot_pg.wipe_userdata,
            &self.fastboot_pg.disable_verity,
            &self.fastboot_pg.disable_verification,
            &self.forensics_pg.sha256,
            &self.forensics_pg.manifest_perms,
            &self.forensics_pg.sqlite_tables,
            &self.forensics_pg.ab_tar,
        ] {
            wire_chk(cb);
        }

        // File & Folder Pickers
        {
            let app = self.clone();
            self.btn_src_file.on().bn_clicked(move || {
                if let Ok(Some(path)) = pick_open_file(
                    app.wnd.hwnd(),
                    "Select APK, .ab Backup, Image, SQLite DB, or Log",
                    &[
                        (
                            "Android Artifacts",
                            "*.apk;*.ab;*.abx;*.img;*.zip;*.db;*.sqlite;*.sqlite3;*.xml;*.log",
                        ),
                        ("All Files", "*.*"),
                    ],
                ) {
                    let _ = app.src_edit.set_text(&path.display().to_string());
                    app.sync_controls_to_job();
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_src_dir.on().bn_clicked(move || {
                if let Ok(Some(path)) = pick_folder(app.wnd.hwnd(), "Select Source / Extraction Folder") {
                    let _ = app.src_edit.set_text(&path);
                    app.sync_controls_to_job();
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_tgt_dir.on().bn_clicked(move || {
                if let Ok(Some(path)) = pick_folder(app.wnd.hwnd(), "Select Target / Output Folder") {
                    let _ = app.tgt_edit.set_text(&path);
                    app.sync_controls_to_job();
                }
                Ok(())
            });
        }

        // Presets & Profiles
        {
            let app = self.clone();
            self.btn_apply_preset.on().bn_clicked(move || {
                if let Some(idx) = app.preset_combo.items().selected_index() {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(p) = st.presets.get(idx as usize).cloned() {
                        st.apply_preset_preserving_paths(p.job);
                        st.status_message = format!("Applied preset '{}'.", p.name);
                    }
                    drop(st);
                    app.sync_job_to_controls();
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_load_prof.on().bn_clicked(move || {
                if let Some(idx) = app.profile_combo.items().selected_index() {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(prof) = st.profiles.get(idx as usize).cloned() {
                        st.job = prof.job;
                        st.refresh_derived();
                        st.status_message = format!("Loaded profile '{}'.", prof.name);
                    }
                    drop(st);
                    app.sync_job_to_controls();
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_save_prof.on().bn_clicked(move || {
                app.save_current_profile();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_del_prof.on().bn_clicked(move || {
                if let Some(idx) = app.profile_combo.items().selected_index() {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(prof) = st.profiles.get(idx as usize).cloned()
                        && let Ok((_, updated)) = st.store.delete_profile(&prof.id)
                    {
                        st.profiles = updated;
                        st.status_message = format!("Deleted profile '{}'.", prof.name);
                        app.refresh_status_bar(&st);
                    }
                    drop(st);
                    app.refresh_profile_combo();
                }
                Ok(())
            });
        }

        // Parse CLI & Copy schtasks
        {
            let app = self.clone();
            self.designer.btn_parse_cmd.on().bn_clicked(move || {
                let raw = app.designer.import_cmd.text().unwrap_or_default();
                let parsed = parse_command_line(&raw);
                {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.job = parsed.job;
                    st.refresh_derived();
                    st.status_message = if parsed.unrecognized_tokens.is_empty() {
                        "Parsed command line into Designer.".to_string()
                    } else {
                        format!(
                            "Parsed command with {} unrecognized token(s).",
                            parsed.unrecognized_tokens.len()
                        )
                    };
                }
                app.sync_job_to_controls();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.designer.btn_copy_sch.on().bn_clicked(move || {
                let txt = app.designer.sch_preview.text().unwrap_or_default();
                if copy_to_clipboard(&txt) {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.status_message = "Copied schtasks command to clipboard.".to_string();
                    app.refresh_status_bar(&st);
                }
                Ok(())
            });
        }

        // Execution Buttons
        {
            let app = self.clone();
            self.btn_dry_run.on().bn_clicked(move || {
                app.trigger_dry_run();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_run_job.on().bn_clicked(move || {
                app.trigger_execute();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_queue_add.on().bn_clicked(move || {
                {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.add_current_to_batch();
                    app.refresh_status_bar(&st);
                }
                app.refresh_batch_and_history_lists();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_stop_job.on().bn_clicked(move || {
                let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(tok) = &st.cancel_token {
                    tok.cancel();
                }
                st.batch_running = false;
                st.status_message = "Cancellation requested...".to_string();
                app.refresh_status_bar(&st);
                Ok(())
            });
        }

        // Live console filter & exports
        {
            let app = self.clone();
            self.console_pg.filter_combo.on().cbn_sel_change(move || {
                app.refresh_action_list();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.console_pg.btn_copy_log.on().bn_clicked(move || {
                let txt = {
                    let st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.live_log_lines.iter().cloned().collect::<Vec<_>>().join("\n")
                };
                if copy_to_clipboard(&txt) {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.status_message = "Copied console log to clipboard.".to_string();
                    app.refresh_status_bar(&st);
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.console_pg.btn_export_html.on().bn_clicked(move || {
                app.export_report(ReportFormat::Html);
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.console_pg.btn_export_tl_csv.on().bn_clicked(move || {
                app.export_report(ReportFormat::TimelineCsv);
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.console_pg.btn_export_tl_jsonl.on().bn_clicked(move || {
                app.export_report(ReportFormat::TimelineJsonl);
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.console_pg.btn_export_all.on().bn_clicked(move || {
                app.export_report(ReportFormat::All);
                Ok(())
            });
        }

        // Batch Queue & History
        {
            let app = self.clone();
            self.batch_pg.btn_add.on().bn_clicked(move || {
                {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.add_current_to_batch();
                    app.refresh_status_bar(&st);
                }
                app.refresh_batch_and_history_lists();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.batch_pg.chk_stop_err.on().bn_clicked(move || {
                let checked = app.batch_pg.chk_stop_err.is_checked();
                app.state.lock().unwrap_or_else(|e| e.into_inner()).batch_stop_on_error = checked;
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.batch_pg.btn_clear_queue.on().bn_clicked(move || {
                {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    if !st.is_running {
                        st.batch_items.clear();
                    }
                }
                app.refresh_batch_and_history_lists();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.batch_pg.btn_remove.on().bn_clicked(move || {
                if let Some(sel) = app.batch_pg.batch_list.items().iter_selected().next() {
                    let idx = sel.index() as usize;
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    if !st.is_running && idx < st.batch_items.len() {
                        st.batch_items.remove(idx);
                    }
                }
                app.refresh_batch_and_history_lists();
                Ok(())
            });
        }
        for (button, dry_mode) in [
            (&self.batch_pg.btn_dry_queue, true),
            (&self.batch_pg.btn_run_queue, false),
        ] {
            let app = self.clone();
            button.on().bn_clicked(move || {
                let first_destructive = {
                    let st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st.is_running || st.batch_items.is_empty() {
                        return Ok(());
                    }
                    if dry_mode {
                        None
                    } else {
                        st.batch_items.iter().find_map(|item| {
                            let mut live = item.job.clone();
                            live.dry_run = false;
                            live.is_destructive().then_some((
                                live.destructive_reasons().join(", "),
                                live.serial,
                                live.source_path,
                                live.target_path,
                            ))
                        })
                    }
                };

                let effective_dry = if let Some((reasons, serial, source_path, target_path)) = first_destructive {
                    let msg_txt = format!(
                        "Batch queue contains destructive Android operation(s): {reasons}\n\nFirst destructive item:\nSerial: {serial}\nSource/Image: {source_path}\nTarget/Partition: {target_path}\n\nClick YES to Execute the live batch queue.\nClick NO to run the entire queue in safe Dry-Run mode instead.\nClick CANCEL to abort."
                    );
                    match app.wnd.hwnd().MessageBox(
                        &msg_txt,
                        "Confirm Destructive Batch Queue",
                        co::MB::YESNOCANCEL | co::MB::ICONWARNING,
                    ) {
                        Ok(co::DLGID::YES) => false,
                        Ok(co::DLGID::NO) => true,
                        _ => return Ok(()),
                    }
                } else {
                    dry_mode
                };

                {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st.is_running || st.batch_items.is_empty() {
                        return Ok(());
                    }
                    for item in &mut st.batch_items {
                        item.status = BatchStatus::Pending;
                        item.note = "Pending".to_string();
                    }
                    st.batch_running = true;
                    st.batch_dry_run = effective_dry;
                    st.active_batch_idx = None;
                }
                app.start_batch_from(0);
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.batch_pg.btn_reload_hist.on().bn_clicked(move || {
                if let Some(sel) = app.batch_pg.hist_list.items().iter_selected().next() {
                    let idx = sel.index() as usize;
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = st.run_history.get(idx).cloned() {
                        st.job = parse_command_line(&entry.command_line).job;
                        st.refresh_derived();
                        st.status_message = format!("Reloaded command from '{}'.", entry.job_name);
                    }
                    drop(st);
                    app.sync_job_to_controls();
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.batch_pg.btn_clear_hist.on().bn_clicked(move || {
                {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = st.store.clear_history();
                    st.run_history.clear();
                }
                app.refresh_batch_and_history_lists();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.batch_pg.btn_decode.on().bn_clicked(move || {
                let code_str = app.batch_pg.code_edit.text().unwrap_or_default();
                let info = decode_status_code(&code_str);
                let _ = app
                    .batch_pg
                    .decode_lbl
                    .hwnd()
                    .SetWindowText(&format!("{} | {}", info.short_label, info.summary));
                Ok(())
            });
        }

        // Bottom Command Bar
        {
            let app = self.clone();
            self.mobile_pg.source_mode_combo.on().cbn_sel_change(move || {
                let use_live = app.mobile_pg.source_mode_combo.items().selected_index() != Some(1);
                app.state.lock().unwrap_or_else(|e| e.into_inner()).wpd_use_live = use_live;
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.mobile_pg.btn_browse_dir.on().bn_clicked(move || {
                if let Ok(Some(dir)) = pick_folder(app.wnd.hwnd(), "Select Offline Synthetic MTP Fixture Directory") {
                    let _ = app.mobile_pg.dir_edit.set_text(&dir);
                    app.mobile_pg.source_mode_combo.items().select(Some(1));
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.wpd_use_live = false;
                    st.wpd_fixture_dir = dir;
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.mobile_pg.btn_list_devices.on().bn_clicked(move || {
                app.run_wpd_list_devices();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.mobile_pg.btn_search.on().bn_clicked(move || {
                app.run_wpd_search();
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.mobile_pg.btn_copy_out.on().bn_clicked(move || {
                app.run_wpd_copy_out();
                Ok(())
            });
        }
        for (button, fmt, def_name, ext, flt) in [
            (
                &self.mobile_pg.btn_exp_csv,
                ExportFormat::Csv,
                "wpd_mobile_search.csv",
                "csv",
                ("CSV (*.csv)", "*.csv"),
            ),
            (
                &self.mobile_pg.btn_exp_json,
                ExportFormat::Json,
                "wpd_mobile_search.json",
                "json",
                ("JSON (*.json)", "*.json"),
            ),
            (
                &self.mobile_pg.btn_exp_html,
                ExportFormat::Html,
                "wpd_mobile_search.html",
                "html",
                ("HTML (*.html)", "*.html"),
            ),
            (
                &self.mobile_pg.btn_exp_md,
                ExportFormat::Markdown,
                "wpd_mobile_search.md",
                "md",
                ("Markdown (*.md)", "*.md"),
            ),
        ] {
            let app = self.clone();
            button.on().bn_clicked(move || {
                app.export_wpd_table(fmt, def_name, ext, flt);
                Ok(())
            });
        }

        // Bottom Command Bar
        {
            let app = self.clone();
            self.btn_copy_cmd.on().bn_clicked(move || {
                let cmd = app
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .cached_command
                    .clone();
                if copy_to_clipboard(&cmd) {
                    let mut st = app.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.status_message = "Copied command line to clipboard.".to_string();
                    app.refresh_status_bar(&st);
                }
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_exp_recipe.on().bn_clicked(move || {
                let content = serialize_recipe(&app.state.lock().unwrap_or_else(|e| e.into_inner()).job);
                app.export_text_artifact(
                    "Export .a2r Recipe",
                    "android_job.a2r",
                    "a2r",
                    ("Android2Rust Recipe (*.a2r)", "*.a2r"),
                    content,
                );
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_exp_bat.on().bn_clicked(move || {
                let content = build_batch_script(&app.state.lock().unwrap_or_else(|e| e.into_inner()).job);
                app.export_text_artifact(
                    "Export .bat Script",
                    "android_job.bat",
                    "bat",
                    ("Batch Script (*.bat)", "*.bat"),
                    content,
                );
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_exp_ps1.on().bn_clicked(move || {
                let content = build_powershell_script(&app.state.lock().unwrap_or_else(|e| e.into_inner()).job);
                app.export_text_artifact(
                    "Export PowerShell Script",
                    "android_job.ps1",
                    "ps1",
                    ("PowerShell Script (*.ps1)", "*.ps1"),
                    content,
                );
                Ok(())
            });
        }
        {
            let app = self.clone();
            self.btn_exp_sh.on().bn_clicked(move || {
                let content = build_shell_script(&app.state.lock().unwrap_or_else(|e| e.into_inner()).job);
                app.export_text_artifact(
                    "Export POSIX Shell Script",
                    "android_job.sh",
                    "sh",
                    ("Shell Script (*.sh)", "*.sh"),
                    content,
                );
                Ok(())
            });
        }

        // Native Menu Bar Commands
        let wire_menu = |id: u16, handler: Box<dyn Fn(&Win32App)>| {
            let app = self.clone();
            self.wnd.on().wm_command_acc_menu(id, move || {
                handler(&app);
                Ok(())
            });
        };
        wire_menu(IDM_IMPORT_RECIPE, Box::new(|a| a.import_recipe_dialog()));
        wire_menu(
            IDM_EXPORT_RECIPE,
            Box::new(|a| {
                let content = serialize_recipe(&a.state.lock().unwrap_or_else(|e| e.into_inner()).job);
                a.export_text_artifact(
                    "Export .a2r Recipe",
                    "android_job.a2r",
                    "a2r",
                    ("Android2Rust Recipe (*.a2r)", "*.a2r"),
                    content,
                );
            }),
        );
        wire_menu(
            IDM_EXPORT_BAT,
            Box::new(|a| {
                let content = build_batch_script(&a.state.lock().unwrap_or_else(|e| e.into_inner()).job);
                a.export_text_artifact(
                    "Export .bat Script",
                    "android_job.bat",
                    "bat",
                    ("Batch Script (*.bat)", "*.bat"),
                    content,
                );
            }),
        );
        wire_menu(
            IDM_EXPORT_PS1,
            Box::new(|a| {
                let content = build_powershell_script(&a.state.lock().unwrap_or_else(|e| e.into_inner()).job);
                a.export_text_artifact(
                    "Export PowerShell Script",
                    "android_job.ps1",
                    "ps1",
                    ("PowerShell Script (*.ps1)", "*.ps1"),
                    content,
                );
            }),
        );
        wire_menu(
            IDM_EXPORT_SH,
            Box::new(|a| {
                let content = build_shell_script(&a.state.lock().unwrap_or_else(|e| e.into_inner()).job);
                a.export_text_artifact(
                    "Export Shell Script",
                    "android_job.sh",
                    "sh",
                    ("Shell Script (*.sh)", "*.sh"),
                    content,
                );
            }),
        );
        wire_menu(IDM_REPORT_HTML, Box::new(|a| a.export_report(ReportFormat::Html)));
        wire_menu(IDM_REPORT_JSON, Box::new(|a| a.export_report(ReportFormat::Json)));
        wire_menu(IDM_REPORT_MD, Box::new(|a| a.export_report(ReportFormat::Markdown)));
        wire_menu(
            IDM_REPORT_TL_CSV,
            Box::new(|a| a.export_report(ReportFormat::TimelineCsv)),
        );
        wire_menu(
            IDM_REPORT_TL_JSONL,
            Box::new(|a| a.export_report(ReportFormat::TimelineJsonl)),
        );
        wire_menu(IDM_REPORT_ALL, Box::new(|a| a.export_report(ReportFormat::All)));
        wire_menu(
            IDM_EXIT,
            Box::new(|a| {
                let _ = a.wnd.hwnd().DestroyWindow();
            }),
        );
        wire_menu(
            IDM_RESET_JOB,
            Box::new(|a| {
                {
                    let mut st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.job = AndroidJob::default();
                    st.refresh_derived();
                    st.status_message = "Reset to default Device Inventory job.".to_string();
                }
                a.sync_job_to_controls();
            }),
        );
        wire_menu(
            IDM_COPY_CMD,
            Box::new(|a| {
                let cmd = a.state.lock().unwrap_or_else(|e| e.into_inner()).cached_command.clone();
                if copy_to_clipboard(&cmd) {
                    let mut st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.status_message = "Copied command line to clipboard.".to_string();
                    a.refresh_status_bar(&st);
                }
            }),
        );
        wire_menu(IDM_SAVE_PROFILE, Box::new(|a| a.save_current_profile()));
        wire_menu(
            IDM_QUEUE_ADD,
            Box::new(|a| {
                {
                    let mut st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.add_current_to_batch();
                    a.refresh_status_bar(&st);
                }
                a.refresh_batch_and_history_lists();
            }),
        );
        wire_menu(IDM_DRY_RUN, Box::new(|a| a.trigger_dry_run()));
        wire_menu(IDM_RUN_JOB, Box::new(|a| a.trigger_execute()));
        wire_menu(
            IDM_STOP_JOB,
            Box::new(|a| {
                let mut st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(tok) = &st.cancel_token {
                    tok.cancel();
                }
                st.batch_running = false;
                st.status_message = "Cancellation requested...".to_string();
                a.refresh_status_bar(&st);
            }),
        );
        wire_menu(
            IDM_ABOUT,
            Box::new(|a| {
                let st = a.state.lock().unwrap_or_else(|e| e.into_inner());
                let adb = st
                    .env
                    .adb_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "Not found".to_string());
                let fb = st
                    .env
                    .fastboot_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "Not found".to_string());
                let msg_txt = format!(
                    "Android2Rust Management & Forensics Console v{}\n\n\
                     Zero-GPU Native Win32 Edition (WinSafe 0.0.29)\n\
                     Part of the GUAP Ecosystem (guap.ca) • Apache-2.0\n\n\
                     ADB: {}\n\
                     Fastboot: {}\n\
                     Config Store: {}",
                    env!("CARGO_PKG_VERSION"),
                    adb,
                    fb,
                    st.env.config_dir.display()
                );
                let _ = a
                    .wnd
                    .hwnd()
                    .MessageBox(&msg_txt, "About Android2Rust Win32", co::MB::ICONINFORMATION);
            }),
        );
    }

    pub(super) fn current_wpd_source_spec(&self) -> (bool, String) {
        let use_live = self.mobile_pg.source_mode_combo.items().selected_index() != Some(1);
        let dir = self.mobile_pg.dir_edit.text().unwrap_or_default().trim().to_string();
        (use_live, dir)
    }

    pub(super) fn build_wpd_query_from_controls(&self) -> Result<MobileFileQuery, String> {
        let pattern_txt = self.mobile_pg.pattern_edit.text().unwrap_or_default();
        let pattern = (!pattern_txt.trim().is_empty()).then(|| pattern_txt.trim().to_string());
        let use_regex = self.mobile_pg.chk_regex.is_checked();
        let dev_txt = self.mobile_pg.device_edit.text().unwrap_or_default();
        let device_filter = (!dev_txt.trim().is_empty()).then(|| dev_txt.trim().to_string());

        let min_txt = self.mobile_pg.min_size_edit.text().unwrap_or_default();
        let min_size = if min_txt.trim().is_empty() {
            None
        } else {
            Some(
                min_txt
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid min size '{}'", min_txt.trim()))?,
            )
        };
        let max_txt = self.mobile_pg.max_size_edit.text().unwrap_or_default();
        let max_size = if max_txt.trim().is_empty() {
            None
        } else {
            Some(
                max_txt
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid max size '{}'", max_txt.trim()))?,
            )
        };

        let max_res_txt = self.mobile_pg.max_results_edit.text().unwrap_or_default();
        let max_results = if max_res_txt.trim().is_empty() {
            None
        } else {
            Some(
                max_res_txt
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid max results '{}'", max_res_txt.trim()))?,
            )
        };

        let mime_txt = self.mobile_pg.mime_edit.text().unwrap_or_default();
        let (content_type, extension) = if mime_txt.trim().is_empty() {
            (None, None)
        } else if mime_txt.contains('/') || mime_txt.contains('*') {
            (Some(mime_txt.trim().to_string()), None)
        } else {
            (None, Some(mime_txt.trim().to_string()))
        };

        let q = MobileFileQuery {
            device_filter,
            pattern,
            use_regex,
            min_size,
            max_size,
            content_type,
            extension,
            max_results,
            ..Default::default()
        };
        q.validate().map_err(|e| e.to_string())?;
        Ok(q)
    }

    pub(super) fn set_wpd_status(&self, msg: &str) {
        let _ = self.mobile_pg.status_lbl.hwnd().SetWindowText(msg);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.wpd_status = msg.to_string();
        st.status_message = msg.to_string();
        self.refresh_status_bar(&st);
    }

    pub(super) fn refresh_wpd_results_list(&self) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.mobile_pg.results_list.set_redraw(false);
        let _ = self.mobile_pg.results_list.items().delete_all();
        for e in &st.wpd_results {
            let sz = format_bytes(e.size_bytes);
            let created = e
                .created_time
                .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_default();
            let modified = e
                .modified_time
                .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_default();
            let _ = self.mobile_pg.results_list.items().add(
                &[
                    &e.device_name,
                    &e.storage_name,
                    &e.object_id,
                    &e.full_path,
                    &e.filename,
                    &e.extension,
                    &sz,
                    &created,
                    &modified,
                    &e.content_type,
                ],
                None,
                (),
            );
        }
        self.mobile_pg.results_list.set_redraw(true);
    }

    pub(super) fn run_wpd_list_devices(&self) {
        let (use_live, dir) = self.current_wpd_source_spec();
        if !use_live && dir.is_empty() {
            self.set_wpd_status("Select an Offline Directory Fixture or switch to Live WPD/MTP.");
            return;
        }
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.wpd_scanning {
                return;
            }
            st.wpd_scanning = true;
        }
        self.set_wpd_status("Scanning WPD/MTP devices...");

        let app = self.clone();
        std::thread::spawn(move || {
            let source: Box<dyn MtpDeviceSource> = if use_live {
                Box::new(LiveWpdSource::new())
            } else {
                Box::new(DirectoryMtpSource::new(dir))
            };
            let res = source.list_devices();
            let app2 = app.clone();
            app.wnd.run_ui_thread(move || {
                let msg = {
                    let mut st = app2.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.wpd_scanning = false;
                    match res {
                        Ok(devs) if devs.is_empty() => {
                            st.wpd_devices.clear();
                            "No WPD/MTP devices detected (connect phone in File Transfer/MTP mode or use Offline Fixture)."
                                .to_string()
                        }
                        Ok(devs) => {
                            let names = devs
                                .iter()
                                .map(|d| d.friendly_name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ");
                            let count = devs.len();
                            st.wpd_devices = devs;
                            format!("Detected {count} WPD/MTP device(s): {names}")
                        }
                        Err(e) => format!("WPD/MTP device scan: {e}"),
                    }
                };
                app2.set_wpd_status(&msg);
                Ok(())
            });
        });
    }

    pub(super) fn run_wpd_search(&self) {
        let query = match self.build_wpd_query_from_controls() {
            Ok(q) => q,
            Err(e) => {
                self.set_wpd_status(&format!("Query error: {e}"));
                return;
            }
        };
        let (use_live, dir) = self.current_wpd_source_spec();
        if !use_live && dir.is_empty() {
            self.set_wpd_status("Select an Offline Directory Fixture or switch to Live WPD/MTP.");
            return;
        }
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.wpd_scanning {
                return;
            }
            st.wpd_scanning = true;
        }
        self.set_wpd_status("Searching WPD/MTP objects...");

        let app = self.clone();
        std::thread::spawn(move || {
            let source: Box<dyn MtpDeviceSource> = if use_live {
                Box::new(LiveWpdSource::new())
            } else {
                Box::new(DirectoryMtpSource::new(dir))
            };
            let res = search_devices(source.as_ref(), &query);
            let app2 = app.clone();
            app.wnd.run_ui_thread(move || {
                let msg = {
                    let mut st = app2.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.wpd_scanning = false;
                    match res {
                        Ok(entries) => {
                            let count = entries.len();
                            st.wpd_results = entries;
                            format!("Matched {count} WPD/MTP file(s).")
                        }
                        Err(e) => {
                            st.wpd_results.clear();
                            format!("WPD/MTP search: {e}")
                        }
                    }
                };
                app2.refresh_wpd_results_list();
                app2.set_wpd_status(&msg);
                Ok(())
            });
        });
    }

    pub(super) fn run_wpd_copy_out(&self) {
        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.wpd_scanning {
                return;
            }
        }

        let selected_indices: Vec<usize> = self
            .mobile_pg
            .results_list
            .items()
            .iter_selected()
            .map(|it| it.index() as usize)
            .collect();

        let entries: Vec<_> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.wpd_results.is_empty() {
                drop(st);
                self.set_wpd_status("No WPD/MTP search results to copy out.");
                return;
            }
            if selected_indices.is_empty() {
                st.wpd_results.clone()
            } else {
                selected_indices
                    .into_iter()
                    .filter_map(|i| st.wpd_results.get(i).cloned())
                    .collect()
            }
        };

        let Ok(Some(dest)) = pick_folder(self.wnd.hwnd(), "Select Destination Folder for WPD Copy-Out") else {
            return;
        };
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.wpd_scanning {
                return;
            }
            st.wpd_scanning = true;
        }
        let (use_live, dir) = self.current_wpd_source_spec();
        self.set_wpd_status(&format!("Copying {} file(s) to {}...", entries.len(), dest));

        let app = self.clone();
        std::thread::spawn(move || {
            let source: Box<dyn MtpDeviceSource> = if use_live {
                Box::new(LiveWpdSource::new())
            } else {
                Box::new(DirectoryMtpSource::new(dir))
            };
            let res = copy_out(
                source.as_ref(),
                &entries,
                std::path::Path::new(&dest),
                &CopyOutOptions::default(),
            );
            let app2 = app.clone();
            app.wnd.run_ui_thread(move || {
                {
                    let mut st = app2.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.wpd_scanning = false;
                }
                match res {
                    Ok(recs) => app2.set_wpd_status(&format!("Copied out {} file(s) safely.", recs.len())),
                    Err(e) => app2.set_wpd_status(&format!("Copy-out error: {e}")),
                }
                Ok(())
            });
        });
    }

    pub(super) fn export_wpd_table(&self, fmt: ExportFormat, default_name: &str, ext: &str, filter: (&str, &str)) {
        let entries = self.state.lock().unwrap_or_else(|e| e.into_inner()).wpd_results.clone();
        if entries.is_empty() {
            self.set_wpd_status("Run a WPD/MTP search before exporting.");
            return;
        }
        if let Ok(Some(path)) = pick_save_file(
            self.wnd.hwnd(),
            "Export WPD/MTP File Search Results",
            default_name,
            ext,
            &[filter],
        ) {
            match export_wpd_results(&entries, fmt, &path) {
                Ok(manifest) => {
                    self.set_wpd_status(&format!(
                        "Exported {} (Merkle SHA-256: {}...)",
                        path.display(),
                        &manifest.merkle_root_sha256[..16.min(manifest.merkle_root_sha256.len())]
                    ));
                }
                Err(e) => {
                    let _ = self
                        .wnd
                        .hwnd()
                        .MessageBox(&e.to_string(), "WPD Export Error", co::MB::ICONERROR);
                }
            }
        }
    }
}

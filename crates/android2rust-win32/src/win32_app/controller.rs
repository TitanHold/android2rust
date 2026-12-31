use super::*;

impl Win32App {
    pub(super) fn select_tab_index(&self, idx: u32) {
        // SAFETY: `self.tab.hwnd()` is a live Win32 Tab control handle on the UI thread and `TCM_SETCURSEL` passes `idx` by value.
        unsafe {
            self.tab.hwnd().SendMessage(msg::TcmSetCurSel { index: idx });
        }
        self.layout_active_tab_page(idx);
    }

    pub(super) fn layout_active_tab_page(&self, active_idx: u32) {
        for (i, pg) in self.tab_pages.iter().enumerate() {
            if i != active_idx as usize {
                let _ = pg.hwnd().ShowWindow(co::SW::HIDE);
            }
        }
        if let Some(pg) = self.tab_pages.get(active_idx as usize)
            && let Ok(tab_rc) = self.tab.hwnd().GetWindowRect()
            && let Ok(mut rc) = self.wnd.hwnd().ScreenToClientRc(tab_rc)
        {
            // SAFETY: `self.tab.hwnd()` is a live Win32 Tab control handle and `&mut rc` points to a valid stack `RECT` for `TCM_ADJUSTRECT`.
            unsafe {
                self.tab.hwnd().SendMessage(msg::TcmAdjustRect {
                    display_rect: false,
                    rect: &mut rc,
                });
            }
            let _ = pg.hwnd().SetWindowPos(
                w::HwndPlace::None,
                w::POINT::with(rc.left, rc.top),
                w::SIZE::with((rc.right - rc.left).max(10), (rc.bottom - rc.top).max(10)),
                co::SWP::NOZORDER | co::SWP::SHOWWINDOW,
            );
        }
    }

    pub(super) fn sync_job_to_controls(&self) {
        self.suppress_sync.store(true, Ordering::SeqCst);
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let j = &st.job;

        if let Some(pos) = AndroidOperation::ALL.iter().position(|&o| o == j.operation) {
            self.op_combo.items().select(u32::try_from(pos).ok());
        }
        let _ = self.serial_edit.set_text(&j.serial);
        let _ = self.src_edit.set_text(&j.source_path);
        let _ = self.tgt_edit.set_text(&j.target_path);

        let _ = self.designer.job_name.set_text(&j.name);
        let _ = self.designer.job_desc.set_text(&j.description);
        let _ = self.designer.import_cmd.set_text(&st.cached_command);

        self.adb_pg.third_party.set_check(j.package_opts.third_party_only);
        self.adb_pg.system_only.set_check(j.package_opts.system_only);
        self.adb_pg.show_apk_path.set_check(j.package_opts.show_apk_path);
        self.adb_pg.show_installer.set_check(j.package_opts.show_installer);
        self.adb_pg.show_uid.set_check(j.package_opts.show_uid);
        self.adb_pg.reinstall.set_check(j.package_opts.reinstall);
        self.adb_pg.allow_downgrade.set_check(j.package_opts.allow_downgrade);
        self.adb_pg.grant_perms.set_check(j.package_opts.grant_permissions);
        self.adb_pg.keep_data.set_check(j.package_opts.keep_data);
        let _ = self
            .adb_pg
            .user_id
            .set_text(&j.package_opts.user_id.map(|v| v.to_string()).unwrap_or_default());
        let reboot_idx = match j.reboot_target {
            RebootTarget::System => 0,
            RebootTarget::Bootloader => 1,
            RebootTarget::Recovery => 2,
            RebootTarget::Fastbootd => 3,
            RebootTarget::Sideload => 4,
        };
        self.adb_pg.reboot_combo.items().select(Some(reboot_idx));

        self.transfer_pg
            .preserve_ts
            .set_check(j.transfer_opts.preserve_timestamps);
        self.transfer_pg.sync_newer.set_check(j.transfer_opts.sync_only_newer);
        let _ = self
            .transfer_pg
            .compression
            .set_text(j.transfer_opts.compression.as_deref().unwrap_or(""));
        self.transfer_pg.bak_apk.set_check(j.backup_opts.include_apk);
        self.transfer_pg.bak_obb.set_check(j.backup_opts.include_obb);
        self.transfer_pg.bak_shared.set_check(j.backup_opts.include_shared);
        self.transfer_pg.bak_all.set_check(j.backup_opts.all_apps);
        self.transfer_pg.bak_system.set_check(j.backup_opts.include_system);
        let _ = self
            .transfer_pg
            .bak_packages
            .set_text(&join_tokens(&j.backup_opts.packages));
        let _ = self
            .transfer_pg
            .log_buffers
            .set_text(&join_tokens(&j.logcat_opts.buffers));
        let _ = self.transfer_pg.log_format.set_text(&j.logcat_opts.format);
        let _ = self
            .transfer_pg
            .log_max_lines
            .set_text(&j.logcat_opts.max_lines.map(|v| v.to_string()).unwrap_or_default());
        self.transfer_pg.log_dump.set_check(j.logcat_opts.dump_and_exit);
        self.transfer_pg.log_clear.set_check(j.logcat_opts.clear_first);
        let _ = self
            .transfer_pg
            .log_filters
            .set_text(&join_tokens(&j.logcat_opts.filter_specs));

        let _ = self.fastboot_pg.partition.set_text(&j.fastboot_opts.partition);
        let _ = self
            .fastboot_pg
            .slot
            .set_text(j.fastboot_opts.slot.as_deref().unwrap_or(""));
        self.fastboot_pg.skip_reboot.set_check(j.fastboot_opts.skip_reboot);
        self.fastboot_pg.wipe_userdata.set_check(j.fastboot_opts.wipe_userdata);
        self.fastboot_pg
            .disable_verity
            .set_check(j.fastboot_opts.disable_verity);
        self.fastboot_pg
            .disable_verification
            .set_check(j.fastboot_opts.disable_verification);

        self.forensics_pg.sha256.set_check(j.forensic_opts.compute_sha256);
        self.forensics_pg
            .manifest_perms
            .set_check(j.forensic_opts.extract_manifest_permissions);
        self.forensics_pg
            .sqlite_tables
            .set_check(j.forensic_opts.inspect_sqlite_tables);
        self.forensics_pg
            .ab_tar
            .set_check(j.forensic_opts.inspect_ab_tar_entries);
        let _ = self
            .forensics_pg
            .max_entries
            .set_text(&j.forensic_opts.max_entries.to_string());
        let _ = self.forensics_pg.extra_args.set_text(&join_tokens(&j.extra_args));
        let _ = self
            .forensics_pg
            .case_id
            .set_text(j.forensic_opts.case_meta.case_id.as_deref().unwrap_or(""));
        let _ = self
            .forensics_pg
            .evidence_id
            .set_text(j.forensic_opts.case_meta.evidence_id.as_deref().unwrap_or(""));
        let _ = self
            .forensics_pg
            .examiner
            .set_text(j.forensic_opts.case_meta.examiner.as_deref().unwrap_or(""));
        let _ = self
            .forensics_pg
            .ab_password
            .set_text(j.forensic_opts.ab_password.as_deref().unwrap_or(""));

        drop(st);
        self.suppress_sync.store(false, Ordering::SeqCst);
        self.refresh_derived_views();
    }

    pub(super) fn sync_controls_to_job(&self) {
        if self.suppress_sync.load(Ordering::SeqCst) {
            return;
        }
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let j = &mut st.job;

            if let Some(idx) = self.op_combo.items().selected_index()
                && let Some(&op) = AndroidOperation::ALL.get(idx as usize)
            {
                j.operation = op;
                j.tool = op.default_tool();
            }
            j.serial = self.serial_edit.text().unwrap_or_default().trim().to_string();
            if !j.serial.is_empty() {
                j.transport = TransportMode::Serial(j.serial.clone());
            } else if matches!(j.transport, TransportMode::Serial(_)) {
                j.transport = TransportMode::Auto;
            }
            j.source_path = self.src_edit.text().unwrap_or_default();
            j.target_path = self.tgt_edit.text().unwrap_or_default();

            j.name = self.designer.job_name.text().unwrap_or_default();
            j.description = self.designer.job_desc.text().unwrap_or_default();

            j.package_opts.third_party_only = self.adb_pg.third_party.is_checked();
            j.package_opts.system_only = self.adb_pg.system_only.is_checked();
            j.package_opts.show_apk_path = self.adb_pg.show_apk_path.is_checked();
            j.package_opts.show_installer = self.adb_pg.show_installer.is_checked();
            j.package_opts.show_uid = self.adb_pg.show_uid.is_checked();
            j.package_opts.reinstall = self.adb_pg.reinstall.is_checked();
            j.package_opts.allow_downgrade = self.adb_pg.allow_downgrade.is_checked();
            j.package_opts.grant_permissions = self.adb_pg.grant_perms.is_checked();
            j.package_opts.keep_data = self.adb_pg.keep_data.is_checked();
            j.package_opts.user_id = self.adb_pg.user_id.text().ok().and_then(|s| s.trim().parse().ok());
            j.reboot_target = match self.adb_pg.reboot_combo.items().selected_index() {
                Some(1) => RebootTarget::Bootloader,
                Some(2) => RebootTarget::Recovery,
                Some(3) => RebootTarget::Fastbootd,
                Some(4) => RebootTarget::Sideload,
                _ => RebootTarget::System,
            };

            j.transfer_opts.preserve_timestamps = self.transfer_pg.preserve_ts.is_checked();
            j.transfer_opts.sync_only_newer = self.transfer_pg.sync_newer.is_checked();
            let comp = self.transfer_pg.compression.text().unwrap_or_default();
            j.transfer_opts.compression = if comp.trim().is_empty() {
                None
            } else {
                Some(comp.trim().to_string())
            };
            j.backup_opts.include_apk = self.transfer_pg.bak_apk.is_checked();
            j.backup_opts.include_obb = self.transfer_pg.bak_obb.is_checked();
            j.backup_opts.include_shared = self.transfer_pg.bak_shared.is_checked();
            j.backup_opts.all_apps = self.transfer_pg.bak_all.is_checked();
            j.backup_opts.include_system = self.transfer_pg.bak_system.is_checked();
            j.backup_opts.packages = split_tokens(&self.transfer_pg.bak_packages.text().unwrap_or_default());

            j.logcat_opts.buffers = split_tokens(&self.transfer_pg.log_buffers.text().unwrap_or_default());
            j.logcat_opts.format = self.transfer_pg.log_format.text().unwrap_or_default();
            j.logcat_opts.max_lines = self
                .transfer_pg
                .log_max_lines
                .text()
                .ok()
                .and_then(|s| s.trim().parse().ok());
            j.logcat_opts.dump_and_exit = self.transfer_pg.log_dump.is_checked();
            j.logcat_opts.clear_first = self.transfer_pg.log_clear.is_checked();
            j.logcat_opts.filter_specs = split_tokens(&self.transfer_pg.log_filters.text().unwrap_or_default());

            j.fastboot_opts.partition = self.fastboot_pg.partition.text().unwrap_or_default();
            let slot_txt = self.fastboot_pg.slot.text().unwrap_or_default();
            j.fastboot_opts.slot = if slot_txt.trim().is_empty() {
                None
            } else {
                Some(slot_txt.trim().to_string())
            };
            j.fastboot_opts.skip_reboot = self.fastboot_pg.skip_reboot.is_checked();
            j.fastboot_opts.wipe_userdata = self.fastboot_pg.wipe_userdata.is_checked();
            j.fastboot_opts.disable_verity = self.fastboot_pg.disable_verity.is_checked();
            j.fastboot_opts.disable_verification = self.fastboot_pg.disable_verification.is_checked();

            j.forensic_opts.compute_sha256 = self.forensics_pg.sha256.is_checked();
            j.forensic_opts.extract_manifest_permissions = self.forensics_pg.manifest_perms.is_checked();
            j.forensic_opts.inspect_sqlite_tables = self.forensics_pg.sqlite_tables.is_checked();
            j.forensic_opts.inspect_ab_tar_entries = self.forensics_pg.ab_tar.is_checked();
            if let Some(m) = self
                .forensics_pg
                .max_entries
                .text()
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok())
            {
                j.forensic_opts.max_entries = m.max(10);
            }
            j.extra_args = split_tokens(&self.forensics_pg.extra_args.text().unwrap_or_default());
            j.forensic_opts.case_meta.case_id = opt_edit_trim(&self.forensics_pg.case_id);
            j.forensic_opts.case_meta.evidence_id = opt_edit_trim(&self.forensics_pg.evidence_id);
            j.forensic_opts.case_meta.examiner = opt_edit_trim(&self.forensics_pg.examiner);
            let pw = self.forensics_pg.ab_password.text().unwrap_or_default();
            j.forensic_opts.ab_password = if pw.is_empty() { None } else { Some(pw) };

            st.refresh_derived();
        }
        self.refresh_derived_views();
    }

    pub(super) fn refresh_derived_views(&self) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.cmd_edit.set_text(&st.cached_command);
        self.update_schtasks_preview(&st.cached_command);

        self.designer.diag_list.set_redraw(false);
        let _ = self.designer.diag_list.items().delete_all();
        if st.findings.is_empty() {
            let _ = self.designer.diag_list.items().add(
                &["OK", "VALID", "No configuration conflicts or hazards detected.", "-"],
                None,
                (),
            );
        } else {
            for f in &st.findings {
                let sev = match f.severity {
                    ValidationSeverity::Error => "ERROR",
                    ValidationSeverity::Warning => "WARN",
                    ValidationSeverity::Info => "INFO",
                };
                let _ = self.designer.diag_list.items().add(
                    &[sev, &f.code, &f.message, f.suggestion.as_deref().unwrap_or("-")],
                    None,
                    (),
                );
            }
        }
        self.designer.diag_list.set_redraw(true);
        self.refresh_status_bar(&st);
    }

    pub(super) fn update_schtasks_preview(&self, cmd_line: &str) {
        let task_name = self.designer.sch_name.text().unwrap_or_default();
        let cadence = match self.designer.sch_cadence.items().selected_index() {
            Some(1) => ScheduleCadence::Weekly,
            Some(2) => ScheduleCadence::Hourly,
            Some(3) => ScheduleCadence::OnStart,
            Some(4) => ScheduleCadence::OnLogon,
            _ => ScheduleCadence::Daily,
        };
        let days_raw = self.designer.sch_days.text().unwrap_or_default();
        let days = if days_raw.trim().is_empty() {
            None
        } else {
            Some(days_raw.trim().to_string())
        };
        let spec = ScheduleSpec {
            cadence,
            start_time: self.designer.sch_time.text().unwrap_or_else(|_| "02:00".to_string()),
            days,
            run_highest: self.designer.sch_highest.is_checked(),
        };
        let cmd = build_schtasks_command(&task_name, cmd_line, &spec);
        let _ = self.designer.sch_preview.set_text(&cmd);
    }

    pub(super) fn refresh_status_bar(&self, st: &Win32State) {
        let _ = self.status_bar.parts().get(0).set_text(&st.status_message);
        let diag = if st.error_count() > 0 {
            format!("{} Err / {} Warn", st.error_count(), st.warning_count())
        } else if st.warning_count() > 0 {
            format!("{} Warning(s)", st.warning_count())
        } else {
            "Config Valid".to_string()
        };
        let _ = self.status_bar.parts().get(1).set_text(&diag);

        let run_seg = if st.is_running {
            format!("RUNNING ({:.0}%)", st.live_progress_pct)
        } else if let Some(res) = &st.last_result {
            format!("Last: {}", res.status_info.short_label)
        } else {
            "Idle".to_string()
        };
        let _ = self.status_bar.parts().get(2).set_text(&run_seg);

        let env_seg = if st.env.adb_available {
            "Win32 | ADB + Forensics Ready"
        } else {
            "Win32 | Offline Forensics Ready"
        };
        let _ = self.status_bar.parts().get(3).set_text(env_seg);
    }

    pub(super) fn refresh_profile_combo(&self) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.profile_combo.items().delete_all();
        let names: Vec<String> = st.profiles.iter().map(|p| p.name.clone()).collect();
        if !names.is_empty() {
            let _ = self.profile_combo.items().add(&names);
            self.profile_combo.items().select(Some(0));
        }
    }

    pub(super) fn refresh_batch_and_history_lists(&self) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());

        self.batch_pg.batch_list.set_redraw(false);
        let _ = self.batch_pg.batch_list.items().delete_all();
        for (i, item) in st.batch_items.iter().enumerate() {
            let idx_str = (i + 1).to_string();
            let status_str = item.status.label();
            let paths = format!("{} -> {}", item.job.source_path, item.job.target_path);
            let _ = self.batch_pg.batch_list.items().add(
                &[
                    &idx_str,
                    &item.job.name,
                    item.job.operation.label(),
                    &paths,
                    &status_str,
                    &item.note,
                ],
                None,
                (),
            );
        }
        self.batch_pg.batch_list.set_redraw(true);

        self.batch_pg.hist_list.set_redraw(false);
        let _ = self.batch_pg.hist_list.items().delete_all();
        for h in &st.run_history {
            let mode = if h.dry_run { "Dry-Run" } else { "Live" };
            let recs = format!("{}/{}", h.records_count, h.error_count);
            let paths = format!("{} -> {}", h.source, h.destination);
            let _ = self.batch_pg.hist_list.items().add(
                &[&h.timestamp, &h.job_name, mode, &h.exit_label, &recs, &paths],
                None,
                (),
            );
        }
        self.batch_pg.hist_list.set_redraw(true);
    }

    pub(super) fn refresh_action_list(&self) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let filter = ActionFilter::from_index(self.console_pg.filter_combo.items().selected_index());
        self.console_pg.actions_list.set_redraw(false);
        let _ = self.console_pg.actions_list.items().delete_all();
        for rec in &st.live_file_actions {
            if !filter.matches(rec) {
                continue;
            }
            let sz = rec.size_bytes.map(format_bytes).unwrap_or_else(|| "-".to_string());
            let _ =
                self.console_pg
                    .actions_list
                    .items()
                    .add(&[rec.kind.label(), &sz, &rec.path, &rec.detail], None, ());
        }
        self.console_pg.actions_list.set_redraw(true);
    }

    pub(super) fn trigger_dry_run(&self) {
        let dry = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.is_running {
                return;
            }
            st.job.with_dry_run()
        };
        let _ = self.start_execution(dry);
    }

    pub(super) fn trigger_execute(&self) {
        let job = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.is_running {
                return;
            }
            st.refresh_derived();
            if st.error_count() > 0 {
                st.status_message = "Cannot run: fix validation errors first.".to_string();
                self.refresh_status_bar(&st);
                let _ = self.wnd.hwnd().MessageBox(
                    "Please resolve the red configuration errors shown in Designer & Diagnostics before running.",
                    "Validation Error",
                    co::MB::ICONERROR,
                );
                return;
            }
            let mut j = st.job.clone();
            j.dry_run = false;
            j
        };

        if job.is_destructive() {
            let reasons = job.destructive_reasons().join(", ");
            let msg_txt = format!(
                "Destructive Android operation(s): {reasons}\n\nSerial: {}\nSource/Image: {}\nTarget/Partition: {}\n\nClick YES to Execute destructively.\nClick NO to run a safe Dry-Run preview instead.\nClick CANCEL to abort.",
                job.serial, job.source_path, job.target_path
            );
            match self.wnd.hwnd().MessageBox(
                &msg_txt,
                "Confirm Destructive Android Operation",
                co::MB::YESNOCANCEL | co::MB::ICONWARNING,
            ) {
                Ok(co::DLGID::YES) => {
                    let _ = self.start_execution(job);
                }
                Ok(co::DLGID::NO) => {
                    let _ = self.start_execution(job.with_dry_run());
                }
                _ => {}
            }
            return;
        }
        let _ = self.start_execution(job);
    }

    pub(super) fn start_batch_from(&self, mut idx: usize) {
        loop {
            let next_job = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if !st.batch_running || idx >= st.batch_items.len() {
                    st.batch_running = false;
                    st.active_batch_idx = None;
                    self.refresh_status_bar(&st);
                    None
                } else {
                    st.active_batch_idx = Some(idx);
                    st.batch_items[idx].status = BatchStatus::Running;
                    st.batch_items[idx].note = "Running...".to_string();
                    let mut j = st.batch_items[idx].job.clone();
                    if st.batch_dry_run {
                        j = j.with_dry_run();
                    } else {
                        j.dry_run = false;
                    }
                    Some(j)
                }
            };
            self.refresh_batch_and_history_lists();
            let Some(job) = next_job else {
                return;
            };
            if self.start_execution(job) {
                return;
            }
            let should_continue = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if idx < st.batch_items.len() {
                    st.batch_items[idx].status = BatchStatus::Failed(1);
                    st.batch_items[idx].note = "Validation Error".to_string();
                }
                if st.batch_stop_on_error {
                    st.batch_running = false;
                    st.active_batch_idx = None;
                    st.status_message = format!("Batch stopped at item #{} (validation error).", idx + 1);
                    self.refresh_status_bar(&st);
                    false
                } else {
                    true
                }
            };
            self.refresh_batch_and_history_lists();
            if !should_continue {
                return;
            }
            idx += 1;
        }
    }

    pub(super) fn start_execution(&self, job: AndroidJob) -> bool {
        let errs: Vec<_> = android2rust_core::validate_job(&job)
            .into_iter()
            .filter(|f| f.severity == ValidationSeverity::Error)
            .collect();
        if !errs.is_empty() {
            let _ = self
                .wnd
                .hwnd()
                .MessageBox(&errs[0].message, "Validation Error", co::MB::ICONERROR);
            return false;
        }

        self.select_tab_index(TAB_CONSOLE_IDX);
        self.console_pg.progress.set_range(0, 100);
        self.console_pg.progress.set_position(0);
        self.console_pg.actions_list.set_redraw(false);
        let _ = self.console_pg.actions_list.items().delete_all();
        self.console_pg.actions_list.set_redraw(true);
        let _ = self.console_pg.raw_log_edit.set_text("");

        let (rx, cancel) = spawn_job_runner(job.clone(), None);
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.is_running = true;
            st.cancel_token = Some(cancel);
            st.live_progress_pct = 0.0;
            st.live_summary = Default::default();
            st.live_log_lines.clear();
            st.live_file_actions.clear();
            st.last_result = None;
            st.status_message = if job.dry_run {
                format!("Running Dry-Run: {}", job.name)
            } else {
                format!("Executing {}: {}", job.tool.label(), job.name)
            };
            self.refresh_status_bar(&st);
        }
        let _ = self
            .console_pg
            .summary_lbl
            .hwnd()
            .SetWindowText("Executing... streaming events...");

        let app = self.clone();
        std::thread::spawn(move || {
            let mut last_flush = Instant::now();
            let mut pending_lines: Vec<String> = Vec::new();
            let mut pending_actions = Vec::new();
            let mut latest_pct: Option<f32> = None;
            let mut latest_summary = None;
            let mut finished: Option<RunResult> = None;

            loop {
                match rx.recv_timeout(Duration::from_millis(40)) {
                    Ok(ev) => match ev {
                        RunnerEvent::Started { command_line } => pending_lines.push(format!("> {command_line}")),
                        RunnerEvent::LogLine(line) => pending_lines.push(line),
                        RunnerEvent::FileAction(rec) => {
                            pending_lines.push(format!("[{}] {} -> {}", rec.kind.label(), rec.path, rec.detail));
                            pending_actions.push(rec);
                        }
                        RunnerEvent::Progress { percent, .. } => latest_pct = Some(percent),
                        RunnerEvent::Error(err) => pending_lines.push(format!("[ERROR] {err}")),
                        RunnerEvent::Summary(sum) => latest_summary = Some(sum),
                        RunnerEvent::Finished(res) => {
                            finished = Some(*res);
                            break;
                        }
                    },
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }

                if last_flush.elapsed() >= Duration::from_millis(45)
                    && (!pending_lines.is_empty()
                        || !pending_actions.is_empty()
                        || latest_pct.is_some()
                        || latest_summary.is_some())
                {
                    let lines_batch = std::mem::take(&mut pending_lines);
                    let actions_batch = std::mem::take(&mut pending_actions);
                    let pct_opt = latest_pct.take();
                    let sum_opt = latest_summary.take();
                    let app2 = app.clone();
                    app.wnd.run_ui_thread(move || {
                        app2.apply_runner_batch(lines_batch, actions_batch, pct_opt, sum_opt);
                        Ok(())
                    });
                    last_flush = Instant::now();
                }
            }

            if !pending_lines.is_empty()
                || !pending_actions.is_empty()
                || latest_pct.is_some()
                || latest_summary.is_some()
                || finished.is_some()
            {
                let app2 = app.clone();
                app.wnd.run_ui_thread(move || {
                    app2.apply_runner_batch(pending_lines, pending_actions, latest_pct, latest_summary);
                    if let Some(res) = finished {
                        app2.finish_runner(res);
                    }
                    Ok(())
                });
            }
        });
        true
    }

    pub(super) fn apply_runner_batch(
        &self,
        lines: Vec<String>,
        actions: Vec<android2rust_runner::FileActionRecord>,
        pct: Option<f32>,
        summary: Option<android2rust_runner::RunSummary>,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for l in lines {
            st.push_log_line(l);
        }
        let filter = ActionFilter::from_index(self.console_pg.filter_combo.items().selected_index());
        if !actions.is_empty() {
            self.console_pg.actions_list.set_redraw(false);
            for rec in actions {
                if filter.matches(&rec) {
                    let sz = rec.size_bytes.map(format_bytes).unwrap_or_else(|| "-".to_string());
                    let _ = self.console_pg.actions_list.items().add(
                        &[rec.kind.label(), &sz, &rec.path, &rec.detail],
                        None,
                        (),
                    );
                }
                st.live_file_actions.push(rec);
            }
            self.console_pg.actions_list.set_redraw(true);
        }

        if let Some(p) = pct {
            st.live_progress_pct = p;
            #[allow(clippy::cast_possible_truncation)]
            let pos = p.clamp(0.0, 100.0) as u32;
            self.console_pg.progress.set_position(pos);
        }
        if let Some(s) = summary {
            st.live_summary = s;
        }

        let tail_start = st.live_log_lines.len().saturating_sub(600);
        let tail: String = st
            .live_log_lines
            .iter()
            .skip(tail_start)
            .cloned()
            .collect::<Vec<_>>()
            .join("\r\n");
        let _ = self.console_pg.raw_log_edit.set_text(&tail);
        let len = i32::try_from(tail.encode_utf16().count()).unwrap_or(i32::MAX);
        self.console_pg.raw_log_edit.set_selection(len, len);

        let sum_txt = format!(
            "Dev: {} | Props: {} | Pkgs: {} | Bytes: {} | Errs: {}",
            st.live_summary.devices_seen,
            st.live_summary.properties_seen,
            st.live_summary.packages_seen,
            format_bytes(st.live_summary.bytes_processed),
            st.live_summary.errors_seen,
        );
        let _ = self.console_pg.summary_lbl.hwnd().SetWindowText(&sum_txt);
        self.refresh_status_bar(&st);
    }

    pub(super) fn finish_runner(&self, res: RunResult) {
        let next_start_idx = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.is_running = false;
            st.cancel_token = None;
            if res.status_info.is_success {
                st.live_progress_pct = 100.0;
            }
            #[allow(clippy::cast_possible_truncation)]
            let pos = st.live_progress_pct.clamp(0.0, 100.0) as u32;
            self.console_pg.progress.set_position(pos);
            st.live_summary = res.summary.clone();
            st.status_message = format!(
                "{} finished: {} ({} records)",
                res.tool.label(),
                res.status_info.short_label,
                res.file_actions.len()
            );

            let sum_txt = format!(
                "{} | Records {} | Bytes {} | {}",
                res.status_info.short_label,
                res.file_actions.len(),
                format_bytes(res.summary.bytes_processed),
                format_duration(res.duration_secs)
            );
            let _ = self.console_pg.summary_lbl.hwnd().SetWindowText(&sum_txt);

            let entry = RunHistoryEntry {
                id: format!("run-{}", Utc::now().timestamp_millis()),
                timestamp: res.ended_at.clone(),
                job_name: res.job_name.clone(),
                source: res.source.clone(),
                destination: res.destination.clone(),
                dry_run: res.dry_run,
                command_line: res.command_line.clone(),
                exit_code: res.exit_code,
                exit_label: res.status_info.short_label.clone(),
                is_success: res.status_info.is_success,
                duration_secs: res.duration_secs,
                records_count: res.file_actions.len() as u64,
                error_count: res.errors.len() as u64,
                bytes_processed: res.summary.bytes_processed,
                summary_text: res.status_info.summary.clone(),
            };
            if let Ok(updated) = st.store.append_history(entry) {
                st.run_history = updated;
            }

            let was_ok = res.status_info.is_success;
            let code = res.exit_code;
            let recs = res.file_actions.len();
            st.last_result = Some(res);

            let mut next_idx_opt = None;
            if st.batch_running
                && let Some(idx) = st.active_batch_idx
            {
                if idx < st.batch_items.len() {
                    st.batch_items[idx].status = if was_ok {
                        BatchStatus::Succeeded(code)
                    } else {
                        BatchStatus::Failed(code)
                    };
                    st.batch_items[idx].note = format!("Code {code} | {recs} recs");
                }
                if !was_ok && st.batch_stop_on_error {
                    st.batch_running = false;
                    st.active_batch_idx = None;
                    st.status_message = format!("Batch stopped at item #{} (exit code {code}).", idx + 1);
                } else if idx + 1 < st.batch_items.len() {
                    next_idx_opt = Some(idx + 1);
                } else {
                    st.batch_running = false;
                    st.active_batch_idx = None;
                    st.status_message = "Batch queue completed.".to_string();
                }
            }
            self.refresh_status_bar(&st);
            next_idx_opt
        };

        self.refresh_batch_and_history_lists();
        if let Some(next_idx) = next_start_idx {
            self.start_batch_from(next_idx);
        }
    }

    pub(super) fn export_report(&self, fmt: ReportFormat) {
        let res_opt = self.state.lock().unwrap_or_else(|e| e.into_inner()).last_result.clone();
        let Some(res) = res_opt else {
            let _ = self.wnd.hwnd().MessageBox(
                "Run, dry-run, or inspect an artifact first before exporting an audit report.",
                "No Run Result",
                co::MB::ICONINFORMATION,
            );
            return;
        };

        let target = match fmt {
            ReportFormat::All => pick_folder(
                self.wnd.hwnd(),
                "Select Folder for HTML + JSON + Markdown Report Bundle",
            )
            .ok()
            .flatten()
            .map(std::path::PathBuf::from),
            ReportFormat::Html => pick_save_file(
                self.wnd.hwnd(),
                "Save Android2Rust HTML Audit Report",
                "android2rust_report.html",
                "html",
                &[("HTML Report (*.html)", "*.html")],
            )
            .ok()
            .flatten(),
            ReportFormat::Json => pick_save_file(
                self.wnd.hwnd(),
                "Save Android2Rust JSON Audit Report",
                "android2rust_report.json",
                "json",
                &[("JSON Report (*.json)", "*.json")],
            )
            .ok()
            .flatten(),
            ReportFormat::Markdown => pick_save_file(
                self.wnd.hwnd(),
                "Save Android2Rust Markdown Audit Report",
                "android2rust_report.md",
                "md",
                &[("Markdown Report (*.md)", "*.md")],
            )
            .ok()
            .flatten(),
            ReportFormat::TimelineCsv => pick_save_file(
                self.wnd.hwnd(),
                "Save Chronological Timeline (CSV)",
                "android2rust_timeline.csv",
                "csv",
                &[("CSV Timeline (*.csv)", "*.csv")],
            )
            .ok()
            .flatten(),
            ReportFormat::TimelineJsonl => pick_save_file(
                self.wnd.hwnd(),
                "Save Chronological Timeline (JSONL)",
                "android2rust_timeline.jsonl",
                "jsonl",
                &[("JSONL Timeline (*.jsonl)", "*.jsonl")],
            )
            .ok()
            .flatten(),
        };

        if let Some(path) = target {
            match write_report(&res, fmt, &path) {
                Ok(files) => {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.status_message = format!(
                        "Saved report: {}",
                        files
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                    self.refresh_status_bar(&st);
                }
                Err(e) => {
                    let _ = self
                        .wnd
                        .hwnd()
                        .MessageBox(&e.to_string(), "Report Error", co::MB::ICONERROR);
                }
            }
        }
    }

    pub(super) fn save_current_profile(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut name = st.job.name.trim().to_string();
        if name.is_empty() {
            name = format!("Profile_{}", Utc::now().format("%Y%m%d_%H%M%S"));
            st.job.name = name.clone();
        }
        let desc = st.job.description.clone();
        let job_clone = st.job.clone();
        match st.store.upsert_profile(&name, &desc, job_clone) {
            Ok(updated) => {
                st.profiles = updated;
                st.status_message = format!("Saved profile '{name}'.");
                self.refresh_status_bar(&st);
            }
            Err(e) => {
                let _ = self
                    .wnd
                    .hwnd()
                    .MessageBox(&e.to_string(), "Profile Error", co::MB::ICONERROR);
            }
        }
        drop(st);
        self.refresh_profile_combo();
    }

    pub(super) fn import_recipe_dialog(&self) {
        if let Ok(Some(path)) = pick_open_file(
            self.wnd.hwnd(),
            "Import Android2Rust Recipe (.a2r)",
            &[("Android2Rust Recipe (*.a2r)", "*.a2r"), ("All Files", "*.*")],
        ) {
            match read_recipe_bounded(&path).and_then(|b| parse_recipe(&b)) {
                Ok((job, warnings)) => {
                    {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.job = job;
                        st.refresh_derived();
                        st.status_message = if warnings.is_empty() {
                            format!("Imported .a2r: {}", path.display())
                        } else {
                            format!("Imported .a2r with {} warning(s).", warnings.len())
                        };
                    }
                    self.sync_job_to_controls();
                }
                Err(e) => {
                    let _ = self
                        .wnd
                        .hwnd()
                        .MessageBox(&e.to_string(), "Import Error", co::MB::ICONERROR);
                }
            }
        }
    }

    pub(super) fn export_text_artifact(
        &self,
        title: &str,
        default_name: &str,
        ext: &str,
        filter: (&str, &str),
        content: String,
    ) {
        if let Ok(Some(path)) = pick_save_file(self.wnd.hwnd(), title, default_name, ext, &[filter]) {
            match std::fs::write(&path, content) {
                Ok(_) => {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.status_message = format!("Exported {}", path.display());
                    self.refresh_status_bar(&st);
                }
                Err(e) => {
                    let _ = self
                        .wnd
                        .hwnd()
                        .MessageBox(&e.to_string(), "Export Error", co::MB::ICONERROR);
                }
            }
        }
    }
}

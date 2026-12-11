use crate::LaunchArgs;
use crate::win32_dialogs::{copy_to_clipboard, pick_folder, pick_open_file, pick_save_file};
use crate::win32_state::{ActionFilter, BatchStatus, Win32State, join_tokens, split_tokens};
use android2rust_core::format::{format_bytes, format_duration};
use android2rust_core::{
    AndroidJob, AndroidOperation, RebootTarget, RunHistoryEntry, ScheduleCadence, ScheduleSpec, TransportMode,
    ValidationSeverity, build_batch_script, build_powershell_script, build_schtasks_command, build_shell_script,
    decode_status_code, parse_command_line, parse_recipe, read_recipe_bounded, serialize_recipe,
};
use android2rust_report::{ReportFormat, export_wpd_results, write_report};
use android2rust_runner::{RunResult, RunnerEvent, spawn_job_runner};
use android2rust_wpd::{
    CopyOutOptions, DirectoryMtpSource, LiveWpdSource, MobileFileQuery, MtpDeviceSource, copy_out, search_devices,
};
use chrono::Utc;
use guap_export::ExportFormat;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use winsafe::{self as w, co, gui, msg, prelude::*};

// Menu command IDs
const IDM_IMPORT_RECIPE: u16 = 4001;
const IDM_EXPORT_RECIPE: u16 = 4002;
const IDM_EXPORT_BAT: u16 = 4003;
const IDM_EXPORT_PS1: u16 = 4004;
const IDM_EXPORT_SH: u16 = 4005;
const IDM_REPORT_HTML: u16 = 4006;
const IDM_REPORT_ALL: u16 = 4007;
const IDM_EXIT: u16 = 4008;
const IDM_REPORT_TL_CSV: u16 = 4009;

const IDM_RESET_JOB: u16 = 4010;
const IDM_REPORT_TL_JSONL: u16 = 4011;
const IDM_COPY_CMD: u16 = 4012;
const IDM_SAVE_PROFILE: u16 = 4013;
const IDM_QUEUE_ADD: u16 = 4014;
const IDM_REPORT_JSON: u16 = 4015;
const IDM_REPORT_MD: u16 = 4016;

const IDM_DRY_RUN: u16 = 4020;
const IDM_RUN_JOB: u16 = 4021;
const IDM_STOP_JOB: u16 = 4022;

const IDM_ABOUT: u16 = 4030;

const TAB_CONSOLE_IDX: u32 = 5;

fn lbl(parent: &(impl GuiParent + 'static), text: &str, x: i32, y: i32, w_dp: i32) -> gui::Label {
    gui::Label::new(
        parent,
        gui::LabelOpts {
            text,
            position: gui::dpi(x, y),
            size: gui::dpi(w_dp, 18),
            ..Default::default()
        },
    )
}

fn edit(
    parent: &(impl GuiParent + 'static),
    x: i32,
    y: i32,
    w_dp: i32,
    h_dp: i32,
    resize: (gui::Horz, gui::Vert),
) -> gui::Edit {
    gui::Edit::new(
        parent,
        gui::EditOpts {
            position: gui::dpi(x, y),
            width: gui::dpi_x(w_dp),
            height: gui::dpi_y(h_dp),
            resize_behavior: resize,
            ..Default::default()
        },
    )
}

fn chk(parent: &(impl GuiParent + 'static), text: &str, x: i32, y: i32) -> gui::CheckBox {
    gui::CheckBox::new(
        parent,
        gui::CheckBoxOpts {
            text,
            position: gui::dpi(x, y),
            ..Default::default()
        },
    )
}

fn btn(
    parent: &(impl GuiParent + 'static),
    text: &str,
    x: i32,
    y: i32,
    w_dp: i32,
    h_dp: i32,
    resize: (gui::Horz, gui::Vert),
) -> gui::Button {
    gui::Button::new(
        parent,
        gui::ButtonOpts {
            text,
            position: gui::dpi(x, y),
            width: gui::dpi_x(w_dp),
            height: gui::dpi_y(h_dp),
            resize_behavior: resize,
            ..Default::default()
        },
    )
}

fn tab_page(parent: &(impl GuiParent + 'static)) -> gui::TabPage {
    gui::TabPage::new(
        parent,
        gui::TabPageOpts {
            class_bg_brush: gui::Brush::Color(co::COLOR::BTNFACE),
            ..Default::default()
        },
    )
}

fn move_ctrl(ctrl: &impl GuiWindow, x: i32, y: i32, w: i32, h: i32) {
    if *ctrl.hwnd() != w::HWND::NULL {
        let _ = ctrl.hwnd().SetWindowPos(
            w::HwndPlace::None,
            w::POINT::with(x, y),
            w::SIZE::with(w.max(10), h.max(10)),
            co::SWP::NOZORDER,
        );
    }
}

fn repos_ctrl(ctrl: &impl GuiWindow, x: i32, y: i32) {
    if *ctrl.hwnd() != w::HWND::NULL {
        let _ = ctrl.hwnd().SetWindowPos(
            w::HwndPlace::None,
            w::POINT::with(x, y),
            w::SIZE::default(),
            co::SWP::NOZORDER | co::SWP::NOSIZE,
        );
    }
}

fn opt_edit_trim(ed: &gui::Edit) -> Option<String> {
    let raw = ed.text().unwrap_or_default();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[derive(Clone)]
struct DesignerPage {
    page: gui::TabPage,
    job_name: gui::Edit,
    job_desc: gui::Edit,
    import_cmd: gui::Edit,
    btn_parse_cmd: gui::Button,
    sch_name: gui::Edit,
    sch_cadence: gui::ComboBox,
    sch_time: gui::Edit,
    sch_days: gui::Edit,
    sch_highest: gui::CheckBox,
    sch_preview: gui::Edit,
    btn_copy_sch: gui::Button,
    diag_list: gui::ListView,
}

impl DesignerPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(&page, "Job Name:", 10, 12, 70);
        let job_name = edit(&page, 85, 9, 260, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Notes:", 360, 12, 48);
        let job_desc = edit(&page, 412, 9, 500, 22, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "Import CLI:", 10, 42, 70);
        let import_cmd = edit(&page, 85, 39, 710, 22, (gui::Horz::None, gui::Vert::None));
        let btn_parse_cmd = btn(
            &page,
            "Parse && Load",
            805,
            38,
            108,
            24,
            (gui::Horz::None, gui::Vert::None),
        );

        lbl(&page, "Task Name:", 10, 74, 68);
        let sch_name = edit(&page, 80, 71, 145, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Cadence:", 232, 74, 55);
        let sch_cadence = gui::ComboBox::new(
            &page,
            gui::ComboBoxOpts {
                position: gui::dpi(290, 71),
                width: gui::dpi_x(95),
                items: &["DAILY", "WEEKLY", "HOURLY", "ONSTART", "ONLOGON"],
                selected_item: Some(0),
                ..Default::default()
            },
        );
        lbl(&page, "Time:", 392, 74, 34);
        let sch_time = edit(&page, 428, 71, 52, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Days:", 488, 74, 36);
        let sch_days = edit(&page, 526, 71, 100, 22, (gui::Horz::None, gui::Vert::None));
        let sch_highest = chk(&page, "/RL HIGHEST", 634, 73);
        let btn_copy_sch = btn(
            &page,
            "Copy schtasks",
            805,
            70,
            108,
            24,
            (gui::Horz::None, gui::Vert::None),
        );

        lbl(&page, "schtasks:", 10, 104, 70);
        let sch_preview = gui::Edit::new(
            &page,
            gui::EditOpts {
                position: gui::dpi(85, 101),
                width: gui::dpi_x(828),
                height: gui::dpi_y(22),
                control_style: co::ES::AUTOHSCROLL | co::ES::READONLY,
                resize_behavior: (gui::Horz::None, gui::Vert::None),
                ..Default::default()
            },
        );

        lbl(&page, "Real-Time Validation && Safety Diagnostics:", 10, 134, 280);
        let diag_list = gui::ListView::new(
            &page,
            gui::ListViewOpts {
                position: gui::dpi(10, 156),
                size: gui::dpi(903, 330),
                columns: &[
                    ("Severity", gui::dpi_x(85)),
                    ("Code", gui::dpi_x(185)),
                    ("Message", gui::dpi_x(365)),
                    ("Suggestion", gui::dpi_x(260)),
                ],
                resize_behavior: (gui::Horz::None, gui::Vert::None),
                ..Default::default()
            },
        );

        {
            let job_desc = job_desc.clone();
            let import_cmd = import_cmd.clone();
            let btn_parse_cmd = btn_parse_cmd.clone();
            let btn_copy_sch = btn_copy_sch.clone();
            let sch_preview = sch_preview.clone();
            let diag_list = diag_list.clone();
            page.on().wm_size(move |p| {
                if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                    return Ok(());
                }
                let w = p.client_area.cx;
                let h = p.client_area.cy;
                let pad = gui::dpi_x(10);
                let gap = gui::dpi_x(8);
                let bw = gui::dpi_x(108);
                let bx = (w - pad - bw).max(gui::dpi_x(400));

                move_ctrl(
                    &job_desc,
                    gui::dpi_x(412),
                    gui::dpi_y(9),
                    (w - gui::dpi_x(412) - pad).max(gui::dpi_x(120)),
                    gui::dpi_y(22),
                );
                move_ctrl(
                    &import_cmd,
                    gui::dpi_x(85),
                    gui::dpi_y(39),
                    (bx - gap - gui::dpi_x(85)).max(gui::dpi_x(120)),
                    gui::dpi_y(22),
                );
                move_ctrl(&btn_parse_cmd, bx, gui::dpi_y(38), bw, gui::dpi_y(24));
                move_ctrl(&btn_copy_sch, bx, gui::dpi_y(70), bw, gui::dpi_y(24));
                move_ctrl(
                    &sch_preview,
                    gui::dpi_x(85),
                    gui::dpi_y(101),
                    (w - gui::dpi_x(85) - pad).max(gui::dpi_x(120)),
                    gui::dpi_y(22),
                );
                move_ctrl(
                    &diag_list,
                    pad,
                    gui::dpi_y(156),
                    (w - 2 * pad).max(gui::dpi_x(200)),
                    (h - gui::dpi_y(156) - gui::dpi_y(10)).max(gui::dpi_y(80)),
                );
                Ok(())
            });
        }

        Self {
            page,
            job_name,
            job_desc,
            import_cmd,
            btn_parse_cmd,
            sch_name,
            sch_cadence,
            sch_time,
            sch_days,
            sch_highest,
            sch_preview,
            btn_copy_sch,
            diag_list,
        }
    }
}

#[derive(Clone)]
struct AdbPackagesPage {
    page: gui::TabPage,
    third_party: gui::CheckBox,
    system_only: gui::CheckBox,
    show_apk_path: gui::CheckBox,
    show_installer: gui::CheckBox,
    show_uid: gui::CheckBox,
    reinstall: gui::CheckBox,
    allow_downgrade: gui::CheckBox,
    grant_perms: gui::CheckBox,
    keep_data: gui::CheckBox,
    user_id: gui::Edit,
    reboot_combo: gui::ComboBox,
}

impl AdbPackagesPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(&page, "Package Enumeration (pm list packages):", 10, 14, 290);
        let third_party = chk(&page, "-3 (Third-party packages only)", 20, 40);
        let system_only = chk(&page, "-s (System packages only)", 260, 40);
        let show_apk_path = chk(&page, "-f (Show APK paths)", 475, 40);
        let show_installer = chk(&page, "-i (Show installer)", 20, 68);
        let show_uid = chk(&page, "-U (Show package UIDs)", 260, 68);

        lbl(&page, "APK Install / Uninstall / Disable Options:", 10, 108, 290);
        let reinstall = chk(&page, "-r (Reinstall keeping data)", 20, 134);
        let allow_downgrade = chk(&page, "-d (Allow version downgrade)", 260, 134);
        let grant_perms = chk(&page, "-g (Auto-grant runtime permissions)", 475, 134);
        let keep_data = chk(&page, "-k (Keep data/cache on uninstall)", 20, 162);

        lbl(&page, "Android User ID (--user):", 10, 204, 155);
        let user_id = edit(&page, 170, 201, 70, 22, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "Reboot Target:", 270, 204, 95);
        let reboot_combo = gui::ComboBox::new(
            &page,
            gui::ComboBoxOpts {
                position: gui::dpi(370, 201),
                width: gui::dpi_x(180),
                items: &[
                    "System OS",
                    "Bootloader",
                    "Recovery",
                    "Userspace Fastbootd",
                    "ADB Sideload",
                ],
                selected_item: Some(0),
                ..Default::default()
            },
        );

        Self {
            page,
            third_party,
            system_only,
            show_apk_path,
            show_installer,
            show_uid,
            reinstall,
            allow_downgrade,
            grant_perms,
            keep_data,
            user_id,
            reboot_combo,
        }
    }
}

#[derive(Clone)]
struct TransferLogcatPage {
    page: gui::TabPage,
    preserve_ts: gui::CheckBox,
    sync_newer: gui::CheckBox,
    compression: gui::Edit,
    bak_apk: gui::CheckBox,
    bak_obb: gui::CheckBox,
    bak_shared: gui::CheckBox,
    bak_all: gui::CheckBox,
    bak_system: gui::CheckBox,
    bak_packages: gui::Edit,
    log_buffers: gui::Edit,
    log_format: gui::Edit,
    log_max_lines: gui::Edit,
    log_dump: gui::CheckBox,
    log_clear: gui::CheckBox,
    log_filters: gui::Edit,
}

impl TransferLogcatPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(&page, "ADB Pull / Push Transfer Options:", 10, 14, 240);
        let preserve_ts = chk(&page, "-a (Preserve timestamps && mode)", 20, 40);
        let sync_newer = chk(&page, "--sync (Push only newer files)", 265, 40);
        lbl(&page, "Compression (-z):", 500, 42, 105);
        let compression = edit(&page, 610, 39, 140, 22, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "ADB Backup (.ab) Options:", 10, 80, 240);
        let bak_apk = chk(&page, "-apk (Include APKs)", 20, 106);
        let bak_obb = chk(&page, "-obb (Include OBB)", 175, 106);
        let bak_shared = chk(&page, "-shared (Shared storage)", 325, 106);
        let bak_all = chk(&page, "-all (All apps)", 500, 106);
        let bak_system = chk(&page, "-system (Include system)", 625, 106);
        lbl(&page, "Backup Packages:", 20, 138, 115);
        let bak_packages = edit(&page, 140, 135, 620, 22, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "ADB Logcat Capture Options:", 10, 176, 240);
        lbl(&page, "Buffers (-b):", 20, 206, 85);
        let log_buffers = edit(&page, 110, 203, 210, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Format (-v):", 335, 206, 80);
        let log_format = edit(&page, 420, 203, 120, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Max Lines (-t):", 555, 206, 95);
        let log_max_lines = edit(&page, 655, 203, 95, 22, (gui::Horz::None, gui::Vert::None));

        let log_dump = chk(&page, "-d (Dump and exit)", 20, 238);
        let log_clear = chk(&page, "-c (Clear log buffer first)", 195, 238);
        lbl(&page, "Filter Specs:", 20, 270, 85);
        let log_filters = edit(&page, 110, 267, 650, 22, (gui::Horz::None, gui::Vert::None));

        Self {
            page,
            preserve_ts,
            sync_newer,
            compression,
            bak_apk,
            bak_obb,
            bak_shared,
            bak_all,
            bak_system,
            bak_packages,
            log_buffers,
            log_format,
            log_max_lines,
            log_dump,
            log_clear,
            log_filters,
        }
    }
}

#[derive(Clone)]
struct FastbootPage {
    page: gui::TabPage,
    partition: gui::Edit,
    slot: gui::Edit,
    skip_reboot: gui::CheckBox,
    wipe_userdata: gui::CheckBox,
    disable_verity: gui::CheckBox,
    disable_verification: gui::CheckBox,
}

impl FastbootPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(
            &page,
            "Target Partition (boot, init_boot, recovery, vbmeta):",
            10,
            16,
            330,
        );
        let partition = edit(&page, 350, 13, 220, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "A/B Slot (--slot):", 590, 16, 105);
        let slot = edit(&page, 700, 13, 90, 22, (gui::Horz::None, gui::Vert::None));

        let skip_reboot = chk(&page, "--skip-reboot (Stay in fastboot after operation)", 20, 52);
        let wipe_userdata = chk(&page, "-w (Wipe userdata && cache — DESTRUCTIVE)", 20, 82);
        let disable_verity = chk(&page, "--disable-verity (Disable dm-verity on vbmeta)", 20, 112);
        let disable_verification = chk(&page, "--disable-verification (Disable AVB verification)", 20, 142);

        Self {
            page,
            partition,
            slot,
            skip_reboot,
            wipe_userdata,
            disable_verity,
            disable_verification,
        }
    }
}

#[derive(Clone)]
struct ForensicsPage {
    page: gui::TabPage,
    sha256: gui::CheckBox,
    manifest_perms: gui::CheckBox,
    sqlite_tables: gui::CheckBox,
    ab_tar: gui::CheckBox,
    max_entries: gui::Edit,
    extra_args: gui::Edit,
    case_id: gui::Edit,
    evidence_id: gui::Edit,
    examiner: gui::Edit,
    ab_password: gui::Edit,
}

impl ForensicsPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(
            &page,
            "Pure-Rust Offline Forensics (APK / .ab / ABX / Bugreport ZIP / SQLite .db / XML / Directory):",
            10,
            14,
            640,
        );
        let sha256 = chk(
            &page,
            "Compute Dual SHA-256 && SHA-512 Chain-of-Custody Digests",
            20,
            42,
        );
        let manifest_perms = chk(
            &page,
            "Extract AXML Security Flags && AndroidManifest.xml Permissions",
            20,
            72,
        );
        let sqlite_tables = chk(
            &page,
            "Scan SQLite 3 Header, Freelist, -wal/-shm/-journal && CREATE TABLE Schemas",
            20,
            102,
        );
        let ab_tar = chk(
            &page,
            "Decompress / Decrypt .ab Backup && List TAR / Bugreport Entries",
            20,
            132,
        );

        lbl(&page, "Max Entries:", 20, 172, 90);
        let max_entries = edit(&page, 115, 169, 95, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Extra Raw CLI Args:", 235, 172, 130);
        let extra_args = edit(&page, 370, 169, 450, 22, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "Case ID:", 20, 209, 60);
        let case_id = edit(&page, 85, 206, 175, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Evidence ID:", 275, 209, 80);
        let evidence_id = edit(&page, 360, 206, 175, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Examiner:", 550, 209, 65);
        let examiner = edit(&page, 620, 206, 200, 22, (gui::Horz::None, gui::Vert::None));

        lbl(&page, ".ab Passphrase:", 20, 247, 100);
        let ab_password = gui::Edit::new(
            &page,
            gui::EditOpts {
                position: gui::dpi(125, 244),
                width: gui::dpi_x(260),
                height: gui::dpi_y(22),
                control_style: co::ES::AUTOHSCROLL | co::ES::PASSWORD,
                resize_behavior: (gui::Horz::None, gui::Vert::None),
                ..Default::default()
            },
        );
        lbl(
            &page,
            "(RAM only — never written to .a2r recipes, profiles.json, or JSON reports)",
            395,
            247,
            460,
        );

        Self {
            page,
            sha256,
            manifest_perms,
            sqlite_tables,
            ab_tar,
            max_entries,
            extra_args,
            case_id,
            evidence_id,
            examiner,
            ab_password,
        }
    }
}

#[derive(Clone)]
struct ConsolePage {
    page: gui::TabPage,
    progress: gui::ProgressBar,
    summary_lbl: gui::Label,
    filter_combo: gui::ComboBox,
    btn_copy_log: gui::Button,
    btn_export_html: gui::Button,
    btn_export_tl_csv: gui::Button,
    btn_export_tl_jsonl: gui::Button,
    btn_export_all: gui::Button,
    actions_list: gui::ListView,
    raw_log_edit: gui::Edit,
}

impl ConsolePage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        let progress = gui::ProgressBar::new(
            &page,
            gui::ProgressBarOpts {
                position: gui::dpi(10, 10),
                size: gui::dpi(210, 20),
                resize_behavior: (gui::Horz::None, gui::Vert::None),
                ..Default::default()
            },
        );
        let summary_lbl = lbl(
            &page,
            "Idle — ready for ADB, Fastboot, or Offline Forensic Inspection.",
            230,
            12,
            240,
        );

        let filter_combo = gui::ComboBox::new(
            &page,
            gui::ComboBoxOpts {
                position: gui::dpi(475, 9),
                width: gui::dpi_x(130),
                items: &["All Records", "Devices/Pkgs/Props", "Transfers/Forensics", "Errors"],
                selected_item: Some(0),
                ..Default::default()
            },
        );
        let btn_copy_log = btn(&page, "Copy Log", 611, 8, 68, 24, (gui::Horz::None, gui::Vert::None));
        let btn_export_html = btn(&page, "HTML...", 683, 8, 58, 24, (gui::Horz::None, gui::Vert::None));
        let btn_export_tl_csv = btn(&page, "TL CSV", 745, 8, 58, 24, (gui::Horz::None, gui::Vert::None));
        let btn_export_tl_jsonl = btn(&page, "TL JSONL", 807, 8, 68, 24, (gui::Horz::None, gui::Vert::None));
        let btn_export_all = btn(&page, "All...", 879, 8, 48, 24, (gui::Horz::None, gui::Vert::None));

        let actions_list = gui::ListView::new(
            &page,
            gui::ListViewOpts {
                position: gui::dpi(10, 40),
                size: gui::dpi(910, 210),
                columns: &[
                    ("Class", gui::dpi_x(90)),
                    ("Size", gui::dpi_x(90)),
                    ("Key / Path", gui::dpi_x(300)),
                    ("Detail", gui::dpi_x(410)),
                ],
                resize_behavior: (gui::Horz::None, gui::Vert::None),
                ..Default::default()
            },
        );

        let raw_log_edit = gui::Edit::new(
            &page,
            gui::EditOpts {
                position: gui::dpi(10, 260),
                width: gui::dpi_x(910),
                height: gui::dpi_y(210),
                control_style: co::ES::MULTILINE | co::ES::READONLY | co::ES::AUTOVSCROLL | co::ES::AUTOHSCROLL,
                window_style: co::WS::CHILD | co::WS::TABSTOP | co::WS::VISIBLE | co::WS::VSCROLL | co::WS::HSCROLL,
                resize_behavior: (gui::Horz::None, gui::Vert::None),
                ..Default::default()
            },
        );

        {
            let summary_lbl = summary_lbl.clone();
            let filter_combo = filter_combo.clone();
            let btn_copy_log = btn_copy_log.clone();
            let btn_export_html = btn_export_html.clone();
            let btn_export_tl_csv = btn_export_tl_csv.clone();
            let btn_export_tl_jsonl = btn_export_tl_jsonl.clone();
            let btn_export_all = btn_export_all.clone();
            let actions_list = actions_list.clone();
            let raw_log_edit = raw_log_edit.clone();
            page.on().wm_size(move |p| {
                if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                    return Ok(());
                }
                let w = p.client_area.cx;
                let h = p.client_area.cy;
                let pad = gui::dpi_x(10);
                let gap = gui::dpi_x(8);
                let sp = gui::dpi_x(4);
                let w_all = gui::dpi_x(48);
                let x_all = (w - pad - w_all).max(gui::dpi_x(760));
                let w_jsonl = gui::dpi_x(68);
                let x_jsonl = x_all - sp - w_jsonl;
                let w_csv = gui::dpi_x(58);
                let x_csv = x_jsonl - sp - w_csv;
                let w_html = gui::dpi_x(58);
                let x_html = x_csv - sp - w_html;
                let w_copy = gui::dpi_x(68);
                let x_copy = x_html - sp - w_copy;
                let w_flt = gui::dpi_x(130);
                let x_flt = x_copy - gui::dpi_x(6) - w_flt;

                move_ctrl(&btn_export_all, x_all, gui::dpi_y(8), w_all, gui::dpi_y(24));
                move_ctrl(&btn_export_tl_jsonl, x_jsonl, gui::dpi_y(8), w_jsonl, gui::dpi_y(24));
                move_ctrl(&btn_export_tl_csv, x_csv, gui::dpi_y(8), w_csv, gui::dpi_y(24));
                move_ctrl(&btn_export_html, x_html, gui::dpi_y(8), w_html, gui::dpi_y(24));
                move_ctrl(&btn_copy_log, x_copy, gui::dpi_y(8), w_copy, gui::dpi_y(24));
                repos_ctrl(&filter_combo, x_flt, gui::dpi_y(9));
                move_ctrl(
                    &summary_lbl,
                    gui::dpi_x(230),
                    gui::dpi_y(12),
                    (x_flt - gap - gui::dpi_x(230)).max(gui::dpi_x(80)),
                    gui::dpi_y(18),
                );

                let top_y = gui::dpi_y(40);
                let avail_h = (h - top_y - gui::dpi_y(18)).max(gui::dpi_y(160));
                let act_h = (avail_h / 2).max(gui::dpi_y(120));
                let full_w = (w - 2 * pad).max(gui::dpi_x(200));
                move_ctrl(&actions_list, pad, top_y, full_w, act_h);
                let raw_y = top_y + act_h + gui::dpi_y(8);
                move_ctrl(
                    &raw_log_edit,
                    pad,
                    raw_y,
                    full_w,
                    (h - raw_y - gui::dpi_y(10)).max(gui::dpi_y(80)),
                );
                Ok(())
            });
        }

        Self {
            page,
            progress,
            summary_lbl,
            filter_combo,
            btn_copy_log,
            btn_export_html,
            btn_export_tl_csv,
            btn_export_tl_jsonl,
            btn_export_all,
            actions_list,
            raw_log_edit,
        }
    }
}

#[derive(Clone)]
struct BatchHistoryPage {
    page: gui::TabPage,
    btn_add: gui::Button,
    btn_dry_queue: gui::Button,
    btn_run_queue: gui::Button,
    btn_remove: gui::Button,
    btn_clear_queue: gui::Button,
    chk_stop_err: gui::CheckBox,
    batch_list: gui::ListView,
    btn_reload_hist: gui::Button,
    btn_clear_hist: gui::Button,
    hist_list: gui::ListView,
    code_edit: gui::Edit,
    btn_decode: gui::Button,
    decode_lbl: gui::Label,
}

impl BatchHistoryPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        let btn_add = btn(&page, "Add Current", 10, 8, 95, 24, (gui::Horz::None, gui::Vert::None));
        let btn_dry_queue = btn(
            &page,
            "Dry-Run Queue",
            110,
            8,
            105,
            24,
            (gui::Horz::None, gui::Vert::None),
        );
        let btn_run_queue = btn(&page, "Run Queue", 220, 8, 90, 24, (gui::Horz::None, gui::Vert::None));
        let btn_remove = btn(&page, "Remove Sel", 315, 8, 90, 24, (gui::Horz::None, gui::Vert::None));
        let btn_clear_queue = btn(&page, "Clear Queue", 410, 8, 90, 24, (gui::Horz::None, gui::Vert::None));
        let chk_stop_err = chk(&page, "Stop on Error", 515, 11);

        let batch_list = gui::ListView::new(
            &page,
            gui::ListViewOpts {
                position: gui::dpi(10, 38),
                size: gui::dpi(940, 170),
                columns: &[
                    ("#", gui::dpi_x(40)),
                    ("Job Name", gui::dpi_x(170)),
                    ("Operation", gui::dpi_x(170)),
                    ("Source / Target", gui::dpi_x(300)),
                    ("Status", gui::dpi_x(105)),
                    ("Notes", gui::dpi_x(145)),
                ],
                resize_behavior: (gui::Horz::None, gui::Vert::None),
                ..Default::default()
            },
        );

        lbl(&page, "Run History:", 10, 218, 85);
        let btn_reload_hist = btn(
            &page,
            "Reload Command",
            100,
            214,
            115,
            24,
            (gui::Horz::None, gui::Vert::None),
        );
        let btn_clear_hist = btn(
            &page,
            "Clear History",
            220,
            214,
            95,
            24,
            (gui::Horz::None, gui::Vert::None),
        );

        lbl(&page, "Decode Status:", 330, 218, 92);
        let code_edit = edit(&page, 425, 215, 195, 22, (gui::Horz::None, gui::Vert::None));
        let btn_decode = btn(&page, "Decode", 625, 214, 65, 24, (gui::Horz::None, gui::Vert::None));
        let decode_lbl = lbl(
            &page,
            "DEVICE_UNAUTHORIZED -> Accept USB debugging RSA prompt",
            698,
            218,
            250,
        );

        let hist_list = gui::ListView::new(
            &page,
            gui::ListViewOpts {
                position: gui::dpi(10, 244),
                size: gui::dpi(940, 240),
                columns: &[
                    ("Timestamp", gui::dpi_x(155)),
                    ("Job", gui::dpi_x(150)),
                    ("Mode", gui::dpi_x(70)),
                    ("Status", gui::dpi_x(125)),
                    ("Recs / Errs", gui::dpi_x(85)),
                    ("Paths", gui::dpi_x(345)),
                ],
                resize_behavior: (gui::Horz::None, gui::Vert::None),
                ..Default::default()
            },
        );

        {
            let batch_list = batch_list.clone();
            let decode_lbl = decode_lbl.clone();
            let hist_list = hist_list.clone();
            page.on().wm_size(move |p| {
                if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                    return Ok(());
                }
                let w = p.client_area.cx;
                let h = p.client_area.cy;
                let pad = gui::dpi_x(10);
                let full_w = (w - 2 * pad).max(gui::dpi_x(200));
                move_ctrl(&batch_list, pad, gui::dpi_y(38), full_w, gui::dpi_y(170));
                move_ctrl(
                    &decode_lbl,
                    gui::dpi_x(698),
                    gui::dpi_y(218),
                    (w - gui::dpi_x(698) - pad).max(gui::dpi_x(120)),
                    gui::dpi_y(18),
                );
                move_ctrl(
                    &hist_list,
                    pad,
                    gui::dpi_y(244),
                    full_w,
                    (h - gui::dpi_y(244) - gui::dpi_y(10)).max(gui::dpi_y(80)),
                );
                Ok(())
            });
        }

        Self {
            page,
            btn_add,
            btn_dry_queue,
            btn_run_queue,
            btn_remove,
            btn_clear_queue,
            chk_stop_err,
            batch_list,
            btn_reload_hist,
            btn_clear_hist,
            hist_list,
            code_edit,
            btn_decode,
            decode_lbl,
        }
    }
}

#[derive(Clone)]
struct MobileSearchPage {
    page: gui::TabPage,
    source_mode_combo: gui::ComboBox,
    dir_edit: gui::Edit,
    btn_browse_dir: gui::Button,
    device_edit: gui::Edit,
    btn_list_devices: gui::Button,
    btn_search: gui::Button,
    pattern_edit: gui::Edit,
    chk_regex: gui::CheckBox,
    min_size_edit: gui::Edit,
    max_size_edit: gui::Edit,
    mime_edit: gui::Edit,
    max_results_edit: gui::Edit,
    status_lbl: gui::Label,
    btn_copy_out: gui::Button,
    btn_exp_csv: gui::Button,
    btn_exp_json: gui::Button,
    btn_exp_html: gui::Button,
    btn_exp_md: gui::Button,
    results_list: gui::ListView,
}

impl MobileSearchPage {
    fn new(parent: &(impl GuiParent + 'static)) -> Self {
        let page = tab_page(parent);

        lbl(&page, "Source:", 10, 12, 48);
        let source_mode_combo = gui::ComboBox::new(
            &page,
            gui::ComboBoxOpts {
                position: gui::dpi(60, 9),
                width: gui::dpi_x(165),
                items: &["Live WPD/MTP", "Offline Directory Fixture"],
                selected_item: Some(0),
                ..Default::default()
            },
        );
        let dir_edit = edit(&page, 232, 9, 250, 22, (gui::Horz::None, gui::Vert::None));
        let btn_browse_dir = btn(&page, "Dir...", 488, 8, 52, 24, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Device:", 548, 12, 46);
        let device_edit = edit(&page, 598, 9, 130, 22, (gui::Horz::None, gui::Vert::None));
        let btn_list_devices = btn(&page, "Devices", 734, 8, 72, 24, (gui::Horz::None, gui::Vert::None));
        let btn_search = btn(&page, "Search", 812, 8, 76, 24, (gui::Horz::None, gui::Vert::None));

        lbl(&page, "Pattern:", 10, 42, 48);
        let pattern_edit = edit(&page, 60, 39, 185, 22, (gui::Horz::None, gui::Vert::None));
        let chk_regex = chk(&page, "Regex", 252, 41);
        lbl(&page, "Min B:", 320, 42, 40);
        let min_size_edit = edit(&page, 362, 39, 80, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Max B:", 448, 42, 42);
        let max_size_edit = edit(&page, 492, 39, 80, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "MIME/Ext:", 578, 42, 60);
        let mime_edit = edit(&page, 640, 39, 120, 22, (gui::Horz::None, gui::Vert::None));
        lbl(&page, "Max:", 766, 42, 32);
        let max_results_edit = edit(&page, 800, 39, 75, 22, (gui::Horz::None, gui::Vert::None));

        let status_lbl = lbl(
            &page,
            "Ready — click Search for live WPD/MTP devices or select an Offline Directory Fixture.",
            10,
            72,
            515,
        );
        let btn_copy_out = btn(
            &page,
            "Copy Out Selected...",
            535,
            68,
            135,
            24,
            (gui::Horz::None, gui::Vert::None),
        );
        let btn_exp_csv = btn(&page, "CSV...", 676, 68, 54, 24, (gui::Horz::None, gui::Vert::None));
        let btn_exp_json = btn(&page, "JSON...", 734, 68, 58, 24, (gui::Horz::None, gui::Vert::None));
        let btn_exp_html = btn(&page, "HTML...", 796, 68, 58, 24, (gui::Horz::None, gui::Vert::None));
        let btn_exp_md = btn(&page, "MD...", 858, 68, 50, 24, (gui::Horz::None, gui::Vert::None));

        let results_list = gui::ListView::new(
            &page,
            gui::ListViewOpts {
                position: gui::dpi(10, 100),
                size: gui::dpi(970, 380),
                columns: &[
                    ("DeviceName", gui::dpi_x(110)),
                    ("StorageName", gui::dpi_x(95)),
                    ("ObjectID", gui::dpi_x(85)),
                    ("FullPath", gui::dpi_x(200)),
                    ("Filename", gui::dpi_x(130)),
                    ("Extension", gui::dpi_x(65)),
                    ("SizeBytes", gui::dpi_x(85)),
                    ("CreatedTime", gui::dpi_x(135)),
                    ("ModifiedTime", gui::dpi_x(135)),
                    ("ContentType", gui::dpi_x(105)),
                ],
                resize_behavior: (gui::Horz::None, gui::Vert::None),
                ..Default::default()
            },
        );

        {
            let status_lbl = status_lbl.clone();
            let results_list = results_list.clone();
            page.on().wm_size(move |p| {
                if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                    return Ok(());
                }
                let w = p.client_area.cx;
                let h = p.client_area.cy;
                let pad = gui::dpi_x(10);
                let full_w = (w - 2 * pad).max(gui::dpi_x(200));
                move_ctrl(
                    &status_lbl,
                    pad,
                    gui::dpi_y(72),
                    (gui::dpi_x(515)).min(full_w),
                    gui::dpi_y(18),
                );
                move_ctrl(
                    &results_list,
                    pad,
                    gui::dpi_y(100),
                    full_w,
                    (h - gui::dpi_y(100) - gui::dpi_y(10)).max(gui::dpi_y(120)),
                );
                Ok(())
            });
        }

        Self {
            page,
            source_mode_combo,
            dir_edit,
            btn_browse_dir,
            device_edit,
            btn_list_devices,
            btn_search,
            pattern_edit,
            chk_regex,
            min_size_edit,
            max_size_edit,
            mime_edit,
            max_results_edit,
            status_lbl,
            btn_copy_out,
            btn_exp_csv,
            btn_exp_json,
            btn_exp_html,
            btn_exp_md,
            results_list,
        }
    }
}

#[derive(Clone)]
struct Win32App {
    wnd: gui::WindowMain,
    op_combo: gui::ComboBox,
    serial_edit: gui::Edit,
    src_edit: gui::Edit,
    btn_src_file: gui::Button,
    btn_src_dir: gui::Button,
    tgt_edit: gui::Edit,
    btn_tgt_dir: gui::Button,

    preset_combo: gui::ComboBox,
    btn_apply_preset: gui::Button,
    profile_combo: gui::ComboBox,
    btn_load_prof: gui::Button,
    btn_save_prof: gui::Button,
    btn_del_prof: gui::Button,
    btn_dry_run: gui::Button,
    btn_run_job: gui::Button,
    btn_queue_add: gui::Button,
    btn_stop_job: gui::Button,

    tab: gui::Tab,
    tab_pages: Vec<gui::TabPage>,
    designer: DesignerPage,
    adb_pg: AdbPackagesPage,
    transfer_pg: TransferLogcatPage,
    fastboot_pg: FastbootPage,
    forensics_pg: ForensicsPage,
    console_pg: ConsolePage,
    batch_pg: BatchHistoryPage,
    mobile_pg: MobileSearchPage,

    cmd_edit: gui::Edit,
    btn_copy_cmd: gui::Button,
    btn_exp_recipe: gui::Button,
    btn_exp_bat: gui::Button,
    btn_exp_ps1: gui::Button,
    btn_exp_sh: gui::Button,
    status_bar: gui::StatusBar,

    state: Arc<Mutex<Win32State>>,
    suppress_sync: Arc<AtomicBool>,
}

fn build_main_menu() -> w::SysResult<w::HMENU> {
    let menu = w::HMENU::CreateMenu()?;
    let file_m = w::HMENU::CreatePopupMenu()?;
    file_m.append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_IMPORT_RECIPE,
            text: "Import .a2r Recipe...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_RECIPE,
            text: "Export .a2r Recipe...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_BAT,
            text: "Export .bat Script...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_PS1,
            text: "Export .ps1 PowerShell Script...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_SH,
            text: "Export .sh Shell Script...",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_REPORT_HTML,
            text: "Export Last Run HTML Report...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_REPORT_JSON,
            text: "Export Last Run JSON Report...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_REPORT_MD,
            text: "Export Last Run Markdown Report...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_REPORT_TL_CSV,
            text: "Export Chronological Timeline (CSV)...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_REPORT_TL_JSONL,
            text: "Export Chronological Timeline (JSONL)...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_REPORT_ALL,
            text: "Export Last Run Bundle (All)...",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_EXIT,
            text: "Exit",
        },
    ])?;

    let job_m = w::HMENU::CreatePopupMenu()?;
    job_m.append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_RESET_JOB,
            text: "Reset Default Job",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_COPY_CMD,
            text: "Copy Command Line",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_SAVE_PROFILE,
            text: "Save Profile",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_QUEUE_ADD,
            text: "Add Current Job to Batch Queue",
        },
    ])?;

    let exec_m = w::HMENU::CreatePopupMenu()?;
    exec_m.append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_DRY_RUN,
            text: "Dry-Run Preview",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_RUN_JOB,
            text: "Execute Job",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_STOP_JOB,
            text: "Stop Active Job",
        },
    ])?;

    let help_m = w::HMENU::CreatePopupMenu()?;
    help_m.append_item(&[w::MenuItem::Entry {
        cmd_id: IDM_ABOUT,
        text: "About Android2Rust Win32...",
    }])?;

    menu.append_item(&[
        w::MenuItem::Submenu {
            submenu: &file_m,
            text: "&File",
        },
        w::MenuItem::Submenu {
            submenu: &job_m,
            text: "&Job",
        },
        w::MenuItem::Submenu {
            submenu: &exec_m,
            text: "&Execution",
        },
        w::MenuItem::Submenu {
            submenu: &help_m,
            text: "&Help",
        },
    ])?;
    Ok(menu)
}

pub fn run(launch: LaunchArgs) -> anyhow::Result<()> {
    let hmenu = build_main_menu().map_err(|e| anyhow::anyhow!("Menu creation failed: {e}"))?;
    let state = Arc::new(Mutex::new(Win32State::new(&launch)));

    let wnd = gui::WindowMain::new(gui::WindowMainOpts {
        title: "Android2Rust Management & Forensics Console (Native Win32)",
        size: gui::dpi(1040, 670),
        style: co::WS::CAPTION
            | co::WS::SYSMENU
            | co::WS::CLIPCHILDREN
            | co::WS::BORDER
            | co::WS::VISIBLE
            | co::WS::SIZEBOX
            | co::WS::MINIMIZEBOX
            | co::WS::MAXIMIZEBOX,
        class_icon: gui::Icon::Id(101),
        class_bg_brush: gui::Brush::Color(co::COLOR::BTNFACE),
        menu: hmenu,
        ..Default::default()
    });

    // Row 1: Operation, Serial, Source/Artifact, Target/Partition
    lbl(&wnd, "Op:", 10, 12, 24);
    let op_combo = gui::ComboBox::new(
        &wnd,
        gui::ComboBoxOpts {
            position: gui::dpi(36, 9),
            width: gui::dpi_x(190),
            ..Default::default()
        },
    );
    lbl(&wnd, "Serial:", 232, 12, 42);
    let serial_edit = edit(&wnd, 276, 9, 100, 22, (gui::Horz::None, gui::Vert::None));
    lbl(&wnd, "Src/File:", 382, 12, 54);
    let src_edit = edit(&wnd, 438, 9, 210, 22, (gui::Horz::None, gui::Vert::None));
    let btn_src_file = btn(&wnd, "File", 652, 8, 40, 24, (gui::Horz::None, gui::Vert::None));
    let btn_src_dir = btn(&wnd, "Dir", 696, 8, 36, 24, (gui::Horz::None, gui::Vert::None));
    lbl(&wnd, "Target:", 738, 12, 46);
    let tgt_edit = edit(&wnd, 786, 9, 200, 22, (gui::Horz::Resize, gui::Vert::None));
    let btn_tgt_dir = btn(&wnd, "...", 990, 8, 36, 24, (gui::Horz::Repos, gui::Vert::None));

    // Row 2: Presets, Profiles, Execution
    lbl(&wnd, "Preset:", 10, 40, 48);
    let preset_combo = gui::ComboBox::new(
        &wnd,
        gui::ComboBoxOpts {
            position: gui::dpi(60, 37),
            width: gui::dpi_x(195),
            ..Default::default()
        },
    );
    let btn_apply_preset = btn(&wnd, "Apply", 259, 36, 52, 24, (gui::Horz::None, gui::Vert::None));
    lbl(&wnd, "Profile:", 318, 40, 46);
    let profile_combo = gui::ComboBox::new(
        &wnd,
        gui::ComboBoxOpts {
            position: gui::dpi(366, 37),
            width: gui::dpi_x(150),
            ..Default::default()
        },
    );
    let btn_load_prof = btn(&wnd, "Load", 520, 36, 46, 24, (gui::Horz::None, gui::Vert::None));
    let btn_save_prof = btn(&wnd, "Save", 570, 36, 46, 24, (gui::Horz::None, gui::Vert::None));
    let btn_del_prof = btn(&wnd, "Del", 620, 36, 38, 24, (gui::Horz::None, gui::Vert::None));

    let btn_dry_run = btn(&wnd, "Dry-Run", 730, 36, 76, 24, (gui::Horz::Repos, gui::Vert::None));
    let btn_run_job = btn(&wnd, "Run Job", 810, 36, 76, 24, (gui::Horz::Repos, gui::Vert::None));
    let btn_queue_add = btn(&wnd, "Queue +", 890, 36, 68, 24, (gui::Horz::Repos, gui::Vert::None));
    let btn_stop_job = btn(&wnd, "Stop", 962, 36, 64, 24, (gui::Horz::Repos, gui::Vert::None));

    // Center Tab Control
    let designer = DesignerPage::new(&wnd);
    let adb_pg = AdbPackagesPage::new(&wnd);
    let transfer_pg = TransferLogcatPage::new(&wnd);
    let fastboot_pg = FastbootPage::new(&wnd);
    let forensics_pg = ForensicsPage::new(&wnd);
    let console_pg = ConsolePage::new(&wnd);
    let batch_pg = BatchHistoryPage::new(&wnd);
    let mobile_pg = MobileSearchPage::new(&wnd);

    let tab_pages = vec![
        designer.page.clone(),
        adb_pg.page.clone(),
        transfer_pg.page.clone(),
        fastboot_pg.page.clone(),
        forensics_pg.page.clone(),
        console_pg.page.clone(),
        batch_pg.page.clone(),
        mobile_pg.page.clone(),
    ];

    let tab = gui::Tab::new(
        &wnd,
        gui::TabOpts {
            position: gui::dpi(10, 66),
            size: gui::dpi(1018, 540),
            resize_behavior: (gui::Horz::Resize, gui::Vert::Resize),
            pages: &[
                ("Designer && Diagnostics", designer.page.clone()),
                ("ADB && Packages", adb_pg.page.clone()),
                ("Transfer && Logcat", transfer_pg.page.clone()),
                ("Fastboot && Flash", fastboot_pg.page.clone()),
                ("Forensics && Artifacts", forensics_pg.page.clone()),
                ("Live Console && Records", console_pg.page.clone()),
                ("Batch && History", batch_pg.page.clone()),
                ("WPD && Mobile Search", mobile_pg.page.clone()),
            ],
            ..Default::default()
        },
    );

    // Bottom Command Bar
    let _ = gui::Label::new(
        &wnd,
        gui::LabelOpts {
            text: "CMD:",
            position: gui::dpi(10, 616),
            size: gui::dpi(38, 18),
            resize_behavior: (gui::Horz::None, gui::Vert::Repos),
            ..Default::default()
        },
    );
    let cmd_edit = gui::Edit::new(
        &wnd,
        gui::EditOpts {
            position: gui::dpi(50, 613),
            width: gui::dpi_x(715),
            height: gui::dpi_y(22),
            control_style: co::ES::AUTOHSCROLL | co::ES::READONLY,
            resize_behavior: (gui::Horz::Resize, gui::Vert::Repos),
            ..Default::default()
        },
    );
    let btn_copy_cmd = btn(&wnd, "Copy", 772, 612, 54, 24, (gui::Horz::Repos, gui::Vert::Repos));
    let btn_exp_recipe = btn(&wnd, ".a2r", 830, 612, 46, 24, (gui::Horz::Repos, gui::Vert::Repos));
    let btn_exp_bat = btn(&wnd, ".bat", 880, 612, 46, 24, (gui::Horz::Repos, gui::Vert::Repos));
    let btn_exp_ps1 = btn(&wnd, ".ps1", 930, 612, 46, 24, (gui::Horz::Repos, gui::Vert::Repos));
    let btn_exp_sh = btn(&wnd, ".sh", 980, 612, 46, 24, (gui::Horz::Repos, gui::Vert::Repos));

    // Bottom StatusBar
    let status_bar = gui::StatusBar::new(
        &wnd,
        &[
            gui::SbPart::Proportional(2),
            gui::SbPart::Fixed(gui::dpi_x(175)),
            gui::SbPart::Fixed(gui::dpi_x(185)),
            gui::SbPart::Fixed(gui::dpi_x(215)),
        ],
    );

    let app = Win32App {
        wnd,
        op_combo,
        serial_edit,
        src_edit,
        btn_src_file,
        btn_src_dir,
        tgt_edit,
        btn_tgt_dir,
        preset_combo,
        btn_apply_preset,
        profile_combo,
        btn_load_prof,
        btn_save_prof,
        btn_del_prof,
        btn_dry_run,
        btn_run_job,
        btn_queue_add,
        btn_stop_job,
        tab,
        tab_pages,
        designer,
        adb_pg,
        transfer_pg,
        fastboot_pg,
        forensics_pg,
        console_pg,
        batch_pg,
        mobile_pg,
        cmd_edit,
        btn_copy_cmd,
        btn_exp_recipe,
        btn_exp_bat,
        btn_exp_ps1,
        btn_exp_sh,
        status_bar,
        state,
        suppress_sync: Arc::new(AtomicBool::new(false)),
    };

    app.register_events();
    app.wnd
        .run_main(None)
        .map_err(|e| anyhow::anyhow!("Win32 message loop error: {e}"))?;
    Ok(())
}

mod controller;
mod events_wpd;

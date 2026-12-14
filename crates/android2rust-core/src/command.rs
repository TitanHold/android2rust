use crate::model::{AndroidJob, AndroidOperation, ToolFamily, TransportMode};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScheduleCadence {
    Daily,
    Weekly,
    Hourly,
    OnStart,
    OnLogon,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleSpec {
    pub cadence: ScheduleCadence,
    pub start_time: String,
    pub days: Option<String>,
    pub run_highest: bool,
}

impl Default for ScheduleSpec {
    fn default() -> Self {
        Self {
            cadence: ScheduleCadence::Daily,
            start_time: "02:00".to_string(),
            days: None,
            run_highest: true,
        }
    }
}

/// Quotes an argument safely for Windows `CommandLineToArgvW` and `cmd.exe`,
/// doubling trailing backslashes immediately before the closing quote (`C:\` -> `"C:\\"`).
pub fn quote_windows_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    let needs_quotes = arg.chars().any(|c| {
        matches!(
            c,
            ' ' | '\t' | '"' | '&' | '|' | '<' | '>' | '^' | '(' | ')' | ';' | ',' | '%' | '!'
        )
    }) || arg.ends_with('\\');

    if !needs_quotes {
        return arg.to_string();
    }

    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn quote_posix_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    if arg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '=' | ',' | '@'))
    {
        return arg.to_string();
    }
    let escaped = arg.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

/// Builds `(binary_name, arguments)` for the given [`AndroidJob`].
pub fn build_args(job: &AndroidJob) -> (String, Vec<String>) {
    let tool = if job.operation == AndroidOperation::InspectArtifact {
        ToolFamily::Forensics
    } else if job.operation.default_tool() != job.tool {
        job.operation.default_tool()
    } else {
        job.tool
    };

    let mut args = Vec::new();

    match tool {
        ToolFamily::Adb => {
            match job.effective_transport() {
                TransportMode::Auto => {}
                TransportMode::Usb => args.push("-d".to_string()),
                TransportMode::Emulator => args.push("-e".to_string()),
                TransportMode::Serial(s) if !s.trim().is_empty() => {
                    args.push("-s".to_string());
                    args.push(s.trim().to_string());
                }
                TransportMode::Serial(_) => {}
                TransportMode::TransportId(id) => {
                    args.push("-t".to_string());
                    args.push(id.to_string());
                }
            }
            build_adb_subargs(job, &mut args);
        }
        ToolFamily::Fastboot => {
            if let TransportMode::Serial(s) = job.effective_transport()
                && !s.trim().is_empty()
            {
                args.push("-s".to_string());
                args.push(s.trim().to_string());
            }
            build_fastboot_subargs(job, &mut args);
        }
        ToolFamily::Forensics => {
            args.push("inspect".to_string());
            if !job.source_path.trim().is_empty() {
                args.push(job.source_path.trim().to_string());
            }
            if !job.target_path.trim().is_empty() {
                args.push("--report".to_string());
                args.push(job.target_path.trim().to_string());
            }
            if let Some(cid) = job
                .forensic_opts
                .case_meta
                .case_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.push("--case-id".to_string());
                args.push(cid.to_string());
            }
            if let Some(eid) = job
                .forensic_opts
                .case_meta
                .evidence_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.push("--evidence-id".to_string());
                args.push(eid.to_string());
            }
            if let Some(ex) = job
                .forensic_opts
                .case_meta
                .examiner
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.push("--examiner".to_string());
                args.push(ex.to_string());
            }
            for extra in &job.extra_args {
                let t = extra.trim();
                if !t.is_empty() {
                    args.push(t.to_string());
                }
            }
            return ("android2rust".to_string(), args);
        }
        ToolFamily::Wpd => {
            args.push("mtp".to_string());
            args.push("search".to_string());
            let pat = job.wpd_opts.pattern.trim();
            if !pat.is_empty() {
                args.push("--pattern".to_string());
                args.push(pat.to_string());
            }
            if job.wpd_opts.use_regex {
                args.push("--regex".to_string());
            }
            if let Some(min) = job.wpd_opts.min_size {
                args.push("--min-size".to_string());
                args.push(min.to_string());
            }
            if let Some(max) = job.wpd_opts.max_size {
                args.push("--max-size".to_string());
                args.push(max.to_string());
            }
            if let Some(ts) = job
                .wpd_opts
                .created_after
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.push("--created-after".to_string());
                args.push(ts.to_string());
            }
            if let Some(ts) = job
                .wpd_opts
                .created_before
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.push("--created-before".to_string());
                args.push(ts.to_string());
            }
            if let Some(ts) = job
                .wpd_opts
                .modified_after
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.push("--modified-after".to_string());
                args.push(ts.to_string());
            }
            if let Some(ts) = job
                .wpd_opts
                .modified_before
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.push("--modified-before".to_string());
                args.push(ts.to_string());
            }
            if let Some(mime) = job
                .wpd_opts
                .mime_or_ext
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.push("--mime".to_string());
                args.push(mime.to_string());
            }
            if let Some(max_res) = job.wpd_opts.max_results {
                args.push("--max-results".to_string());
                args.push(max_res.to_string());
            }
            if let Some(dev) = job
                .wpd_opts
                .device_filter
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.push("--device".to_string());
                args.push(dev.to_string());
            }
            let src_dir = job
                .wpd_opts
                .offline_source_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    let s = job.source_path.trim();
                    if s.is_empty() { None } else { Some(s) }
                });
            if let Some(dir) = src_dir {
                args.push("--source-dir".to_string());
                args.push(dir.to_string());
            }
            let copy_dir = job
                .wpd_opts
                .copy_out_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    let t = job.target_path.trim();
                    if t.is_empty() { None } else { Some(t) }
                });
            if let Some(dir) = copy_dir {
                args.push("--copy-out".to_string());
                args.push(dir.to_string());
            }
            for extra in &job.extra_args {
                let t = extra.trim();
                if !t.is_empty() {
                    args.push(t.to_string());
                }
            }
            return ("android2rust".to_string(), args);
        }
    }

    let is_structured_adb_shell = matches!(
        job.operation,
        AndroidOperation::DeviceProps
            | AndroidOperation::Packages
            | AndroidOperation::UninstallPackage
            | AndroidOperation::DisablePackage
            | AndroidOperation::EnablePackage
            | AndroidOperation::Dumpsys
    );
    for extra in &job.extra_args {
        let t = extra.trim();
        if !t.is_empty() {
            if is_structured_adb_shell {
                args.push(quote_posix_arg(t));
            } else {
                args.push(t.to_string());
            }
        }
    }

    (tool.binary_name().to_string(), args)
}

fn build_adb_subargs(job: &AndroidJob, args: &mut Vec<String>) {
    match job.operation {
        AndroidOperation::Devices => {
            args.push("devices".to_string());
            args.push("-l".to_string());
        }
        AndroidOperation::DeviceProps => {
            args.push("shell".to_string());
            args.push("getprop".to_string());
            if !job.target_path.trim().is_empty() {
                args.push(quote_posix_arg(job.target_path.trim()));
            }
        }
        AndroidOperation::Packages => {
            args.push("shell".to_string());
            args.push("pm".to_string());
            args.push("list".to_string());
            args.push("packages".to_string());
            if job.package_opts.third_party_only {
                args.push("-3".to_string());
            } else if job.package_opts.system_only {
                args.push("-s".to_string());
            }
            if job.package_opts.show_apk_path {
                args.push("-f".to_string());
            }
            if job.package_opts.show_installer {
                args.push("-i".to_string());
            }
            if job.package_opts.show_uid {
                args.push("-U".to_string());
            }
            if let Some(u) = job.package_opts.user_id {
                args.push("--user".to_string());
                args.push(u.to_string());
            }
            if !job.target_path.trim().is_empty() {
                args.push(quote_posix_arg(job.target_path.trim()));
            }
        }
        AndroidOperation::InstallApk => {
            args.push("install".to_string());
            if job.package_opts.reinstall {
                args.push("-r".to_string());
            }
            if job.package_opts.allow_downgrade {
                args.push("-d".to_string());
            }
            if job.package_opts.grant_permissions {
                args.push("-g".to_string());
            }
            if let Some(u) = job.package_opts.user_id {
                args.push("--user".to_string());
                args.push(u.to_string());
            }
            if !job.source_path.trim().is_empty() {
                args.push(job.source_path.trim().to_string());
            }
        }
        AndroidOperation::UninstallPackage => {
            args.push("uninstall".to_string());
            if job.package_opts.keep_data {
                args.push("-k".to_string());
            }
            if let Some(u) = job.package_opts.user_id {
                args.push("--user".to_string());
                args.push(u.to_string());
            }
            if !job.target_path.trim().is_empty() {
                args.push(quote_posix_arg(job.target_path.trim()));
            }
        }
        AndroidOperation::DisablePackage => {
            args.push("shell".to_string());
            args.push("pm".to_string());
            args.push("disable-user".to_string());
            args.push("--user".to_string());
            args.push(job.package_opts.user_id.unwrap_or(0).to_string());
            if !job.target_path.trim().is_empty() {
                args.push(quote_posix_arg(job.target_path.trim()));
            }
        }
        AndroidOperation::EnablePackage => {
            args.push("shell".to_string());
            args.push("pm".to_string());
            args.push("enable".to_string());
            if let Some(u) = job.package_opts.user_id {
                args.push("--user".to_string());
                args.push(u.to_string());
            }
            if !job.target_path.trim().is_empty() {
                args.push(quote_posix_arg(job.target_path.trim()));
            }
        }
        AndroidOperation::Pull => {
            args.push("pull".to_string());
            if job.transfer_opts.preserve_timestamps {
                args.push("-a".to_string());
            }
            if let Some(algo) = &job.transfer_opts.compression
                && !algo.trim().is_empty()
            {
                args.push("-z".to_string());
                args.push(algo.trim().to_string());
            }
            if !job.source_path.trim().is_empty() {
                args.push(job.source_path.trim().to_string());
            }
            if !job.target_path.trim().is_empty() {
                args.push(job.target_path.trim().to_string());
            }
        }
        AndroidOperation::Push => {
            args.push("push".to_string());
            if job.transfer_opts.sync_only_newer {
                args.push("--sync".to_string());
            }
            if let Some(algo) = &job.transfer_opts.compression
                && !algo.trim().is_empty()
            {
                args.push("-z".to_string());
                args.push(algo.trim().to_string());
            }
            if !job.source_path.trim().is_empty() {
                args.push(job.source_path.trim().to_string());
            }
            if !job.target_path.trim().is_empty() {
                args.push(job.target_path.trim().to_string());
            }
        }
        AndroidOperation::BackupAb => {
            args.push("backup".to_string());
            let out_file = if job.target_path.trim().is_empty() {
                "backup.ab"
            } else {
                job.target_path.trim()
            };
            args.push("-f".to_string());
            args.push(out_file.to_string());
            args.push(if job.backup_opts.include_apk { "-apk" } else { "-noapk" }.to_string());
            args.push(if job.backup_opts.include_obb { "-obb" } else { "-noobb" }.to_string());
            args.push(
                if job.backup_opts.include_shared {
                    "-shared"
                } else {
                    "-noshared"
                }
                .to_string(),
            );
            if job.backup_opts.all_apps {
                args.push("-all".to_string());
            }
            args.push(
                if job.backup_opts.include_system {
                    "-system"
                } else {
                    "-nosystem"
                }
                .to_string(),
            );
            for pkg in &job.backup_opts.packages {
                let p = pkg.trim();
                if !p.is_empty() {
                    args.push(p.to_string());
                }
            }
        }
        AndroidOperation::RestoreAb => {
            args.push("restore".to_string());
            if !job.source_path.trim().is_empty() {
                args.push(job.source_path.trim().to_string());
            }
        }
        AndroidOperation::Bugreport => {
            args.push("bugreport".to_string());
            if !job.target_path.trim().is_empty() {
                args.push(job.target_path.trim().to_string());
            }
        }
        AndroidOperation::Logcat => {
            args.push("logcat".to_string());
            for buf in &job.logcat_opts.buffers {
                let b = buf.trim();
                if !b.is_empty() {
                    args.push("-b".to_string());
                    args.push(b.to_string());
                }
            }
            if !job.logcat_opts.format.trim().is_empty() {
                args.push("-v".to_string());
                args.push(job.logcat_opts.format.trim().to_string());
            }
            if job.logcat_opts.clear_first {
                args.push("-c".to_string());
            }
            if job.logcat_opts.dump_and_exit {
                args.push("-d".to_string());
            }
            if let Some(n) = job.logcat_opts.max_lines {
                args.push("-t".to_string());
                args.push(n.to_string());
            }
            for spec in &job.logcat_opts.filter_specs {
                let s = spec.trim();
                if !s.is_empty() {
                    args.push(s.to_string());
                }
            }
        }
        AndroidOperation::Dumpsys => {
            args.push("shell".to_string());
            args.push("dumpsys".to_string());
            if !job.target_path.trim().is_empty() {
                args.push(quote_posix_arg(job.target_path.trim()));
            }
        }
        AndroidOperation::Shell => {
            args.push("shell".to_string());
            if !job.target_path.trim().is_empty() {
                args.push(job.target_path.trim().to_string());
            }
        }
        AndroidOperation::Sideload => {
            args.push("sideload".to_string());
            if !job.source_path.trim().is_empty() {
                args.push(job.source_path.trim().to_string());
            }
        }
        AndroidOperation::Reboot => {
            args.push("reboot".to_string());
            if let Some(t) = job.reboot_target.as_arg() {
                args.push(t.to_string());
            }
        }
        _ => {}
    }
}

fn build_fastboot_subargs(job: &AndroidJob, args: &mut Vec<String>) {
    if job.fastboot_opts.skip_reboot
        && matches!(
            job.operation,
            AndroidOperation::FastbootFlash | AndroidOperation::FastbootErase | AndroidOperation::FastbootFormat
        )
    {
        args.push("--skip-reboot".to_string());
    }
    if job.fastboot_opts.disable_verity && job.operation == AndroidOperation::FastbootFlash {
        args.push("--disable-verity".to_string());
    }
    if job.fastboot_opts.disable_verification && job.operation == AndroidOperation::FastbootFlash {
        args.push("--disable-verification".to_string());
    }
    if let Some(slot) = &job.fastboot_opts.slot
        && !slot.trim().is_empty()
        && matches!(
            job.operation,
            AndroidOperation::FastbootFlash
                | AndroidOperation::FastbootErase
                | AndroidOperation::FastbootFormat
                | AndroidOperation::FastbootGetvar
        )
    {
        args.push("--slot".to_string());
        args.push(slot.trim().to_string());
    }
    if job.fastboot_opts.wipe_userdata
        && matches!(
            job.operation,
            AndroidOperation::FastbootFlash | AndroidOperation::FastbootErase | AndroidOperation::FastbootFormat
        )
    {
        args.push("-w".to_string());
    }

    match job.operation {
        AndroidOperation::FastbootDevices => args.push("devices".to_string()),
        AndroidOperation::FastbootGetvar => {
            args.push("getvar".to_string());
            let var = if job.target_path.trim().is_empty() {
                "all"
            } else {
                job.target_path.trim()
            };
            args.push(var.to_string());
        }
        AndroidOperation::FastbootFlash => {
            args.push("flash".to_string());
            let part = if !job.fastboot_opts.partition.trim().is_empty() {
                job.fastboot_opts.partition.trim()
            } else {
                job.target_path.trim()
            };
            if !part.is_empty() {
                args.push(part.to_string());
            }
            if !job.source_path.trim().is_empty() {
                args.push(job.source_path.trim().to_string());
            }
        }
        AndroidOperation::FastbootBoot => {
            args.push("boot".to_string());
            if !job.source_path.trim().is_empty() {
                args.push(job.source_path.trim().to_string());
            }
        }
        AndroidOperation::FastbootErase => {
            args.push("erase".to_string());
            let part = if !job.fastboot_opts.partition.trim().is_empty() {
                job.fastboot_opts.partition.trim()
            } else {
                job.target_path.trim()
            };
            if !part.is_empty() {
                args.push(part.to_string());
            }
        }
        AndroidOperation::FastbootFormat => {
            args.push("format".to_string());
            let part = if !job.fastboot_opts.partition.trim().is_empty() {
                job.fastboot_opts.partition.trim()
            } else {
                job.target_path.trim()
            };
            if !part.is_empty() {
                args.push(part.to_string());
            }
        }
        AndroidOperation::FastbootFlashingUnlock => {
            args.push("flashing".to_string());
            args.push("unlock".to_string());
        }
        AndroidOperation::FastbootFlashingLock => {
            args.push("flashing".to_string());
            args.push("lock".to_string());
        }
        AndroidOperation::FastbootReboot => {
            args.push("reboot".to_string());
            if let Some(t) = job.reboot_target.as_arg() {
                args.push(t.to_string());
            }
        }
        _ => {}
    }
}

fn sanitize_single_line(s: &str) -> String {
    s.chars()
        .map(|ch| match ch {
            '\r' | '\n' | '\0' => ' ',
            other => other,
        })
        .collect()
}

/// Quotes a single argument safely for execution inside a Windows `.bat` (`cmd.exe`) script
/// running under `setlocal EnableExtensions DisableDelayedExpansion`.
///
/// Unlike `quote_windows_arg` (which emits `\"` for `CommandLineToArgvW`), `cmd.exe` does NOT
/// treat `\"` as an escaped quote and would close quotes early, exposing `& | < > ^ ( )` to the
/// shell. Doubling internal quotes (`""`) inside `"..."` keeps `cmd.exe` strictly inside quoted
/// mode while doubling `%` to `%%` neutralizes environment variable expansion.
fn quote_batch_arg(arg: &str) -> String {
    let clean = sanitize_single_line(arg).replace('%', "%%");
    if clean.is_empty() {
        return "\"\"".to_string();
    }
    let needs_quotes = clean.chars().any(|c| {
        matches!(
            c,
            ' ' | '\t' | '"' | '&' | '|' | '<' | '>' | '^' | '(' | ')' | ';' | ',' | '%' | '!'
        )
    }) || clean.ends_with('\\');

    if !needs_quotes {
        return clean;
    }

    let mut out = String::with_capacity(clean.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in clean.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2) {
                out.push('\\');
            }
            out.push_str("\"\"");
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn format_batch_command_line(job: &AndroidJob) -> String {
    let (bin, args) = build_args(job);
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(bin);
    for a in args {
        parts.push(quote_batch_arg(&a));
    }
    parts.join(" ")
}

fn escape_batch_echo(s: &str) -> String {
    let clean = sanitize_single_line(s);
    let mut out = String::with_capacity(clean.len() + 8);
    for ch in clean.chars() {
        match ch {
            '^' => out.push_str("^^"),
            '%' => out.push_str("%%"),
            '!' => out.push_str("^!"),
            '&' => out.push_str("^&"),
            '|' => out.push_str("^|"),
            '<' => out.push_str("^<"),
            '>' => out.push_str("^>"),
            '(' => out.push_str("^("),
            ')' => out.push_str("^)"),
            '"' => out.push_str("^\""),
            _ => out.push(ch),
        }
    }
    out
}

pub fn format_command_line(job: &AndroidJob) -> String {
    let (bin, args) = build_args(job);
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(bin);
    for a in args {
        parts.push(quote_windows_arg(&sanitize_single_line(&a)));
    }
    parts.join(" ")
}

pub fn build_batch_script(job: &AndroidJob) -> String {
    let cmd_line = format_command_line(job);
    let exec_cmd = format_batch_command_line(job);
    let echo_cmd = escape_batch_echo(&cmd_line);
    let safe_name = sanitize_single_line(&job.name).replace('%', "%%");
    let mut out = String::new();
    out.push_str("@echo off\r\n");
    out.push_str("setlocal EnableExtensions DisableDelayedExpansion\r\n");
    out.push_str(&format!("rem Generated by android2rust — {safe_name}\r\n"));
    out.push_str(&format!("echo Running: {echo_cmd}\r\n"));
    out.push_str(&format!("{exec_cmd}\r\n"));
    out.push_str("set EXITCODE=%ERRORLEVEL%\r\n");
    out.push_str("echo Android2Rust exit code: %EXITCODE%\r\n");
    out.push_str("exit /b %EXITCODE%\r\n");
    out
}

fn escape_powershell_single_quoted(s: &str) -> String {
    let clean = sanitize_single_line(s);
    let mut out = String::with_capacity(clean.len() + 4);
    for ch in clean.chars() {
        out.push(ch);
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(ch);
        }
    }
    out
}

pub fn build_powershell_script(job: &AndroidJob) -> String {
    let (bin, args) = build_args(job);
    let ps_args: Vec<String> = args
        .iter()
        .map(|a| format!("'{}'", escape_powershell_single_quoted(a)))
        .collect();
    let safe_name = escape_powershell_single_quoted(&job.name);
    let mut out = String::new();
    out.push_str("# Generated by android2rust\n");
    out.push_str("$ErrorActionPreference = 'Stop'\n");
    out.push_str(&format!("$JobName = '{safe_name}'\n"));
    out.push_str(&format!("$Tool = '{bin}'\n"));
    out.push_str(&format!("$ArgsList = @({})\n", ps_args.join(", ")));
    out.push_str("Write-Host \"[$JobName] Executing: $Tool $($ArgsList -join ' ')\"\n");
    out.push_str("& $Tool @ArgsList\n");
    out.push_str("$code = $LASTEXITCODE\n");
    out.push_str("Write-Host \"Exit code: $code\"\n");
    out.push_str("exit $code\n");
    out
}

pub fn build_shell_script(job: &AndroidJob) -> String {
    let (bin, args) = build_args(job);
    let quoted_args: Vec<String> = args.iter().map(|a| quote_posix_arg(a)).collect();
    format!(
        "#!/usr/bin/env bash\nset -euo pipefail\n# Generated by android2rust — {}\n{} {}\n",
        job.name.replace(['\r', '\n'], " "),
        bin,
        quoted_args.join(" ")
    )
}

/// Validates a 24-hour `HH:MM` start time for `schtasks /ST`.
pub fn is_valid_schtasks_time(raw: &str) -> bool {
    let t = raw.trim();
    let bytes = t.as_bytes();
    if bytes.len() != 5 || bytes[2] != b':' {
        return false;
    }
    if !bytes[0].is_ascii_digit()
        || !bytes[1].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
        || !bytes[4].is_ascii_digit()
    {
        return false;
    }
    let hh = (bytes[0] - b'0') * 10 + (bytes[1] - b'0');
    let mm = (bytes[3] - b'0') * 10 + (bytes[4] - b'0');
    hh < 24 && mm < 60
}

fn normalize_schtasks_days(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "*" {
        return Some("*".to_string());
    }
    let mut normalized = Vec::new();
    for part in trimmed.split(',') {
        let day = part.trim().to_ascii_uppercase();
        if matches!(day.as_str(), "MON" | "TUE" | "WED" | "THU" | "FRI" | "SAT" | "SUN") {
            if !normalized.contains(&day) {
                normalized.push(day);
            }
        } else {
            return None;
        }
    }
    if normalized.is_empty() {
        None
    } else {
        Some(normalized.join(","))
    }
}

/// Validates a `schtasks /D` weekly day selector (`*` or comma-separated `MON..SUN`).
pub fn is_valid_schtasks_days(raw: &str) -> bool {
    normalize_schtasks_days(raw).is_some()
}

fn is_valid_schtasks_name(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty()
        && t.len() <= 200
        && !t
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '&' | '|' | '<' | '>' | '^' | '%' | '!' | ';' | '`' | '$'))
}

/// Validated `schtasks /Create ...` builder returning an error on invalid `task_name`, `start_time`, or `days`.
pub fn try_build_schtasks_command(
    task_name: &str,
    target_command_or_script: &str,
    spec: &ScheduleSpec,
) -> Result<String, String> {
    let clean_name = if task_name.trim().is_empty() {
        "Android2Rust_Job".to_string()
    } else {
        let trimmed = task_name.trim();
        if !is_valid_schtasks_name(trimmed) {
            return Err(format!(
                "Invalid schtasks task_name '{trimmed}': control characters and shell metacharacters are forbidden"
            ));
        }
        trimmed.to_string()
    };
    let clean_target = if target_command_or_script.trim().is_empty() {
        "android2rust.exe dry-run".to_string()
    } else {
        sanitize_single_line(target_command_or_script.trim())
    };
    let start_time = spec.start_time.trim();
    if matches!(
        spec.cadence,
        ScheduleCadence::Daily | ScheduleCadence::Weekly | ScheduleCadence::Hourly
    ) && !start_time.is_empty()
        && !is_valid_schtasks_time(start_time)
    {
        return Err(format!(
            "Invalid schedule start_time '{start_time}': expected 24-hour HH:MM (00:00-23:59)"
        ));
    }

    let validated_days = if spec.cadence == ScheduleCadence::Weekly {
        match &spec.days {
            Some(days) if !days.trim().is_empty() => match normalize_schtasks_days(days) {
                Some(norm) => Some(norm),
                None => {
                    return Err(format!(
                        "Invalid schedule days '{}': expected '*' or comma-separated MON,TUE,WED,THU,FRI,SAT,SUN",
                        days.trim()
                    ));
                }
            },
            _ => None,
        }
    } else {
        None
    };

    let mut args = vec![
        "schtasks".to_string(),
        "/Create".to_string(),
        "/F".to_string(),
        "/TN".to_string(),
        quote_windows_arg(&clean_name),
        "/TR".to_string(),
        quote_windows_arg(&clean_target),
        "/SC".to_string(),
    ];

    match spec.cadence {
        ScheduleCadence::Daily => {
            args.push("DAILY".to_string());
            if !start_time.is_empty() {
                args.push("/ST".to_string());
                args.push(quote_windows_arg(start_time));
            }
        }
        ScheduleCadence::Weekly => {
            args.push("WEEKLY".to_string());
            if let Some(d) = validated_days {
                args.push("/D".to_string());
                args.push(quote_windows_arg(&d));
            }
            if !start_time.is_empty() {
                args.push("/ST".to_string());
                args.push(quote_windows_arg(start_time));
            }
        }
        ScheduleCadence::Hourly => {
            args.push("HOURLY".to_string());
            if !start_time.is_empty() {
                args.push("/ST".to_string());
                args.push(quote_windows_arg(start_time));
            }
        }
        ScheduleCadence::OnStart => args.push("ONSTART".to_string()),
        ScheduleCadence::OnLogon => args.push("ONLOGON".to_string()),
    }

    if spec.run_highest {
        args.push("/RL".to_string());
        args.push("HIGHEST".to_string());
    }

    Ok(args.join(" "))
}

pub fn build_schtasks_command(task_name: &str, target_command_or_script: &str, spec: &ScheduleSpec) -> String {
    let safe_name: String = sanitize_single_line(task_name.trim())
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '"' | '&' | '|' | '<' | '>' | '^' | '%' | '!' | ';' | '`' | '$'))
        .take(200)
        .collect();
    let sanitized_spec = ScheduleSpec {
        cadence: spec.cadence,
        start_time: if is_valid_schtasks_time(&spec.start_time) {
            spec.start_time.trim().to_string()
        } else {
            String::new()
        },
        days: spec.days.as_deref().and_then(normalize_schtasks_days),
        run_highest: spec.run_highest,
    };
    try_build_schtasks_command(&safe_name, target_command_or_script, &sanitized_spec).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_trailing_backslashes() {
        assert_eq!(quote_windows_arg(r"C:\Android SDK\"), r#""C:\Android SDK\\""#);
        assert_eq!(quote_windows_arg("simple"), "simple");
    }

    #[test]
    fn builds_adb_install_and_fastboot_flash_commands() {
        let mut job = AndroidJob {
            operation: AndroidOperation::InstallApk,
            tool: ToolFamily::Adb,
            serial: "R58M123".to_string(),
            source_path: r"C:\Builds\app release.apk".to_string(),
            ..Default::default()
        };
        job.package_opts.reinstall = true;
        job.package_opts.grant_permissions = true;

        let cmd = format_command_line(&job);
        assert_eq!(cmd, r#"adb -s R58M123 install -r -g "C:\Builds\app release.apk""#);

        let mut fb = AndroidJob {
            operation: AndroidOperation::FastbootFlash,
            tool: ToolFamily::Fastboot,
            source_path: "boot.img".to_string(),
            ..Default::default()
        };
        fb.fastboot_opts.partition = "boot".to_string();
        fb.fastboot_opts.slot = Some("a".to_string());
        assert_eq!(format_command_line(&fb), "fastboot --slot a flash boot boot.img");
    }

    #[test]
    fn escapes_batch_scripts_and_gates_fastboot_and_forensic_args() {
        let mut inspect = AndroidJob {
            operation: AndroidOperation::InspectArtifact,
            tool: ToolFamily::Forensics,
            source_path: r"C:\Evidence\backup%1.ab".to_string(),
            target_path: r"C:\Out\audit & report.html".to_string(),
            ..Default::default()
        };
        inspect.forensic_opts.case_meta.case_id = Some("IR-2026".to_string());
        inspect.forensic_opts.case_meta.examiner = Some("J. Doe".to_string());
        inspect.forensic_opts.ab_password = Some("top-secret-never-printed".to_string());

        let cmd = format_command_line(&inspect);
        assert!(cmd.contains("--case-id IR-2026"));
        assert!(cmd.contains("--examiner \"J. Doe\""));
        assert!(!cmd.contains("top-secret-never-printed"));

        let bat = build_batch_script(&inspect);
        assert!(bat.contains("%%1"));
        assert!(bat.contains("echo Running: android2rust inspect ^\"C:\\Evidence\\backup%%1.ab^\" --report ^\"C:\\Out\\audit ^& report.html^\""));

        let mut fb_devs = AndroidJob {
            operation: AndroidOperation::FastbootDevices,
            tool: ToolFamily::Fastboot,
            ..Default::default()
        };
        fb_devs.fastboot_opts.wipe_userdata = true;
        fb_devs.fastboot_opts.slot = Some("a".to_string());
        assert_eq!(format_command_line(&fb_devs), "fastboot devices");

        let mut enable = AndroidJob {
            operation: AndroidOperation::EnablePackage,
            tool: ToolFamily::Adb,
            target_path: "com.example.demo".to_string(),
            ..Default::default()
        };
        enable.package_opts.user_id = Some(10);
        assert_eq!(
            format_command_line(&enable),
            "adb shell pm enable --user 10 com.example.demo"
        );

        // Remote ADB shell arguments containing shell metacharacters must be POSIX-quoted
        let injected = AndroidJob {
            operation: AndroidOperation::DisablePackage,
            tool: ToolFamily::Adb,
            target_path: "com.foo; rm -rf /sdcard/*".to_string(),
            extra_args: vec!["; id".to_string()],
            ..Default::default()
        };
        let (_, inj_args) = build_args(&injected);
        assert_eq!(inj_args[5], "'com.foo; rm -rf /sdcard/*'");
        assert_eq!(inj_args[6], "'; id'");

        // Verify POSIX quoting across DeviceProps, Packages, EnablePackage, Dumpsys, UninstallPackage
        for (op, payload, expected_quoted) in [
            (
                AndroidOperation::DeviceProps,
                "ro.build.id $(id)",
                "'ro.build.id $(id)'",
            ),
            (AndroidOperation::Packages, "com.foo`id`", "'com.foo`id`'"),
            (
                AndroidOperation::EnablePackage,
                "com.foo'bar;id",
                "'com.foo'\"'\"'bar;id'",
            ),
            (AndroidOperation::Dumpsys, "battery && id", "'battery && id'"),
            (
                AndroidOperation::UninstallPackage,
                "com.foo; rm -rf /",
                "'com.foo; rm -rf /'",
            ),
        ] {
            let job = AndroidJob {
                operation: op,
                tool: ToolFamily::Adb,
                target_path: payload.to_string(),
                extra_args: vec!["&& whoami".to_string()],
                ..Default::default()
            };
            let (_, argv) = build_args(&job);
            assert!(
                argv.contains(&expected_quoted.to_string()),
                "{op:?} args missing quoted payload: {argv:?}"
            );
            assert_eq!(argv.last().map(String::as_str), Some("'&& whoami'"));
        }

        // Clean package ID on UninstallPackage remains unquoted
        let clean_uninstall = AndroidJob {
            operation: AndroidOperation::UninstallPackage,
            tool: ToolFamily::Adb,
            target_path: "com.example.clean_app".to_string(),
            ..Default::default()
        };
        assert_eq!(
            format_command_line(&clean_uninstall),
            "adb uninstall com.example.clean_app"
        );
    }

    #[test]
    fn hardens_batch_metacharacters_and_validates_schtasks_parameters() {
        // Embedded quote + cmd.exe metacharacters must never break out of quotes via `\"`
        let job = AndroidJob {
            name: "Audit %PATH% & !ALERT!\r\necho injected".to_string(),
            operation: AndroidOperation::InspectArtifact,
            tool: ToolFamily::Forensics,
            source_path: r#"C:\Evidence\f"&calc|whoami>out<in^!VAR!.ab"#.to_string(),
            ..Default::default()
        };
        let bat = build_batch_script(&job);
        assert!(bat.contains("setlocal EnableExtensions DisableDelayedExpansion\r\n"));
        assert!(bat.contains("rem Generated by android2rust — Audit %%PATH%%"));
        assert!(!bat.contains("\necho injected\r\n"));
        let exec_line = bat
            .lines()
            .find(|l| l.starts_with("android2rust "))
            .expect("expected execution line");
        assert!(
            !exec_line.contains(r#"\"&calc"#),
            "batch line must not emit cmd-unsafe backslash-quote before &: {exec_line}"
        );
        assert!(
            exec_line.contains(r#""C:\Evidence\f""&calc|whoami>out<in^!VAR!.ab""#),
            "expected doubled-quote batch escaping, got: {exec_line}"
        );

        // schtasks rejects/strips injected start_time, days, and task_name
        let bad_time = ScheduleSpec {
            cadence: ScheduleCadence::Daily,
            start_time: "02:00 & calc.exe".to_string(),
            days: None,
            run_highest: true,
        };
        assert!(try_build_schtasks_command("Job", "adb devices -l", &bad_time).is_err());
        let safe_time = build_schtasks_command("Job", "adb devices -l", &bad_time);
        assert!(!safe_time.contains("calc.exe"));
        assert!(!safe_time.contains("/ST"));

        let bad_days = ScheduleSpec {
            cadence: ScheduleCadence::Weekly,
            start_time: "03:30".to_string(),
            days: Some("MON & calc.exe".to_string()),
            run_highest: true,
        };
        assert!(try_build_schtasks_command("Job", "adb devices -l", &bad_days).is_err());
        let safe_days = build_schtasks_command("Job", "adb devices -l", &bad_days);
        assert!(!safe_days.contains("calc.exe"));
        assert!(!safe_days.contains("/D"));
        assert!(safe_days.contains("/ST 03:30"));

        let good_weekly = ScheduleSpec {
            cadence: ScheduleCadence::Weekly,
            start_time: "03:30".to_string(),
            days: Some("mon, wed, fri".to_string()),
            run_highest: true,
        };
        assert!(try_build_schtasks_command("Bad & Name", "adb devices -l", &good_weekly).is_err());
        let ok = try_build_schtasks_command("Nightly Backup", "adb devices -l", &good_weekly).unwrap();
        assert!(ok.contains(r#"/TN "Nightly Backup""#), "got: {ok}");
        assert!(ok.contains(r#"/D "MON,WED,FRI""#), "got: {ok}");
        assert!(ok.contains("/ST 03:30"), "got: {ok}");
    }
}

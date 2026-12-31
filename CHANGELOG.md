# Changelog

All notable changes to `android2rust` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and releases follow **GUAP Policy G10** (`YYYY.MM.DD-<h4>` Git tags; Cargo SemVer `YYYY.M.D+<h4>`).

## [Unreleased]

### Removed
- **Legacy Win32 Desktop UI Retirement**: Removed the standalone Win32 desktop console crate and WinSafe dependency, consolidating the desktop UI onto cross-platform `android2rust-iced` (`iced 0.14` with `tiny-skia` software rendering, `#![forbid(unsafe_code)]`).

### Added & Changed
- **Dependency Security Fix (`RUSTSEC-2026-0724`)**: Updated `zbus` `5.19.0 -> 5.19.2` (`zbus_macros 5.19.2`, `zvariant 5.15.2`, `zvariant_utils 4.2.1`) in `Cargo.lock` so `cargo deny --locked check advisories bans licenses sources` passes cleanly.
- **Safety & Audit Hardening**:
  - Classified non-system `adb reboot` / `fastboot reboot` targets (`bootloader`, `recovery`, `fastbootd`, `sideload`) as destructive in `AndroidJob::destructive_reasons()` so confirmation gates protect CLI (`--yes`), GUIs, and MCP (`confirm_destructive: true`) while leaving `RebootTarget::System` non-destructive.
  - Enforced `FILE_ATTRIBUTE_REPARSE_POINT` / `FILE_FLAG_OPEN_REPARSE_POINT` Windows reparse-point checks across `android2rust-mcp` rollback directory/file operations, `android2rust-core::profiles::atomic_write_json`, and `android2rust-wpd::copy`.
  - Tightened `guap/rollback` policy-first ordering under `AllowMutating` (`-32003` before `-32602` snapshot validation) and returned errors on invalid `format` values during `android2rust_report` dry-run previews.
  - Replaced unchecked arithmetic with `checked_add` in ZIP Local-vs-Central header validation (`forensics.rs`).
- **CI & Docs Parity**: Removed the unreachable `cargo` block from `.github/dependabot.yml` (sibling `../guap-kit` path deps cannot be fetched by Dependabot; RustSec advisories remain enforced by `cargo-deny` in `ci.yml`), clarified that `android2rust-iced` uses `tiny-skia` software rendering (no `wgpu`), and aligned docs/help text to Windows/Linux `x86_64`, 8 crates, and 13 MCP tools.
- **MSRV Alignment (`1.92`)**: Aligned declared `rust-version` and current docs from `1.89` to `1.92` to match resolved `rfd 0.18.0` (`rust-version = "1.92"`).
- **MCP Pre-Execution Schema Validation & `guap/rollback` (`android2rust-mcp`)**:
  - Advertises `capabilities.experimental.guapRollback = true` in `initialize` while preserving the exact 13-tool surface (`9` read-only + `4` mutating).
  - Enforces `-32003` policy refusals before `-32602` `validate_against_schema` validation across both legacy tools and WPD registry tools (including pre-registry `enforce_conditional_wpd_policy` for `android2rust_mobile_file_search` `copy_out_dir`/`export_path`), and aligns schemas (`command`/`days` on `android2rust_build_command`, `["string", "integer"]` on `android2rust_decode_status` `code`, `command` on `android2rust_report`, and injected `dry_run`/`confirm_destructive` fields).
  - Emits `RollbackSnapshot` payloads and handles `guap/rollback` compensating restores (up to `4 MiB` inline prior-file backup) for `android2rust_profiles` (`save`/`delete`), `android2rust_report` (single/`all` + `timeline_output`), and `android2rust_mobile_file_search` local `copy_out_dir`/`export_path` (with `custody_sidecar`), while emitting explicit `RollbackSnapshot::non_restorable` for `android2rust_run` and `android2rust_wpd_delete`.
- **Automated Security Scanning, Policy G10 Releases & MCP Policy Hardening**: Added `.github/workflows/codeql.yml` (CodeQL static analysis for Rust and GitHub Actions), enforced `cargo-deny` (`advisories bans licenses sources`), aligned `.github/workflows/release.yml` to Policy G10 (`YYYY.MM.DD-<h4>`) tags with protected `release-approval` environments, and enforced default `ReadOnlyOnly` (`-32003`) / `--dry-run-only` / `--allow-mutating` + `confirm_destructive` policy gates across all 13 MCP tools (`9` read-only + `4` mutating).

## [0.1.0] - 2026-11-22

### Added
- **Modular Pure-Rust Workspace (MSRV `1.89`)**: `android2rust-core`, `android2rust-runner`, `android2rust-report`, `android2rust-mcp`, `android2rust-cli`, and `android2rust-iced` (plus legacy Win32 console retired in Unreleased).
- **ADB, Fastboot & Forensic Job Engine (`android2rust-core`)**: Covers `adb` (devices, props, packages, APK install/uninstall/disable, push/pull, `.ab` backup/restore, logcat, bugreport, dumpsys, sideload, shell, reboot), `fastboot` (devices, getvar, flash, boot, erase, format, unlock/lock, reboot), and pure-Rust offline artifact inspection (`.apk`/ZIP + `AndroidManifest.xml` permissions, `.ab` zlib TAR backup unpacking, SQLite 3 schema/WAL header inspection, `shared_prefs` XML keys, and `getprop`/`logcat` dumps), plus bidirectional CLI & `.a2r` recipe parsers, `.bat`/`.ps1`/`.sh`/`schtasks` exports, status-code decoder, 8 presets, and persistent profiles/history.
- **Hostile-Evidence Parser Hardening & Modern Android DFIR**:
  - Added Android 12+ `ABX\0` binary XML parser (`forensics/abx.rs`), structured binary AXML / plaintext `AndroidManifest.xml` security extraction (`forensics/axml.rs`, including `debuggable`, `allowBackup`, `usesCleartextTraffic`, `testOnly`, `networkSecurityConfig`, and exported component counts), and `adb bugreport` `.zip` inspection (`forensics/bugreport.rs` covering `dumpstate`, `usagestats`, `package`, `account`, tombstones, and ANRs).
  - Added pure-Rust PBKDF2-HMAC-SHA1 / AES-256-CBC decryption for password-protected `.ab` backups (`forensics/ab_crypto.rs`, MSRV `1.89`) with `#[serde(skip)]` passphrase handling (`--password` / `ANDROID2RUST_AB_PASSWORD` / masked GUI passphrase field), plus `APK Sig Block 42` (`v2`/`v3`/`v3.1`/`SourceStamp-v1`/`v2`), SQLite `freelist_page_count`/`user_version`/`application_id`, and companion `-wal`/`-shm`/`-journal` hashing.
  - Added dual `SHA-256` + `SHA-512` chain-of-custody digests, `CaseMetadata` (`--case-id`, `--evidence-id`, `--examiner`), chronological timeline extraction (`report::timeline`, `timeline-csv`, `timeline-jsonl`, and inline HTML/Markdown timeline tables), strict HTML `Content-Security-Policy`, and Windows MSVC release mitigations (`/STACK:16777216`, `-C control-flow-guard=on`, `/CETCOMPAT`, `SBOM-crates.txt`).
- **Live Streaming Runner & Offline Forensic Executor (`android2rust-runner`)**: Discovers `adb` and `fastboot` from `PATH` and Android SDK locations, runs with `CREATE_NO_WINDOW` on Windows, parses device rows, `getprop`, `pm list packages`, transfer `%`, `logcat`, and `fastboot` output in real time, supports non-destructive dry-run simulation and offline forensic execution, and computes dual SHA-256 + SHA-512 chain-of-custody hashes.
- **Air-Gapped Audit Reports (`android2rust-report`)**: Generates standalone offline HTML (with interactive filtering and light/dark toggle), JSON, Markdown, and Timeline CSV/JSONL audit reports from live runs, log files, or raw `.apk`/`.ab`/`.db`/`bugreport.zip` artifacts.
- **Model Context Protocol Server (`android2rust-mcp` & `android2rust mcp`)**: JSON-RPC 2.0 `stdio` MCP server exposing 10 tools (`case_id`/`evidence_id`/`examiner`/`ab_password` support on `dry_run`/`run`, `validate_job` in `report`, `--tools` schema dump) with explicit `confirm_destructive` safety enforcement for destructive ADB and Fastboot operations.
- **Legacy Desktop Console (Retired)**: Initial zero-GPU Win32 Common Controls GUI (subsequently retired in favor of unified `android2rust-iced`).
- **Cross-Platform Iced Desktop Console (`android2rust-iced`)**: Retained-mode Iced `0.14` (`wgpu` + `tiny-skia` CPU fallback) desktop console shipping across Linux, macOS, and Windows (`android2rust gui --iced`), featuring Light/Dark mode, full ADB/Fastboot/Forensic tabs, Case Provenance, `TransportId (-t)` support, `RunOfflineInspectionNow`, live stream, batch queue, run history, and modal overlays.
- **CLI Suite & Packaging (`android2rust`)**: 12 CLI subcommands (`--password` on `dry-run`/`run`, `--case-id`/`--evidence-id`/`--examiner`, bounded `.a2r` reads, `mcp --tools`) with two-stage `Ctrl+C` cancellation, cross-platform GitHub Actions CI/Release workflows, and WinGet / Homebrew packaging manifests.

### Fixed
- Eliminated potential UTF-8 slice-boundary panics in SQLite `scan_sqlite_schema_tables`, `bugreport.rs::normalize_space_ts_to_iso`, and `parse_logcat_timestamp`.
- Escaped `%VAR%` and shell metacharacters cleanly in generated `.bat` scripts (`build_batch_script`).
- Fixed `AndroidOutputParser` ordering so `adb.exe:`/`fastboot.exe:` errors and logcat lines are never misclassified as connected devices.
- Fixed `ProfileStore` error propagation (never overwriting unreadable/corrupted `profiles.json`/`history.json`) and non-ASCII profile slug collisions, runner error code attribution (`exit_code = 1` for forensic failures; cancellation priority over status tokens), bounded live stream/log buffers, CSV formula neutralization (CWE-1236), Markdown backtick escaping, UTF-16 BOM log parsing, and local vs. UTC timestamp preservation.
- Populated `v0.1.0` SHA-256 digests in WinGet and Homebrew packaging manifests.

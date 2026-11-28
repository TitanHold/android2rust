#![forbid(unsafe_code)]

use android2rust_mcp::{PolicyMode, SERVER_NAME, SERVER_VERSION, get_tools_manifest, run_stdio_server_with_policy};
use std::process;

fn main() {
    let mut show_tools = false;
    let mut allow_mutating = false;
    let mut dry_run_only = false;
    let mut log_level = "warn".to_string();
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--tools" => show_tools = true,
            "--allow-mutating" => allow_mutating = true,
            "--dry-run-only" => dry_run_only = true,
            "--log-level" => {
                if let Some(lvl) = args.next() {
                    log_level = lvl;
                }
            }
            "--help" | "-h" => {
                println!(
                    "{SERVER_NAME} {SERVER_VERSION}\n\
                     Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for android2rust\n\n\
                     USAGE:\n\
                       {SERVER_NAME} [OPTIONS]\n\n\
                     OPTIONS:\n\
                       --tools              Print available MCP tools in JSON schema format and exit\n\
                       --allow-mutating     Permit mutating tools (run, report, profiles save/delete, mobile_file_search copy_out/export, wpd_delete) with confirm_destructive=true [default: ReadOnlyOnly]\n\
                       --dry-run-only       Permit dry_run=true previews of mutating tools while denying live mutations (-32003); overrides --allow-mutating\n\
                       --log-level <LEVEL>  Log level filter sent to stderr [default: warn]\n\
                       -h, --help           Print help\n\
                       -V, --version        Print version"
                );
                process::exit(0);
            }
            "--version" | "-V" => {
                println!("{SERVER_NAME} {SERVER_VERSION}");
                process::exit(0);
            }
            _ => {}
        }
    }

    if show_tools {
        let manifest = get_tools_manifest();
        println!("{}", serde_json::to_string_pretty(&manifest).unwrap_or_default());
        process::exit(0);
    }

    let policy = PolicyMode::from_flags(allow_mutating, dry_run_only);
    let _ = android2rust_core::logging::init_logging(&log_level, None);
    if let Err(e) = run_stdio_server_with_policy(policy) {
        eprintln!("android2rust-mcp fatal error: {e}");
        process::exit(1);
    }
}

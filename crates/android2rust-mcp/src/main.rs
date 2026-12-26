#![forbid(unsafe_code)]

use android2rust_mcp::{
    PolicyMode, SERVER_NAME, SERVER_VERSION, get_tools_manifest, run_stdio_server_with_policy_and_options,
};
use std::path::PathBuf;
use std::process;

#[derive(Debug, Default, PartialEq, Eq)]
struct CliOptions {
    show_tools: bool,
    allow_mutating: bool,
    dry_run_only: bool,
    rollback_dir: Option<PathBuf>,
    protected_roots: Vec<PathBuf>,
    log_level: String,
    show_help: bool,
    show_version: bool,
}

fn parse_args<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut opts = CliOptions {
        log_level: "warn".to_string(),
        ..Default::default()
    };
    let mut iter = args.into_iter().map(Into::into);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--tools" => opts.show_tools = true,
            "--allow-mutating" => opts.allow_mutating = true,
            "--dry-run-only" => opts.dry_run_only = true,
            "--log-level" => {
                if let Some(lvl) = iter.next() {
                    opts.log_level = lvl;
                }
            }
            "--rollback-dir" => {
                let dir = iter
                    .next()
                    .ok_or_else(|| "missing required value for --rollback-dir".to_string())?;
                if dir.is_empty() {
                    return Err("--rollback-dir path must not be empty".to_string());
                }
                opts.rollback_dir = Some(PathBuf::from(dir));
            }
            "--protected-root" => {
                let dir = iter
                    .next()
                    .ok_or_else(|| "missing required value for --protected-root".to_string())?;
                if dir.is_empty() {
                    return Err("--protected-root path must not be empty".to_string());
                }
                opts.protected_roots.push(PathBuf::from(dir));
            }
            "--help" | "-h" => opts.show_help = true,
            "--version" | "-V" => opts.show_version = true,
            other => {
                if let Some(lvl) = other.strip_prefix("--log-level=") {
                    opts.log_level = lvl.to_string();
                } else if let Some(dir) = other.strip_prefix("--rollback-dir=") {
                    if dir.is_empty() {
                        return Err("--rollback-dir path must not be empty".to_string());
                    }
                    opts.rollback_dir = Some(PathBuf::from(dir));
                } else if let Some(dir) = other.strip_prefix("--protected-root=") {
                    if dir.is_empty() {
                        return Err("--protected-root path must not be empty".to_string());
                    }
                    opts.protected_roots.push(PathBuf::from(dir));
                }
            }
        }
    }
    Ok(opts)
}

fn main() {
    let opts = match parse_args(std::env::args().skip(1)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("android2rust-mcp error: {e}");
            process::exit(1);
        }
    };

    if opts.show_help {
        println!(
            "{SERVER_NAME} {SERVER_VERSION}\n\
             Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for android2rust\n\n\
             USAGE:\n\
               {SERVER_NAME} [OPTIONS]\n\n\
             OPTIONS:\n\
               --tools                Print available MCP tools in JSON schema format and exit\n\
               --allow-mutating       Permit mutating tools (run, report, profiles save/delete, mobile_file_search copy_out/export, wpd_delete) with confirm_destructive=true [default: ReadOnlyOnly]\n\
               --dry-run-only         Permit dry_run=true previews of mutating tools while denying live mutations (-32003); overrides --allow-mutating\n\
               --rollback-dir <PATH>  Directory for persistent cross-process rollback snapshot authentication (optional)\n\
               --protected-root <PATH>  Forbid writes inside this directory (repeatable)\n\
               --log-level <LEVEL>    Log level filter sent to stderr [default: warn]\n\
               -h, --help             Print help\n\
               -V, --version          Print version"
        );
        process::exit(0);
    }

    if opts.show_version {
        println!("{SERVER_NAME} {SERVER_VERSION}");
        process::exit(0);
    }

    if opts.show_tools {
        let manifest = get_tools_manifest();
        println!("{}", serde_json::to_string_pretty(&manifest).unwrap_or_default());
        process::exit(0);
    }

    let policy = PolicyMode::from_flags(opts.allow_mutating, opts.dry_run_only);
    let _ = android2rust_core::logging::init_logging(&opts.log_level, None);
    if let Err(e) =
        run_stdio_server_with_policy_and_options(policy, opts.rollback_dir.as_deref(), &opts.protected_roots)
    {
        eprintln!("android2rust-mcp fatal error: {e}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_bin_parses_policy_and_rollback_dir_flags() {
        let default_opts = parse_args(Vec::<String>::new()).unwrap();
        assert_eq!(
            PolicyMode::from_flags(default_opts.allow_mutating, default_opts.dry_run_only),
            PolicyMode::ReadOnlyOnly
        );
        assert!(default_opts.rollback_dir.is_none());

        let sep = parse_args(["--allow-mutating", "--rollback-dir", "/tmp/a2r-rb"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(sep.allow_mutating, sep.dry_run_only),
            PolicyMode::AllowMutating
        );
        assert_eq!(sep.rollback_dir, Some(PathBuf::from("/tmp/a2r-rb")));

        let eq = parse_args(["--dry-run-only", "--rollback-dir=/tmp/a2r-eq"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(eq.allow_mutating, eq.dry_run_only),
            PolicyMode::DryRunOnly
        );
        assert_eq!(eq.rollback_dir, Some(PathBuf::from("/tmp/a2r-eq")));

        assert!(parse_args(["--rollback-dir"]).is_err());
        assert!(parse_args(["--rollback-dir="]).is_err());
    }
}

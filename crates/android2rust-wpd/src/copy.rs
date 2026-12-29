use std::fs::OpenOptions;
use std::io::{BufWriter, ErrorKind};
use std::path::{Component, Path, PathBuf};

use crate::error::WpdError;
use crate::model::{CopyOutOptions, CopyOutRecord, WpdObjectEntry};
use crate::source::MtpDeviceSource;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const UNIX_O_NOFOLLOW: i32 = 0x8000;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0x20000;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

fn apply_unix_nofollow(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if UNIX_O_NOFOLLOW != 0 {
            opts.custom_flags(UNIX_O_NOFOLLOW);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_symlink_loop_io_err(err: &std::io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if err.raw_os_error() == Some(40) {
        return true;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    if err.raw_os_error() == Some(62) {
        return true;
    }
    let _ = err;
    false
}

const RESERVED_WINDOWS_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2",
    "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

fn has_forbidden_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c == '\0'
            || c.is_ascii_control()
            || ('\u{202A}'..='\u{202E}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c)
            || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
    })
}

fn sanitize_component(raw: &str) -> Result<String, WpdError> {
    if raw.is_empty() || raw == "." || raw == ".." {
        return Err(WpdError::PathTraversal(format!(
            "invalid empty or relative path component '{raw}'"
        )));
    }
    if has_forbidden_chars(raw) {
        return Err(WpdError::PathTraversal(format!(
            "forbidden control, BiDi, ADS colon, or wildcard character in component '{raw}'"
        )));
    }
    let trimmed = raw.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(WpdError::PathTraversal(format!(
            "component '{raw}' reduces to empty/relative segment after trimming trailing dots/spaces"
        )));
    }
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    if RESERVED_WINDOWS_NAMES.iter().any(|res| res.eq_ignore_ascii_case(stem)) {
        Ok(format!("_{trimmed}"))
    } else {
        Ok(trimmed.to_string())
    }
}

fn validate_raw_path_string(raw: &str, allow_separators: bool) -> Result<Vec<String>, WpdError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WpdError::PathTraversal("empty MTP path or filename".to_string()));
    }
    if has_forbidden_chars(trimmed) {
        return Err(WpdError::PathTraversal(format!(
            "forbidden control, BiDi, ADS colon, or invalid character in '{trimmed}'"
        )));
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(WpdError::PathTraversal(format!(
            "UNC path prefix rejected: '{trimmed}'"
        )));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(WpdError::PathTraversal(format!(
            "Windows drive letter prefix rejected: '{trimmed}'"
        )));
    }
    if !allow_separators && (trimmed.contains('/') || trimmed.contains('\\')) {
        return Err(WpdError::PathTraversal(format!(
            "unexpected path separator in filename '{trimmed}'"
        )));
    }

    // Strip a single leading '/' or '\' ONLY if allow_separators is true (normal MTP root '/DCIM/...')
    // Wait: reject leading '\' or '/' if followed by traversal, or reject relative '..' anywhere.
    // Note: normal MTP full_path values start with '/DCIM/...'!
    let normalized = if allow_separators {
        trimmed.trim_start_matches('/')
    } else {
        trimmed
    };
    if normalized.starts_with('\\') {
        return Err(WpdError::PathTraversal(format!("backslash root rejected: '{trimmed}'")));
    }
    if normalized.is_empty() {
        return Err(WpdError::PathTraversal(format!(
            "path '{trimmed}' contains no segments"
        )));
    }

    let mut out = Vec::new();
    for seg in normalized.split(['/', '\\']) {
        if seg == ".." || seg == "." || seg.is_empty() {
            return Err(WpdError::PathTraversal(format!(
                "invalid or traversal segment '{seg}' in '{trimmed}'"
            )));
        }
        out.push(sanitize_component(seg)?);
    }
    Ok(out)
}

pub fn safe_relative_copy_path(entry: &WpdObjectEntry, preserve_tree: bool) -> Result<PathBuf, WpdError> {
    // Always validate both full_path (if non-empty) and filename so traversal payloads
    // cannot slip through even in flat mode.
    let filename_segs = validate_raw_path_string(&entry.filename, false)?;
    let leaf_name = filename_segs
        .into_iter()
        .next()
        .ok_or_else(|| WpdError::PathTraversal("missing filename".to_string()))?;

    let path_segs = if !entry.full_path.trim().is_empty() {
        validate_raw_path_string(&entry.full_path, true)?
    } else {
        vec![leaf_name.clone()]
    };

    if preserve_tree {
        let mut rel = PathBuf::new();
        for seg in path_segs {
            rel.push(seg);
        }
        Ok(rel)
    } else {
        Ok(PathBuf::from(leaf_name))
    }
}

fn ensure_safe_parent_dir(canon_dest: &Path, target_path: &Path) -> Result<(), WpdError> {
    let parent = target_path
        .parent()
        .ok_or_else(|| WpdError::PathTraversal("target path has no parent directory".to_string()))?;
    let rel_parent = parent.strip_prefix(canon_dest).map_err(|_| {
        WpdError::PathTraversal(format!(
            "target parent '{}' is not inside destination '{}'",
            parent.display(),
            canon_dest.display()
        ))
    })?;

    // Walk component-by-component from canon_dest, canonicalizing and checking existing
    // ancestors BEFORE creating any missing child directory so symlinks cannot be traversed.
    let mut cur = canon_dest.to_path_buf();
    for comp in rel_parent.components() {
        let seg = match comp {
            Component::Normal(s) => s,
            _ => {
                return Err(WpdError::PathTraversal(format!(
                    "non-normal path component in '{}'",
                    rel_parent.display()
                )));
            }
        };
        let canon_cur = std::fs::canonicalize(&cur)?;
        if !canon_cur.starts_with(canon_dest) {
            return Err(WpdError::PathTraversal(format!(
                "resolved ancestor '{}' escapes destination '{}'",
                canon_cur.display(),
                canon_dest.display()
            )));
        }
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(WpdError::PathTraversal(format!(
                        "refusing to traverse symlink directory '{}'",
                        cur.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(WpdError::PathTraversal(format!(
                        "non-directory component '{}' blocks destination creation",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => match std::fs::create_dir(&cur) {
                Ok(()) => {}
                Err(ce) if ce.kind() == ErrorKind::AlreadyExists => {
                    let meta = std::fs::symlink_metadata(&cur)?;
                    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                        return Err(WpdError::PathTraversal(format!(
                            "refusing to use symlink or non-directory '{}'",
                            cur.display()
                        )));
                    }
                }
                Err(ce) => return Err(WpdError::Io(ce)),
            },
            Err(e) => return Err(WpdError::Io(e)),
        }
        let canon_next = std::fs::canonicalize(&cur)?;
        if !canon_next.starts_with(canon_dest) {
            return Err(WpdError::PathTraversal(format!(
                "resolved directory '{}' escapes destination '{}'",
                canon_next.display(),
                canon_dest.display()
            )));
        }
    }

    let canon_parent = std::fs::canonicalize(parent)?;
    if !canon_parent.starts_with(canon_dest) {
        return Err(WpdError::PathTraversal(format!(
            "resolved parent '{}' escapes destination '{}'",
            canon_parent.display(),
            canon_dest.display()
        )));
    }
    Ok(())
}

fn open_unique_output_file(target_path: &Path, overwrite: bool) -> Result<(PathBuf, std::fs::File), WpdError> {
    if overwrite {
        if let Ok(meta) = std::fs::symlink_metadata(target_path)
            && is_symlink_or_reparse(&meta)
        {
            return Err(WpdError::PathTraversal(format!(
                "refusing to overwrite symlink '{}'",
                target_path.display()
            )));
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        apply_unix_nofollow(&mut opts);
        let file = opts.open(target_path).map_err(|err| {
            if is_symlink_loop_io_err(&err) {
                WpdError::PathTraversal(format!("refusing to follow symlink '{}'", target_path.display()))
            } else {
                WpdError::Io(err)
            }
        })?;
        if !file.metadata()?.is_file() {
            return Err(WpdError::PathTraversal(format!(
                "opened destination '{}' is not a regular file",
                target_path.display()
            )));
        }
        return Ok((target_path.to_path_buf(), file));
    }

    let mut create_opts = OpenOptions::new();
    create_opts.write(true).create_new(true);
    apply_unix_nofollow(&mut create_opts);
    match create_opts.open(target_path) {
        Ok(file) => Ok((target_path.to_path_buf(), file)),
        Err(e) if is_symlink_loop_io_err(&e) => Err(WpdError::PathTraversal(format!(
            "refusing to follow symlink '{}'",
            target_path.display()
        ))),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
            let stem = target_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("file");
            let ext = target_path.extension().and_then(|s| s.to_str());
            for idx in 1..=10_000usize {
                let cand_name = match ext {
                    Some(e) if !e.is_empty() => format!("{stem} ({idx}).{e}"),
                    _ => format!("{stem} ({idx})"),
                };
                let cand_path = parent.join(cand_name);
                let mut cand_opts = OpenOptions::new();
                cand_opts.write(true).create_new(true);
                apply_unix_nofollow(&mut cand_opts);
                match cand_opts.open(&cand_path) {
                    Ok(f) => return Ok((cand_path, f)),
                    Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                    Err(err) if is_symlink_loop_io_err(&err) => {
                        return Err(WpdError::PathTraversal(format!(
                            "refusing to follow symlink '{}'",
                            cand_path.display()
                        )));
                    }
                    Err(err) => return Err(WpdError::Io(err)),
                }
            }
            Err(WpdError::Io(std::io::Error::new(
                ErrorKind::AlreadyExists,
                format!("could not allocate unique filename near '{}'", target_path.display()),
            )))
        }
        Err(e) => Err(WpdError::Io(e)),
    }
}

pub fn copy_out(
    source: &dyn MtpDeviceSource,
    entries: &[WpdObjectEntry],
    dest_dir: &Path,
    opts: &CopyOutOptions,
) -> Result<Vec<CopyOutRecord>, WpdError> {
    std::fs::create_dir_all(dest_dir)?;
    let canon_dest = std::fs::canonicalize(dest_dir)?;

    let mut records = Vec::new();
    for entry in entries {
        if entry.is_folder {
            continue;
        }
        let rel = safe_relative_copy_path(entry, opts.preserve_tree)?;
        let initial_target = canon_dest.join(&rel);
        ensure_safe_parent_dir(&canon_dest, &initial_target)?;

        let (final_path, file) = open_unique_output_file(&initial_target, opts.overwrite)?;
        let mut writer = BufWriter::new(file);
        match source.copy_object_to(&entry.device_id, &entry.object_id, &mut writer, opts.max_copy_bytes) {
            Ok(bytes_written) => {
                let file = match writer.into_inner() {
                    Ok(f) => f,
                    Err(err) => {
                        let _ = std::fs::remove_file(&final_path);
                        return Err(WpdError::Io(err.into_error()));
                    }
                };
                if let Err(err) = file.sync_all() {
                    let _ = std::fs::remove_file(&final_path);
                    return Err(WpdError::Io(err));
                }
                records.push(CopyOutRecord {
                    device_id: entry.device_id.clone(),
                    object_id: entry.object_id.clone(),
                    source_path: entry.full_path.clone(),
                    destination_path: final_path,
                    bytes_written,
                });
            }
            Err(err) => {
                drop(writer);
                let _ = std::fs::remove_file(&final_path);
                return Err(err);
            }
        }
    }
    Ok(records)
}

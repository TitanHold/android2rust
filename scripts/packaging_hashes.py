#!/usr/bin/env python3
"""Fill SHA-256 hashes, version, and release tag URLs into Homebrew & WinGet manifests.

The manifests shipped in packaging/ are TEMPLATES: their sha256 / InstallerSha256
fields are zeroed placeholders because the release artifacts do not exist at
commit time. Run this script at release time, pointing it at a directory that
contains the published Linux and Windows release assets, to produce submittable manifests.
(macOS is currently not supported for the time being.)

Usage:
    python scripts/packaging_hashes.py --repo android2rust --version 2026.12.15-08aa --tag 2026.12.15-08aa --assets-dir ./dist

It rewrites:
    packaging/homebrew/<repo>.rb
    packaging/winget/manifests/t/TitanHold/<repo>/<version>/TitanHold.<repo>.yaml
    packaging/winget/manifests/t/TitanHold/<repo>/<version>/TitanHold.<repo>.locale.en-US.yaml
    packaging/winget/manifests/t/TitanHold/<repo>/<version>/TitanHold.<repo>.installer.yaml

Exit status is non-zero if any expected asset, manifest file, or template field is missing or unmatched.
"""

import argparse
import hashlib
import os
import re
import sys

SAFE_TOKEN_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
G10_TAG_RE = re.compile(r"\A(\d{4})\.(\d{2})\.(\d{2})-[0-9a-f]{4}\Z")

ASSETS = {
    "mail2rust": {
        "homebrew": [
            ("x86_64-unknown-linux-gnu", "mail2rust-x86_64-unknown-linux-gnu.tar.gz"),
        ],
        "winget": "mail2rust-x86_64-pc-windows-msvc.zip",
    },
    "chrome2rust": {
        "homebrew": [
            ("x86_64-unknown-linux-gnu", "chrome2rust-x86_64-unknown-linux-gnu.tar.gz"),
        ],
        "winget": "chrome2rust-x86_64-pc-windows-msvc.zip",
    },
    "robocopy2rust": {
        "homebrew": [
            (
                "x86_64-unknown-linux-gnu",
                "robocopy2rust-x86_64-unknown-linux-gnu.tar.gz",
            ),
        ],
        "winget": "robocopy2rust-x86_64-pc-windows-msvc.zip",
    },
    "android2rust": {
        "homebrew": [
            (
                "x86_64-unknown-linux-gnu",
                "android2rust-x86_64-unknown-linux-gnu.tar.gz",
            ),
        ],
        "winget": "android2rust-x86_64-pc-windows-msvc.zip",
    },
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _validate_token(label, value):
    if not SAFE_TOKEN_RE.fullmatch(value) or ".." in value:
        raise ValueError(
            f"Invalid {label} {value!r}: expected safe identifier without '..'"
        )


def _ensure_safe_path(root_real, path, label):
    if os.path.islink(path):
        raise RuntimeError(f"Refusing symlink for {label}: {path}")
    rel = os.path.relpath(os.path.abspath(path), root_real)
    cur = root_real
    for part in rel.split(os.sep):
        if part in ("", "."):
            continue
        if part == "..":
            raise RuntimeError(f"Path escapes repository root for {label}: {path}")
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise RuntimeError(f"Refusing symlink component for {label}: {cur}")
    target_real = os.path.realpath(path)
    if os.path.commonpath([root_real, target_real]) != root_real:
        raise RuntimeError(f"Path escapes repository root for {label}: {path}")


def _replace_exact(text, pattern, repl, desc, flags=0):
    updated, count = re.subn(pattern, repl, text, flags=flags)
    if count != 1:
        raise RuntimeError(f"Expected exactly 1 match for {desc}, found {count}")
    return updated


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True, choices=sorted(ASSETS))
    ap.add_argument("--version", required=True)
    ap.add_argument(
        "--tag",
        default=None,
        help="GitHub release tag (defaults to version for G10 tags, else v<version>)",
    )
    ap.add_argument("--assets-dir", required=True)
    ap.add_argument(
        "--root",
        default=None,
        help="Repository root containing packaging/ (defaults to parent of scripts/)",
    )
    args = ap.parse_args(argv)

    assets_dir = args.assets_dir
    repo = args.repo
    version = args.version
    tag = (
        args.tag
        if args.tag is not None
        else (version if G10_TAG_RE.fullmatch(version) else f"v{version}")
    )
    cfg = ASSETS[repo]

    try:
        _validate_token("version", version)
        _validate_token("tag", tag)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    # Verify assets exist
    missing = []
    for _, name in cfg["homebrew"]:
        if not os.path.isfile(os.path.join(assets_dir, name)):
            missing.append(name)
    if not os.path.isfile(os.path.join(assets_dir, cfg["winget"])):
        missing.append(cfg["winget"])
    if missing:
        print("Missing release assets:", file=sys.stderr)
        for m in missing:
            print("  - " + m, file=sys.stderr)
        return 1

    root = (
        os.path.abspath(args.root)
        if args.root
        else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    )
    root_real = os.path.realpath(root)

    try:
        # Phase 1: Validate paths and transform ALL manifests in memory before mutating disk.
        formula = os.path.join(root, "packaging", "homebrew", repo + ".rb")
        _ensure_safe_path(root_real, formula, "Homebrew formula")
        if not os.path.isfile(formula):
            raise RuntimeError(f"Missing Homebrew formula: {formula}")
        with open(formula, encoding="utf-8") as f:
            ftext = f.read()
        ftext = _replace_exact(
            ftext,
            r'^([ \t]*version[ \t]+")[^"]+(")',
            lambda m: m.group(1) + version + m.group(2),
            f"{formula} version field",
            flags=re.MULTILINE,
        )
        for _, name in cfg["homebrew"]:
            asset_path = os.path.join(assets_dir, name)
            digest = sha256_file(asset_path)
            pattern = (
                r'(url "https://github\.com/(?:TitanHold|adpaolucci)/'
                + re.escape(repo)
                + r'/releases/download/)[^"/\r\n]+(/'
                + re.escape(name)
                + r'"\r?\n[ \t]*sha256 ")[0-9A-Fa-f]{64}(")'
            )
            ftext = _replace_exact(
                ftext,
                pattern,
                lambda m, d=digest: m.group(1) + tag + m.group(2) + d + m.group(3),
                f"{formula} url/sha256 block for {name}",
                flags=re.MULTILINE,
            )

        winget_base = os.path.join(
            root, "packaging", "winget", "manifests", "t", "TitanHold", repo
        )
        _ensure_safe_path(root_real, winget_base, "WinGet base directory")
        if not os.path.isdir(winget_base):
            raise RuntimeError(f"Missing WinGet manifests directory: {winget_base}")
        target_dir = os.path.join(winget_base, version)
        _ensure_safe_path(root_real, target_dir, "WinGet target directory")
        rename_src = None
        if os.path.exists(target_dir) and not os.path.isdir(target_dir):
            raise RuntimeError(
                f"WinGet target path exists and is not a directory: {target_dir}"
            )
        if os.path.isdir(target_dir):
            src_dir = target_dir
        else:
            candidates = [
                os.path.join(winget_base, entry)
                for entry in sorted(os.listdir(winget_base))
                if not os.path.islink(os.path.join(winget_base, entry))
                and os.path.isfile(
                    os.path.join(winget_base, entry, f"TitanHold.{repo}.installer.yaml")
                )
            ]
            if len(candidates) != 1:
                raise RuntimeError(
                    f"Expected version dir '{target_dir}' or exactly 1 template dir in '{winget_base}', "
                    f"found {len(candidates)}"
                )
            src_dir = candidates[0]
            rename_src = src_dir
            _ensure_safe_path(root_real, src_dir, "WinGet template directory")

        req_names = (
            f"TitanHold.{repo}.yaml",
            f"TitanHold.{repo}.locale.en-US.yaml",
            f"TitanHold.{repo}.installer.yaml",
        )
        for fname in req_names:
            src_file = os.path.join(src_dir, fname)
            _ensure_safe_path(root_real, src_file, f"WinGet manifest {fname}")
            if not os.path.isfile(src_file):
                raise RuntimeError(f"Missing required WinGet manifest: {src_file}")

        version_src = os.path.join(src_dir, req_names[0])
        locale_src = os.path.join(src_dir, req_names[1])
        installer_src = os.path.join(src_dir, req_names[2])

        with open(version_src, encoding="utf-8") as f:
            vtext = f.read()
        vtext = _replace_exact(
            vtext,
            r"^(PackageVersion:[ \t]*)\S+",
            lambda m: m.group(1) + version,
            f"{version_src} PackageVersion",
            flags=re.MULTILINE,
        )

        with open(locale_src, encoding="utf-8") as f:
            ltext = f.read()
        ltext = _replace_exact(
            ltext,
            r"^(PackageVersion:[ \t]*)\S+",
            lambda m: m.group(1) + version,
            f"{locale_src} PackageVersion",
            flags=re.MULTILINE,
        )
        ltext = _replace_exact(
            ltext,
            r"^(ReleaseNotesUrl:[ \t]*https://github\.com/(?:TitanHold|adpaolucci)/"
            + re.escape(repo)
            + r"/releases/tag/)\S+",
            lambda m: m.group(1) + tag,
            f"{locale_src} ReleaseNotesUrl",
            flags=re.MULTILINE,
        )

        with open(installer_src, encoding="utf-8") as f:
            itext = f.read()
        itext = _replace_exact(
            itext,
            r"^(PackageVersion:[ \t]*)\S+",
            lambda m: m.group(1) + version,
            f"{installer_src} PackageVersion",
            flags=re.MULTILINE,
        )
        winget_digest = sha256_file(os.path.join(assets_dir, cfg["winget"]))
        itext = _replace_exact(
            itext,
            r"^([ \t]*InstallerUrl:[ \t]*https://github\.com/(?:TitanHold|adpaolucci)/"
            + re.escape(repo)
            + r"/releases/download/)[^/\s]+(/"
            + re.escape(cfg["winget"])
            + r")[ \t]*$",
            lambda m: m.group(1) + tag + m.group(2),
            f"{installer_src} InstallerUrl",
            flags=re.MULTILINE,
        )
        itext = _replace_exact(
            itext,
            r"^([ \t]*InstallerSha256:[ \t]*)[0-9A-Fa-f]{64}[ \t]*$",
            lambda m: m.group(1) + winget_digest,
            f"{installer_src} InstallerSha256",
            flags=re.MULTILINE,
        )
        tag_date = G10_TAG_RE.fullmatch(tag)
        if tag_date and re.search(r"^[ \t]*ReleaseDate:", itext, flags=re.MULTILINE):
            release_date = (
                f"{tag_date.group(1)}-{tag_date.group(2)}-{tag_date.group(3)}"
            )
            itext = _replace_exact(
                itext,
                r"^([ \t]*ReleaseDate:[ \t]*)\d{4}-\d{2}-\d{2}[ \t]*$",
                lambda m: m.group(1) + release_date,
                f"{installer_src} ReleaseDate",
                flags=re.MULTILINE,
            )

        # Phase 2: All checks passed — apply rename and writes.
        if rename_src is not None:
            os.rename(rename_src, target_dir)

        writes = [
            (formula, ftext),
            (os.path.join(target_dir, req_names[0]), vtext),
            (os.path.join(target_dir, req_names[1]), ltext),
            (os.path.join(target_dir, req_names[2]), itext),
        ]
        for out_path, content in writes:
            with open(out_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
            print("Updated", out_path)
    except (RuntimeError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    print("Done. Review the diff before submitting.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

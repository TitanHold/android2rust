import hashlib
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))

import packaging_hashes  # noqa: E402

OLD_HOMEBREW_SHA = "b4900cd77a296cfb86bfd29a0c577a59f63fb2adc82cdec8dcc9287d522359dd"
OLD_WINGET_SHA = "BCA3758BCF9ACFA4A73821763356191159C27845EDD1D09F8823EE0E877C5F89"


class PackagingHashesTest(unittest.TestCase):
    def _seed_workspace(self, td):
        root = Path(td)
        shutil.copytree(REPO_ROOT / "packaging", root / "packaging")
        assets = root / "dist"
        assets.mkdir()
        linux_bytes = b"linux-archive-content"
        win_bytes = b"windows-zip-content"
        (assets / "android2rust-x86_64-unknown-linux-gnu.tar.gz").write_bytes(
            linux_bytes
        )
        (assets / "android2rust-x86_64-pc-windows-msvc.zip").write_bytes(win_bytes)
        return (
            root,
            assets,
            hashlib.sha256(linux_bytes).hexdigest(),
            hashlib.sha256(win_bytes).hexdigest(),
        )

    def test_g10_tag_updates_all_manifests_and_renames_winget_dir(self):
        with tempfile.TemporaryDirectory() as td:
            root, assets, linux_sha, win_sha = self._seed_workspace(td)
            rc = packaging_hashes.main(
                [
                    "--repo",
                    "android2rust",
                    "--version",
                    "2026.12.15-08aa",
                    "--tag",
                    "2026.12.15-08aa",
                    "--assets-dir",
                    str(assets),
                    "--root",
                    str(root),
                ]
            )
            self.assertEqual(rc, 0)

            formula = (root / "packaging/homebrew/android2rust.rb").read_text(
                encoding="utf-8"
            )
            self.assertIn('version "2026.12.15-08aa"', formula)
            self.assertIn(
                "/releases/download/2026.12.15-08aa/android2rust-x86_64-unknown-linux-gnu.tar.gz",
                formula,
            )
            self.assertIn(f'sha256 "{linux_sha}"', formula)
            self.assertNotIn("0.1.0", formula)
            self.assertNotIn(OLD_HOMEBREW_SHA, formula)

            base = root / "packaging/winget/manifests/t/TitanHold/android2rust"
            self.assertFalse((base / "0.1.0").exists())
            new_dir = base / "2026.12.15-08aa"
            self.assertTrue(new_dir.is_dir())

            ver_yaml = (new_dir / "TitanHold.android2rust.yaml").read_text(
                encoding="utf-8"
            )
            loc_yaml = (new_dir / "TitanHold.android2rust.locale.en-US.yaml").read_text(
                encoding="utf-8"
            )
            inst_yaml = (new_dir / "TitanHold.android2rust.installer.yaml").read_text(
                encoding="utf-8"
            )

            self.assertIn("PackageVersion: 2026.12.15-08aa", ver_yaml)
            self.assertIn("PackageVersion: 2026.12.15-08aa", loc_yaml)
            self.assertIn(
                "ReleaseNotesUrl: https://github.com/TitanHold/android2rust/releases/tag/2026.12.15-08aa",
                loc_yaml,
            )
            self.assertIn("PackageVersion: 2026.12.15-08aa", inst_yaml)
            self.assertIn("ReleaseDate: 2026-12-15", inst_yaml)
            self.assertIn(
                "/releases/download/2026.12.15-08aa/android2rust-x86_64-pc-windows-msvc.zip",
                inst_yaml,
            )
            self.assertIn(f"InstallerSha256: {win_sha}", inst_yaml)

            for content in (ver_yaml, loc_yaml, inst_yaml):
                self.assertNotIn("0.1.0", content)
                self.assertNotIn(OLD_WINGET_SHA, content)

    def test_g10_version_without_tag_keeps_g10_tag(self):
        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            rc = packaging_hashes.main(
                [
                    "--repo",
                    "android2rust",
                    "--version",
                    "2026.12.15-08aa",
                    "--assets-dir",
                    str(assets),
                    "--root",
                    str(root),
                ]
            )
            self.assertEqual(rc, 0)
            formula = (root / "packaging/homebrew/android2rust.rb").read_text(
                encoding="utf-8"
            )
            self.assertIn("/releases/download/2026.12.15-08aa/", formula)
            self.assertNotIn("/releases/download/v2026.12.15-08aa/", formula)

    def test_semver_without_tag_defaults_to_v_prefix(self):
        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            rc = packaging_hashes.main(
                [
                    "--repo",
                    "android2rust",
                    "--version",
                    "0.3.0",
                    "--assets-dir",
                    str(assets),
                    "--root",
                    str(root),
                ]
            )
            self.assertEqual(rc, 0)
            formula = (root / "packaging/homebrew/android2rust.rb").read_text(
                encoding="utf-8"
            )
            self.assertIn('version "0.3.0"', formula)
            self.assertIn(
                "/releases/download/v0.3.0/android2rust-x86_64-unknown-linux-gnu.tar.gz",
                formula,
            )
            loc_yaml = (
                root
                / "packaging/winget/manifests/t/TitanHold/android2rust/0.3.0/TitanHold.android2rust.locale.en-US.yaml"
            ).read_text(encoding="utf-8")
            self.assertIn("/releases/tag/v0.3.0", loc_yaml)

    def test_fail_closed_and_atomic_errors(self):
        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            # Path traversal and trailing newline bypass attempts
            for bad_args in (
                ["--version", "../evil"],
                ["--version", "2026.12.15-08aa\n"],
                ["--version", "2026.12.15-08aa", "--tag", "2026.12.15-08aa\n"],
            ):
                self.assertEqual(
                    packaging_hashes.main(
                        [
                            "--repo",
                            "android2rust",
                            *bad_args,
                            "--assets-dir",
                            str(assets),
                            "--root",
                            str(root),
                        ]
                    ),
                    1,
                )
            # Missing release asset
            os.remove(assets / "android2rust-x86_64-pc-windows-msvc.zip")
            self.assertEqual(
                packaging_hashes.main(
                    [
                        "--repo",
                        "android2rust",
                        "--version",
                        "2026.12.15-08aa",
                        "--assets-dir",
                        str(assets),
                        "--root",
                        str(root),
                    ]
                ),
                1,
            )

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            os.remove(root / "packaging/homebrew/android2rust.rb")
            self.assertEqual(
                packaging_hashes.main(
                    [
                        "--repo",
                        "android2rust",
                        "--version",
                        "2026.12.15-08aa",
                        "--assets-dir",
                        str(assets),
                        "--root",
                        str(root),
                    ]
                ),
                1,
            )

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            shutil.rmtree(root / "packaging/winget")
            self.assertEqual(
                packaging_hashes.main(
                    [
                        "--repo",
                        "android2rust",
                        "--version",
                        "2026.12.15-08aa",
                        "--assets-dir",
                        str(assets),
                        "--root",
                        str(root),
                    ]
                ),
                1,
            )

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            formula_path = root / "packaging/homebrew/android2rust.rb"
            orig_formula = formula_path.read_text(encoding="utf-8")
            base = root / "packaging/winget/manifests/t/TitanHold/android2rust"
            shutil.copytree(base / "0.1.0", base / "0.1.1")
            self.assertEqual(
                packaging_hashes.main(
                    [
                        "--repo",
                        "android2rust",
                        "--version",
                        "2026.12.15-08aa",
                        "--assets-dir",
                        str(assets),
                        "--root",
                        str(root),
                    ]
                ),
                1,
            )
            # Atomic: Homebrew formula must remain untouched on WinGet failure
            self.assertEqual(formula_path.read_text(encoding="utf-8"), orig_formula)

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            formula_path = root / "packaging/homebrew/android2rust.rb"
            orig_formula = formula_path.read_text(encoding="utf-8")
            # Missing WinGet sub-manifest must leave Homebrew & dir name untouched
            os.remove(
                root
                / "packaging/winget/manifests/t/TitanHold/android2rust/0.1.0/TitanHold.android2rust.locale.en-US.yaml"
            )
            self.assertEqual(
                packaging_hashes.main(
                    [
                        "--repo",
                        "android2rust",
                        "--version",
                        "2026.12.15-08aa",
                        "--assets-dir",
                        str(assets),
                        "--root",
                        str(root),
                    ]
                ),
                1,
            )
            self.assertEqual(formula_path.read_text(encoding="utf-8"), orig_formula)
            self.assertTrue(
                (
                    root / "packaging/winget/manifests/t/TitanHold/android2rust/0.1.0"
                ).is_dir()
            )

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            # Malformed ReleaseDate fails closed and leaves formula untouched
            formula_path = root / "packaging/homebrew/android2rust.rb"
            orig_formula = formula_path.read_text(encoding="utf-8")
            inst_path = (
                root
                / "packaging/winget/manifests/t/TitanHold/android2rust/0.1.0/TitanHold.android2rust.installer.yaml"
            )
            inst_path.write_text(
                inst_path.read_text(encoding="utf-8").replace("2026-11-19", "TBD"),
                encoding="utf-8",
            )
            self.assertEqual(
                packaging_hashes.main(
                    [
                        "--repo",
                        "android2rust",
                        "--version",
                        "2026.12.15-08aa",
                        "--assets-dir",
                        str(assets),
                        "--root",
                        str(root),
                    ]
                ),
                1,
            )
            self.assertEqual(formula_path.read_text(encoding="utf-8"), orig_formula)

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            # Cross-line PackageVersion empty value must fail closed
            ver_path = (
                root
                / "packaging/winget/manifests/t/TitanHold/android2rust/0.1.0/TitanHold.android2rust.yaml"
            )
            ver_path.write_text(
                ver_path.read_text(encoding="utf-8").replace(
                    "PackageVersion: 0.1.0", "PackageVersion:"
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                packaging_hashes.main(
                    [
                        "--repo",
                        "android2rust",
                        "--version",
                        "2026.12.15-08aa",
                        "--assets-dir",
                        str(assets),
                        "--root",
                        str(root),
                    ]
                ),
                1,
            )

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            # Unmatched placeholder in Homebrew formula
            formula = root / "packaging/homebrew/android2rust.rb"
            formula.write_text(
                formula.read_text(encoding="utf-8").replace(
                    OLD_HOMEBREW_SHA, "badhash"
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                packaging_hashes.main(
                    [
                        "--repo",
                        "android2rust",
                        "--version",
                        "2026.12.15-08aa",
                        "--assets-dir",
                        str(assets),
                        "--root",
                        str(root),
                    ]
                ),
                1,
            )

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            # Symlink escaping repository root must fail closed
            with tempfile.NamedTemporaryFile(
                "w", delete=False, encoding="utf-8"
            ) as ext:
                ext.write("external")
                ext_path = Path(ext.name)
            try:
                formula = root / "packaging/homebrew/android2rust.rb"
                formula.unlink()
                try:
                    os.symlink(ext_path, formula)
                except OSError as exc:
                    if getattr(exc, "winerror", None) != 1314:
                        raise
                    formula.write_text("placeholder", encoding="utf-8")
                    target_formula = os.path.abspath(formula)
                    orig_islink = os.path.islink
                    with mock.patch(
                        "os.path.islink",
                        side_effect=lambda p: os.path.abspath(p) == target_formula
                        or orig_islink(p),
                    ):
                        self.assertEqual(
                            packaging_hashes.main(
                                [
                                    "--repo",
                                    "android2rust",
                                    "--version",
                                    "2026.12.15-08aa",
                                    "--assets-dir",
                                    str(assets),
                                    "--root",
                                    str(root),
                                ]
                            ),
                            1,
                        )
                else:
                    self.assertEqual(
                        packaging_hashes.main(
                            [
                                "--repo",
                                "android2rust",
                                "--version",
                                "2026.12.15-08aa",
                                "--assets-dir",
                                str(assets),
                                "--root",
                                str(root),
                            ]
                        ),
                        1,
                    )
                self.assertEqual(ext_path.read_text(encoding="utf-8"), "external")
            finally:
                ext_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()

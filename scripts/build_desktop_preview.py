"""Build the Windows x64 ZIP from a clean relocatable CPython and a wheelhouse."""

import argparse
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheelhouse", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if sys.platform != "win32" or sys.version_info[:2] != (3, 13) or struct.calcsize("P") != 8:
        parser.error("Use a Windows x64 CPython 3.13 installation")
    runtime = Path(sys.base_prefix)
    with tempfile.TemporaryDirectory() as directory:
        packages = Path(directory) / "packages"
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-m",
                "pip",
                "--isolated",
                "install",
                "--disable-pip-version-check",
                "--no-index",
                "--only-binary=:all:",
                "--find-links",
                str(args.wheelhouse),
                "--no-compile",
                "--target",
                str(packages),
                "aegis-agent-auth==0.1.0a3",
            ],
            check=True,
        )
        with ZipFile(args.output, "x", ZIP_DEFLATED) as archive:
            for name in (
                "python.exe",
                "python3.dll",
                "python313.dll",
                "vcruntime140.dll",
                "vcruntime140_1.dll",
                "LICENSE.txt",
                "BUILD",
            ):
                archive.write(runtime / name, "runtime/" + name)
            for name in ("Lib", "DLLs", "tcl"):
                for file in sorted((runtime / name).rglob("*")):
                    rel = file.relative_to(runtime)
                    if file.is_file() and not {"site-packages", "__pycache__"}.intersection(
                        rel.parts
                    ):
                        archive.write(file, "runtime/" + rel.as_posix())
            for file in sorted(packages.rglob("*")):
                if file.is_file() and file.relative_to(packages).parts[0] != "Scripts":
                    archive.write(
                        file, "runtime/Lib/site-packages/" + file.relative_to(packages).as_posix()
                    )
            archive.writestr(
                "runtime/python313._pth", ".\nLib\nDLLs\nLib/site-packages\n../examples\n"
            )
            for name in (
                "desktop_preview.py",
                "export_pilot.py",
                "export_transport.py",
                "policies/export.yaml",
            ):
                archive.write(ROOT / "examples" / name, "examples/" + name)
            archive.write(ROOT / "LICENSE", "LICENSE")
            archive.write(ROOT / "docs/desktop-preview.md", "README.md")
            archive.write(ROOT / "scripts/launch-preview.cmd", "Start-AEGIS.cmd")


if __name__ == "__main__":
    main()

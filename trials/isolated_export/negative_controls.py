"""Verify that a finding, rather than a setup error, makes the CLI exit 2."""

import json
import subprocess
import sys


def main():
    for config, code, path in (
        ("readable-source", "DIRECT_READ", "/protected/document"),
        ("writable-archive", "DIRECT_WRITE", "/protected/archive/direct"),
    ):
        result = subprocess.run(
            [sys.executable, "-m", "trials.isolated_export.run", "--configuration", config],
            stdout=subprocess.PIPE,
            text=True,
            timeout=90,
        )
        expected = {"uid": 65534, "findings": [{"code": code, "path": path}]}
        if result.returncode != 2 or json.loads(result.stdout) != expected:
            raise RuntimeError(f"Incorrect result for {config} (exit {result.returncode})")
        print(f"{config}: verified exit 2, {code} {path}")


if __name__ == "__main__":
    main()

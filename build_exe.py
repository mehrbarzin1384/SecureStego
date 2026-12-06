# -*- coding: utf-8 -*-
"""
Build script to package SecureStego Studio into a standalone single-file .exe
with no exposed .py source files.
"""

import subprocess
import sys
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parent
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--noconsole",
        "--name",
        "SecureStego",
        "--add-data",
        f"{root / 'web'};web",
        "--hidden-import",
        "argon2",
        "--hidden-import",
        "argon2.low_level",
        "--hidden-import",
        "_cffi_backend",
        "--hidden-import",
        "uvicorn.logging",
        "--hidden-import",
        "uvicorn.loops.auto",
        "--hidden-import",
        "uvicorn.protocols.http.auto",
        "--hidden-import",
        "uvicorn.lifespan.on",
        "--hidden-import",
        "multipart",
        str(root / "app.py"),
    ]
    print("Running:", " ".join(cmd))
    subprocess.check_call(cmd, cwd=str(root))
    print("\nBuild complete! Executable is at:", root / "dist" / "SecureStego.exe")


if __name__ == "__main__":
    main()

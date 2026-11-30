"""Verify the exact installed Cygor artifact, including the SQLite-backed web UI."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.error import URLError
from urllib.request import urlopen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", help="Installed cygor command or executable path")
    parser.add_argument("version")
    args = parser.parse_args()
    executable = shutil.which(args.executable)
    if not executable:
        parser.error(f"Executable not found: {args.executable}")
    executable = str(Path(executable).resolve())

    with TemporaryDirectory(prefix="cygor-smoke-") as tmp:
        directory = Path(tmp)
        workspace = directory / "workspace"
        workspace.mkdir()
        database = directory / "data" / "cygor.db"
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("CYGOR_") and key != "PYTHONPATH"}
        env.update(
            CYGOR_DATA_DIR=str(directory / "data"),
            CYGOR_DB_BACKEND="sqlite",
            CYGOR_DB_URL=f"sqlite+aiosqlite:///{database.as_posix()}",
            CYGOR_WORKSPACE=str(workspace),
            CYGOR_NO_SUDO="1",
            PYTHONIOENCODING="utf-8",
        )

        def run(*arguments):
            return subprocess.check_output(
                [executable, *arguments], cwd=directory, env=env, timeout=120,
                encoding="utf-8", errors="replace",
            ).strip()

        assert run("--version") == args.version
        assert "RDP checks service availability only" in run("credrecon", "--help")

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        log = directory / "web.log"
        with log.open("wb") as output:
            server = subprocess.Popen(
                [executable, "web", "start", "--host", "127.0.0.1", "--port", str(port)],
                cwd=directory, env=env, stdout=output, stderr=subprocess.STDOUT,
            )
            try:
                deadline = time.monotonic() + 120
                while True:
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("Cygor web did not start")
                    try:
                        with urlopen(f"http://127.0.0.1:{port}/api/enrichment/runs", timeout=2) as response:
                            json.load(response)
                        break
                    except (URLError, TimeoutError):
                        time.sleep(0.5)
                assert "Cygor Web running" in run("web", "status")
                with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as connection:
                    assert connection.execute("SELECT version_num FROM alembic_version").fetchone()
                run("web", "stop")
                server.wait(timeout=30)
            except Exception:
                print(log.read_text(encoding="utf-8", errors="replace").replace("\x1b[0m", ""))
                raise
            finally:
                if server.poll() is None:
                    server.terminate()
                    server.wait(timeout=30)

    print(f"Cygor {args.version} passed CLI and SQLite web startup checks")


if __name__ == "__main__":
    main()

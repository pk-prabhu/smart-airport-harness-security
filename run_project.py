"""Convenience launcher for initializing DB and starting Backend + Frontend on Windows."""

import os
from pathlib import Path
import subprocess
import sys
import time

ROOT_DIR = Path(__file__).resolve().parent


def resolve_python() -> str:
    """Prefer the project's .venv Python interpreter even if the user did not activate .venv."""
    venv_py = ROOT_DIR / ".venv" / "Scripts" / "python.exe"
    if venv_py.exists() and Path(sys.executable).resolve() != venv_py.resolve():
        return str(venv_py)
    return sys.executable


def main() -> None:
    py = resolve_python()
    print(f"Using Python interpreter: {py}")

    print("[1/3] Initializing database and default policies/users...")
    subprocess.run([py, str(ROOT_DIR / "database" / "init_db.py")], check=True)

    print("[2/3] Starting FastAPI Backend on http://127.0.0.1:8000 ...")
    backend_proc = subprocess.Popen(
        [py, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", "8000"],
        cwd=str(ROOT_DIR),
    )
    time.sleep(2.5)

    print("[3/3] Starting Streamlit SOC Dashboard on http://127.0.0.1:8501 ...")
    print("Press Ctrl+C to stop both services.")
    try:
        subprocess.run(
            [py, "-m", "streamlit", "run", str(ROOT_DIR / "dashboard" / "app.py"), "--server.port", "8501"],
            cwd=str(ROOT_DIR),
        )
    except KeyboardInterrupt:
        pass
    finally:
        backend_proc.terminate()
        try:
            backend_proc.wait(timeout=5)
        except Exception:
            backend_proc.kill()
        print("Stopped backend and dashboard cleanly.")


if __name__ == "__main__":
    main()

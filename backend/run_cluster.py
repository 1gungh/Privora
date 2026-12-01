"""Menjalankan klaster 4 server backend PRIVORA (Main :8000 + Legal :8001 + DPO :8002 + Audit :8003).
Jalankan dari folder backend:  python run_cluster.py
"""
import os
import subprocess
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent


def main():
    env_main = os.environ.copy()
    env_main.update({
        "CUSTODIAN_LEGAL_URL": "http://127.0.0.1:8001",
        "CUSTODIAN_DPO_URL": "http://127.0.0.1:8002",
        "CUSTODIAN_AUDIT_URL": "http://127.0.0.1:8003",
        "CUSTODIAN_STRICT_HTTP": "1",
    })

    procs = [
        subprocess.Popen([sys.executable, "-m", "app.custodian_node", "--role", "legal", "--port", "8001"], cwd=str(BASE)),
        subprocess.Popen([sys.executable, "-m", "app.custodian_node", "--role", "dpo", "--port", "8002"], cwd=str(BASE)),
        subprocess.Popen([sys.executable, "-m", "app.custodian_node", "--role", "audit", "--port", "8003"], cwd=str(BASE)),
    ]
    time.sleep(1.5)
    procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"], cwd=str(BASE), env=env_main))

    print("[PRIVORA CLUSTER] 4 server aktif:")
    print("  - Main Server (Kustodian #2) : http://127.0.0.1:8000")
    print("  - Legal Server (Kustodian #3): http://127.0.0.1:8001")
    print("  - DPO Server (Kustodian #4)  : http://127.0.0.1:8002")
    print("  - Audit Server (Kustodian #5): http://127.0.0.1:8003")
    print("Tekan Ctrl+C untuk menghentikan seluruh server.")
    try:
        for p in procs:
            p.wait()
    except KeyboardInterrupt:
        for p in procs:
            p.terminate()


if __name__ == "__main__":
    main()

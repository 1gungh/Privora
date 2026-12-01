import base64
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
_tmp = tempfile.mkdtemp()
os.environ.update({
    "DATABASE_URL": f"sqlite:///{_tmp}/test.db",
    "PRIVORA_VAULT_DIR": str(Path(_tmp) / "vaults"),
    "MASTER_KEY": base64.b64encode(os.urandom(32)).decode(),
    "ESCROW_KEY": base64.b64encode(os.urandom(32)).decode(),
    "CUSTODIAN_LEGAL_KEY": base64.b64encode(os.urandom(32)).decode(),
    "CUSTODIAN_DPO_KEY": base64.b64encode(os.urandom(32)).decode(),
    "CUSTODIAN_AUDIT_KEY": base64.b64encode(os.urandom(32)).decode(),
    "INTERSERVICE_HMAC_KEY": base64.b64encode(os.urandom(32)).decode(),
    "JWT_SECRET": "test-secret-test-secret-test-secret-123",
    "ADMIN_EMAIL": "admin@test.local",
    "ADMIN_PASSWORD": "AdminPass!234",
    "PRIVORA_ENV": "development",
})

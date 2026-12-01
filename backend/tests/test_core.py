"""End-to-end API tests for PRIVORA Pure Cryptography & Shamir Secret Sharing Toolkit."""
from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import zipfile

from fastapi.testclient import TestClient

from app import crypto, custodian_client, vault
from app.main import app


def test_health_and_cluster_without_login():
    with TestClient(app) as client:
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"

        c = client.get("/api/tools/cluster")
        assert c.status_code == 200
        nodes = c.json()["nodes"]
        assert [n["custodian_id"] for n in nodes] == ["owner", "main", "legal", "dpo", "audit"]


def test_stateless_binary_file_encrypt_decrypt_roundtrip_and_zero_server_storage():
    raw_pdf = b"%PDF-1.7\n1 0 obj<<>>endobj\n\x00\x01\xffPRIVORA-BINARY-PAYLOAD\n%%EOF"
    with TestClient(app) as client:
        enc = client.post(
            "/api/tools/encrypt",
            files={"file": ("contract_2026.pdf", raw_pdf, "application/pdf")},
            data={"threshold": "3", "total_shares": "5", "mode": "stateless"},
        )
        assert enc.status_code == 200, enc.text
        body = enc.json()
        assert body["mode"] == "stateless"
        assert body["threshold"] == 3
        assert body["total_shares"] == 5
        assert len(body["shares"]) == 5

        # Stateless mode must store ZERO shares on Main Server
        cluster = client.get("/api/tools/cluster").json()
        main_node = [n for n in cluster["nodes"] if n["custodian_id"] == "main"][0]
        assert main_node["stored_shares"] == 0

        # ZIP bundle must contain locked file + all 5 key files
        zip_bytes = base64.b64decode(body["bundle_zip_b64"])
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            names = zf.namelist()
            assert body["package_filename"] in names
            assert body["package_filename"].endswith("-terkunci.json")
            assert len([n for n in names if "-kunci-" in n and n.endswith(".json")]) == 5

        pkg_bytes = base64.b64decode(body["package_b64"])

        # Inspect works without shares
        insp = client.post(
            "/api/tools/inspect",
            files={"container": (body["package_filename"], pkg_bytes, "application/json")},
        )
        assert insp.status_code == 200
        assert insp.json()["filename"] == "contract_2026.pdf"
        assert insp.json()["plaintext_sha256"] == hashlib.sha256(raw_pdf).hexdigest()

        # Verify Share #4 checksum & VSS commitment
        vfy = client.post(
            "/api/tools/verify",
            files={
                "container": (body["package_filename"], pkg_bytes, "application/json"),
                "share_file": (body["shares"][3]["prvkey_filename"], base64.b64decode(body["shares"][3]["prvkey_b64"]), "application/json"),
            },
        )
        assert vfy.status_code == 200
        assert vfy.json()["valid"] is True
        assert vfy.json()["share_index"] == 4

        # Decrypt with ANY 3-of-5 shares (#2, #4, #5) mixing .prvkey file and PRV2 tokens
        dec = client.post(
            "/api/tools/decrypt",
            files=[
                ("container", (body["package_filename"], pkg_bytes, "application/json")),
                ("share_files", (body["shares"][1]["prvkey_filename"], base64.b64decode(body["shares"][1]["prvkey_b64"]), "application/json")),
            ],
            data={"share_tokens": f"{body['shares'][3]['token']}\n{body['shares'][4]['token']}"},
        )
        assert dec.status_code == 200, dec.text
        d_json = dec.json()
        assert d_json["filename"] == "contract_2026.pdf"
        assert d_json["mime_type"] == "application/pdf"
        assert base64.b64decode(d_json["data_b64"]) == raw_pdf
        assert sorted(d_json["used_share_indices"]) == [2, 4, 5]


def test_decrypt_rejects_fewer_than_k_shares_and_tampered_container():
    with TestClient(app) as client:
        enc = client.post(
            "/api/tools/encrypt",
            data={"text": "Top Secret Master Passphrase 2026", "filename": "secret.txt", "threshold": "3", "total_shares": "5", "mode": "stateless"},
        ).json()
        pkg_bytes = base64.b64decode(enc["package_b64"])

        # Only 2 shares (<3) must fail
        fail_2 = client.post(
            "/api/tools/decrypt",
            files={"container": ("secret.txt.privora", pkg_bytes, "application/json")},
            data={"share_tokens": f"{enc['shares'][0]['token']}\n{enc['shares'][1]['token']}"},
        )
        assert fail_2.status_code == 400

        # Tampered AAD filename in container must fail GCM authentication
        tampered = json.loads(pkg_bytes.decode("utf-8"))
        tampered["filename"] = "tampered.txt"
        fail_tamper = client.post(
            "/api/tools/decrypt",
            data={
                "container_json": json.dumps(tampered),
                "share_tokens": "\n".join(s["token"] for s in enc["shares"][:3]),
            },
        )
        assert fail_tamper.status_code == 400


def test_distributed_5_holder_mode_fail_closed_and_2_nodes_down_tolerance(monkeypatch):
    payload = b"Distributed AES-256-GCM payload across 5 holders!"
    with TestClient(app) as client:
        enc = client.post(
            "/api/tools/encrypt",
            files={"file": ("distributed.bin", payload, "application/octet-stream")},
            data={"threshold": "3", "total_shares": "5", "mode": "distributed"},
        )
        assert enc.status_code == 200, enc.text
        body = enc.json()
        assert body["mode"] == "distributed"
        # Zero leftover principle: API returns ONLY Share #1 to the user!
        assert len(body["shares"]) == 1
        assert body["shares"][0]["x"] == 1

        pkg_bytes = base64.b64decode(body["package_b64"])
        share1_tok = body["shares"][0]["token"]

        # Forged / missing Share #1 must be rejected (403)
        wrong_s1 = crypto.encode_share(body["package_id"], {"x": 1, "value": b"\x00" * 32})
        denied = client.post(
            "/api/tools/decrypt",
            files={"container": ("distributed.bin.privora", pkg_bytes, "application/json")},
            data={"share_tokens": wrong_s1, "use_cluster": "true"},
        )
        assert denied.status_code == 403

        # Simulate 2 custodian nodes offline (dpo & audit down!) -> Owner #1 + Main #2 + Legal #3 still recover!
        real_release = custodian_client.release_share

        def faulty_release(cid: str, doc_id: str, user_id: str, recovery_request_id=None, owner_token: str = ""):
            if cid in ("dpo", "audit"):
                from fastapi import HTTPException
                raise HTTPException(503, f"{cid} offline")
            return real_release(cid, doc_id, user_id, recovery_request_id=recovery_request_id, owner_token=owner_token)

        monkeypatch.setattr(custodian_client, "release_share", faulty_release)

        dec = client.post(
            "/api/tools/decrypt",
            files={"container": ("distributed.bin.privora", pkg_bytes, "application/json")},
            data={"share_tokens": share1_tok, "use_cluster": "true"},
        )
        assert dec.status_code == 200, dec.text
        d_json = dec.json()
        assert base64.b64decode(d_json["data_b64"]) == payload
        assert sorted(d_json["used_share_indices"]) == [1, 2, 3]


def test_split_and_combine_secret_endpoint_and_evaluation_endpoint():
    with TestClient(app) as client:
        sp = client.post(
            "/api/tools/split-secret",
            json={"secret": "wallet: 0xDEADBEEF_PRIVORA_SHAMIR", "threshold": 4, "total_shares": 6, "label": "wallet"},
        )
        assert sp.status_code == 200, sp.text
        sp_json = sp.json()
        assert len(sp_json["shares"]) == 6

        # Combine using 4 PRV2 shares + VSS verification
        cb = client.post(
            "/api/tools/combine-secret",
            json={
                "shares": [sp_json["shares"][0]["token"], sp_json["shares"][2]["token"], sp_json["shares"][4]["token"], sp_json["shares"][5]["token"]],
                "threshold": 4,
                "secret_id": sp_json["secret_id"],
                "commitments": sp_json["commitments"],
                "dek_check": sp_json["dek_check"],
            },
        )
        assert cb.status_code == 200, cb.text
        assert cb.json()["secret"] == "wallet: 0xDEADBEEF_PRIVORA_SHAMIR"
        assert cb.json()["vss_verified"] is True

        ev = client.get("/api/tools/evaluate?quick=true")
        assert ev.status_code == 200
        assert ev.json()["overall_passed"] is True


def test_admin_auth_audit_chain_and_package_governance():
    payload = b"Admin governance audit trail verification payload"
    with TestClient(app) as client:
        # Unauthenticated admin requests must fail closed
        assert client.get("/api/admin/me").status_code == 401
        assert client.get("/api/admin/overview").status_code == 401

        # Create one distributed package as guest without login
        enc = client.post(
            "/api/tools/encrypt",
            files={"file": ("audit_sample.bin", payload, "application/octet-stream")},
            data={"threshold": "3", "total_shares": "5", "mode": "distributed"},
        )
        assert enc.status_code == 200
        pkg_id = enc.json()["package_id"]

        # Wrong admin password denied
        bad = client.post("/api/admin/login", json={"email": "admin@test.local", "password": "wrong"})
        assert bad.status_code == 401

        # Valid admin login sets HttpOnly cookie and grants governance access
        ok = client.post("/api/admin/login", json={"email": "admin@test.local", "password": "AdminPass!234"})
        assert ok.status_code == 200
        assert ok.json()["authenticated"] is True

        ov = client.get("/api/admin/overview")
        assert ov.status_code == 200
        ov_j = ov.json()
        assert ov_j["chain"]["valid"] is True
        assert ov_j["distributed_packages"] >= 1
        assert ov_j["crypto"]["key_separation"] is True

        pkgs = client.get("/api/admin/packages")
        assert pkgs.status_code == 200
        assert any(item["package_id"] == pkg_id for item in pkgs.json()["items"])

        aud = client.get("/api/admin/audit?limit=10")
        assert aud.status_code == 200
        assert aud.json()["chain"]["valid"] is True

        # Purge distributed package across Main + 3 Custodian nodes
        del_r = client.delete(f"/api/admin/packages/{pkg_id}")
        assert del_r.status_code == 200
        assert del_r.json()["deleted"] is True

        pkgs_after = client.get("/api/admin/packages").json()["items"]
        assert all(item["package_id"] != pkg_id for item in pkgs_after)

        # Logout clears cookie
        out = client.post("/api/admin/logout")
        assert out.status_code == 200
        assert client.get("/api/admin/me").status_code == 401

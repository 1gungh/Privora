"""Comprehensive Cryptography & Verifiable Shamir Secret Sharing Evaluation Suite.

Evaluates:
1. Combinatorial Threshold Completeness (all C(n, k) combinations decrypt bit-for-bit)
2. Below-Threshold Security Blocking (all < k share subsets fail reconstruction)
3. Malicious / Corrupted Share Fault Tolerance (VSS + PRV2 checksum detection)
4. Container Tamper Rejection (AES-256-GCM tag & AAD header/nonce/commitment flips)
5. Shannon Entropy & Bit-Level Avalanche Effect (AES-256-GCM + Shamir GF(256))
6. 5-Holder Distributed Custody & Offline Custodian Node Fault Tolerance
7. File Encryption/Decryption & Shamir Secret Split Latency / Throughput
"""
from __future__ import annotations

from collections import Counter
from contextlib import ExitStack
import copy
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app import crypto, custodian_client, vault  # noqa: E402
from app.config import settings  # noqa: E402
from app.custodian_node import CustodianVaultService  # noqa: E402
from fastapi import HTTPException  # noqa: E402


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _hamming_ratio(a: bytes, b: bytes) -> float:
    length = min(len(a), len(b))
    if length == 0:
        return 0.0
    diff_bits = sum((a[i] ^ b[i]).bit_count() for i in range(length))
    return diff_bits / (length * 8.0)


def _eval_threshold_completeness() -> dict:
    payload = b"PRIVORA-BINARY-TEST\x00\xff\x10\x20" * 32
    total_passed = 0
    total_tested = 0
    configs = [(3, 5), (2, 4), (4, 6)]

    details = []
    for k, n in configs:
        enc = vault.encrypt_package(
            payload,
            filename="sample.pdf",
            mime_type="application/pdf",
            threshold=k,
            total_shares=n,
            mode="stateless",
        )
        pkg_bytes = enc["package_bytes"]
        tokens = [r["token"] for r in enc["share_records"]]
        combos = list(itertools.combinations(tokens, k))
        ok_count = 0
        for sub in combos:
            dec = vault.decrypt_package(pkg_bytes, list(sub))
            if dec["plaintext"] == payload and dec["plaintext_sha256"] == hashlib.sha256(payload).hexdigest():
                ok_count += 1
        # Also test full n-of-n
        dec_all = vault.decrypt_package(pkg_bytes, tokens)
        full_ok = dec_all["plaintext"] == payload
        total_tested += len(combos) + 1
        total_passed += ok_count + (1 if full_ok else 0)
        details.append({"scheme": f"{k}-of-{n}", "subsets_tested": len(combos), "subsets_passed": ok_count, "full_n_ok": full_ok})

    return {
        "name": "Threshold Completeness C(n, k)",
        "passed": total_passed == total_tested,
        "score": round(total_passed / total_tested, 4),
        "subsets_passed": total_passed,
        "subsets_total": total_tested,
        "configs": details,
    }


def _eval_below_threshold_blocking() -> dict:
    payload = b"CONFIDENTIAL-DEK-BOUND-DATA-2026"
    enc = vault.encrypt_package(payload, filename="secret.bin", threshold=3, total_shares=5, mode="stateless")
    pkg_bytes = enc["package_bytes"]
    tokens = [r["token"] for r in enc["share_records"]]

    blocked = 0
    total = 0
    for r in (1, 2):
        for sub in itertools.combinations(tokens, r):
            total += 1
            try:
                vault.decrypt_package(pkg_bytes, list(sub))
            except vault.VaultError:
                blocked += 1

    # Also test unverified direct Lagrange interpolation with <k shares cannot recover exact key
    dek_fake_attempts = 0
    dek_false_match = 0
    raw_shares = [r["raw_share"] for r in enc["share_records"]]
    for sub in itertools.combinations(raw_shares, 2):
        dek_fake_attempts += 1
        cand = crypto.combine_shares(list(sub), threshold=2)
        if crypto.dek_commitment(enc["package"]["package_id"], cand) == enc["package"]["dek_check"]:
            dek_false_match += 1

    return {
        "name": "Below-Threshold Blocking (< k Shares)",
        "passed": blocked == total and dek_false_match == 0,
        "blocked_subsets": blocked,
        "total_under_threshold": total,
        "false_key_recoveries": dek_false_match,
        "block_rate": round(blocked / total, 4),
    }


def _eval_vss_fault_tolerance() -> dict:
    payload = b"VERIFY-VSS-COMMITMENT-AND-TAMPER-DETECTION" * 10
    enc = vault.encrypt_package(payload, filename="contract.docx", threshold=3, total_shares=5, mode="stateless")
    pkg_bytes = enc["package_bytes"]
    tokens = [r["token"] for r in enc["share_records"]]

    # 1) Supply 4 shares where share #2 token is bit-tampered -> MUST detect corrupted share & still decrypt!
    tampered_tok2 = tokens[1][:-8] + ("AAAAAAAA" if tokens[1][-8:] != "AAAAAAAA" else "BBBBBBBB")
    four_with_one_bad = [tokens[0], tampered_tok2, tokens[2], tokens[3]]
    dec = vault.decrypt_package(pkg_bytes, four_with_one_bad)
    recovered_with_1_corrupt = dec["plaintext"] == payload and len(dec["rejected_shares"]) >= 1

    # 2) Valid-looking PRV2 recomputed checksum with forged payload -> commitment catches it!
    forged_raw = bytearray(enc["share_records"][2]["raw_share"]["value"])
    forged_raw[0] ^= 0xFF
    forged_tok3 = crypto.encode_share(enc["package"]["package_id"], {"x": 3, "value": bytes(forged_raw)})
    vfy_bad = vault.verify_package_share(pkg_bytes, forged_tok3)
    forged_detected = vfy_bad["checksum_valid"] is True and vfy_bad["commitment_valid"] is False

    # 3) Using forged share + 3 good shares (4 total) recovers cleanly & reports x=3 rejected
    dec_forged = vault.decrypt_package(pkg_bytes, [tokens[0], tokens[1], forged_tok3, tokens[4]])
    recovered_despite_forged = dec_forged["plaintext"] == payload and any(r["x"] == 3 for r in dec_forged["rejected_shares"])

    # 4) Only 3 shares where 1 is forged -> MUST fail closed
    blocked_when_insufficient = False
    try:
        vault.decrypt_package(pkg_bytes, [tokens[0], tokens[1], forged_tok3])
    except vault.VaultError:
        blocked_when_insufficient = True

    return {
        "name": "Malicious Share & VSS Fault Tolerance",
        "passed": recovered_with_1_corrupt and forged_detected and recovered_despite_forged and blocked_when_insufficient,
        "recovered_with_1_corrupt_of_4": recovered_with_1_corrupt,
        "forged_commitment_detected": forged_detected,
        "recovered_despite_forged_share": recovered_despite_forged,
        "blocked_when_below_k_valid": blocked_when_insufficient,
    }


def _eval_container_tamper_rejection() -> dict:
    payload = b"AEAD-TAMPER-TEST-PAYLOAD" * 8
    enc = vault.encrypt_package(payload, filename="report.pdf", threshold=3, total_shares=5, mode="stateless")
    base_pkg = enc["package"]
    shares = [r["token"] for r in enc["share_records"][:3]]

    mutations = []
    # Mutate ciphertext
    m1 = copy.deepcopy(base_pkg)
    ct_bytes = bytearray(crypto.b64d(m1["ct"]))
    ct_bytes[0] ^= 0x01
    m1["ct"] = crypto.b64e(bytes(ct_bytes))
    mutations.append(("ciphertext_bit_flip", m1))

    # Mutate nonce
    m2 = copy.deepcopy(base_pkg)
    n_bytes = bytearray(crypto.b64d(m2["nonce"]))
    n_bytes[0] ^= 0x01
    m2["nonce"] = crypto.b64e(bytes(n_bytes))
    mutations.append(("nonce_bit_flip", m2))

    # Mutate filename in AAD-bound header
    m3 = copy.deepcopy(base_pkg)
    m3["filename"] = "evil.exe"
    mutations.append(("aad_filename_tamper", m3))

    # Mutate threshold in AAD-bound header
    m4 = copy.deepcopy(base_pkg)
    m4["threshold"] = 2
    mutations.append(("aad_threshold_tamper", m4))

    # Mutate commitments map in AAD-bound header
    m5 = copy.deepcopy(base_pkg)
    m5["commitments"]["1"] = "0" * 64
    mutations.append(("aad_commitment_tamper", m5))

    rejected = 0
    results = []
    for label, mutated in mutations:
        ok_rejected = False
        try:
            vault.decrypt_package(mutated, shares, verify_commitments=False)
        except vault.VaultError:
            ok_rejected = True
            rejected += 1
        results.append({"surface": label, "rejected": ok_rejected})

    return {
        "name": "AES-256-GCM AEAD + AAD Tamper Rejection",
        "passed": rejected == len(mutations),
        "rejected": rejected,
        "total_surfaces": len(mutations),
        "rejection_rate": round(rejected / len(mutations), 4),
        "surfaces": results,
    }


def _eval_entropy_and_avalanche() -> dict:
    # Low-entropy repeating plaintext (16 KB of zeros)
    plain = b"\x00" * 16384
    key1 = crypto.new_key()
    blob1 = crypto.encrypt(key1, plain, b"eval-aad")
    ct1 = crypto.b64d(blob1["ct"])

    # Flip 1 bit in key (256-bit key SAC test)
    key2 = bytearray(key1)
    key2[0] ^= 0x01
    ct2_diff_key = crypto.b64d(crypto.encrypt(bytes(key2), plain, b"eval-aad")["ct"])

    # Flip 1 bit in plaintext with SAME key & compare ciphertext diffusion
    plain2 = bytearray(plain)
    plain2[0] ^= 0x01
    blob3 = crypto.encrypt(key1, bytes(plain2), b"eval-aad")
    ct3_diff_pt = crypto.b64d(blob3["ct"])

    pt_entropy = _shannon_entropy(plain)
    ct_entropy = _shannon_entropy(ct1)
    key_avalanche = _hamming_ratio(ct1, ct2_diff_key)
    nonce_fresh_avalanche = _hamming_ratio(ct1, ct3_diff_pt)

    # Shamir share entropy on 2 KB secret
    big_secret = b"SECRET-BLOCK-" * 160
    sh = crypto.split_secret(big_secret, total=5, threshold=3)
    share_entropies = [_shannon_entropy(s["value"]) for s in sh]
    avg_share_entropy = sum(share_entropies) / len(share_entropies)
    cross_share_diff = _hamming_ratio(sh[0]["value"], sh[1]["value"])

    passed = (
        ct_entropy >= 7.90
        and 0.45 <= key_avalanche <= 0.55
        and 0.45 <= nonce_fresh_avalanche <= 0.55
        and avg_share_entropy >= 7.80
        and 0.45 <= cross_share_diff <= 0.55
    )
    return {
        "name": "Shannon Entropy & Avalanche Diffusion",
        "passed": passed,
        "plaintext_entropy_bits_per_byte": round(pt_entropy, 4),
        "ciphertext_entropy_bits_per_byte": round(ct_entropy, 4),
        "avg_share_entropy_bits_per_byte": round(avg_share_entropy, 4),
        "key_1bit_avalanche_ratio": round(key_avalanche, 4),
        "gcm_nonce_ciphertext_diff_ratio": round(nonce_fresh_avalanche, 4),
        "share_pair_hamming_ratio": round(cross_share_diff, 4),
    }


def _eval_distributed_cluster_fault_tolerance() -> dict:
    payload = b"DISTRIBUTED-5-HOLDER-CLUSTER-VERIFY" * 4
    enc = vault.encrypt_package(payload, filename="cluster.bin", threshold=3, total_shares=5, mode="distributed")
    pkg = enc["package"]
    pkg_id = pkg["package_id"]
    records = enc["share_records"]
    owner_tok = enc["owner_proof_token"]

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        tmp_path = Path(tmpdir)
        with patch.object(settings, "VAULT_DIR", tmp_path):
            svcs = {cid: CustodianVaultService(cid) for cid in ("legal", "dpo", "audit")}

            def fake_request(cid: str, method: str, path: str, payload_arg=None):
                svc = svcs[cid]
                if method == "GET" and path == "/api/custodian/pubkey":
                    return svc.get_pubkey()
                if method == "POST" and path == "/api/custodian/shares":
                    return svc.store_share(payload_arg or {})
                if method == "POST" and path.endswith("/release"):
                    doc_id = path.split("/")[-2]
                    return svc.release_share(doc_id, payload_arg or {})
                if method == "GET" and path == "/api/custodian/stats":
                    return svc.stats()
                raise AssertionError(f"Unexpected path {method} {path}")

            with patch.object(custodian_client, "_request", side_effect=fake_request):
                # Deposit #3 -> legal, #4 -> dpo, #5 -> audit
                for idx, cid in ((3, "legal"), (4, "dpo"), (5, "audit")):
                    rec = records[idx - 1]
                    custodian_client.deposit_share(
                        cid=cid,
                        doc_id=pkg_id,
                        user_id="public-vault",
                        share=rec["raw_share"],
                        commitment=rec["commitment"],
                        owner_proof_hash=pkg["owner_proof_hash"],
                        require_approval=False,
                    )

                # Fail-closed check: wrong owner token MUST raise HTTPException 403 on custodian node
                wrong_tok = "0" * 64
                fail_closed_ok = False
                try:
                    custodian_client.release_share("legal", pkg_id, "public-vault", owner_token=wrong_tok)
                except HTTPException as exc:
                    fail_closed_ok = exc.status_code == 403

                # 2 nodes offline tolerance: Owner #1 + Main #2 + Legal #3 (DPO & Audit offline)
                s_legal = custodian_client.release_share("legal", pkg_id, "public-vault", owner_token=owner_tok)
                dec_2_down = vault.decrypt_package(
                    enc["package_bytes"],
                    [records[0]["token"], records[1]["token"], crypto.encode_share(pkg_id, s_legal)],
                )
                two_nodes_down_ok = dec_2_down["plaintext"] == payload

                # 3-node cross check (Legal + DPO + Audit without Owner/Main!)
                s_dpo = custodian_client.release_share("dpo", pkg_id, "public-vault", owner_token=owner_tok)
                s_audit = custodian_client.release_share("audit", pkg_id, "public-vault", owner_token=owner_tok)
                dec_3_cust = vault.decrypt_package(
                    enc["package_bytes"],
                    [
                        crypto.encode_share(pkg_id, s_legal),
                        crypto.encode_share(pkg_id, s_dpo),
                        crypto.encode_share(pkg_id, s_audit),
                    ],
                )
                custodians_quorum_ok = dec_3_cust["plaintext"] == payload

    return {
        "name": "5-Holder Distributed Custody & 2-Node-Down Fault Tolerance",
        "passed": fail_closed_ok and two_nodes_down_ok and custodians_quorum_ok,
        "fail_closed_without_owner_proof": fail_closed_ok,
        "recovered_with_2_nodes_offline": two_nodes_down_ok,
        "recovered_across_3_independent_nodes": custodians_quorum_ok,
    }


def _eval_throughput(quick: bool = True) -> dict:
    sizes_kb = (4, 64) if quick else (4, 64, 512)
    benchmarks = []
    for kb in sizes_kb:
        data = os.urandom(kb * 1024)
        t0 = time.perf_counter()
        enc = vault.encrypt_package(data, filename=f"bench-{kb}kb.bin", threshold=3, total_shares=5, mode="stateless")
        t1 = time.perf_counter()
        dec = vault.decrypt_package(enc["package_bytes"], [r["token"] for r in enc["share_records"][:3]])
        t2 = time.perf_counter()
        assert dec["plaintext"] == data
        enc_ms = (t1 - t0) * 1000.0
        dec_ms = (t2 - t1) * 1000.0
        mb = len(data) / (1024.0 * 1024.0)
        benchmarks.append(
            {
                "payload_kb": kb,
                "encrypt_ms": round(enc_ms, 2),
                "decrypt_ms": round(dec_ms, 2),
                "encrypt_mb_s": round(mb / max(t1 - t0, 1e-6), 2),
                "decrypt_mb_s": round(mb / max(t2 - t1, 1e-6), 2),
            }
        )

    # Pure GF(256) Shamir split + combine speed on 1 KB secret
    sec = os.urandom(1024)
    ts0 = time.perf_counter()
    shares = crypto.split_secret(sec, total=5, threshold=3)
    ts1 = time.perf_counter()
    rec = crypto.combine_shares(shares[:3], threshold=3)
    ts2 = time.perf_counter()
    assert rec == sec

    return {
        "name": "Encryption & Shamir Throughput Benchmark",
        "passed": True,
        "file_benchmarks": benchmarks,
        "shamir_1kb_split_ms": round((ts1 - ts0) * 1000.0, 2),
        "shamir_1kb_combine_ms": round((ts2 - ts1) * 1000.0, 2),
    }


def run_evaluation_suite(quick: bool = False) -> dict:
    """Run full pure-cryptography evaluation suite and return structured results."""
    t_start = time.perf_counter()
    checks = [
        _eval_threshold_completeness(),
        _eval_below_threshold_blocking(),
        _eval_vss_fault_tolerance(),
        _eval_container_tamper_rejection(),
        _eval_entropy_and_avalanche(),
        _eval_distributed_cluster_fault_tolerance(),
        _eval_throughput(quick=quick),
    ]
    total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    all_passed = all(c["passed"] for c in checks)
    return {
        "suite": "PRIVORA Pure Cryptography & Shamir Secret Sharing Evaluation",
        "overall_passed": all_passed,
        "checks_passed": sum(1 for c in checks if c["passed"]),
        "checks_total": len(checks),
        "duration_ms": total_ms,
        "results": checks,
    }


if __name__ == "__main__":
    summary = run_evaluation_suite(quick=False)
    print(json.dumps(summary, indent=2))
    if not summary["overall_passed"]:
        raise SystemExit(1)

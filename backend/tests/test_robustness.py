"""Unit tests for pure cryptography, Verifiable Shamir Secret Sharing, and robustness checks."""
from tests.eval_robustness import (
    _eval_below_threshold_blocking,
    _eval_container_tamper_rejection,
    _eval_distributed_cluster_fault_tolerance,
    _eval_entropy_and_avalanche,
    _eval_threshold_completeness,
    _eval_vss_fault_tolerance,
    run_evaluation_suite,
)
from app import vault


def test_threshold_completeness_matrix():
    res = _eval_threshold_completeness()
    assert res["passed"] is True
    assert res["score"] == 1.0


def test_below_threshold_blocking():
    res = _eval_below_threshold_blocking()
    assert res["passed"] is True
    assert res["false_key_recoveries"] == 0


def test_vss_fault_tolerance_and_corrupt_share_rejection():
    res = _eval_vss_fault_tolerance()
    assert res["passed"] is True
    assert res["recovered_with_1_corrupt_of_4"] is True
    assert res["forged_commitment_detected"] is True
    assert res["blocked_when_below_k_valid"] is True


def test_container_aead_and_aad_tamper_rejection():
    res = _eval_container_tamper_rejection()
    assert res["passed"] is True
    assert res["rejection_rate"] == 1.0


def test_entropy_and_avalanche_diffusion():
    res = _eval_entropy_and_avalanche()
    assert res["passed"] is True
    assert res["ciphertext_entropy_bits_per_byte"] >= 7.90


def test_distributed_cluster_fault_tolerance():
    res = _eval_distributed_cluster_fault_tolerance()
    assert res["passed"] is True
    assert res["fail_closed_without_owner_proof"] is True
    assert res["recovered_with_2_nodes_offline"] is True
    assert res["recovered_across_3_independent_nodes"] is True


def test_split_and_combine_text_secret_roundtrip():
    secret = "seed-phrase: crystal walnut bridge nebula orbit tiger velvet spark"
    out = vault.split_secret_text(secret, threshold=3, total_shares=5, label="seed")
    assert len(out["shares"]) == 5
    tokens = [s["token"] for s in out["shares"]]
    rec = vault.combine_secret_shares(
        [tokens[1], tokens[3], tokens[4]],
        threshold=3,
        secret_id=out["secret_id"],
        commitments=out["commitments"],
        dek_check=out["dek_check"],
    )
    assert rec["secret"] == secret
    assert rec["vss_verified"] is True


def test_full_evaluation_suite_quick():
    summary = run_evaluation_suite(quick=True)
    assert summary["overall_passed"] is True
    assert summary["checks_passed"] == summary["checks_total"]

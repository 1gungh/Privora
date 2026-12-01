"""Evaluasi deteksi hibrida & metrik privasi (Precision, Recall, F1, Accuracy, PII Leakage Rate, Redaction Success Rate, False Redaction Rate).
Jalankan:  python -m tests.eval_detection   (dari folder backend)
"""
import base64
import os
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("MASTER_KEY", base64.b64encode(os.urandom(32)).decode())
os.environ.setdefault("ESCROW_KEY", base64.b64encode(os.urandom(32)).decode())
os.environ.setdefault("JWT_SECRET", "eval-secret")
from app.detection import detect  # noqa: E402
from app.redaction import redact  # noqa: E402

DATASET = [
    (
        "Nama: Budi Santoso, email budi@example.com, HP 081234567890.",
        [("PERSON_CONTEXT", "Budi Santoso"), ("EMAIL", "budi@example.com"), ("PHONE", "081234567890")],
    ),
    (
        "NIK 3174012303950001 atas nama Siti Aminah.",
        [("NIK", "3174012303950001"), ("PERSON_CONTEXT", "Siti Aminah")],
    ),
    (
        "Dokumen ditandatangani oleh Ahmad Wijaya dan diperiksa dr. Ratna Sari.",
        [("PERSON_CONTEXT", "Ahmad Wijaya"), ("PERSON_CONTEXT", "Ratna Sari")],
    ),
    (
        "TTL: Malang, 23 Maret 1995; No. BPJS: 0001234567890.",
        [("DATE_OF_BIRTH", "Malang, 23 Maret 1995"), ("BPJS_ID", "0001234567890")],
    ),
    (
        "Password: Rahasia123! dan OTP 482913.",
        [("PASSWORD", "Rahasia123!"), ("OTP", "482913")],
    ),
    (
        '{"nama": "Agus Pratama", "password": "Sandi Kuat 99", "api_key": "sk-proj-abcdef1234567890"}',
        [("PERSON_CONTEXT", "Agus Pratama"), ("PASSWORD", "Sandi Kuat 99"), ("API_KEY", "sk-proj-abcdef1234567890")],
    ),
    (
        'webhook_secret = "9fK2mP8xQ4vL7nR3wZ6cB1yT5"',
        [("API_KEY", "9fK2mP8xQ4vL7nR3wZ6cB1yT5")],
    ),
    (
        "Kartu kredit 4111 1111 1111 1111, CVV: 842, jatuh tempo besok.",
        [("CREDIT_CARD", "4111 1111 1111 1111"), ("CVV_PIN", "842")],
    ),
    (
        "Gaji: Rp 12.500.000 per bulan, rekening BCA 1234567890.",
        [("SALARY_CONTEXT", "Rp 12.500.000"), ("BANK_ACCOUNT", "1234567890")],
    ),
    (
        "Diagnosa: hipertensi stadium 1",
        [("HEALTH_CONTEXT", "hipertensi stadium 1")],
    ),
    (
        "NPWP 09.123.456.7-123.000 dan Paspor C1234567.",
        [("NPWP", "09.123.456.7-123.000"), ("PASSPORT", "C1234567")],
    ),
    (
        "Alamat: Jl. Veteran No. 10, Kota Malang; Koordinat -7.966620, 112.632632",
        [("ADDRESS", "Jl. Veteran No. 10, Kota Malang"), ("GPS_COORDINATE", "-7.966620, 112.632632")],
    ),
    (
        "IP: 10.20.30.40, MAC: AA:BB:CC:11:22:33",
        [("IP_ADDRESS", "10.20.30.40"), ("MAC_ADDRESS", "AA:BB:CC:11:22:33")],
    ),
    (
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAxyz\n-----END RSA PRIVATE KEY-----",
        [("PRIVATE_KEY", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAxyz\n-----END RSA PRIVATE KEY-----")],
    ),
    (
        "Database: postgres://admin:pass123@db.internal:5432/prod",
        [("CONNECTION_STRING", "postgres://admin:pass123@db.internal:5432/prod")],
    ),
    (
        "NIP: 199001012020011001, IPK: 3.87",
        [("EMPLOYEE_ID", "199001012020011001"), ("STUDENT_CONTEXT", "3.87")],
    ),
    (
        "Nomor perkara: 123/Pid.B/2026/PN.Mlg; Sidik jari: hash_fp_9981; Profil DNA: seq_dna_alpha",
        [("LEGAL_CONTEXT", "123/Pid.B/2026/PN.Mlg"), ("BIOMETRIC_CONTEXT", "hash_fp_9981"), ("GENETIC_CONTEXT", "seq_dna_alpha")],
    ),
    (
        "Pesan pribadi: jangan sebarkan dokumen ini; Rahasia perusahaan: rencana akuisisi kuartal 4",
        [("PRIVATE_COMMUNICATION", "jangan sebarkan dokumen ini"), ("CONFIDENTIAL_CONTEXT", "rencana akuisisi kuartal 4")],
    ),
    (
        "Telepon kantor (021) 555-1234 atau WA 0812.3456.7890",
        [("PHONE", "(021) 555-1234"), ("PHONE", "0812.3456.7890")],
    ),
    # ---- Kasus Negatif ----
    ("Rapat dibahas pada 12 Maret 2026 pukul 10.00 di ruang 301.", []),
    ("Nomor seri produk 1234567890123456 tidak terkait pribadi.", []),
    ("Reset password melalui menu pengaturan akun.", []),
    ("Ibu Kota Nusantara sedang dibangun di Kalimantan.", []),
    ("Aplikasi versi v1.2.3.4 sudah dirilis hari ini.", []),
    ("Harga barang Rp 50.000 dengan diskon 10 persen.", []),
    ("Dokumen ini disusun oleh Universitas Negeri Malang.", []),
]


def evaluate(verbose: bool = True) -> dict:
    tp, fp, fn = defaultdict(int), defaultdict(int), defaultdict(int)
    neg_total = neg_fp = 0
    total_gt = leaked_after_redact = redacted_ok = 0

    for text, truth in DATASET:
        dets = [d for d in detect(text) if d["confidence"] >= 0.5]
        pred = {(d["entity_type"], d["value"]) for d in dets}
        gold = set(truth)
        res = redact(text, dets, propagate=True) if dets else {"text": text}

        if not gold:
            neg_total += 1
            if pred:
                neg_fp += len(pred)
        else:
            for _, val in truth:
                total_gt += 1
                if val in res["text"]:
                    leaked_after_redact += 1
                else:
                    redacted_ok += 1

        for t in pred & gold:
            tp[t[0]] += 1
        for t in pred - gold:
            fp[t[0]] += 1
            if verbose:
                print(f"  FP  {t}  <- {text[:60]!r}")
        for t in gold - pred:
            fn[t[0]] += 1
            if verbose:
                print(f"  FN  {t}  <- {text[:60]!r}")

    types = sorted(set(tp) | set(fp) | set(fn))
    if verbose:
        print(f"\n{'Jenis':24}{'TP':>4}{'FP':>4}{'FN':>4}{'Prec':>8}{'Rec':>8}{'F1':>8}")
    total_tp = total_fp = total_fn = 0
    f1_list: list[float] = []
    for t in types:
        p = tp[t] / (tp[t] + fp[t]) if tp[t] + fp[t] else 0.0
        r = tp[t] / (tp[t] + fn[t]) if tp[t] + fn[t] else 0.0
        f = 2 * p * r / (p + r) if p + r else 0.0
        f1_list.append(f)
        if verbose:
            print(f"{t:24}{tp[t]:>4}{fp[t]:>4}{fn[t]:>4}{p:>8.2f}{r:>8.2f}{f:>8.2f}")
        total_tp += tp[t]
        total_fp += fp[t]
        total_fn += fn[t]

    micro_p = total_tp / (total_tp + total_fp) if total_tp + total_fp else 0.0
    micro_r = total_tp / (total_tp + total_fn) if total_tp + total_fn else 0.0
    micro_f1 = 2 * micro_p * micro_r / (micro_p + micro_r) if micro_p + micro_r else 0.0
    macro_f1 = sum(f1_list) / len(f1_list) if f1_list else 0.0
    pii_leakage_rate = leaked_after_redact / total_gt if total_gt else 0.0
    redaction_success_rate = redacted_ok / total_gt if total_gt else 0.0
    false_redaction_rate = neg_fp / neg_total if neg_total else 0.0

    if verbose:
        print("-" * 60)
        print(f"{'MICRO':24}{total_tp:>4}{total_fp:>4}{total_fn:>4}{micro_p:>8.2f}{micro_r:>8.2f}{micro_f1:>8.2f}")
        print(f"{'MACRO F1':24}{'':>12}{macro_f1:>24.2f}")
        print(f"Redaction Success Rate : {redaction_success_rate:.2%} ({redacted_ok}/{total_gt})")
        print(f"PII Leakage Rate       : {pii_leakage_rate:.2%} ({leaked_after_redact}/{total_gt})")
        print(f"False Redaction Rate   : {false_redaction_rate:.2%} ({neg_fp}/{neg_total} negatif)")
    return {
        "micro_p": micro_p,
        "micro_r": micro_r,
        "micro_f1": micro_f1,
        "macro_f1": macro_f1,
        "neg_fp": neg_fp,
        "pii_leakage_rate": pii_leakage_rate,
        "redaction_success_rate": redaction_success_rate,
        "false_redaction_rate": false_redaction_rate,
    }


if __name__ == "__main__":
    evaluate(verbose=True)

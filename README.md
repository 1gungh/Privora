# PRIVORA — Cryptography & Shamir Secret Sharing Toolkit (v3.0)

Platform utilitas kriptografi bergaya **iLovePDF** yang berfokus murni pada **Enkripsi AEAD AES-256-GCM** dan **Verifiable Shamir Secret Sharing (GF(256))**, langsung dapat digunakan tanpa halaman login/registrasi.

## Fitur Utama

1. **Enkripsi File & Split Kunci (`/encrypt`)**
   - Enkripsi file biner (PDF, DOCX, ZIP, gambar, teks) maupun catatan teks menggunakan **AES-256-GCM** dengan *Associated Authenticated Data* (AAD) yang mengikat `package_id`, `filename`, `mime_type`, `original_size`, `plaintext_sha256`, `threshold`, `total_shares`, `dek_check`, dan komitmen VSS.
   - Kunci enkripsi (256-bit DEK) dipecah dengan **Verifiable Shamir Secret Sharing** ($2 \le K \le N \le 10$, default **3-of-5**).
   - **Dua Mode Distribusi Share (Zero Leftover Policy)**:
     - **Mode Stateless ($K$-of-$N$)**: Server menyimpan **0** data dan **0** share; seluruh $N$ file potongan kunci (`*-kunci-<x>-dari-<N>.json`) dan file terkunci (`*-terkunci.json`, plus paket `.zip`) langsung diserahkan kepada pengguna untuk dibagikan ke $N$ pemegang terpisah.
     - **Mode Cluster 5-Pemegang Independen (`3-of-5`)**: Share #1 diberikan hanya kepada Owner, Share #2 di Main Server (`:8000`), Share #3 di Node Legal (`:8001`), Share #4 di Node DPO (`:8002`), dan Share #5 di Node Audit (`:8003`).

2. **Dekripsi File (`/decrypt`)**
   - Inspeksi otomatis header file terkunci (`*-terkunci.json`), verifikasi komitmen SHA-256 VSS + checksum `PRV2`, rekonstruksi polinomial Lagrange di $\text{GF}(256)$, verifikasi tag GCM dan SHA-256 payload, lalu unduh file asli secara utuh (juga tetap mendukung file `.privora` / `.prvkey` lama).
   - Mendukung pemulihan lokal (minimal $K$ file potongan kunci `-kunci-*.json` / token `PRV2`) maupun via Cluster 5-Pemegang (cukup Share #1 pemilik, tetap berhasil walau hingga 2 node kustodian offline saat $K=3$).

3. **Split & Combine Secret (`/secret`)**
   - Pecah teks rahasia, *seed phrase*, master password, atau API key ke $N$ share `PRV2` / `*-kunci-<x>-dari-<N>.json`, lalu gabungkan kembali dengan minimal $K$ share.

4. **Verifikasi Share & Container (`/verify`)**
   - Memeriksa integritas checksum `PRV2`, kesesuaian `package_id`, dan komitmen SHA-256 VSS tanpa mendekripsi isi file.

5. **Lab Evaluasi & Robustness (`/evaluate`)**
   - Benchmark dan uji keamanan otomatis (7 metrik):
     - Kelengkapan Kombinatorial $\binom{n}{k}$ (`3-of-5`, `2-of-4`, `4-of-6`)
     - Blokir Bawah-Threshold ($< K$ share, 0 kebocoran kunci)
     - Toleransi Kesalahan & Deteksi Share Termodifikasi via VSS
     - Penolakan Tamper AEAD & AAD (ciphertext, nonce, metadata)
     - Entropi Shannon & Efek Avalanche 1-bit
     - Toleransi 2-Node-Offline & Fail-Closed Cluster 5-Pemegang
     - Latensi & Throughput Enkripsi/Dekripsi + Shamir $\text{GF}(256)$

## Menjalankan Aplikasi

### Backend (4-Server Cluster: Main `:8000` + Legal `:8001` + DPO `:8002` + Audit `:8003`)
```powershell
cd backend
.venv\Scripts\python.exe run_cluster.py
```

### Frontend (Vite Dev Server di `:5173`)
```powershell
cd frontend
npm run dev
```

Buka browser pada `http://localhost:5173`.

## Pengujian & Evaluasi CLI

```powershell
cd backend
.venv\Scripts\python.exe -m pytest -v
.venv\Scripts\python.exe -m tests.eval_robustness
```

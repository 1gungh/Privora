import React, { useEffect, useState } from "react";
import { CheckCircle2, RefreshCw, Server, XCircle } from "lucide-react";
import { TechDetails } from "../components/Ui.jsx";
import { toolsApi } from "../api.js";

/** Penjelasan sederhana untuk setiap uji (nama teknis tetap ditampilkan kecil untuk laporan). */
function explain(r) {
  const n = r.name;
  if (n.includes("Completeness"))
    return {
      title: "Setiap kombinasi potongan yang cukup selalu bisa membuka file",
      what: "Kami mencoba semua kemungkinan gabungan potongan (misalnya setiap 3 dari 5 orang). Semuanya harus berhasil membuka file dengan isi yang persis sama.",
      result: `${r.subsets_passed} dari ${r.subsets_total} percobaan berhasil`,
      tech: "Combinatorial Threshold Completeness C(n,k) — skema 3-of-5, 2-of-4, 4-of-6",
    };
  if (n.includes("Below-Threshold"))
    return {
      title: "Potongan yang kurang tidak akan pernah bisa membuka file",
      what: "Kami mencoba membuka file hanya dengan 1 atau 2 potongan (kurang dari 3). Semuanya harus gagal dan tidak ada kunci yang bocor.",
      result: `${r.blocked_subsets} dari ${r.total_under_threshold} percobaan berhasil diblokir · ${r.false_key_recoveries} kebocoran kunci`,
      tech: "Below-Threshold Blocking (< k shares), uji kerahasiaan Shamir",
    };
  if (n.includes("VSS"))
    return {
      title: "Potongan palsu atau rusak langsung ketahuan",
      what: "Kami sengaja merusak dan memalsukan potongan kunci. Sistem harus mendeteksinya, melewatinya, dan tetap bisa membuka file jika potongan asli masih cukup.",
      result: [
        r.recovered_with_1_corrupt_of_4 && "tetap terbuka walau 1 potongan rusak",
        r.forged_commitment_detected && "potongan palsu terdeteksi",
        r.blocked_when_below_k_valid && "ditolak jika potongan asli kurang",
      ]
        .filter(Boolean)
        .join(" · "),
      tech: "Verifiable Secret Sharing (komitmen SHA-256) + checksum PRV2, fault tolerance",
    };
  if (n.includes("Tamper"))
    return {
      title: "File yang diubah sedikit saja akan ditolak",
      what: "Kami mengubah 1 bit pada isi file terkunci, nama file, dan pengaturannya. Sistem harus menolak membuka file yang sudah diutak-atik.",
      result: `${r.rejected} dari ${r.total_surfaces} jenis perubahan berhasil dideteksi`,
      tech: "AES-256-GCM authentication tag + AAD tamper rejection",
    };
  if (n.includes("Entropy"))
    return {
      title: "Isi file terkunci terlihat benar-benar acak",
      what: "File yang terkunci tidak boleh menyisakan pola apa pun yang bisa ditebak. Mengganti kunci sedikit saja harus mengubah sekitar separuh isi hasil penguncian.",
      result: `Tingkat keacakan ${((r.ciphertext_entropy_bits_per_byte / 8) * 100).toFixed(1)}% (ideal 100%) · isi berubah ${(r.key_1bit_avalanche_ratio * 100).toFixed(1)}% (ideal 50%)`,
      tech: "Shannon Entropy (bit/byte) & Strict Avalanche Criterion",
    };
  if (n.includes("Distributed"))
    return {
      title: "Tetap bisa dibuka walau 2 server mati, dan menolak orang asing",
      what: "Pada mode titip ke server, kami mematikan 2 server penyimpan. File tetap harus bisa dibuka. Orang tanpa potongan milik pemilik harus ditolak.",
      result: [
        r.recovered_with_2_nodes_offline && "terbuka walau 2 server mati",
        r.fail_closed_without_owner_proof && "orang asing ditolak",
        r.recovered_across_3_independent_nodes && "3 server terpisah cukup",
      ]
        .filter(Boolean)
        .join(" · "),
      tech: "Distributed custody 5 holders, node-offline fault tolerance & fail-closed",
    };
  if (n.includes("Throughput")) {
    const big = r.file_benchmarks?.[r.file_benchmarks.length - 1];
    return {
      title: "Proses mengunci dan membuka berlangsung cepat",
      what: "Kami mengukur waktu yang dibutuhkan untuk mengunci dan membuka file berbagai ukuran.",
      result: big ? `File ${big.payload_kb} KB dikunci dalam ${big.encrypt_ms} ms dan dibuka dalam ${big.decrypt_ms} ms` : "",
      tech: "Latency & throughput AES-256-GCM + Shamir GF(256)",
    };
  }
  return { title: n, what: "", result: "", tech: n };
}

export default function EvaluationLab() {
  const [data, setData] = useState(null);
  const [cluster, setCluster] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const run = async (quick) => {
    setLoading(true);
    setError("");
    try {
      setData(await toolsApi.evaluate(quick));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    run(true);
    toolsApi.cluster().then(setCluster).catch(() => null);
  }, []);

  const throughput = data?.results?.find((r) => r.name.includes("Throughput"));

  return (
    <div className="tool-shell">
      <div className="page-head">
        <h1>Hasil Uji Keamanan</h1>
        <p>Pengujian otomatis yang dijalankan langsung di sistem untuk membuktikan bahwa file dan potongan kunci Anda benar-benar aman.</p>
      </div>

      <div className="card">
        <div className="row-wrap" style={{ justifyContent: "space-between", marginBottom: 18 }}>
          {data ? (
            <div className={`score ${data.overall_passed ? "good" : "bad"}`}>
              <strong>{data.checks_passed}/{data.checks_total}</strong>
              <span>{data.overall_passed ? "Semua uji lolos" : "Ada uji yang gagal"}</span>
            </div>
          ) : (
            <span className="muted">{loading ? "Sedang menjalankan pengujian..." : ""}</span>
          )}
          <button type="button" className="btn btn-primary" disabled={loading} onClick={() => run(false)}>
            <RefreshCw size={15} className={loading ? "spin" : ""} /> {loading ? "Sedang menguji..." : "Jalankan ulang pengujian"}
          </button>
        </div>

        {error && <div className="alert err">{error}</div>}

        <div className="test-list">
          {data?.results.map((r, i) => {
            const e = explain(r);
            return (
              <div key={i} className="test-item">
                <div className={`test-icon ${r.passed ? "good" : "bad"}`}>
                  {r.passed ? <CheckCircle2 size={22} /> : <XCircle size={22} />}
                </div>
                <div style={{ flex: 1 }}>
                  <div className="row-wrap" style={{ justifyContent: "space-between" }}>
                    <strong className="test-title">{e.title}</strong>
                    <span className={`badge ${r.passed ? "ok" : "err"}`}>{r.passed ? "Lolos" : "Gagal"}</span>
                  </div>
                  <p className="test-what">{e.what}</p>
                  {e.result && <div className="test-result">Hasil: {e.result}</div>}
                  <details className="test-tech">
                    <summary>Nama uji (untuk laporan)</summary>
                    {e.tech}
                  </details>
                </div>
              </div>
            );
          })}
        </div>

        {throughput?.file_benchmarks && (
          <TechDetails title="Lihat tabel kecepatan lengkap">
            <table className="table">
              <thead>
                <tr>
                  <th>Ukuran file</th>
                  <th>Waktu mengunci</th>
                  <th>Waktu membuka</th>
                  <th>Kecepatan kunci</th>
                  <th>Kecepatan buka</th>
                </tr>
              </thead>
              <tbody>
                {throughput.file_benchmarks.map((b) => (
                  <tr key={b.payload_kb}>
                    <td>{b.payload_kb} KB</td>
                    <td>{b.encrypt_ms} ms</td>
                    <td>{b.decrypt_ms} ms</td>
                    <td>{b.encrypt_mb_s} MB/s</td>
                    <td>{b.decrypt_mb_s} MB/s</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TechDetails>
        )}
      </div>

      {cluster && (
        <div className="card" style={{ marginTop: 22 }}>
          <h2 className="section-title" style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Server size={20} /> Status tempat penyimpanan potongan kunci
          </h2>
          <p className="muted" style={{ marginTop: 0 }}>
            Dipakai saat Anda memilih “Titipkan ke server penyimpan”. Setiap potongan disimpan di tempat berbeda, tidak ada yang
            menumpuk di satu server.
          </p>
          <div className="node-grid">
            {cluster.nodes.map((node) => (
              <div key={node.custodian_id} className="node">
                <span className="share-badge">{node.share_index}</span>
                <div style={{ flex: 1 }}>
                  <strong>
                    {{ owner: "Pemilik file (Anda)", main: "Server Utama", legal: "Server Penyimpan A", dpo: "Server Penyimpan B", audit: "Server Penyimpan C" }[
                      node.custodian_id
                    ] || node.name}
                  </strong>
                  <div className="step-hint">Menyimpan potongan nomor {node.share_index}</div>
                </div>
                <span className={`badge ${node.online ? "ok" : "warn"}`}>{node.online ? "Aktif" : "Tidak aktif"}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

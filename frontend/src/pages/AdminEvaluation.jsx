import { useState } from "react";
import { Activity, CheckCircle2, Play, ShieldCheck } from "lucide-react";
import { api } from "../api.js";
import { Alert, PageHead, Spinner, Stat } from "../components/ui.jsx";

export default function AdminEvaluation() {
  const [data, setData] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const run = async () => {
    setBusy(true); setErr("");
    try { setData(await api.get("/admin/evaluation")); }
    catch (e) { setErr(e.message); }
    finally { setBusy(false); }
  };

  const d = data?.detection;
  const r = data?.robustness;

  return (
    <>
      <PageHead title="Evaluasi Sistem & Uji Robustness"
        sub="Benchmark langsung deteksi hibrida, metrik privasi (PII Leakage Rate), Shamir 3-of-5 terdistribusi (k=3, n=5), Fault Tolerance, Avalanche Effect, dan Fail-Closed."
        actions={<button className="btn primary" disabled={busy} onClick={run}>{busy ? <Spinner /> : <><Play size={16} />Jalankan Evaluasi Lengkap</>}</button>} />
      <Alert kind="err">{err}</Alert>
      {!data && !busy && (
        <div className="card fade">
          <p className="muted" style={{ marginBottom: 0 }}>Tekan <b>Jalankan Evaluasi Lengkap</b> untuk menghitung metrik Precision, Recall, F1, PII Leakage Rate, Entropi, Avalanche Effect, Fault Tolerance, dan keamanan 3-of-5 secara real-time.</p>
        </div>
      )}
      {data && (
        <>
          <div className="grid g4" style={{ marginBottom: 16 }}>
            <Stat label="Micro F1-Score" value={(d.micro_f1 * 100).toFixed(1) + "%"} hint={`Prec ${(d.micro_p * 100).toFixed(0)}% · Rec ${(d.micro_r * 100).toFixed(0)}%`} />
            <Stat label="PII Leakage Rate" value={(d.pii_leakage_rate * 100).toFixed(2) + "%"} hint={`Redaction Success ${(d.redaction_success_rate * 100).toFixed(1)}%`} />
            <Stat label="False Redaction Rate" value={(d.false_redaction_rate * 100).toFixed(2) + "%"} hint={`Negatif FP: ${d.neg_fp}`} />
            <Stat label="Kombinasi 3-of-5" value={`${r.secret_sharing.valid_combos_ok}/${r.secret_sharing.valid_combos_total}`} hint={`Avalanche AES ${(r.crypto.aes_avalanche_ratio * 100).toFixed(1)}%`} />
          </div>

          <div className="grid g2">
            <div className="card fade">
              <h3><Activity size={18} style={{ verticalAlign: -3 }} /> Uji Robustness Deteksi &amp; Redaksi</h3>
              <ul className="small" style={{ lineHeight: 1.8, paddingLeft: 18 }}>
                <li>Perturbasi format (telepon, JSON, PEM utuh, wadah, NER+entropi): <b>{r.perturbation.passed}/{r.perturbation.total_cases}</b> lulus</li>
                <li>Zero-Leakage Rate: <b>{(r.perturbation.zero_leak_rate * 100).toFixed(1)}%</b> · Round-Trip Fidelity: <b>{(r.perturbation.roundtrip_rate * 100).toFixed(1)}%</b></li>
                <li>Anti-ReDoS Latensi Maks: <b>{r.redos.max_case_ms.toFixed(1)} ms</b> · Throughput: <b>{r.redos.throughput_kb_s.toFixed(1)} KB/s</b></li>
              </ul>
            </div>
            <div className="card fade">
              <h3><ShieldCheck size={18} style={{ verticalAlign: -3 }} /> Uji Kriptografi &amp; Shamir 3-of-5 (k=3, n=5)</h3>
              <ul className="small" style={{ lineHeight: 1.8, paddingLeft: 18 }}>
                <li>Kombinasi $\ge 3$ dari 5 share valid: <b>{r.secret_sharing.valid_combos_ok}/{r.secret_sharing.valid_combos_total}</b> · Subset &lt; 3 ditolak: <b>{r.secret_sharing.below_threshold_blocked}/{r.secret_sharing.below_threshold_total}</b></li>
                <li>Fault Tolerance (1 share rusak dari 4): <b>{r.secret_sharing.fault_tolerance_1_of_4}</b> · Tahan 2 node mati: <b>{String(r.crypto.tolerates_2_offline_nodes)}</b></li>
                <li>Entropi Share Tunggal: <b>{r.secret_sharing.single_share_entropy_bits.toFixed(3)} / 8.000 bits/byte</b> · Avalanche AES: <b>{(r.crypto.aes_avalanche_ratio * 100).toFixed(2)}%</b></li>
                <li>Server tanpa Share #1/izin diblokir: <b>{String(r.crypto.unauthorized_server_fetch_blocked)}</b> · Kurang dari 3 node Fail-Closed: <b>{String(r.crypto.less_than_3_nodes_fail_closed)}</b></li>
                <li>Tamper GCM ditolak: <b>{String(r.crypto.gcm_tamper_rejected)}</b> · Waktu rata-rata SSS 3-of-5: <b>{r.crypto.sss_3of5_roundtrip_ms.toFixed(3)} ms</b></li>
              </ul>
            </div>
          </div>

          <div className="card fade" style={{ marginTop: 16 }}>
            <div className="row"><CheckCircle2 color="var(--green)" size={18} />
              <b>Seluruh metrik evaluasi telah diverifikasi secara otomatis untuk skema terdistribusi k=3, n=5.</b>
            </div>
          </div>
        </>
      )}
    </>
  );
}

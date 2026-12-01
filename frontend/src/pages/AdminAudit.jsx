import { useEffect, useState } from "react";
import { CheckCircle2, ShieldQuestion, XCircle } from "lucide-react";
import { api, fmtDate } from "../api.js";
import { Empty, Loading, PageHead } from "../components/ui.jsx";

export default function AdminAudit() {
  const [rows, setRows] = useState(null);
  const [prefix, setPrefix] = useState("");
  const [chain, setChain] = useState(null);
  const load = () => api.get("/admin/audit?limit=200" + (prefix ? `&action=${prefix}` : "")).then(setRows);
  useEffect(() => { load(); }, [prefix]);
  const verify = async () => setChain(await api.get("/admin/audit/verify"));
  return (
    <>
      <PageHead title="Audit log" sub="Catatan berantai-hash. Tidak memuat nilai sensitif — hanya jenis aksi, aktor, dan hitungan."
        actions={<button className="btn primary sm" onClick={verify}><ShieldQuestion size={16} />Verifikasi integritas</button>} />
      {chain && <div className={"alert " + (chain.valid ? "ok" : "err")}>{chain.valid ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
        <div>{chain.valid ? `Valid — ${chain.checked} entri konsisten.` : `RUSAK pada entri #${chain.broken_at} (setelah ${chain.checked} entri valid).`}</div></div>}
      <div className="tabs">{[["", "Semua"], ["auth", "Autentikasi"], ["document", "Dokumen"], ["recovery", "Pemulihan"], ["admin", "Admin"]].map(([v, l]) =>
        <div key={v} className={"tab" + (prefix === v ? " on" : "")} onClick={() => setPrefix(v)}>{l}</div>)}</div>
      {!rows ? <Loading /> : rows.length === 0 ? <div className="card"><Empty>Tidak ada entri.</Empty></div> : (
        <div className="table-wrap fade"><table>
          <thead><tr><th>#</th><th>Waktu</th><th>Aktor</th><th>Aksi</th><th>Target</th><th>Detail</th><th>Hash</th></tr></thead>
          <tbody>{rows.map((a) => (
            <tr key={a.id}><td className="muted">{a.id}</td><td className="muted" style={{ whiteSpace: "nowrap" }}>{fmtDate(a.ts)}</td><td>{a.actor}</td>
              <td className="mono">{a.action}</td><td className="mono muted">{a.target_type}{a.target_id ? `:${a.target_id.slice(0, 8)}` : ""}</td>
              <td className="mono muted" style={{ maxWidth: 260, wordBreak: "break-all" }}>{Object.keys(a.detail).length ? JSON.stringify(a.detail) : "—"}</td>
              <td className="mono muted">{a.hash}</td></tr>))}</tbody>
        </table></div>)}
    </>
  );
}

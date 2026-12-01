import { useEffect, useState } from "react";
import { Check, X } from "lucide-react";
import { api, fmtDate } from "../api.js";
import { Alert, Empty, Loading, PageHead, StatusBadge } from "../components/ui.jsx";

export default function AdminRecovery() {
  const [rows, setRows] = useState(null);
  const [notes, setNotes] = useState({});
  const [filter, setFilter] = useState("pending");
  const [err, setErr] = useState("");
  const load = () => api.get("/admin/recovery" + (filter ? `?status=${filter}` : "")).then(setRows);
  useEffect(() => { load(); }, [filter]);
  const decide = async (r, approve) => { setErr(""); try { await api.post(`/admin/recovery/${r.id}/decide`, { approve, note: notes[r.id] || "" }); load(); } catch (e) { setErr(e.message); } };
  return (
    <>
      <PageHead title="Antrean pemulihan" sub="Persetujuan Anda mengaktifkan share server + escrow untuk SATU kali pemulihan (berlaku 24 jam). Verifikasi identitas pemohon di luar sistem sebelum menyetujui." />
      <div className="tabs">{[["pending", "Menunggu"], ["approved", "Disetujui"], ["used", "Terpakai"], ["rejected", "Ditolak"], ["", "Semua"]].map(([v, l]) => <div key={v} className={"tab" + (filter === v ? " on" : "")} onClick={() => setFilter(v)}>{l}</div>)}</div>
      <Alert kind="err">{err}</Alert>
      {!rows ? <Loading /> : rows.length === 0 ? <div className="card"><Empty>Tidak ada permintaan.</Empty></div> : rows.map((r) => (
        <div className="card fade" key={r.id} style={{ marginBottom: 12 }}>
          <div className="row between"><div><b>{r.user_name}</b> <span className="muted">· {r.user_email}</span></div><StatusBadge status={r.status} /></div>
          <div className="small muted" style={{ margin: "4px 0 10px" }}>Dokumen: {r.filename} · diajukan {fmtDate(r.created_at)}</div>
          <p style={{ marginBottom: 12 }}>“{r.reason}”</p>
          {r.status === "pending" ? (
            <div className="row"><input type="text" placeholder="Catatan (opsional)" style={{ maxWidth: 340 }} value={notes[r.id] || ""} onChange={(e) => setNotes({ ...notes, [r.id]: e.target.value })} />
              <button className="btn primary sm" onClick={() => decide(r, true)}><Check size={15} />Setujui</button>
              <button className="btn danger sm" onClick={() => decide(r, false)}><X size={15} />Tolak</button></div>
          ) : r.admin_note && <div className="small muted">Catatan: {r.admin_note}</div>}
        </div>))}
    </>
  );
}

import { useEffect, useState } from "react";
import { useLocation } from "react-router-dom";
import { api, fmtDate } from "../api.js";
import { Alert, Empty, Loading, PageHead, StatusBadge } from "../components/ui.jsx";

export default function Recovery() {
  const { state } = useLocation();
  const [reqs, setReqs] = useState(null);
  const [docs, setDocs] = useState([]);
  const [docId, setDocId] = useState(state?.docId || "");
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  const [ok, setOk] = useState("");

  const load = () => Promise.all([api.get("/recovery"), api.get("/documents")]).then(([r, d]) => {
    setReqs(r); const p = d.filter((x) => x.status === "protected"); setDocs(p); if (!docId && p[0]) setDocId(p[0].id);
  });
  useEffect(() => { load(); }, []);

  const submit = async () => {
    setErr(""); setOk("");
    try { await api.post("/recovery", { document_id: docId, reason }); setReason(""); setOk("Permintaan terkirim. Admin akan meninjau."); load(); }
    catch (e) { setErr(e.message); }
  };
  if (!reqs) return <Loading />;
  return (
    <>
      <PageHead title="Permintaan pemulihan" sub="Kehilangan recovery kit? Admin dapat membuka kunci lewat share server + escrow — hanya setelah menyetujui, dan tercatat di audit log." />
      <div className="review-grid">
        <div className="card fade">
          <h3>Ajukan permintaan baru</h3>
          {docs.length === 0 ? <Empty>Belum ada dokumen terlindungi.</Empty> : <>
            <label className="field"><span>Dokumen</span><select value={docId} onChange={(e) => setDocId(e.target.value)}>{docs.map((d) => <option key={d.id} value={d.id}>{d.filename}</option>)}</select></label>
            <label className="field"><span>Alasan (min. 10 karakter)</span><textarea style={{ minHeight: 90, fontFamily: "var(--font)" }} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
            <Alert kind="err">{err}</Alert><Alert kind="ok">{ok}</Alert>
            <button className="btn primary" disabled={reason.trim().length < 10} onClick={submit}>Kirim permintaan</button></>}
        </div>
        <div className="card fade">
          <h3>Riwayat</h3>
          {reqs.length === 0 ? <Empty>Belum ada permintaan.</Empty> : reqs.map((r) => (
            <div key={r.id} style={{ padding: "12px 0", borderBottom: "1px solid var(--line)" }}>
              <div className="row between"><b>{r.filename}</b><StatusBadge status={r.status} /></div>
              <div className="small muted">{fmtDate(r.created_at)} · {r.reason}</div>
              {r.admin_note && <div className="small">Catatan admin: {r.admin_note}</div>}
              {r.status === "approved" && <div className="small" style={{ color: "var(--green)" }}>Gunakan di menu “Pulihkan data” sebelum {fmtDate(r.expires_at)}.</div>}
            </div>))}
        </div>
      </div>
    </>
  );
}

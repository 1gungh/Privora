import { useEffect, useState } from "react";
import { useLocation } from "react-router-dom";
import { Copy, Undo2 } from "lucide-react";
import { api } from "../api.js";
import { Alert, Loading, PageHead, Spinner } from "../components/ui.jsx";

export default function Restore() {
  const { state } = useLocation();
  const [docs, setDocs] = useState(null);
  const [reqs, setReqs] = useState([]);
  const [docId, setDocId] = useState(state?.docId || "");
  const [text, setText] = useState("");
  const [shares, setShares] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [reqId, setReqId] = useState("");
  const [out, setOut] = useState(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    Promise.all([api.get("/documents"), api.get("/recovery")]).then(([d, r]) => {
      const prot = d.filter((x) => x.status === "protected");
      setDocs(prot); setReqs(r.filter((x) => x.status === "approved"));
      if (!docId && prot[0]) setDocId(prot[0].id);
    });
  }, []);
  const selectedDoc = docs?.find((d) => d.id === docId);
  const approved = reqs.filter((r) => r.document_id === docId);

  const run = async () => {
    setBusy(true); setErr(""); setOut(null);
    try {
      const shareList = shares.split(/\s+/).filter(Boolean);
      const body = {
        text,
        shares: shareList,
        recovery_passphrase: passphrase.trim() ? passphrase.trim() : null,
        recovery_request_id: reqId || null,
      };
      setOut(await api.post(`/documents/${docId}/restore`, body));
    } catch (e) { setErr(e.message); } finally { setBusy(false); }
  };

  if (!docs) return <Loading />;
  return (
    <>
      <PageHead title="Pulihkan data asli (3-of-5)" sub="Cukup 3 dari 5 share kustodian aktif (k=3, n=5): mis. Share #1 Pemilik + Server Utama (#2) + salah satu Server Kustodian (#3 Legal / #4 DPO / #5 Audit), atau persetujuan darurat bila Share #1 hilang." />
      {docs.length === 0 ? <Alert kind="info">Belum ada dokumen terlindungi.</Alert> : (
        <div className="review-grid">
          <div className="card fade">
            <label className="field"><span>Dokumen sumber</span>
              <select value={docId} onChange={(e) => { setDocId(e.target.value); setReqId(""); }}>
                {docs.map((d) => <option key={d.id} value={d.id}>{d.filename}</option>)}</select></label>
            <label className="field"><span>Teks dengan placeholder, mis. [EMAIL_001]</span>
              <textarea value={text} onChange={(e) => setText(e.target.value)} placeholder="Halo [PERSON_CONTEXT_001], …" /></label>
          </div>
          <div className="card fade">
            <h3>Otorisasi 3-of-5 Kustodian</h3>
            {selectedDoc?.crypto?.require_custodian_approval && (
              <Alert kind="warn">Dokumen ini mengaktifkan <b>Governance Lock</b>: wajib memilih persetujuan Admin/Audit untuk membuka kunci rilis.</Alert>
            )}
            {approved.length > 0 && (
              <label className="field"><span>Otorisasi Pemulihan Terotorisasi (sekali pakai, juga berlaku bila Share #1 hilang)</span>
                <select value={reqId} onChange={(e) => setReqId(e.target.value)}>
                  <option value="">— tanpa persetujuan tambahan —</option>
                  {approved.map((r) => <option key={r.id} value={r.id}>Disetujui · berlaku s/d {new Date(r.expires_at + (r.expires_at.endsWith("Z") ? "" : "Z")).toLocaleString("id-ID")}</option>)}
                </select></label>)}
            <label className="field">
              <span>Share #1 dari Recovery Kit Anda (<code>PRV2.…</code>)</span>
              <textarea value={shares} onChange={(e) => setShares(e.target.value)}
                placeholder={"PRV2.xxxxxxxx.1.…"} style={{ minHeight: 90 }} />
            </label>
            {selectedDoc?.crypto?.has_passphrase_backup && (
              <label className="field">
                <span>Atau Passphrase Cadangan Share #1 (jika file PRV2 tidak tersedia)</span>
                <input type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} placeholder="Passphrase pemilik dokumen" />
              </label>
            )}
            <Alert kind="err">{err}</Alert>
            <button className="btn primary block" disabled={busy || !text.trim() || (!shares.trim() && !passphrase.trim() && !reqId)} onClick={run}>
              {busy ? <Spinner /> : <><Undo2 size={17} />Kumpulkan 3 dari 5 Share &amp; Pulihkan</>}
            </button>
          </div>
          {out && (
            <div className="card fade" style={{ gridColumn: "1 / -1" }}>
              <div className="row between"><h3>Hasil pemulihan · {out.restored} placeholder dikembalikan {out.custodians_verified ? `(${out.custodians_verified}/5 kustodian terverifikasi)` : ""}</h3>
                <button className="btn sm" onClick={() => navigator.clipboard.writeText(out.text)}><Copy size={15} />Salin</button></div>
              {out.warnings?.length > 0 && <Alert kind="warn">{out.warnings.join(" ")}</Alert>}
              {out.unknown_placeholders.length > 0 && <Alert kind="warn">Placeholder tidak dikenal (dibiarkan): {out.unknown_placeholders.join(", ")}</Alert>}
              <div className="doc-view">{out.text}</div>
            </div>)}
        </div>)}
    </>
  );
}

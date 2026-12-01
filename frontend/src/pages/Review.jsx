import { useEffect, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { api } from "../api.js";
import { Alert, Empty, Loading, PageHead, RiskBadge, Spinner } from "../components/ui.jsx";

export default function Review() {
  const { id } = useParams();
  const nav = useNavigate();
  const [doc, setDoc] = useState(null);
  const [sel, setSel] = useState(new Set());
  const [propagate, setPropagate] = useState(true);
  const [requireApproval, setRequireApproval] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.get(`/documents/${id}/review`).then((d) => {
      setDoc(d);
      setSel(new Set(d.detections.filter((x) => x.confidence >= 0.5).map((x) => x.id)));
    }).catch((e) => setErr(e.message));
  }, [id]);

  const toggle = (i) => setSel((s) => { const x = new Set(s); x.has(i) ? x.delete(i) : x.add(i); return x; });
  const selectBy = (fn) => setSel(new Set(doc.detections.filter(fn).map((d) => d.id)));

  const segments = useMemo(() => {
    if (!doc) return [];
    const out = []; let cur = 0;
    for (const d of doc.detections) {
      if (d.start > cur) out.push({ t: doc.text.slice(cur, d.start) });
      out.push({ d, t: doc.text.slice(d.start, d.end) });
      cur = d.end;
    }
    if (cur < doc.text.length) out.push({ t: doc.text.slice(cur) });
    return out;
  }, [doc]);

  const protect = async (protectAll = false) => {
    setBusy(true); setErr("");
    try {
      const payload = {
        selected_ids: protectAll ? [] : [...sel],
        propagate,
        protect_all: protectAll,
        require_custodian_approval: requireApproval,
        recovery_passphrase: passphrase.trim() ? passphrase.trim() : null,
      };
      const res = await api.post(`/documents/${id}/protect`, payload);
      nav(`/app/documents/${id}`, { state: { fresh: res } });
    } catch (e) { setErr(e.message); setBusy(false); }
  };

  if (!doc && !err) return <Loading />;
  if (!doc) return <Alert kind="err">{err}</Alert>;
  return (
    <>
      <PageHead title="Review temuan" sub={`${doc.filename} · ${doc.detections.length} temuan · setiap item terpilih diganti placeholder sesuai jenis entitasnya`}
        actions={
          <div className="row" style={{ gap: 8 }}>
            {doc.detections.length > 0 && sel.size < doc.detections.length && (
              <button className="btn" disabled={busy} onClick={() => protect(true)}>Lindungi semua ({doc.detections.length})</button>
            )}
            <button className="btn primary" disabled={busy || sel.size === 0} onClick={() => protect(false)}>
              {busy ? <Spinner /> : <><ShieldCheck size={17} />Lindungi {sel.size} temuan</>}
            </button>
          </div>
        } />
      <Alert kind="err">{err}</Alert>
      <div className="review-grid">
        <div className="card fade">
          <h3>Dokumen</h3>
          <div className="doc-view">
            {segments.map((s, i) => s.d ? (
              <span key={i} className={`hl ${s.d.risk}${sel.has(s.d.id) ? "" : " off"}`} title={`${s.d.label} · [${s.d.entity_type}_…] · ${s.d.risk}`} onClick={() => toggle(s.d.id)}>{s.t}</span>
            ) : <span key={i}>{s.t}</span>)}
          </div>
        </div>
        <div className="card fade">
          <h3>Temuan &amp; Opsi 3-of-5</h3>
          <div className="row" style={{ marginBottom: 10, gap: 6 }}>
            <button className="btn sm" onClick={() => selectBy(() => true)}>Semua</button>
            <button className="btn sm" onClick={() => selectBy((d) => d.risk === "CRITICAL" || d.risk === "HIGH")}>Risiko tinggi</button>
            <button className="btn sm" onClick={() => setSel(new Set())}>Kosongkan</button>
          </div>
          <label className="check" style={{ marginBottom: 8 }}>
            <input type="checkbox" checked={propagate} onChange={(e) => setPropagate(e.target.checked)} />
            <span>Samarkan <b>semua kemunculan</b> nilai yang sama</span>
          </label>
          <label className="check" style={{ marginBottom: 10 }}>
            <input type="checkbox" checked={requireApproval} onChange={(e) => setRequireApproval(e.target.checked)} />
            <span><b>Governance Lock</b>: wajibkan persetujuan Admin/Audit untuk Share #5 saat pemulihan</span>
          </label>
          <label className="field" style={{ marginBottom: 12 }}>
            <span className="small muted">Passphrase cadangan Share #1 (opsional, min. 6 karakter)</span>
            <input type="password" placeholder="Kosongkan jika hanya memakai file Recovery Kit" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} />
          </label>
          <div className="list-scroll">
            {doc.detections.length === 0 && <Empty>Tidak ada temuan. Ini bukan jaminan dokumen bebas data sensitif.</Empty>}
            {doc.detections.map((d) => (
              <div key={d.id} className={"finding" + (sel.has(d.id) ? "" : " off")} onClick={() => toggle(d.id)}>
                <input type="checkbox" checked={sel.has(d.id)} readOnly style={{ marginTop: 3 }} />
                <div className="grow" style={{ minWidth: 0 }}>
                  <div className="row between" style={{ gap: 6 }}>
                    <b style={{ fontSize: 13.5 }}>{d.label} <span className="mono muted" style={{ fontSize: 11.5 }}>[{d.entity_type}_…]</span></b>
                    <RiskBadge risk={d.risk} />
                  </div>
                  <div className="val">{d.value}</div>
                  <div className="small muted">{d.source} · keyakinan {Math.round(d.confidence * 100)}%{d.note ? ` · ${d.note}` : ""}</div>
                </div>
              </div>
            ))}
          </div>
          <p className="small muted" style={{ marginTop: 12, marginBottom: 0 }}>Mapping asli dienkripsi AES-256-GCM dan kuncinya dipecah <b>Shamir 3-of-5 VSS (k=3, n=5)</b> ke 5 kustodian terpisah (1 share per pihak, tanpa sisa di admin).</p>
        </div>
      </div>
    </>
  );
}

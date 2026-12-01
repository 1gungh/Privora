import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import { CheckCircle2, Copy, Download, FileText, KeyRound, LifeBuoy, ShieldCheck, Trash2, Undo2 } from "lucide-react";
import { api, downloadFile, fmtDate, saveBlob } from "../api.js";
import { Alert, Loading, PageHead, Stat, StatusBadge } from "../components/ui.jsx";

export default function DocumentDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const { state } = useLocation();
  const fresh = state?.fresh;
  const [doc, setDoc] = useState(null);
  const [err, setErr] = useState("");
  const [copied, setCopied] = useState(false);
  const [testShare, setTestShare] = useState("");
  const [verifyRes, setVerifyRes] = useState(null);

  useEffect(() => {
    api.get(`/documents/${id}/protected`).then(setDoc).catch(async (e) => {
      if (e.status === 409) { try { setDoc(await api.get(`/documents/${id}`)); } catch (x) { setErr(x.message); } } else setErr(e.message);
    });
  }, [id]);

  if (!doc && !err) return <Loading />;
  if (!doc) return <Alert kind="err">{err}</Alert>;
  const base = doc.filename.replace(/\.[^.]+$/, "");
  const kit = fresh?.recovery_kit;
  const downloadKit = () => saveBlob(new Blob([JSON.stringify(kit, null, 2)], { type: "application/json" }), `privora_recovery_kit_${doc.id.slice(0, 8)}.json`);
  const copyKit = async () => { await navigator.clipboard.writeText(kit.shares.join("\n")); setCopied(true); setTimeout(() => setCopied(false), 1800); };
  const remove = async () => { if (confirm("Hapus dokumen ini beserta seluruh share kustodiannya? Data asli tidak akan bisa dipulihkan lagi.")) { await api.del(`/documents/${id}`); nav("/app/documents"); } };
  const verify = async () => {
    if (!testShare.trim()) return;
    try { setVerifyRes(await api.post(`/documents/${id}/verify-share`, { share: testShare.trim() })); }
    catch (e) { setVerifyRes({ valid: false, detail: e.message }); }
  };

  const c = doc.crypto;
  return (
    <>
      <PageHead title={doc.filename} sub={<><StatusBadge status={doc.status} /> &nbsp;{fmtDate(doc.created_at)}</>}
        actions={<button className="btn danger sm" onClick={remove}><Trash2 size={15} />Hapus</button>} />
      {doc.status !== "protected" ? (
        <Alert kind="warn">Dokumen ini belum diproteksi atau sesi review-nya kedaluwarsa. <Link to="/app/scan" className="grad-text">Pindai ulang</Link>.</Alert>
      ) : (
        <>
          {kit && (
            <div className="kit fade" style={{ marginBottom: 16 }}>
              <h3>🔑 Share #1 Pemilik Dokumen (3-of-5 Shamir VSS · k=3, n=5) — simpan sekarang</h3>
              <p className="muted small">
                Share ini hanya ditampilkan <b>sekali</b> dan tidak disimpan di server mana pun. Ke-4 share lainnya disebar <b>1 share per kustodian</b> ke Main Server (#2), Legal (#3), DPO (#4), dan Audit (#5) — tidak ada sisa share ditumpuk di admin. Cukup <b>3 dari 5</b> share aktif untuk memulihkan data asli.
              </p>
              {kit.shares.map((s, i) => <div className="share-box" key={i}>{s}</div>)}
              <div className="row"><button className="btn primary sm" onClick={downloadKit}><Download size={15} />Unduh kit (JSON)</button>
                <button className="btn sm" onClick={copyKit}><Copy size={15} />{copied ? "Tersalin ✓" : "Salin share"}</button></div>
            </div>
          )}
          {fresh && Object.keys(fresh.residual || {}).length > 0 && (
            <Alert kind="warn">Peringatan: nilai yang sama dengan yang Anda samarkan masih muncul di teks untuk jenis <b>{Object.keys(fresh.residual).join(", ")}</b> karena opsi “semua kemunculan” dimatikan.</Alert>)}
          <div className="grid g3" style={{ marginBottom: 16 }}>
            <Stat label="Placeholder unik" value={doc.placeholder_count} />
            <Stat label="Rentang disamarkan" value={doc.replaced_spans} />
            <Stat label="Temuan awal" value={doc.findings} />
          </div>
          {c && (
            <div className="card fade" style={{ marginBottom: 16 }}>
              <div className="row between" style={{ marginBottom: 10 }}>
                <h3><ShieldCheck size={18} style={{ verticalAlign: -3 }} /> Arsitektur 3-of-5 Terdistribusi (1 Share/Kustodian)</h3>
                <div className="row" style={{ gap: 6 }}>
                  <span className="badge ok">{c.cipher} · {c.scheme} ({c.threshold}/{c.total_shares})</span>
                  {c.require_custodian_approval && <span className="badge HIGH">Governance Lock</span>}
                  {c.has_passphrase_backup && <span className="badge ok">Cadangan Passphrase</span>}
                </div>
              </div>
              <div className="small muted" style={{ marginBottom: 10 }}>
                KDF: <code>{c.kdf}</code>
                {c.redacted_sha256_prefix && <> · Integritas AAD: <code>{c.redacted_sha256_prefix}…</code></>}
                {c.dek_check_prefix && <> · Komitmen DEK: <code>{c.dek_check_prefix}…</code></>}
              </div>
              <div className="grid g2" style={{ gap: 8, marginBottom: 12 }}>
                {Object.entries(c.custodians || {}).map(([x, desc]) => (
                  <div key={x} className="small" style={{ padding: "8px 10px", border: "1px solid var(--line)", borderRadius: 8 }}>
                    <b>Share #{x}:</b> <span className="muted">{desc}</span>
                  </div>
                ))}
              </div>
              <div className="row" style={{ gap: 8 }}>
                <input type="text" placeholder="Uji validitas Share #1 (PRV2.…) terhadap komitmen VSS dokumen…" value={testShare}
                  onChange={(e) => setTestShare(e.target.value)} style={{ flex: 1, fontFamily: "var(--mono)", fontSize: 12.5 }} />
                <button className="btn sm" onClick={verify}><KeyRound size={14} />Verifikasi share</button>
              </div>
              {verifyRes && (
                <div style={{ marginTop: 10 }}>
                  <Alert kind={verifyRes.valid ? "ok" : "err"}>
                    {verifyRes.valid ? <><CheckCircle2 size={14} style={{ verticalAlign: -2 }} /> Share #{verifyRes.share_x} ({verifyRes.custodian}): {verifyRes.detail}</> : verifyRes.detail}
                  </Alert>
                </div>
              )}
            </div>
          )}
          <div className="card fade">
            <div className="row between"><h3><FileText size={18} style={{ verticalAlign: -3 }} /> Dokumen terlindungi</h3>
              <div className="row">
                <button className="btn sm" onClick={() => downloadFile(`/documents/${id}/protected?format=txt`, `protected_${base}.txt`)}><Download size={15} />TXT</button>
                <button className="btn sm" onClick={() => downloadFile(`/documents/${id}/protected?format=docx`, `protected_${base}.docx`)}><Download size={15} />DOCX</button>
              </div></div>
            <div className="doc-view">{doc.redacted_text}</div>
            <p className="small muted" style={{ margin: "12px 0 0" }}>Output berupa teks polos; tata letak/gambar PDF &amp; DOCX asli tidak dipertahankan.</p>
          </div>
          <div className="row" style={{ marginTop: 16 }}>
            <Link to="/app/restore" state={{ docId: id }} className="btn"><Undo2 size={16} />Pulihkan data asli</Link>
            <Link to="/app/recovery" state={{ docId: id }} className="btn"><LifeBuoy size={16} />Ajukan otorisasi Kustodian Audit</Link>
          </div>
        </>
      )}
    </>
  );
}

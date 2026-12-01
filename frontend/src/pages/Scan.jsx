import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { FileUp, ScanSearch } from "lucide-react";
import { api } from "../api.js";
import { Alert, PageHead, RiskBadge, Spinner } from "../components/ui.jsx";

export default function Scan() {
  const nav = useNavigate();
  const input = useRef();
  const [meta, setMeta] = useState(null);
  const [mode, setMode] = useState("file");
  const [file, setFile] = useState(null);
  const [text, setText] = useState("");
  const [cats, setCats] = useState(new Set());
  const [over, setOver] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => { api.get("/meta").then((m) => { setMeta(m); setCats(new Set(m.categories.map((c) => c.name))); }); }, []);
  const toggle = (n) => setCats((s) => { const x = new Set(s); x.has(n) ? x.delete(n) : x.add(n); return x; });

  const submit = async () => {
    setBusy(true); setErr("");
    const form = new FormData();
    if (mode === "file" && file) form.append("file", file); else form.append("text", text);
    form.append("categories", [...cats].join("|"));
    try {
      const doc = await api.upload("/documents/scan", form);
      nav(`/app/documents/${doc.id}/review`);
    } catch (e) { setErr(e.message); } finally { setBusy(false); }
  };
  const ready = (mode === "file" ? !!file : text.trim().length > 0) && cats.size > 0;

  return (
    <>
      <PageHead title="Pindai dokumen" sub="Unggah file atau tempel teks. Anda akan meninjau semua temuan sebelum apa pun disamarkan." />
      <div className="review-grid">
        <div className="card fade">
          <div className="tabs">
            <div className={"tab" + (mode === "file" ? " on" : "")} onClick={() => setMode("file")}>Unggah file</div>
            <div className={"tab" + (mode === "text" ? " on" : "")} onClick={() => setMode("text")}>Tempel teks</div>
          </div>
          {mode === "file" ? (
            <div className={"drop" + (over ? " over" : "")} onClick={() => input.current.click()}
              onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
              onDrop={(e) => { e.preventDefault(); setOver(false); setFile(e.dataTransfer.files[0] || null); }}>
              <FileUp size={34} style={{ color: "var(--cyan)" }} />
              <h3 style={{ marginTop: 10 }}>{file ? file.name : "Seret file ke sini atau klik untuk memilih"}</h3>
              <div className="muted small">TXT, PDF (berbasis teks), DOCX, CSV · maks. {meta?.max_upload_mb ?? 10} MB</div>
              <input ref={input} type="file" hidden accept=".txt,.pdf,.docx,.csv" onChange={(e) => setFile(e.target.files[0] || null)} />
            </div>
          ) : (
            <textarea style={{ minHeight: 260 }} placeholder="Tempel teks yang ingin diperiksa…" value={text} onChange={(e) => setText(e.target.value)} />
          )}
          <Alert kind="warn"><span className="small">Teks sumber dienkripsi sementara di server (maks. {meta?.source_ttl_minutes ?? 60} menit) dan <b>dihapus</b> setelah Anda menekan “Lindungi”. Gunakan dokumen sintetis untuk uji coba.</span></Alert>
          <Alert kind="err">{err}</Alert>
          <button className="btn primary lg" disabled={!ready || busy} onClick={submit}>{busy ? <Spinner /> : <><ScanSearch size={18} />Mulai analisis</>}</button>
        </div>
        <div className="card fade">
          <h3>Kategori yang dianalisis</h3>
          <div className="list-scroll">
            {meta?.categories.map((c) => (
              <label key={c.name} className="check" style={{ padding: "7px 0", alignItems: "flex-start" }}>
                <input type="checkbox" checked={cats.has(c.name)} onChange={() => toggle(c.name)} style={{ marginTop: 4 }} />
                <div><div style={{ fontWeight: 500 }}>{c.name}</div>
                  <div className="small muted">{c.types.map((t) => t.label).join(", ")}</div></div>
              </label>
            ))}
          </div>
          <div className="row" style={{ marginTop: 12 }}><span className="small muted">Risiko:</span>{["CRITICAL", "HIGH", "MEDIUM"].map((r) => <RiskBadge key={r} risk={r} />)}</div>
        </div>
      </div>
    </>
  );
}

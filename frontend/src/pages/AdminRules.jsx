import { useEffect, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { api } from "../api.js";
import { Alert, Empty, Loading, PageHead, RiskBadge } from "../components/ui.jsx";

export default function AdminRules() {
  const [rules, setRules] = useState(null);
  const [f, setF] = useState({ name: "", pattern: "", risk: "HIGH", enabled: true });
  const [err, setErr] = useState("");
  const load = () => api.get("/admin/rules").then(setRules);
  useEffect(() => { load(); }, []);
  const add = async (e) => { e.preventDefault(); setErr(""); try { await api.post("/admin/rules", f); setF({ name: "", pattern: "", risk: "HIGH", enabled: true }); load(); } catch (x) { setErr(x.message); } };
  const toggle = async (r) => { await api.put(`/admin/rules/${r.id}`, { name: r.name, pattern: r.pattern, risk: r.risk, enabled: !r.enabled }); load(); };
  const del = async (r) => { if (confirm(`Hapus aturan "${r.name}"?`)) { await api.del(`/admin/rules/${r.id}`); load(); } };
  return (
    <>
      <PageHead title="Aturan deteksi kustom" sub="Tambahkan pola regex organisasi (mis. kode proyek internal). Berlaku untuk semua pindaian baru." />
      <div className="review-grid">
        <div className="card fade">
          <h3>Daftar aturan</h3>
          {!rules ? <Loading /> : rules.length === 0 ? <Empty>Belum ada aturan.</Empty> : rules.map((r) => (
            <div key={r.id} className="row between" style={{ padding: "12px 0", borderBottom: "1px solid var(--line)", opacity: r.enabled ? 1 : .5 }}>
              <div style={{ minWidth: 0 }}><b>{r.name}</b> <RiskBadge risk={r.risk} /><div className="mono muted" style={{ wordBreak: "break-all" }}>{r.pattern}</div></div>
              <div className="row" style={{ gap: 6 }}><button className="btn sm" onClick={() => toggle(r)}>{r.enabled ? "Matikan" : "Aktifkan"}</button>
                <button className="btn danger sm" onClick={() => del(r)}><Trash2 size={14} /></button></div>
            </div>))}
        </div>
        <form className="card fade" onSubmit={add}>
          <h3>Aturan baru</h3>
          <label className="field"><span>Nama</span><input type="text" required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Kode proyek" /></label>
          <label className="field"><span>Pola regex (Python)</span><input type="text" required value={f.pattern} onChange={(e) => setF({ ...f, pattern: e.target.value })} placeholder="PRJ-\d{4}" style={{ fontFamily: "var(--mono)" }} /></label>
          <label className="field"><span>Tingkat risiko</span><select value={f.risk} onChange={(e) => setF({ ...f, risk: e.target.value })}>{["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((r) => <option key={r}>{r}</option>)}</select></label>
          <Alert kind="err">{err}</Alert>
          <button className="btn primary block"><Plus size={16} />Tambah aturan</button>
          <p className="small muted" style={{ marginTop: 12, marginBottom: 0 }}>Pola dengan kuantor bersarang (mis. <code>(a+)+</code>) ditolak untuk mencegah pemindaian macet.</p>
        </form>
      </div>
    </>
  );
}

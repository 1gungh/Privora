import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { FileSearch, ShieldCheck } from "lucide-react";
import { api, fmtDate } from "../api.js";
import { Bars, Empty, Loading, PageHead, RiskBadge, Stat, StatusBadge } from "../components/ui.jsx";
import { useAuth } from "../auth.jsx";

export default function Dashboard() {
  const { user } = useAuth();
  const [s, setS] = useState(null);
  useEffect(() => { api.get("/stats/me").then(setS); }, []);
  if (!s) return <Loading />;
  const types = Object.entries(s.by_type).map(([type, count]) => ({ type, count, label: s.labels[type] })).sort((a, b) => b.count - a.count).slice(0, 8);
  return (
    <>
      <PageHead title={`Halo, ${user.name.split(" ")[0]} 👋`} sub="Ringkasan aktivitas perlindungan data Anda."
        actions={<Link to="/app/scan" className="btn primary"><FileSearch size={17} />Pindai dokumen baru</Link>} />
      <div className="grid g4">
        <Stat label="Dokumen dipindai" value={s.documents} />
        <Stat label="Dokumen terlindungi" value={s.protected} />
        <Stat label="Temuan sensitif" value={s.findings} />
        <Stat label="Placeholder dibuat" value={s.placeholders} hint={s.open_recovery ? `${s.open_recovery} permintaan pemulihan aktif` : null} />
      </div>
      <div className="grid g2" style={{ marginTop: 16 }}>
        <div className="card fade"><h3>Jenis data yang paling sering ditemukan</h3><Bars data={types} /></div>
        <div className="card fade">
          <h3>Dokumen terbaru</h3>
          {s.recent.length === 0 ? <Empty><ShieldCheck size={30} /><p>Belum ada dokumen. Mulai dengan memindai satu file.</p></Empty> :
            s.recent.map((d) => (
              <Link key={d.id} to={d.status === "scanned" ? `/app/documents/${d.id}/review` : `/app/documents/${d.id}`} className="row between" style={{ padding: "10px 0", borderBottom: "1px solid var(--line)" }}>
                <div><div style={{ fontWeight: 600 }}>{d.filename}</div><div className="small muted">{fmtDate(d.created_at)} · {d.findings} temuan</div></div>
                <StatusBadge status={d.status} />
              </Link>))}
        </div>
      </div>
      <div className="card fade" style={{ marginTop: 16 }}>
        <h3>Sebaran tingkat risiko</h3>
        <div className="row">{["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((r) => <div key={r} className="row" style={{ gap: 8 }}><RiskBadge risk={r} /><b>{s.by_risk[r] || 0}</b></div>)}</div>
      </div>
    </>
  );
}

import { useEffect, useState } from "react";
import { CheckCircle2, KeyRound, Server, XCircle } from "lucide-react";
import { api } from "../api.js";
import { Bars, Loading, PageHead, RiskBadge, Stat } from "../components/ui.jsx";

export default function AdminOverview() {
  const [o, setO] = useState(null);
  useEffect(() => { api.get("/admin/overview").then(setO); }, []);
  if (!o) return <Loading />;
  const max = Math.max(1, ...o.per_day.map((d) => d.count));
  return (
    <>
      <PageHead title="Ringkasan sistem" sub="Statistik agregat dan status klaster 3-of-5 (1 share/kustodian). Admin tidak pernah melihat isi dokumen pengguna." />
      <div className="grid g4">
        <Stat label="Pengguna" value={o.users} hint={`${o.active_users} aktif · ${o.admins} admin`} />
        <Stat label="Dokumen" value={o.documents} hint={`${o.protected} terlindungi`} />
        <Stat label="Temuan sensitif" value={o.findings} />
        <Stat label="Pemulihan menunggu" value={o.pending_recovery} />
      </div>
      <div className="grid g2" style={{ marginTop: 16 }}>
        <div className="card fade"><h3>Dokumen dipindai — 14 hari</h3>
          <div className="chart">{o.per_day.map((d) => <div key={d.day} title={`${d.day}: ${d.count}`} style={{ height: `${(d.count / max) * 100}%` }} />)}</div>
          <div className="chart-lbls">{o.per_day.map((d) => <span key={d.day}>{d.day.slice(8)}</span>)}</div></div>
        <div className="card fade"><h3>Jenis entitas teratas</h3><Bars data={o.by_type} /></div>
      </div>
      <div className="grid g2" style={{ marginTop: 16 }}>
        <div className="card fade"><h3>Distribusi risiko</h3>
          {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((r) => <div className="row between" key={r} style={{ padding: "7px 0" }}><RiskBadge risk={r} /><b>{o.by_risk[r] || 0}</b></div>)}</div>
        <div className="card fade"><h3>Integritas audit log &amp; kriptografi</h3>
          <div className="row">{o.chain.valid ? <CheckCircle2 color="var(--green)" /> : <XCircle color="var(--critical)" />}
            <b>{o.chain.valid ? "Rantai hash valid" : `Rantai rusak pada entri #${o.chain.broken_at}`}</b></div>
          <p className="muted small" style={{ marginTop: 8 }}>{o.chain.checked} entri diperiksa.</p>
          {o.crypto && (
            <div className="row" style={{ marginTop: 10 }}>
              <KeyRound size={16} color="var(--cyan)" />
              <span className="small"><b>{o.crypto.scheme}</b> · {o.crypto.kdf} · Pemisahan 4 kunci {o.crypto.key_separation ? "aktif" : "nonaktif"} · Kustodian online {o.crypto.custodians_online}/{o.crypto.custodians_total}</span>
            </div>
          )}
        </div>
      </div>
      {o.cluster && (
        <div className="card fade" style={{ marginTop: 16 }}>
          <h3><Server size={18} style={{ verticalAlign: -3 }} /> Status Server Kustodian Terpisah (Share #3, #4, #5)</h3>
          <div className="grid g3" style={{ marginTop: 12 }}>
            {o.cluster.map((n) => (
              <div key={n.custodian_id} style={{ padding: 12, border: "1px solid var(--line)", borderRadius: 10 }}>
                <div className="row between" style={{ marginBottom: 6 }}>
                  <b style={{ fontSize: 13.5 }}>{n.name}</b>
                  <span className={`badge ${n.online ? "ok" : "bad"}`}>{n.online ? "online" : "offline"}</span>
                </div>
                <div className="small muted mono">{n.endpoint} ({n.transport})</div>
                {n.online && (
                  <div className="small muted" style={{ marginTop: 6 }}>
                    Share tersimpan: <b>{n.stored_shares}</b> · Audit: <b>{n.audit_chain?.valid ? `valid (${n.audit_chain.checked})` : "rusak"}</b>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </>
  );
}

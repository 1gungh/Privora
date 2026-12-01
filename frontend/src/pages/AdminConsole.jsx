import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Activity, CheckCircle2, Database, LogOut, RefreshCw, Server, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import { adminApi } from "../api.js";

const NODE_NAMES = {
  owner: "Pemilik File / Klien",
  main: "Server Utama (:8000)",
  legal: "Server Penyimpan A — Legal (:8001)",
  dpo: "Server Penyimpan B — DPO (:8002)",
  audit: "Server Penyimpan C — Audit (:8003)",
};

export default function AdminConsole() {
  const nav = useNavigate();
  const [me, setMe] = useState(null);
  const [overview, setOverview] = useState(null);
  const [packages, setPackages] = useState([]);
  const [auditData, setAuditData] = useState(null);
  const [evalRes, setEvalRes] = useState(null);

  const [loading, setLoading] = useState(true);
  const [evalLoading, setEvalLoading] = useState(false);
  const [busyId, setBusyId] = useState(null);
  const [error, setError] = useState("");

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const user = await adminApi.me();
      setMe(user);
      const [ov, pkg, aud] = await Promise.all([adminApi.overview(), adminApi.packages(), adminApi.audit(30)]);
      setOverview(ov);
      setPackages(pkg.items || []);
      setAuditData(aud);
    } catch {
      nav("/login", { replace: true });
    } finally {
      setLoading(false);
    }
  }, [nav]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleLogout = async () => {
    await adminApi.logout().catch(() => null);
    nav("/login", { replace: true });
  };

  const handlePurge = async (packageId, filename) => {
    if (!window.confirm(`Hapus paket "${filename}" beserta potongan kunci di 4 server?`)) return;
    setBusyId(packageId);
    setError("");
    try {
      await adminApi.purgePackage(packageId);
      await loadAll();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  };

  const runFullEval = async () => {
    setEvalLoading(true);
    setError("");
    try {
      setEvalRes(await adminApi.evaluate());
    } catch (err) {
      setError(err.message);
    } finally {
      setEvalLoading(false);
    }
  };

  if (loading && !overview) {
    return (
      <div className="tool-shell">
        <div className="card" style={{ textAlign: "center", padding: 48 }}>
          <p className="muted" style={{ margin: 0 }}>Memeriksa sesi administrator...</p>
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="row-wrap" style={{ justifyContent: "space-between", marginBottom: 22 }}>
        <div>
          <span className="badge brand" style={{ marginBottom: 8 }}>Konsol Tata Kelola &amp; Audit</span>
          <h1 style={{ margin: 0, fontSize: 30 }}>Panel Administrator PRIVORA</h1>
          <p className="muted" style={{ margin: "4px 0 0", fontSize: 14 }}>
            Masuk sebagai <strong>{me?.email}</strong> · Zero-Leftover Custody (admin tidak pernah memegang isi file maupun kunci pribadi pengguna).
          </p>
        </div>
        <div className="row-wrap">
          <button type="button" className="btn" onClick={loadAll} disabled={loading}>
            <RefreshCw size={15} className={loading ? "spin" : ""} /> Segarkan
          </button>
          <button type="button" className="btn btn-primary" onClick={runFullEval} disabled={evalLoading}>
            <Activity size={15} /> {evalLoading ? "Menguji..." : "Uji Keamanan Lengkap"}
          </button>
          <button type="button" className="btn btn-danger" onClick={handleLogout}>
            <LogOut size={15} /> Keluar
          </button>
        </div>
      </div>

      {error && <div className="alert err" style={{ marginBottom: 18 }}>{error}</div>}

      {overview && (
        <>
          <div className="grid-4" style={{ marginBottom: 22 }}>
            <div className="kpi-box">
              <div className="kpi-label">Total Aktivitas Kriptografi</div>
              <div className="kpi-val">{overview.total_operations}</div>
              <div className="step-hint">
                {overview.encrypt_count} kunci · {overview.decrypt_count} buka · {overview.split_count} pecah
              </div>
            </div>
            <div className="kpi-box">
              <div className="kpi-label">Paket Kluster 5-Pemegang</div>
              <div className="kpi-val">{overview.distributed_packages}</div>
              <div className="step-hint">Hanya menyimpan Share #2 terenkripsi</div>
            </div>
            <div className="kpi-box">
              <div className="kpi-label">Node Kustodian Aktif</div>
              <div className="kpi-val">
                {overview.crypto.custodians_online}/{overview.crypto.custodians_total}
              </div>
              <div className="step-hint">
                Kunci terpisah: {overview.crypto.key_separation ? "Ya (4 kunci independen)" : "Tidak"}
              </div>
            </div>
            <div className="kpi-box">
              <div className="kpi-label">Integritas Log Audit</div>
              <div className="kpi-val" style={{ fontSize: 22, color: overview.chain.valid ? "#059669" : "#dc2626" }}>
                {overview.chain.valid ? "Utuh (Valid)" : "Terdeteksi Ubah"}
              </div>
              <div className="step-hint">{overview.chain.checked} entri berantai SHA-256</div>
            </div>
          </div>

          <div className="card" style={{ marginBottom: 22 }}>
            <h2 className="section-title" style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Server size={20} color="#4f46e5" /> Topologi 5 Pemegang Share (Zero Leftover)
            </h2>
            <div className="node-grid">
              {overview.nodes.map((node) => (
                <div key={node.custodian_id} className="node">
                  <span className="share-badge">{node.share_index}</span>
                  <div style={{ flex: 1 }}>
                    <strong>{NODE_NAMES[node.custodian_id] || node.name}</strong>
                    <div className="step-hint">
                      Potongan #{node.share_index} · <code>{node.endpoint}</code>
                    </div>
                  </div>
                  <span className={`badge ${node.online ? "ok" : "err"}`}>{node.online ? "Aktif" : "Offline"}</span>
                </div>
              ))}
            </div>
          </div>
        </>
      )}

      {evalRes && (
        <div className="card" style={{ marginBottom: 22 }}>
          <div className="row-wrap" style={{ justifyContent: "space-between", marginBottom: 12 }}>
            <h2 style={{ margin: 0, display: "flex", alignItems: "center", gap: 8 }}>
              <ShieldCheck size={20} color="#059669" /> Hasil Uji Keamanan Lengkap: {evalRes.checks_passed}/{evalRes.checks_total} Lulus
            </h2>
            <span className="badge ok">Durasi {evalRes.duration_ms} ms</span>
          </div>
          <div className="test-list">
            {evalRes.results.map((r, idx) => (
              <div key={idx} className="share-item">
                <div className="row-wrap">
                  {r.passed ? <CheckCircle2 size={17} color="#059669" /> : <ShieldAlert size={17} color="#dc2626" />}
                  <strong>{r.name}</strong>
                </div>
                <span className={`badge ${r.passed ? "ok" : "err"}`}>{r.passed ? "PASSED" : "FAILED"}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="card" style={{ marginBottom: 22 }}>
        <h2 className="section-title" style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <Database size={20} color="#0284c7" /> Registri Paket Mode Server (Metadata Saja)
        </h2>
        {packages.length === 0 ? (
          <p className="muted" style={{ margin: 0 }}>
            Belum ada file yang dititipkan pada Mode Server. Paket Mode Stateless tidak dicatat di server demi privasi penuh.
          </p>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="table">
              <thead>
                <tr>
                  <th>Nama File</th>
                  <th>Skema</th>
                  <th>ID Paket</th>
                  <th>Komitmen VSS</th>
                  <th>Aksi</th>
                </tr>
              </thead>
              <tbody>
                {packages.map((p) => (
                  <tr key={p.package_id}>
                    <td><strong>{p.filename}</strong></td>
                    <td><span className="badge brand">{p.threshold}-of-{p.total_shares}</span></td>
                    <td><code>{p.package_id.slice(0, 12)}…</code></td>
                    <td><code>{p.commitment_prefix}…</code></td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        disabled={busyId === p.package_id}
                        onClick={() => handlePurge(p.package_id, p.filename)}
                      >
                        <Trash2 size={14} /> Hapus
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {auditData && (
        <div className="card">
          <div className="row-wrap" style={{ justifyContent: "space-between", marginBottom: 14 }}>
            <h2 className="section-title" style={{ margin: 0 }}>Log Audit Berantai Hash (Tamper-Evident)</h2>
            <span className={`badge ${auditData.chain.valid ? "ok" : "err"}`}>
              {auditData.chain.valid ? `Rantai Valid (${auditData.chain.checked} entri)` : "Rantai Rusak!"}
            </span>
          </div>
          <div style={{ overflowX: "auto" }}>
            <table className="table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Waktu (UTC)</th>
                  <th>Aktor</th>
                  <th>Aksi</th>
                  <th>Target</th>
                  <th>Hash Entri</th>
                </tr>
              </thead>
              <tbody>
                {auditData.items.map((row) => (
                  <tr key={row.id}>
                    <td>{row.id}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{row.ts ? row.ts.replace("T", " ").slice(0, 19) : "-"}</td>
                    <td>{row.actor}</td>
                    <td><span className="badge">{row.action}</span></td>
                    <td><code>{row.target_id ? row.target_id.slice(0, 12) : "-"}</code></td>
                    <td><code>{row.hash_prefix}…</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

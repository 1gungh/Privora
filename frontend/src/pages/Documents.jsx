import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, fmtDate } from "../api.js";
import { Empty, Loading, PageHead, StatusBadge } from "../components/ui.jsx";

export default function Documents() {
  const [docs, setDocs] = useState(null);
  useEffect(() => { api.get("/documents").then(setDocs); }, []);
  if (!docs) return <Loading />;
  return (
    <>
      <PageHead title="Dokumen saya" sub="Hanya metadata yang disimpan — isi asli tidak pernah tersimpan setelah proteksi." actions={<Link to="/app/scan" className="btn primary">Pindai baru</Link>} />
      {docs.length === 0 ? <div className="card"><Empty>Belum ada dokumen.</Empty></div> : (
        <div className="table-wrap fade"><table>
          <thead><tr><th>Nama</th><th>Format</th><th>Temuan</th><th>Placeholder</th><th>Status</th><th>Dibuat</th></tr></thead>
          <tbody>{docs.map((d) => (
            <tr key={d.id}>
              <td><Link to={d.status === "scanned" ? `/app/documents/${d.id}/review` : `/app/documents/${d.id}`} className="grad-text" style={{ fontWeight: 600 }}>{d.filename}</Link></td>
              <td className="mono">{d.format}</td><td>{d.findings}</td><td>{d.placeholder_count || "—"}</td>
              <td><StatusBadge status={d.status} /></td><td className="muted">{fmtDate(d.created_at)}</td>
            </tr>))}</tbody>
        </table></div>)}
    </>
  );
}

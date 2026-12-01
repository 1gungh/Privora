import { useEffect, useState } from "react";
import { api, fmtDate } from "../api.js";
import { Alert, Loading, PageHead } from "../components/ui.jsx";
import { useAuth } from "../auth.jsx";

export default function AdminUsers() {
  const { user: me } = useAuth();
  const [users, setUsers] = useState(null);
  const [err, setErr] = useState("");
  const load = () => api.get("/admin/users").then(setUsers);
  useEffect(() => { load(); }, []);
  const patch = async (u, body) => { setErr(""); try { await api.patch(`/admin/users/${u.id}`, body); load(); } catch (e) { setErr(e.message); } };
  if (!users) return <Loading />;
  return (
    <>
      <PageHead title="Pengguna" sub="Kelola akses. Menonaktifkan akun langsung memutus sesi aktifnya." />
      <Alert kind="err">{err}</Alert>
      <div className="table-wrap fade"><table>
        <thead><tr><th>Nama</th><th>Email</th><th>Peran</th><th>Dokumen</th><th>Login terakhir</th><th>Status</th><th></th></tr></thead>
        <tbody>{users.map((u) => (
          <tr key={u.id}>
            <td style={{ fontWeight: 600 }}>{u.name}</td><td className="muted">{u.email}</td>
            <td><span className={"badge " + (u.role === "admin" ? "HIGH" : "")}>{u.role}</span></td><td>{u.documents}</td>
            <td className="muted">{fmtDate(u.last_login_at)}</td>
            <td><span className={"badge " + (u.is_active ? "ok" : "bad")}>{u.is_active ? "aktif" : "nonaktif"}</span></td>
            <td className="right">{u.id !== me.id && <div className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
              <button className="btn sm" onClick={() => patch(u, { is_active: !u.is_active })}>{u.is_active ? "Nonaktifkan" : "Aktifkan"}</button>
              <button className="btn sm" onClick={() => patch(u, { role: u.role === "admin" ? "user" : "admin" })}>{u.role === "admin" ? "Jadikan user" : "Jadikan admin"}</button></div>}</td>
          </tr>))}</tbody>
      </table></div>
    </>
  );
}

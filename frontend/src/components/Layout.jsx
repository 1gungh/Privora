import { useEffect, useState } from "react";
import { Link, NavLink, Outlet } from "react-router-dom";
import { Activity, FileSearch, FolderLock, KeyRound, LayoutDashboard, LifeBuoy, LogIn, LogOut, ScrollText, ShieldAlert, SlidersHorizontal, Undo2, Users } from "lucide-react";
import { useAuth } from "../auth.jsx";
import { api } from "../api.js";
import { Logo } from "./ui.jsx";

const link = ({ isActive }) => "nav-item" + (isActive ? " active" : "");

export default function Layout() {
  const { user, logout } = useAuth();
  const [pending, setPending] = useState(0);
  const isAdmin = user.role === "admin";

  useEffect(() => {
    if (isAdmin) api.get("/admin/overview").then((o) => setPending(o.pending_recovery)).catch(() => {});
  }, [isAdmin]);

  return (
    <div className="shell">
      <aside className="sidebar">
        <Logo to="/app" />
        <div className="nav-sec">Workspace</div>
        <NavLink end to="/app" className={link}><LayoutDashboard size={18} />Dashboard</NavLink>
        <NavLink to="/app/scan" className={link}><FileSearch size={18} />Pindai dokumen</NavLink>
        <NavLink to="/app/documents" className={link}><FolderLock size={18} />Dokumen saya</NavLink>
        <NavLink to="/app/restore" className={link}><Undo2 size={18} />Pulihkan data</NavLink>
        <NavLink to="/app/recovery" className={link}><LifeBuoy size={18} />Permintaan pemulihan</NavLink>
        {isAdmin && (
          <>
            <div className="nav-sec">Administrator</div>
            <NavLink to="/app/admin" end className={link}><ShieldAlert size={18} />Ringkasan sistem</NavLink>
            <NavLink to="/app/admin/users" className={link}><Users size={18} />Pengguna</NavLink>
            <NavLink to="/app/admin/recovery" className={link}><KeyRound size={18} />Antrean pemulihan{pending > 0 && <span className="cnt">{pending}</span>}</NavLink>
            <NavLink to="/app/admin/rules" className={link}><SlidersHorizontal size={18} />Aturan deteksi</NavLink>
            <NavLink to="/app/admin/audit" className={link}><ScrollText size={18} />Audit log</NavLink>
            <NavLink to="/app/admin/evaluation" className={link}><Activity size={18} />Evaluasi &amp; Robustness</NavLink>
          </>
        )}
        <div className="user-chip">
          <div className="avatar">{user.is_guest ? "T" : user.name[0]?.toUpperCase()}</div>
          <div className="grow" style={{ minWidth: 0 }}>
            <div style={{ fontWeight: 600, fontSize: 14, overflow: "hidden", textOverflow: "ellipsis" }}>
              {user.is_guest ? "Mode Tamu" : user.name}
            </div>
            <div className="small muted">{user.is_guest ? "Tanpa login" : (user.role === "admin" ? "Administrator" : "Pengguna")}</div>
          </div>
          {user.is_guest ? (
            <Link to="/masuk" className="btn sm" title="Masuk akun / Admin"><LogIn size={15} /></Link>
          ) : (
            <button className="btn sm" title="Keluar" onClick={logout}><LogOut size={15} /></button>
          )}
        </div>
      </aside>
      <main className="main"><Outlet /></main>
    </div>
  );
}

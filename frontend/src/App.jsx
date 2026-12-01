import React, { useEffect, useState } from "react";
import { NavLink, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { LogIn, Menu, ShieldCheck, X } from "lucide-react";
import { adminApi } from "./api.js";
import PrivoraLogo from "./components/PrivoraLogo.jsx";
import HomeTools from "./pages/HomeTools.jsx";
import EncryptTool from "./pages/EncryptTool.jsx";
import DecryptTool from "./pages/DecryptTool.jsx";
import SplitCombineTool from "./pages/SplitCombineTool.jsx";
import VerifyTool from "./pages/VerifyTool.jsx";
import EvaluationLab from "./pages/EvaluationLab.jsx";
import AdminLogin from "./pages/AdminLogin.jsx";
import AdminConsole from "./pages/AdminConsole.jsx";

const NAV = [
  { to: "/encrypt", label: "Kunci File" },
  { to: "/decrypt", label: "Buka File" },
  { to: "/secret", label: "Bagi Teks Rahasia" },
  { to: "/verify", label: "Cek Potongan Kunci" },
  { to: "/evaluate", label: "Uji Keamanan" },
];

export default function App() {
  const location = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);
  const [isAdmin, setIsAdmin] = useState(false);

  useEffect(() => {
    setMenuOpen(false);
    adminApi
      .me()
      .then(() => setIsAdmin(true))
      .catch(() => setIsAdmin(false));
  }, [location.pathname]);

  return (
    <div className="app">
      <header className="topbar">
        <div className="topbar-inner">
          <NavLink to="/" aria-label="PRIVORA Beranda" className="topbar-brand">
            <PrivoraLogo size={36} />
          </NavLink>

          <nav className="top-nav" aria-label="Menu utama">
            {NAV.map((n) => (
              <NavLink key={n.to} to={n.to} className={({ isActive }) => (isActive ? "active" : "")}>
                {n.label}
              </NavLink>
            ))}
          </nav>

          <div className="nav-right">
            <NavLink
              to={isAdmin ? "/admin" : "/login"}
              className={({ isActive }) => `login-btn ${isActive ? "active" : ""}`}
            >
              {isAdmin ? <ShieldCheck size={16} /> : <LogIn size={16} />}
              <span>{isAdmin ? "Panel Admin" : "Login"}</span>
            </NavLink>

            <button
              type="button"
              className="menu-toggle"
              aria-label={menuOpen ? "Tutup menu" : "Buka menu"}
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen((v) => !v)}
            >
              {menuOpen ? <X size={20} /> : <Menu size={20} />}
            </button>
          </div>
        </div>

        {menuOpen && (
          <nav className="mobile-drawer" aria-label="Menu seluler">
            {NAV.map((n) => (
              <NavLink key={n.to} to={n.to} className={({ isActive }) => (isActive ? "active" : "")}>
                {n.label}
              </NavLink>
            ))}
            <NavLink
              to={isAdmin ? "/admin" : "/login"}
              className={({ isActive }) => `mobile-login ${isActive ? "active" : ""}`}
            >
              {isAdmin ? <ShieldCheck size={16} /> : <LogIn size={16} />}
              <span>{isAdmin ? "Panel Admin" : "Login Admin"}</span>
            </NavLink>
          </nav>
        )}
      </header>

      <main className="container">
        <Routes>
          <Route path="/" element={<HomeTools />} />
          <Route path="/encrypt" element={<EncryptTool />} />
          <Route path="/decrypt" element={<DecryptTool />} />
          <Route path="/secret" element={<SplitCombineTool />} />
          <Route path="/verify" element={<VerifyTool />} />
          <Route path="/evaluate" element={<EvaluationLab />} />
          <Route path="/login" element={<AdminLogin />} />
          <Route path="/admin/login" element={<AdminLogin />} />
          <Route path="/admin" element={<AdminConsole />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>

      <footer className="footer">
        PRIVORA · Kunci file Anda dan bagikan potongannya ke orang yang Anda percaya · Bisa dipakai langsung tanpa login
      </footer>
    </div>
  );
}

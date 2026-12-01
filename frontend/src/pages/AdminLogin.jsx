import React, { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ArrowLeft, Eye, EyeOff, Lock, LogIn } from "lucide-react";
import PrivoraLogo from "../components/PrivoraLogo.jsx";
import { adminApi } from "../api.js";

export default function AdminLogin() {
  const nav = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    adminApi
      .me()
      .then(() => nav("/admin", { replace: true }))
      .catch(() => null);
  }, [nav]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      await adminApi.login(email, password);
      nav("/admin", { replace: true });
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-shell">
      <div className="card">
        <div style={{ textAlign: "center", marginBottom: 22 }}>
          <div style={{ display: "inline-flex", marginBottom: 14 }}>
            <PrivoraLogo size={46} showTag={false} />
          </div>
          <h1 style={{ margin: "0 0 8px", fontSize: 25 }}>Login Admin</h1>
          <p className="muted" style={{ margin: 0, fontSize: 14, lineHeight: 1.55 }}>
            Masuk untuk memantau kluster server penyimpan, memeriksa keutuhan log audit, dan mengelola paket terdistribusi.
          </p>
        </div>

        <div className="alert info" style={{ marginBottom: 18 }}>
          <strong>Pengguna biasa tidak perlu login.</strong> Semua menu kunci &amp; buka file bisa langsung dipakai tanpa akun.
        </div>

        <form onSubmit={handleSubmit}>
          <label className="field-label" htmlFor="admin-email">Email Admin</label>
          <input
            id="admin-email"
            type="email"
            className="input"
            required
            autoComplete="username"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="admin@privora.local"
          />

          <div className="spacer-16" />
          <label className="field-label" htmlFor="admin-password">Kata Sandi Admin</label>
          <div style={{ position: "relative" }}>
            <input
              id="admin-password"
              type={showPw ? "text" : "password"}
              className="input"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Masukkan kata sandi admin"
              style={{ paddingRight: 44 }}
            />
            <button
              type="button"
              aria-label={showPw ? "Sembunyikan sandi" : "Tampilkan sandi"}
              onClick={() => setShowPw((v) => !v)}
              style={{
                position: "absolute",
                right: 10,
                top: "50%",
                transform: "translateY(-50%)",
                border: "none",
                background: "transparent",
                cursor: "pointer",
                color: "#64748b",
                display: "grid",
                padding: 4,
              }}
            >
              {showPw ? <EyeOff size={18} /> : <Eye size={18} />}
            </button>
          </div>

          {error && <div className="alert err" style={{ marginTop: 16 }}>{error}</div>}

          <button type="submit" className="btn btn-primary btn-xl" disabled={loading}>
            <LogIn size={18} />
            {loading ? "Memeriksa akses..." : "Masuk ke Konsol Admin"}
          </button>
        </form>

        <div style={{ textAlign: "center", marginTop: 18 }}>
          <Link to="/" className="link" style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 13.5 }}>
            <ArrowLeft size={15} /> Kembali ke halaman utama (tanpa login)
          </Link>
        </div>
      </div>

      <p className="step-hint" style={{ textAlign: "center", marginTop: 14 }}>
        <Lock size={13} style={{ verticalAlign: "-2px" }} /> Kredensial admin dikonfigurasi secara aman pada variabel <code>ADMIN_EMAIL</code>{" "}
        &amp; <code>ADMIN_PASSWORD</code> di server.
      </p>
    </div>
  );
}

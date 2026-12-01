import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "../auth.jsx";
import { Alert, Logo, Spinner } from "../components/ui.jsx";

function AuthShell({ title, sub, children, foot }) {
  return (
    <div className="auth-wrap">
      <div className="bg-grid" /><div className="orb a" /><div className="orb b" />
      <div className="glass auth-card fade">
        <div style={{ marginBottom: 22 }}><Logo /></div>
        <h2>{title}</h2><p className="muted">{sub}</p>
        {children}
        <p className="muted small center" style={{ marginTop: 18, marginBottom: 6 }}>{foot}</p>
        <p className="muted small center" style={{ marginTop: 0, marginBottom: 0 }}>
          Atau <Link to="/app/scan" className="grad-text">langsung gunakan tanpa login →</Link>
        </p>
      </div>
    </div>
  );
}

export function Login() {
  const { login } = useAuth();
  const nav = useNavigate();
  const [f, setF] = useState({ email: "", password: "" });
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setErr("");
    try { await login(f.email, f.password); nav("/app"); } catch (x) { setErr(x.message); } finally { setBusy(false); }
  };
  return (
    <AuthShell title="Masuk ke workspace" sub="Lanjutkan melindungi dokumen Anda." foot={<>Belum punya akun? <Link to="/daftar" className="grad-text">Daftar gratis</Link></>}>
      <form onSubmit={submit}>
        <Alert kind="err">{err}</Alert>
        <label className="field"><span>Email</span><input type="email" required value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} autoFocus /></label>
        <label className="field"><span>Password</span><input type="password" required value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></label>
        <button className="btn primary block" disabled={busy}>{busy ? <Spinner /> : "Masuk"}</button>
      </form>
    </AuthShell>
  );
}

export function Register() {
  const { register } = useAuth();
  const nav = useNavigate();
  const [f, setF] = useState({ name: "", email: "", password: "" });
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setErr("");
    try { await register(f.name, f.email, f.password); nav("/app"); } catch (x) { setErr(x.message); } finally { setBusy(false); }
  };
  return (
    <AuthShell title="Buat akun PRIVORA" sub="Dokumen & riwayat Anda tersimpan terisolasi per akun." foot={<>Sudah punya akun? <Link to="/masuk" className="grad-text">Masuk</Link></>}>
      <form onSubmit={submit}>
        <Alert kind="err">{err}</Alert>
        <label className="field"><span>Nama</span><input type="text" required minLength={2} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} autoFocus /></label>
        <label className="field"><span>Email</span><input type="email" required value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} /></label>
        <label className="field"><span>Password (min. 8 karakter)</span><input type="password" required minLength={8} value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></label>
        <button className="btn primary block" disabled={busy}>{busy ? <Spinner /> : "Daftar"}</button>
      </form>
    </AuthShell>
  );
}

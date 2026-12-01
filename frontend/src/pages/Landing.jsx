import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, Binary, FileSearch, KeyRound, Lock, ScrollText, ShieldCheck, Sparkles, Undo2, UsersRound } from "lucide-react";
import { Logo } from "../components/ui.jsx";
import { useAuth } from "../auth.jsx";

function LiveDemo() {
  const [safe, setSafe] = useState(false);
  useEffect(() => {
    const t = setInterval(() => setSafe((s) => !s), 2600);
    return () => clearInterval(t);
  }, []);
  const T = ({ raw, ph }) => <span className={`tok ${safe ? "safe" : "raw"}`}>{safe ? ph : raw}</span>;
  return (
    <div className="demo glass">
      <span className="chip c1">AES-256-GCM</span>
      <span className="chip c2">Shamir 3-of-5 VSS</span>
      <span className="chip c3">{safe ? "✓ terlindungi" : "⚠ 5 temuan sensitif"}</span>
      <div className="demo-bar"><i /><i /><i /></div>
      <pre>
{"Nama     : "}<T raw="Budi Santoso" ph="[PERSON_CONTEXT_001]" />{"\nNIK      : "}<T raw="3174012303950001" ph="[NIK_001]" />
{"\nEmail    : "}<T raw="budi@example.com" ph="[EMAIL_001]" />{"\nPassword : "}<T raw="Rahasia123!" ph="[PASSWORD_001]" />
{"\nRekening : "}<T raw="1234567890" ph="[BANK_ACCOUNT_001]" />
      </pre>
    </div>
  );
}

const features = [
  { i: FileSearch, t: "Deteksi hibrida menyeluruh", d: "Regex + validator (Luhn, NIK, GPS, IP), pemindai entropi tinggi, NER Indonesia, konteks JSON, kolom CSV, dan aturan kustom.", w: true },
  { i: Sparkles, t: "Review & placeholder konsisten", d: "Seluruh kategori data penting otomatis terpilih; nilai sama mendapat placeholder sama dengan verifikasi round-trip." },
  { i: Lock, t: "Enkripsi terikat AAD", d: "Mapping asli dienkripsi AES-256-GCM dengan DEK 256-bit yang terikat SHA-256 teks terlindungi." },
  { i: KeyRound, t: "Shamir 3-of-5 Tanpa Sisa di Admin", d: "Ke-5 share disebar rata 1-per-pihak (Pemilik + Main + Legal + DPO + Audit). Cukup 3 aktif untuk buka; 0 sisa disimpan admin.", w: true },
  { i: Undo2, t: "Tahan Gangguan & Fault-Tolerant", d: "Tetap dapat pulih meski hingga 2 server kustodian offline atau 1 share rusak, selama tersedia minimal 3 share valid." },
  { i: ScrollText, t: "Audit berantai-hash di tiap node", d: "Baik server utama maupun ke-3 server kustodian mencatat audit log berantai SHA-256 independen." },
];

export default function Landing() {
  const { user } = useAuth();
  const isLoggedIn = user && !user.is_guest;
  const cta = "/app/scan";
  return (
    <div className="landing">
      <div className="bg-grid" /><div className="orb a" /><div className="orb b" /><div className="orb c" />
      <nav className="nav glass">
        <Logo />
        <div className="nav-links"><a href="#fitur">Fitur</a><a href="#alur">Cara kerja</a><a href="#kripto">Kriptografi</a></div>
        <div className="row" style={{ gap: 8 }}>
          {!isLoggedIn && <Link to="/masuk" className="btn sm">Masuk</Link>}
          <Link to={cta} className="btn primary sm">Buka workspace</Link>
        </div>
      </nav>

      <div className="container">
        <section className="hero">
          <div className="fade">
            <div className="pill"><b />Distributed 3-of-5 Secret Sharing Gateway</div>
            <h1>Lindungi data sensitif <span className="grad-text">sebelum</span> dibagikan.</h1>
            <p className="lead">PRIVORA mendeteksi seluruh kategori data penting di dokumen Anda, menggantinya dengan placeholder konsisten, lalu memecah kunci AES-256-GCM menjadi 5 bagian (k=3, n=5) yang disebar rata ke 5 kustodian terpisah — tanpa sisa share ditahan admin.</p>
            <div className="row">
              <Link to={cta} className="btn primary lg">Coba sekarang <ArrowRight size={18} /></Link>
              <a href="#alur" className="btn lg">Lihat cara kerja</a>
            </div>
            <div className="hero-stats">
              <div><b>30+</b><span>jenis entitas</span></div><div><b>256-bit</b><span>AES-GCM + X25519</span></div><div><b>3 / 5</b><span>k=3, n=5 merata</span></div>
            </div>
          </div>
          <LiveDemo />
        </section>

        <section className="section" id="fitur">
          <h2>Semua yang dibutuhkan untuk <span className="grad-text">berbagi dengan aman</span></h2>
          <p className="sub">Arsitektur kriptografi sejati tanpa penumpukan share di satu pihak dan metrik evaluasi terukur.</p>
          <div className="bento">
            {features.map((f) => (
              <div key={f.t} className={"card" + (f.w ? " wide" : "")}>
                <div className="ico"><f.i size={22} /></div><h3>{f.t}</h3><p className="muted" style={{ marginBottom: 0 }}>{f.d}</p>
              </div>
            ))}
          </div>
        </section>

        <section className="section" id="alur">
          <h2>Empat langkah, <span className="grad-text">tanpa menyimpan dokumen asli</span></h2>
          <div className="steps">
            {[["Unggah", "TXT, PDF, DOCX, CSV atau tempel teks. Teks sumber dienkripsi sementara dan dihapus setelah proteksi."],
              ["Tinjau", "Lihat seluruh temuan hibrida (Regex, Entropy, NER, CSV) beserta placeholder-nya."],
              ["Lindungi", "5 share (k=3, n=5) dibagikan tepat 1 share per kustodian: Pemilik + Main + Legal + DPO + Audit."],
              ["Pulihkan", "Butuh minimal 3 share aktif (mis. #1 Anda + #2 Main + #3 Legal); tahan 2 node offline atau 1 share rusak."]].map(([t, d]) => (
              <div className="card" key={t}><h3>{t}</h3><p className="muted" style={{ marginBottom: 0 }}>{d}</p></div>
            ))}
          </div>
        </section>

        <section className="section" id="kripto">
          <div className="glass" style={{ padding: "40px 32px" }}>
            <h2>5 Share Disebar Rata (k=3, n=5). <span className="grad-text">Admin Tidak Menyimpan Sisa Share.</span></h2>
            <p className="sub">DEK dipecah dengan Shamir (3, 5) di GF(256). Setiap server/kustodian hanya menyimpan 1 share (1 &lt; k=3) via X25519 + HMAC; server kustodian menolak merilis tanpa bukti Share #1 pemilik atau persetujuan darurat.</p>
            <div className="shares">
              <div className="share on"><UsersRound /><b>#1</b><small>Pemilik (Kit)</small></div>
              <div className="share on"><Binary /><b>#2</b><small>Main :8000</small></div>
              <div className="share on"><ShieldCheck /><b>#3</b><small>Legal :8001</small></div>
              <div className="share"><ShieldCheck /><b>#4</b><small>DPO :8002</small></div>
              <div className="share"><ShieldCheck /><b>#5</b><small>Audit :8003</small></div>
            </div>
            <p className="muted" style={{ marginBottom: 0 }}><b style={{ color: "#fff" }}>Aturan 3-of-5 Sejati:</b> Pemulihan mandiri cukup memakai Share #1 + 2 node server aktif (#2 + #3, tahan jika #4 &amp; #5 mati). Tanpa Share #1, 1–2 pihak hanya memegang &lt; 3 share (0 bit bocor) kecuali persetujuan darurat disahkan admin.</p>
          </div>
        </section>

        <section className="cta glass">
          <h2>Mulai lindungi dokumen pertama Anda</h2>
          <p className="muted">Langsung pakai tanpa perlu login. Gunakan dokumen sintetis pada folder samples untuk menguji alur 3-of-5 terdistribusi.</p>
          <Link to={cta} className="btn primary lg">Mulai pindai sekarang <ArrowRight size={18} /></Link>
        </section>
      </div>
      <footer className="footer"><div className="container row between"><span>© 2026 PRIVORA AI — v2.3</span><span>Deteksi otomatis tidak sempurna; selalu tinjau hasilnya.</span></div></footer>
    </div>
  );
}

import React from "react";
import { Link } from "react-router-dom";
import { ArrowRight, FileKey2, FileLock2, KeyRound, ShieldCheck, Sparkles, Split, Unlock, Users } from "lucide-react";
import { PieceDiagram } from "../components/Ui.jsx";

const MAIN_TOOLS = [
  {
    to: "/encrypt",
    title: "Kunci File",
    tag: "Otomatis unduh",
    desc: "Kunci file Anda (PDF, Word, foto, ZIP) lalu bagi kuncinya ke beberapa orang yang Anda percaya.",
    icon: FileLock2,
    color: "#4f46e5",
    bg: "#eef2ff",
  },
  {
    to: "/decrypt",
    title: "Buka File",
    tag: "Cukup kumpulkan K",
    desc: "Buka kembali file yang terkunci dengan mengumpulkan potongan kunci dari orang-orang tersebut.",
    icon: Unlock,
    color: "#0284c7",
    bg: "#e0f2fe",
  },
  {
    to: "/secret",
    title: "Bagi Teks Rahasia",
    tag: "Kata sandi & PIN",
    desc: "Pecah kata sandi, PIN, atau catatan rahasia menjadi beberapa bagian, lalu satukan lagi kapan saja.",
    icon: Split,
    color: "#059669",
    bg: "#d1fae5",
  },
];

const EXTRA_TOOLS = [
  {
    to: "/verify",
    title: "Cek Potongan Kunci",
    tag: "Tanpa membuka isi",
    desc: "Pastikan potongan kunci masih asli & cocok dengan filenya.",
    icon: FileKey2,
    color: "#d97706",
    bg: "#fef3c7",
  },
  {
    to: "/evaluate",
    title: "Hasil Uji Keamanan",
    tag: "7 uji langsung",
    desc: "Lihat bukti pengujian keamanan kriptografi & pembagian kunci.",
    icon: ShieldCheck,
    color: "#7c3aed",
    bg: "#ede9fe",
  },
];

function ToolCard({ t, big }) {
  const Icon = t.icon;
  return (
    <Link to={t.to} className={`tool-card ${big ? "big" : ""}`} style={{ "--card-accent": t.color }}>
      <div className="tool-top">
        <div className="tool-icon" style={{ background: t.bg, color: t.color }}>
          <Icon size={big ? 28 : 22} />
        </div>
        <span className="badge">{t.tag}</span>
      </div>
      <h2>{t.title}</h2>
      <p>{t.desc}</p>
      <span className="tool-cta" style={{ color: t.color }}>
        Mulai sekarang <ArrowRight size={15} />
      </span>
    </Link>
  );
}

export default function HomeTools() {
  return (
    <div>
      <section className="hero">
        <div className="hero-pill">
          <Sparkles size={14} /> Gratis · Langsung Pakai Tanpa Login
        </div>
        <h1>
          Amankan file penting dengan <span className="hero-accent">kunci yang dibagi bersama</span>
        </h1>
        <p>
          File dikunci rapat, lalu kuncinya dipecah menjadi beberapa potongan. Tidak ada satu orang pun yang bisa membukanya sendirian
          — file hanya terbuka kalau cukup banyak orang mengumpulkan potongannya.
        </p>
      </section>

      <section className="tools-grid">
        {MAIN_TOOLS.map((t) => (
          <ToolCard key={t.to} t={t} big />
        ))}
      </section>

      <section className="tools-grid small">
        {EXTRA_TOOLS.map((t) => (
          <ToolCard key={t.to} t={t} />
        ))}
      </section>

      <section className="card how-card">
        <h2 className="section-title">Cara kerjanya, singkat saja</h2>
        <div className="how-grid">
          <div className="how-step">
            <div className="how-icon"><FileLock2 size={22} /></div>
            <strong>1. Kunci file</strong>
            <span>Pilih file Anda. File langsung dikunci &amp; terunduh sebagai file terkunci (<code>-terkunci.json</code>).</span>
          </div>
          <div className="how-step">
            <div className="how-icon"><Users size={22} /></div>
            <strong>2. Bagikan potongan kunci</strong>
            <span>Anda mendapat beberapa potongan kunci. Berikan satu potongan ke setiap orang yang Anda percaya.</span>
          </div>
          <div className="how-step">
            <div className="how-icon"><KeyRound size={22} /></div>
            <strong>3. Kumpulkan untuk membuka</strong>
            <span>Saat file perlu dibuka, cukup kumpulkan sebagian potongan (misalnya 3 dari 5), lalu file kembali utuh.</span>
          </div>
        </div>

        <div className="spacer-24" />
        <h3 className="sub-title">Contoh: dibagi ke 5 orang, cukup 3 orang untuk membuka</h3>
        <PieceDiagram n={5} k={3} />
      </section>

      <section className="card faq-card">
        <h2 className="section-title">Pertanyaan yang sering muncul</h2>
        <details className="faq">
          <summary>Apakah pengguna harus membuat akun atau login?</summary>
          <p>
            Tidak perlu. Pengguna bisa langsung mengunci, membuka, dan membagi kunci secara gratis tanpa login. Halaman login hanya
            khusus untuk Administrator yang memantau kluster server dan log audit.
          </p>
        </details>
        <details className="faq">
          <summary>Apakah file saya disimpan di server?</summary>
          <p>
            Tidak. Pada pilihan standar (“Saya bagikan sendiri”), file terkunci dan semua potongan kunci langsung Anda unduh. Server
            tidak menyimpan file maupun potongan kunci apa pun.
          </p>
        </details>
        <details className="faq">
          <summary>Bagaimana kalau ada potongan kunci yang hilang?</summary>
          <p>
            Tidak masalah selama jumlah potongan yang tersisa masih cukup. Misalnya dibagi ke 5 orang dan butuh 3 orang, maka 2 potongan
            boleh hilang dan file tetap bisa dibuka.
          </p>
        </details>
        <details className="faq">
          <summary>Apa nama file yang saya dapat setelah mengunci?</summary>
          <p>
            Anda akan mendapat file terkunci berakhiran <code>-terkunci.json</code> (otomatis terunduh ke folder Downloads) dan potongan
            kunci bernama <code>-kunci-1-dari-5.json</code> dan seterusnya, plus versi kode teks untuk disalin ke chat.
          </p>
        </details>
        <details className="faq">
          <summary>Untuk yang ingin tahu istilah teknisnya</summary>
          <ul>
            <li><strong>Mengunci file</strong> = enkripsi AEAD AES-256-GCM (terautentikasi dengan AAD).</li>
            <li><strong>Memecah kunci</strong> = Verifiable Shamir’s Secret Sharing (skema <em>k-of-n</em>, default 3-of-5) di medan GF(256).</li>
            <li><strong>Cek potongan asli</strong> = komitmen SHA-256 per potongan + checksum integritas PRV2.</li>
          </ul>
        </details>
      </section>
    </div>
  );
}

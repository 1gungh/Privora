import React from "react";
import { KeyRound, Minus, Plus, User } from "lucide-react";

/** Judul langkah bernomor: (1) Pilih file */
export function StepTitle({ num, title, hint }) {
  return (
    <div className="step-title">
      <span className="step-num">{num}</span>
      <div>
        <div className="step-title-text">{title}</div>
        {hint && <div className="step-hint">{hint}</div>}
      </div>
    </div>
  );
}

/** Tombol angka − 3 + yang mudah dipakai */
export function Stepper({ label, value, min, max, onChange, disabled, suffix }) {
  return (
    <div className="stepper-wrap">
      <div className="field-label">{label}</div>
      <div className={`stepper ${disabled ? "disabled" : ""}`}>
        <button
          type="button"
          aria-label="Kurangi"
          disabled={disabled || value <= min}
          onClick={() => onChange(Math.max(min, value - 1))}
        >
          <Minus size={16} />
        </button>
        <div className="stepper-value">
          <strong>{value}</strong> <span>{suffix}</span>
        </div>
        <button
          type="button"
          aria-label="Tambah"
          disabled={disabled || value >= max}
          onClick={() => onChange(Math.min(max, value + 1))}
        >
          <Plus size={16} />
        </button>
      </div>
    </div>
  );
}

/** Gambar potongan kunci: berwarna = dibutuhkan, abu-abu = cadangan */
export function PieceDiagram({ n, k, what = "file", action = "dibuka" }) {
  const subject = what === "file" ? "Kunci file" : "Teks rahasia";
  const object = what === "file" ? "File" : "Teks";
  return (
    <div className="piece-box">
      <div className="piece-row">
        {Array.from({ length: n }, (_, i) => (
          <div key={i} className={`piece ${i < k ? "needed" : "spare"}`}>
            <User size={18} />
            <span className="piece-key">
              <KeyRound size={11} />
            </span>
            <small>Orang {i + 1}</small>
          </div>
        ))}
      </div>
      <p className="piece-text">
        {subject} dipecah menjadi <strong>{n} potongan</strong> untuk <strong>{n} orang</strong>. {object} baru bisa {action} kalau{" "}
        <strong>{k} orang</strong> mengumpulkan potongannya.
        {n - k > 0 ? (
          <>
            {" "}Jika <strong>{n - k} potongan hilang</strong>, {object.toLowerCase()} tetap bisa {action}.
          </>
        ) : (
          <> Semua potongan wajib ada, jadi jangan sampai ada yang hilang.</>
        )}{" "}
        Kurang dari {k} potongan? {object} <strong>tidak akan bisa {action}</strong> sama sekali.
      </p>
    </div>
  );
}

/** Bagian yang bisa dibuka-tutup untuk info teknis */
export function TechDetails({ title = "Lihat detail teknis", children }) {
  return (
    <details className="tech-details">
      <summary>{title}</summary>
      <div className="tech-body">{children}</div>
    </details>
  );
}

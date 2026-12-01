import React, { useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, Archive, Check, CheckCircle2, Copy, Download, FileLock2, Server } from "lucide-react";
import FileDropzone from "../components/FileDropzone.jsx";
import { PieceDiagram, StepTitle, Stepper, TechDetails } from "../components/Ui.jsx";
import { downloadBase64, formatBytes, saveRecentLocked, toolsApi } from "../api.js";

const SERVER_NAMES = {
  2: "Server Utama",
  3: "Server Penyimpan A",
  4: "Server Penyimpan B",
  5: "Server Penyimpan C",
};

export default function EncryptTool() {
  const [inputMode, setInputMode] = useState("file");
  const [file, setFile] = useState(null);
  const [text, setText] = useState("");
  const [shareMode, setShareMode] = useState("stateless");
  const [people, setPeople] = useState(5);
  const [needed, setNeeded] = useState(3);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [copied, setCopied] = useState(null);

  const n = shareMode === "distributed" ? 5 : people;

  const chooseMode = (m) => {
    setShareMode(m);
    if (m === "distributed" && needed > 5) setNeeded(3);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const fd = new FormData();
      if (inputMode === "file") {
        if (!file) throw new Error("Pilih file yang ingin dikunci terlebih dahulu.");
        fd.append("file", file);
      } else {
        if (!text.trim()) throw new Error("Tulis teks yang ingin dikunci terlebih dahulu.");
        fd.append("text", text);
        fd.append("filename", "catatan-rahasia.txt");
      }
      fd.append("mode", shareMode);
      fd.append("threshold", String(needed));
      fd.append("total_shares", String(n));
      const data = await toolsApi.encrypt(fd);
      saveRecentLocked(data);
      setResult(data);
      downloadBase64(data.package_b64, data.package_filename, "application/octet-stream");
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const copyCode = async (key, value) => {
    await navigator.clipboard.writeText(value);
    setCopied(key);
    setTimeout(() => setCopied(null), 1600);
  };

  const reset = () => {
    setResult(null);
    setFile(null);
    setText("");
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  return (
    <div className="tool-shell">
      <div className="page-head">
        <h1>Kunci File</h1>
        <p>Kunci file Anda, lalu bagikan potongan kuncinya ke beberapa orang. Hanya perlu 3 langkah.</p>
      </div>

      {!result && (
        <form className="card" onSubmit={handleSubmit}>
          <StepTitle num={1} title="Pilih file yang ingin dikunci" hint="Bisa PDF, Word, Excel, foto, ZIP, atau file apa saja (maks. 10 MB)." />
          <div className="segmented" style={{ marginBottom: 14 }}>
            <button type="button" className={inputMode === "file" ? "active" : ""} onClick={() => setInputMode("file")}>
              Unggah file
            </button>
            <button type="button" className={inputMode === "text" ? "active" : ""} onClick={() => setInputMode("text")}>
              Tulis teks saja
            </button>
          </div>
          {inputMode === "file" ? (
            <FileDropzone onFiles={setFile} filledLabel={file ? `${file.name} (${formatBytes(file.size)})` : ""} />
          ) : (
            <textarea
              className="input"
              rows={5}
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder="Tulis catatan rahasia Anda di sini..."
            />
          )}

          <div className="divider" />

          <StepTitle num={2} title="Bagikan ke berapa orang?" hint="Atur jumlah orang yang memegang potongan kunci, dan berapa orang yang harus berkumpul untuk membuka file." />
          <div className="grid-2">
            <Stepper
              label="Jumlah orang yang memegang potongan kunci"
              value={n}
              min={2}
              max={10}
              suffix="orang"
              disabled={shareMode === "distributed"}
              onChange={(v) => {
                setPeople(v);
                if (needed > v) setNeeded(v);
              }}
            />
            <Stepper
              label="Jumlah orang yang dibutuhkan untuk membuka"
              value={needed}
              min={2}
              max={n}
              suffix="orang"
              onChange={setNeeded}
            />
          </div>
          <PieceDiagram n={n} k={needed} />

          <div className="divider" />

          <StepTitle num={3} title="Siapa yang menyimpan potongan kunci?" />
          <div className="grid-2">
            <button
              type="button"
              className={`mode-option ${shareMode === "stateless" ? "selected" : ""}`}
              onClick={() => chooseMode("stateless")}
            >
              <span className="radio-dot" />
              <div>
                <strong>Saya bagikan sendiri</strong> <span className="badge ok">Disarankan</span>
                <p>Anda mengunduh semua potongan kunci, lalu memberikannya sendiri ke setiap orang. Server tidak menyimpan apa pun.</p>
              </div>
            </button>
            <button
              type="button"
              className={`mode-option ${shareMode === "distributed" ? "selected" : ""}`}
              onClick={() => chooseMode("distributed")}
            >
              <span className="radio-dot" />
              <div>
                <strong>Titipkan ke server penyimpan</strong>
                <p>
                  Anda cukup menyimpan <b>1 potongan</b>. 4 potongan lainnya disimpan terpisah di 4 server berbeda (selalu 5 potongan). Untuk
                  membuka, cukup pakai potongan milik Anda.
                </p>
              </div>
            </button>
          </div>

          {error && <div className="alert err" style={{ marginTop: 18 }}>{error}</div>}

          <button type="submit" className="btn btn-primary btn-xl" disabled={loading}>
            <FileLock2 size={20} />
            {loading ? "Sedang mengunci..." : "Kunci File Sekarang"}
          </button>
          <p className="step-hint" style={{ textAlign: "center", marginTop: 10 }}>
            File yang sudah dikunci (<code>-terkunci.json</code>) akan otomatis terunduh dan potongan kuncinya langsung ditampilkan.
          </p>
        </form>
      )}

      {result && (
        <div id="hasil" className="card">
          <div className="success-head">
            <CheckCircle2 size={44} color="#16a34a" />
            <div>
              <h2>File berhasil dikunci &amp; otomatis diunduh!</h2>
              <p>
                <strong>{result.package_filename}</strong> sudah otomatis diunduh ke folder <strong>Downloads</strong> Anda (dari file asli{" "}
                <strong>{result.filename}</strong>, {formatBytes(result.original_size)}). Butuh{" "}
                <strong>{result.threshold} dari {result.total_shares}</strong> potongan kunci untuk membukanya.
              </p>
            </div>
          </div>

          <div className="next-step">
            <StepTitle
              num={1}
              title={`File yang sudah terkunci: ${result.package_filename}`}
              hint="Jika unduhan belum muncul di folder Downloads, klik tombol di bawah untuk mengunduh lagi. Anda bisa menyimpannya di laptop, Drive, atau email."
            />
            <div className="row-wrap">
              <button type="button" className="btn btn-primary" onClick={() => downloadBase64(result.package_b64, result.package_filename, "application/octet-stream")}>
                <Download size={16} /> Unduh ulang {result.package_filename}
              </button>
              <button type="button" className="btn" onClick={() => downloadBase64(result.bundle_zip_b64, result.bundle_zip_filename, "application/zip")}>
                <Archive size={16} /> Unduh semua dalam 1 ZIP
              </button>
            </div>
          </div>

          <div className="next-step">
            {result.mode === "distributed" ? (
              <StepTitle num={2} title="Simpan potongan kunci milik Anda" hint="Potongan ini adalah bukti bahwa Anda pemilik file. Tanpa potongan ini, server tidak akan memberikan potongan lainnya." />
            ) : (
              <StepTitle
                num={2}
                title={`Berikan 1 potongan kunci ke masing-masing dari ${result.total_shares} orang`}
                hint="Kirim file potongannya (-kunci-...) atau salin kodenya lalu kirim lewat chat/email. Tiap orang cukup menyimpan 1 potongan."
              />
            )}

            <div className="shares-list">
              {result.shares.map((s) => (
                <div key={s.x} className="share-item">
                  <div className="share-left">
                    <span className="share-badge">{s.x}</span>
                    <div>
                      <strong>{result.mode === "distributed" ? "Potongan kunci milik Anda" : `Potongan kunci untuk orang ke-${s.x}`}</strong>
                      <div className="share-code">{s.prvkey_filename} · {s.token.slice(0, 26)}…</div>
                    </div>
                  </div>
                  <div className="row-wrap">
                    <button type="button" className="btn btn-sm" onClick={() => copyCode(s.x, s.token)}>
                      {copied === s.x ? <Check size={14} color="#16a34a" /> : <Copy size={14} />}
                      {copied === s.x ? "Tersalin" : "Salin kode"}
                    </button>
                    <button type="button" className="btn btn-sm btn-outline" onClick={() => downloadBase64(s.prvkey_b64, s.prvkey_filename, "application/octet-stream")}>
                      <Download size={14} /> Unduh file kunci
                    </button>
                  </div>
                </div>
              ))}

              {result.mode === "distributed" &&
                result.distribution_receipts
                  .filter((r) => r.x > 1)
                  .map((r) => (
                    <div key={r.x} className="share-item stored">
                      <div className="share-left">
                        <span className="share-badge gray">{r.x}</span>
                        <div>
                          <strong>Disimpan otomatis di {SERVER_NAMES[r.x]}</strong>
                          <div className="step-hint">Anda tidak perlu melakukan apa-apa</div>
                        </div>
                      </div>
                      <span className="badge ok"><Server size={12} /> Tersimpan</span>
                    </div>
                  ))}
            </div>
          </div>

          <div className="next-step">
            <StepTitle
              num={3}
              title="Cara membukanya nanti"
              hint={
                result.mode === "distributed"
                  ? "Buka menu “Buka File”, unggah file terkunci, lalu masukkan potongan kunci milik Anda. Selesai."
                  : `Buka menu “Buka File”, unggah file terkunci, lalu masukkan ${result.threshold} potongan kunci dari ${result.threshold} orang.`
              }
            />
          </div>

          {result.mode !== "distributed" && (
            <div className="alert warn">
              <AlertTriangle size={16} style={{ verticalAlign: "-3px" }} /> <strong>Penting:</strong> jangan simpan semua potongan di satu
              tempat. Tujuannya agar tidak ada satu orang pun yang bisa membuka file sendirian. Potongan kunci tidak bisa dibuat ulang jika
              hilang semuanya.
            </div>
          )}

          <div className="row-wrap" style={{ marginTop: 18 }}>
            <button type="button" className="btn" onClick={reset}>Kunci file lain</button>
            <Link
              to="/decrypt"
              state={{ packageFilename: result.package_filename, packageB64: result.package_b64 }}
              className="btn btn-outline"
            >
              Coba buka file ini
            </Link>
          </div>

          <TechDetails>
            <ul>
              <li>Enkripsi: {result.cipher} · Pemecahan kunci: Shamir Secret Sharing {result.threshold}-of-{result.total_shares} ({result.sss_scheme})</li>
              <li>Mode: {result.mode === "distributed" ? "Cluster 5 pemegang (Pemilik + 4 server terpisah)" : "Stateless (0 potongan disimpan di server)"}</li>
              <li>ID paket: <code>{result.package_id}</code></li>
              <li>Sidik jari file asli (SHA-256): <code>{result.plaintext_sha256}</code></li>
            </ul>
          </TechDetails>
        </div>
      )}
    </div>
  );
}

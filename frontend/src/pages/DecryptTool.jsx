import React, { useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { CheckCircle2, Download, FileLock2, KeyRound, Unlock, X } from "lucide-react";
import FileDropzone from "../components/FileDropzone.jsx";
import { StepTitle, TechDetails } from "../components/Ui.jsx";
import { base64ToFile, downloadBase64, formatBytes, getRecentLocked, toolsApi } from "../api.js";

const SOURCE_NAMES = {
  "main (:8000)": "Server Utama",
  legal: "Server Penyimpan A",
  dpo: "Server Penyimpan B",
  audit: "Server Penyimpan C",
};

export default function DecryptTool() {
  const location = useLocation();
  const [containerFile, setContainerFile] = useState(null);
  const [meta, setMeta] = useState(null);
  const [shareFiles, setShareFiles] = useState([]);
  const [codes, setCodes] = useState("");
  const [recentFiles] = useState(() => getRecentLocked());

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const isServerMode = meta?.mode === "distributed";
  const codeLines = codes.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
  const count = shareFiles.length + codeLines.length;
  const target = isServerMode ? 1 : meta?.threshold || 0;

  const handleContainer = async (file) => {
    setContainerFile(file);
    setResult(null);
    setError("");
    setMeta(null);
    try {
      const fd = new FormData();
      fd.append("container", file);
      setMeta(await toolsApi.inspect(fd));
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    const st = location.state;
    if (st?.packageB64 && st?.packageFilename) {
      handleContainer(base64ToFile(st.packageB64, st.packageFilename));
    }
  }, [location.state]);

  const addShareFiles = (files) => {
    setShareFiles((prev) => {
      const seen = new Set(prev.map((f) => `${f.name}:${f.size}`));
      return [...prev, ...files.filter((f) => !seen.has(`${f.name}:${f.size}`))];
    });
  };

  const handleOpen = async (e) => {
    e.preventDefault();
    setError("");
    setResult(null);
    if (!containerFile || !meta) {
      setError("Unggah file terkunci terlebih dahulu.");
      return;
    }
    if (count === 0) {
      setError("Masukkan potongan kunci terlebih dahulu.");
      return;
    }
    setLoading(true);
    try {
      const fd = new FormData();
      fd.append("container", containerFile);
      shareFiles.forEach((sf) => fd.append("share_files", sf));
      if (codeLines.length) fd.append("share_tokens_json", JSON.stringify(codeLines));
      fd.append("use_cluster", "true");
      setResult(await toolsApi.decrypt(fd));
      setTimeout(() => document.getElementById("hasil")?.scrollIntoView({ behavior: "smooth" }), 50);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="tool-shell">
      <div className="page-head">
        <h1>Buka File</h1>
        <p>Kembalikan file yang terkunci menjadi file asli dengan mengumpulkan potongan kuncinya.</p>
      </div>

      <form className="card" onSubmit={handleOpen}>
        <StepTitle
          num={1}
          title="Unggah file yang terkunci"
          hint="File ini berasal dari menu Kunci File (biasanya berada di folder Downloads dengan nama berakhiran -terkunci.json)."
        />
        <FileDropzone
          onFiles={handleContainer}
          filledLabel={containerFile ? `${containerFile.name} (${formatBytes(containerFile.size)})` : ""}
          title="Pilih file terkunci dari perangkat Anda"
          subtitle="Mendukung nama file berakhiran -terkunci.json (juga file .privora versi lama)"
          buttonText="Pilih file terkunci"
        />
        {recentFiles.length > 0 && (
          <div style={{ marginTop: 12 }}>
            <div className="field-label" style={{ marginBottom: 6 }}>Atau klik file yang baru saja Anda kunci:</div>
            <div className="row-wrap">
              {recentFiles.map((rf) => (
                <button
                  key={rf.package_id}
                  type="button"
                  className={`btn btn-sm ${containerFile?.name === rf.package_filename ? "btn-primary" : ""}`}
                  onClick={() => handleContainer(base64ToFile(rf.package_b64, rf.package_filename))}
                >
                  <FileLock2 size={14} /> {rf.package_filename} ({formatBytes(rf.original_size)})
                </button>
              ))}
            </div>
          </div>
        )}
        {!containerFile && (
          <p className="step-hint" style={{ marginTop: 10 }}>
            File terkunci didapat setelah Anda mengunci file di menu <Link to="/encrypt" className="link">Kunci File</Link> (otomatis terunduh ke folder Downloads).
          </p>
        )}

        {meta && (
          <div className="alert info" style={{ marginTop: 14 }}>
            Isi file: <strong>{meta.filename}</strong> ({formatBytes(meta.original_size)}).{" "}
            {isServerMode ? (
              <>File ini dititipkan di server penyimpan, jadi Anda <strong>cukup memasukkan potongan kunci milik Anda (nomor 1)</strong>.</>
            ) : (
              <>Dibutuhkan <strong>{meta.threshold} potongan kunci</strong> dari {meta.total_shares} potongan yang dibagikan.</>
            )}
          </div>
        )}

        <div className="divider" />

        <StepTitle
          num={2}
          title="Masukkan potongan kunci"
          hint="Unggah file potongan kunci (-kunci-....json) atau tempel kode potongan kuncinya di bawah. Boleh dicampur."
        />

        {meta && (
          <div className="progress-line">
            <div className="progress-dots">
              {Array.from({ length: Math.max(target, count) }, (_, i) => (
                <span key={i} className={i < count ? "on" : ""}>
                  <KeyRound size={13} />
                </span>
              ))}
            </div>
            <span className={count >= target ? "ok-text" : "muted"}>
              {count >= target
                ? `${count} potongan terkumpul — siap dibuka`
                : `${count} dari ${target} potongan terkumpul (kurang ${target - count} lagi)`}
            </span>
          </div>
        )}

        <FileDropzone
          multiple
          onFiles={addShareFiles}
          title="Pilih file potongan kunci"
          subtitle="Bisa pilih beberapa file sekaligus dari folder Downloads"
          buttonText="Pilih file potongan kunci"
        />

        {shareFiles.length > 0 && (
          <div className="chip-row">
            {shareFiles.map((f, i) => (
              <span key={`${f.name}-${i}`} className="chip">
                <KeyRound size={13} /> {f.name}
                <button type="button" aria-label={`Hapus ${f.name}`} onClick={() => setShareFiles((p) => p.filter((_, idx) => idx !== i))}>
                  <X size={13} />
                </button>
              </span>
            ))}
          </div>
        )}

        <div className="field-label" style={{ marginTop: 16 }}>Atau tempel kode potongan kunci (satu kode per baris)</div>
        <textarea
          className="input mono"
          rows={3}
          value={codes}
          onChange={(e) => setCodes(e.target.value)}
          placeholder="Tempel kode potongan kunci di sini (satu per baris)..."
        />

        {error && <div className="alert err" style={{ marginTop: 16 }}>{error}</div>}

        <button type="submit" className="btn btn-blue btn-xl" disabled={loading}>
          <Unlock size={20} />
          {loading ? "Sedang membuka..." : "Buka File Sekarang"}
        </button>

        <p className="step-hint" style={{ textAlign: "center", marginTop: 12 }}>
          Ragu potongan kunci masih benar? <Link to="/verify" className="link">Cek potongan kunci dulu</Link>
        </p>
      </form>

      {result && (
        <div id="hasil" className="card" style={{ marginTop: 22 }}>
          <div className="success-head">
            <CheckCircle2 size={44} color="#16a34a" />
            <div>
              <h2>File berhasil dibuka!</h2>
              <p>
                <strong>{result.filename}</strong> ({formatBytes(result.original_size)}) kembali utuh 100% sama seperti aslinya.
              </p>
            </div>
          </div>

          <button
            type="button"
            className="btn btn-green btn-xl"
            style={{ marginTop: 0 }}
            onClick={() => downloadBase64(result.data_b64, result.filename, result.mime_type)}
          >
            <Download size={20} /> Unduh {result.filename}
          </button>

          {result.rejected_shares?.length > 0 && (
            <div className="alert warn" style={{ marginTop: 14 }}>
              Ada {result.rejected_shares.length} potongan kunci yang rusak atau salah, jadi dilewati. Untungnya potongan lain masih
              cukup, sehingga file tetap berhasil dibuka.
            </div>
          )}

          {result.cluster_report?.length > 0 && (
            <div className="alert info" style={{ marginTop: 14 }}>
              Potongan kunci diambil dari:{" "}
              {result.cluster_report
                .map((c) => `${SOURCE_NAMES[c.custodian] || c.custodian} (${c.status === "released" ? "berhasil" : "sedang tidak aktif"})`)
                .join(", ")}
              .
            </div>
          )}

          {result.text_preview != null && (
            <>
              <div className="field-label" style={{ marginTop: 16 }}>Isi teks</div>
              <pre className="preview-box">{result.text_preview}</pre>
            </>
          )}

          <TechDetails>
            <ul>
              <li>Potongan yang dipakai untuk membuka: nomor {result.used_share_indices.join(", ")}</li>
              <li>Tag autentikasi AES-256-GCM valid (file tidak diubah) · Sidik jari SHA-256 cocok</li>
              <li>SHA-256: <code>{result.plaintext_sha256}</code></li>
            </ul>
          </TechDetails>
        </div>
      )}
    </div>
  );
}

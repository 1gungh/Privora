import React, { useState } from "react";
import { CheckCircle2, FileLock2, SearchCheck, XCircle } from "lucide-react";
import FileDropzone from "../components/FileDropzone.jsx";
import { StepTitle } from "../components/Ui.jsx";
import { base64ToFile, formatBytes, getRecentLocked, toolsApi } from "../api.js";

export default function VerifyTool() {
  const [containerFile, setContainerFile] = useState(null);
  const [shareFile, setShareFile] = useState(null);
  const [code, setCode] = useState("");
  const [recentFiles] = useState(() => getRecentLocked());
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [res, setRes] = useState(null);

  const handleVerify = async (e) => {
    e.preventDefault();
    setError("");
    setRes(null);
    if (!containerFile) {
      setError("Unggah file terkunci terlebih dahulu.");
      return;
    }
    if (!shareFile && !code.trim()) {
      setError("Masukkan satu potongan kunci yang ingin dicek.");
      return;
    }
    setLoading(true);
    try {
      const fd = new FormData();
      fd.append("container", containerFile);
      if (shareFile) fd.append("share_file", shareFile);
      else fd.append("share_token", code.trim());
      setRes(await toolsApi.verify(fd));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="tool-shell">
      <div className="page-head">
        <h1>Cek Potongan Kunci</h1>
        <p>Pastikan sebuah potongan kunci masih asli, tidak rusak, dan memang untuk file tersebut — tanpa perlu membuka filenya.</p>
      </div>

      <form className="card" onSubmit={handleVerify}>
        <StepTitle num={1} title="Unggah file yang terkunci" hint="File berakhiran -terkunci.json dari menu Kunci File" />
        <FileDropzone
          onFiles={setContainerFile}
          filledLabel={containerFile ? `${containerFile.name} (${formatBytes(containerFile.size)})` : ""}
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
                  onClick={() => setContainerFile(base64ToFile(rf.package_b64, rf.package_filename))}
                >
                  <FileLock2 size={14} /> {rf.package_filename}
                </button>
              ))}
            </div>
          </div>
        )}

        <div className="divider" />

        <StepTitle num={2} title="Masukkan satu potongan kunci yang ingin dicek" />
        <FileDropzone
          onFiles={setShareFile}
          filledLabel={shareFile ? shareFile.name : ""}
          title="Pilih file potongan kunci (-kunci-....json)"
          buttonText="Pilih file potongan kunci"
        />
        <div className="field-label" style={{ marginTop: 16 }}>Atau tempel kodenya</div>
        <input className="input mono" value={code} onChange={(e) => setCode(e.target.value)} placeholder="Tempel kode potongan kunci di sini..." />

        {error && <div className="alert err" style={{ marginTop: 16 }}>{error}</div>}

        <button type="submit" className="btn btn-amber btn-xl" disabled={loading}>
          <SearchCheck size={20} /> {loading ? "Sedang mengecek..." : "Cek Sekarang"}
        </button>

        {res && (
          <div className={`verdict ${res.valid ? "good" : "bad"}`}>
            {res.valid ? <CheckCircle2 size={40} /> : <XCircle size={40} />}
            <div>
              <h2>{res.valid ? `Potongan kunci nomor ${res.share_index} ASLI dan cocok` : `Potongan kunci nomor ${res.share_index} TIDAK cocok`}</h2>
              <p>
                {res.valid
                  ? `Potongan ini bisa dipakai untuk membuka "${res.filename}". Anda butuh ${res.threshold} potongan seperti ini untuk membuka file.`
                  : "Potongan ini sudah berubah/rusak atau dipalsukan, sehingga tidak bisa dipakai untuk membuka file."}
              </p>
            </div>
          </div>
        )}
      </form>
    </div>
  );
}

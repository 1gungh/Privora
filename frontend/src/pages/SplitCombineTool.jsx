import React, { useState } from "react";
import { Archive, Check, CheckCircle2, Copy, Download, KeyRound, Merge, Split, X } from "lucide-react";
import FileDropzone from "../components/FileDropzone.jsx";
import { PieceDiagram, StepTitle, Stepper } from "../components/Ui.jsx";
import { downloadBase64, toolsApi } from "../api.js";

export default function SplitCombineTool() {
  const [tab, setTab] = useState("split");

  const [secret, setSecret] = useState("");
  const [people, setPeople] = useState(5);
  const [needed, setNeeded] = useState(3);
  const [splitLoading, setSplitLoading] = useState(false);
  const [splitErr, setSplitErr] = useState("");
  const [splitRes, setSplitRes] = useState(null);

  const [pieceFiles, setPieceFiles] = useState([]);
  const [codes, setCodes] = useState("");
  const [combineLoading, setCombineLoading] = useState(false);
  const [combineErr, setCombineErr] = useState("");
  const [combineRes, setCombineRes] = useState(null);

  const [copied, setCopied] = useState(null);

  const copy = async (key, value) => {
    await navigator.clipboard.writeText(value);
    setCopied(key);
    setTimeout(() => setCopied(null), 1600);
  };

  const handleSplit = async (e) => {
    e.preventDefault();
    setSplitErr("");
    if (!secret.trim()) {
      setSplitErr("Tulis teks rahasia yang ingin dipecah terlebih dahulu.");
      return;
    }
    setSplitLoading(true);
    try {
      setSplitRes(await toolsApi.splitSecret({ secret, threshold: needed, total_shares: people, label: "teks-rahasia" }));
    } catch (err) {
      setSplitErr(err.message);
    } finally {
      setSplitLoading(false);
    }
  };

  const addPieceFiles = async (files) => {
    const loaded = await Promise.all(files.map(async (f) => ({ name: f.name, content: await f.text() })));
    setPieceFiles((prev) => {
      const seen = new Set(prev.map((x) => x.name));
      return [...prev, ...loaded.filter((x) => !seen.has(x.name))];
    });
  };

  const codeLines = codes.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
  const pieceCount = pieceFiles.length + codeLines.length;

  const handleCombine = async (e) => {
    e.preventDefault();
    setCombineErr("");
    setCombineRes(null);
    if (pieceCount < 2) {
      setCombineErr("Masukkan minimal 2 potongan.");
      return;
    }
    setCombineLoading(true);
    try {
      setCombineRes(await toolsApi.combineSecret({ shares: [...pieceFiles.map((p) => p.content), ...codeLines] }));
    } catch (err) {
      setCombineErr(err.message);
    } finally {
      setCombineLoading(false);
    }
  };

  return (
    <div className="tool-shell">
      <div className="page-head">
        <h1>Bagi Teks Rahasia</h1>
        <p>Cocok untuk kata sandi, PIN brankas, kode pemulihan akun, atau catatan penting yang tidak boleh dipegang satu orang saja.</p>
      </div>

      <div className="segmented big" style={{ marginBottom: 18 }}>
        <button type="button" className={tab === "split" ? "active" : ""} onClick={() => setTab("split")}>
          <Split size={16} /> Pecah teks rahasia
        </button>
        <button type="button" className={tab === "combine" ? "active" : ""} onClick={() => setTab("combine")}>
          <Merge size={16} /> Satukan kembali
        </button>
      </div>

      {tab === "split" && (
        <>
          {!splitRes && (
            <form className="card" onSubmit={handleSplit}>
              <StepTitle num={1} title="Tulis teks rahasia Anda" />
              <textarea
                className="input"
                rows={4}
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="Contoh: kata sandi brankas kantor 8841-2290"
              />

              <div className="divider" />

              <StepTitle num={2} title="Mau dipecah untuk berapa orang?" />
              <div className="grid-2">
                <Stepper
                  label="Jumlah orang yang memegang potongan"
                  value={people}
                  min={2}
                  max={10}
                  suffix="orang"
                  onChange={(v) => {
                    setPeople(v);
                    if (needed > v) setNeeded(v);
                  }}
                />
                <Stepper label="Jumlah orang yang dibutuhkan untuk menyatukan" value={needed} min={2} max={people} suffix="orang" onChange={setNeeded} />
              </div>
              <PieceDiagram n={people} k={needed} what="teks" action="disatukan" />

              {splitErr && <div className="alert err" style={{ marginTop: 16 }}>{splitErr}</div>}

              <button type="submit" className="btn btn-green btn-xl" disabled={splitLoading}>
                <Split size={20} /> {splitLoading ? "Sedang memecah..." : "Pecah Teks Sekarang"}
              </button>
            </form>
          )}

          {splitRes && (
            <div className="card">
              <div className="success-head">
                <CheckCircle2 size={44} color="#16a34a" />
                <div>
                  <h2>Teks berhasil dipecah menjadi {splitRes.total_shares} potongan!</h2>
                  <p>
                    Berikan 1 potongan ke masing-masing orang. Teks hanya bisa disatukan kembali jika <strong>{splitRes.threshold} orang</strong>{" "}
                    mengumpulkan potongannya.
                  </p>
                </div>
              </div>

              <div className="row-wrap" style={{ marginBottom: 14 }}>
                <button type="button" className="btn" onClick={() => downloadBase64(splitRes.shares_zip_b64, splitRes.shares_zip_filename, "application/zip")}>
                  <Archive size={16} /> Unduh semua potongan (.zip)
                </button>
              </div>

              <div className="shares-list">
                {splitRes.shares.map((s) => (
                  <div key={s.x} className="share-item">
                    <div className="share-left">
                      <span className="share-badge">{s.x}</span>
                      <div>
                        <strong>Potongan untuk orang ke-{s.x}</strong>
                        <div className="share-code">{s.token.slice(0, 34)}…</div>
                      </div>
                    </div>
                    <div className="row-wrap">
                      <button type="button" className="btn btn-sm" onClick={() => copy(s.x, s.token)}>
                        {copied === s.x ? <Check size={14} color="#16a34a" /> : <Copy size={14} />}
                        {copied === s.x ? "Tersalin" : "Salin kode"}
                      </button>
                      <button type="button" className="btn btn-sm btn-outline" onClick={() => downloadBase64(s.prvkey_b64, s.prvkey_filename, "application/octet-stream")}>
                        <Download size={14} /> Unduh
                      </button>
                    </div>
                  </div>
                ))}
              </div>

              <div className="row-wrap" style={{ marginTop: 18 }}>
                <button type="button" className="btn" onClick={() => { setSplitRes(null); setSecret(""); }}>
                  Pecah teks lain
                </button>
                <button type="button" className="btn btn-outline" onClick={() => setTab("combine")}>
                  Coba satukan kembali
                </button>
              </div>
            </div>
          )}
        </>
      )}

      {tab === "combine" && (
        <form className="card" onSubmit={handleCombine}>
          <StepTitle num={1} title="Kumpulkan potongan dari orang-orang" hint="Unggah file potongan kunci (-kunci-....json) atau tempel kodenya. Jumlahnya minimal sesuai yang ditentukan saat dipecah." />
          <FileDropzone
            multiple
            onFiles={addPieceFiles}
            title="Pilih file potongan"
            subtitle="Bisa pilih beberapa file sekaligus"
            buttonText="Pilih file potongan"
          />
          {pieceFiles.length > 0 && (
            <div className="chip-row">
              {pieceFiles.map((p) => (
                <span key={p.name} className="chip">
                  <KeyRound size={13} /> {p.name}
                  <button type="button" onClick={() => setPieceFiles((prev) => prev.filter((x) => x.name !== p.name))}>
                    <X size={13} />
                  </button>
                </span>
              ))}
            </div>
          )}

          <div className="field-label" style={{ marginTop: 16 }}>Atau tempel kode potongan (satu kode per baris)</div>
          <textarea className="input mono" rows={4} value={codes} onChange={(e) => setCodes(e.target.value)} placeholder={"PRV2.xxxxxxxx.1....\nPRV2.xxxxxxxx.3...."} />
          <div className="step-hint" style={{ marginTop: 8 }}>{pieceCount} potongan dimasukkan</div>

          {combineErr && <div className="alert err" style={{ marginTop: 16 }}>{combineErr}</div>}

          <button type="submit" className="btn btn-primary btn-xl" disabled={combineLoading}>
            <Merge size={20} /> {combineLoading ? "Sedang menyatukan..." : "Satukan Kembali"}
          </button>

          {combineRes && (
            <div className="result-inline">
              <div className="success-head" style={{ marginBottom: 12 }}>
                <CheckCircle2 size={36} color="#16a34a" />
                <div>
                  <h2>Teks rahasia berhasil disatukan!</h2>
                  <p>Dibuka memakai potongan nomor {combineRes.used_share_indices.join(", ")}.</p>
                </div>
              </div>
              <pre className="preview-box big">{combineRes.secret}</pre>
              <button type="button" className="btn" onClick={() => copy("secret", combineRes.secret)}>
                {copied === "secret" ? <Check size={15} color="#16a34a" /> : <Copy size={15} />}
                {copied === "secret" ? "Tersalin" : "Salin teks"}
              </button>
            </div>
          )}
        </form>
      )}
    </div>
  );
}

const BASE = "/api";

/** Ubah pesan error teknis dari server menjadi bahasa sehari-hari. */
export function friendlyError(raw) {
  const msg = String(raw || "");
  const need = msg.match(/Need at least (\d+)/i);
  if (need) {
    let text = `Potongan kunci belum cukup. Dibutuhkan minimal ${need[1]} potongan kunci yang benar untuk membuka.`;
    if (/checksum|salah ketik|terpotong/i.test(msg)) text += " Salah satu kode potongan kunci sepertinya salah ketik atau terpotong.";
    if (/bukan milik|belongs to package/i.test(msg)) text += " Ada potongan kunci yang bukan untuk file ini.";
    if (/Duplicate/i.test(msg)) text += " Ada potongan kunci yang dimasukkan dua kali.";
    return text;
  }
  if (/Not enough valid shares/i.test(msg)) {
    return "Potongan kunci belum cukup atau ada yang salah. Masukkan minimal sebanyak jumlah yang ditentukan saat teks dipecah.";
  }
  if (/Owner Share #1|requires Owner|proof rejected|tanpa bukti Share #1/i.test(msg)) {
    return "Potongan kunci milik Anda (nomor 1) tidak cocok dengan file ini. Pastikan Anda memakai potongan nomor 1 yang benar.";
  }
  if (/authentication failed|tampered|SHA-256 mismatch/i.test(msg)) {
    return "File tidak bisa dibuka: file terkunci rusak/sudah diubah, atau potongan kunci tidak cocok.";
  }
  if (/bukan milik|belongs to package/i.test(msg)) return "Potongan kunci ini bukan untuk file ini.";
  if (/checksum|salah ketik|terpotong/i.test(msg)) return "Kode potongan kunci salah ketik atau terpotong. Coba salin ulang dengan lengkap.";
  if (/UPLOADED_ZIP_BUNDLE/i.test(msg)) {
    return "File yang Anda pilih masih berupa paket ZIP. Klik kanan file ZIP tersebut lalu pilih Extract / Ekstrak semua dulu, baru pilih file yang berakhiran -terkunci.json di dalamnya.";
  }
  if (/UPLOADED_SHARE_INSTEAD_OF_PACKAGE/i.test(msg)) {
    return "File yang Anda pilih adalah file potongan kunci, bukan file yang terkunci. Masukkan file ini di Langkah 2 (Potongan Kunci), lalu pilih file berakhiran -terkunci.json di Langkah 1.";
  }
  if (/UPLOADED_PACKAGE_INSTEAD_OF_SHARE/i.test(msg)) {
    return "File yang Anda pilih adalah file terkunci, bukan potongan kunci. Masukkan ke Langkah 1, lalu di Langkah 2 masukkan file potongan kuncinya (-kunci-...).";
  }
  if (/Unsupported container|Invalid \.privora|Corrupted \.privora|container is empty/i.test(msg)) {
    return "File ini bukan file terkunci hasil dari PRIVORA (biasanya namanya berakhiran -terkunci.json), atau isinya rusak.";
  }
  if (/Invalid \.prvkey|Format share tidak dikenali|Missing PRV2|Empty share/i.test(msg)) {
    return "Potongan kunci tidak dikenali. Gunakan file potongan kunci (-kunci-....json) atau tempel kode potongan kuncinya.";
  }
  if (/Duplicate/i.test(msg)) return "Ada potongan kunci yang dimasukkan dua kali.";
  if (/deposit failed|tidak dapat dihubungi|offline|tidak dikonfigurasi/i.test(msg)) {
    return "Server penyimpan sedang tidak aktif. Pilih opsi “Saya bagikan sendiri”, atau coba lagi nanti.";
  }
  if (/exceeds|too large|terlalu besar/i.test(msg)) return "Ukuran file terlalu besar (maksimal 10 MB).";
  if (/cannot be empty|Upload a file|non-empty/i.test(msg)) return "Isinya masih kosong. Pilih file atau tulis teks terlebih dahulu.";
  if (/Failed to fetch|NetworkError|ECONNREFUSED/i.test(msg)) {
    return "Tidak bisa terhubung ke server. Pastikan aplikasi backend sedang berjalan.";
  }
  return msg || "Terjadi kesalahan. Silakan coba lagi.";
}

async function parseError(res) {
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    const data = await res.json().catch(() => null);
    if (data?.detail) return Array.isArray(data.detail) ? data.detail.map((d) => d.msg).join(", ") : data.detail;
  }
  const text = await res.text().catch(() => "");
  return text || `Error ${res.status}`;
}

async function reqJson(url, opts = {}) {
  let res;
  try {
    res = await fetch(BASE + url, { credentials: "same-origin", ...opts });
  } catch (err) {
    throw new Error(friendlyError(err.message));
  }
  if (!res.ok) throw new Error(friendlyError(await parseError(res)));
  return res.json();
}

export const adminApi = {
  me: () => reqJson("/admin/me"),
  login: (email, password) =>
    reqJson("/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    }),
  logout: () => reqJson("/admin/logout", { method: "POST" }),
  overview: () => reqJson("/admin/overview"),
  packages: () => reqJson("/admin/packages"),
  purgePackage: (packageId) => reqJson(`/admin/packages/${encodeURIComponent(packageId)}`, { method: "DELETE" }),
  audit: (limit = 40) => reqJson(`/admin/audit?limit=${limit}`),
  evaluate: () => reqJson("/admin/evaluate"),
};

export const toolsApi = {
  health: () => reqJson("/health"),
  cluster: () => reqJson("/tools/cluster"),
  encrypt: (formData) => reqJson("/tools/encrypt", { method: "POST", body: formData }),
  inspect: (formData) => reqJson("/tools/inspect", { method: "POST", body: formData }),
  verify: (formData) => reqJson("/tools/verify", { method: "POST", body: formData }),
  decrypt: (formData) => reqJson("/tools/decrypt", { method: "POST", body: formData }),
  splitSecret: (payload) =>
    reqJson("/tools/split-secret", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  combineSecret: (payload) =>
    reqJson("/tools/combine-secret", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  evaluate: (quick = true) => reqJson(`/tools/evaluate?quick=${quick ? "true" : "false"}`),
};

export function downloadBase64(b64, filename, mimeType = "application/octet-stream") {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  const blob = new Blob([bytes], { type: mimeType });
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = href;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(href), 2000);
}

export function base64ToFile(b64, filename, mimeType = "application/json") {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return new File([bytes], filename, { type: mimeType });
}

const RECENT_KEY = "privora_recent_locked_v1";

/** Simpan daftar file terkunci terbaru di tab ini (hanya ciphertext terenkripsi, tanpa kunci). */
export function saveRecentLocked(encryptData) {
  try {
    if (!encryptData?.package_b64 || encryptData.package_b64.length > 2_000_000) return;
    const prev = getRecentLocked().filter((item) => item.package_id !== encryptData.package_id);
    const entry = {
      package_id: encryptData.package_id,
      package_filename: encryptData.package_filename,
      package_b64: encryptData.package_b64,
      filename: encryptData.filename,
      original_size: encryptData.original_size,
      threshold: encryptData.threshold,
      total_shares: encryptData.total_shares,
      mode: encryptData.mode,
    };
    sessionStorage.setItem(RECENT_KEY, JSON.stringify([entry, ...prev].slice(0, 3)));
  } catch {
    // Abaikan jika penyimpanan sesi penuh
  }
}

export function getRecentLocked() {
  try {
    const raw = sessionStorage.getItem(RECENT_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function formatBytes(bytes) {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let val = Number(bytes);
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

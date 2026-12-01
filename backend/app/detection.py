"""Deteksi informasi sensitif hibrida: Regex (+validator) -> Entropy Secret Scanner -> NER Indonesia -> Context -> kolom CSV -> aturan kustom."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
import ipaddress
import math
import re
from collections import Counter

CATEGORY_MAP = {
    "Identitas pribadi": ["PERSON_CONTEXT", "DATE_OF_BIRTH", "NIK", "NPWP", "NOMOR_KK", "PASSPORT", "SIM", "NISN", "NIM", "BPJS_ID", "PLATE_NUMBER"],
    "Informasi kontak": ["EMAIL", "PHONE", "ADDRESS"],
    "Informasi finansial": ["BANK_ACCOUNT", "CREDIT_CARD", "CVV_PIN", "FINANCIAL_CONTEXT"],
    "Kredensial & rahasia": ["PASSWORD", "OTP", "API_KEY", "ACCESS_TOKEN", "PRIVATE_KEY", "CONNECTION_STRING"],
    "Data kesehatan": ["HEALTH_CONTEXT"],
    "Biometrik & genetik": ["BIOMETRIC_CONTEXT", "GENETIC_CONTEXT"],
    "Lokasi & jaringan": ["GPS_COORDINATE", "LOCATION_CONTEXT", "IP_ADDRESS", "MAC_ADDRESS"],
    "Pendidikan & pekerjaan": ["STUDENT_CONTEXT", "EMPLOYEE_ID", "SALARY_CONTEXT"],
    "Informasi hukum": ["LEGAL_CONTEXT"],
    "Komunikasi pribadi": ["PRIVATE_COMMUNICATION"],
    "Rahasia bisnis": ["CONFIDENTIAL_CONTEXT"],
    "Aturan kustom (admin)": ["CUSTOM"],
}

ENTITY_LABEL = {
    "PERSON_CONTEXT": "Nama orang", "DATE_OF_BIRTH": "Tanggal lahir / TTL", "NIK": "NIK", "NPWP": "NPWP",
    "NOMOR_KK": "Nomor KK", "PASSPORT": "Paspor", "SIM": "SIM", "NISN": "NISN", "NIM": "NIM",
    "BPJS_ID": "BPJS / Polis asuransi", "PLATE_NUMBER": "Nomor kendaraan / STNK",
    "EMAIL": "Email", "PHONE": "Telepon", "ADDRESS": "Alamat",
    "BANK_ACCOUNT": "Rekening bank", "CREDIT_CARD": "Kartu kredit", "CVV_PIN": "CVV / PIN",
    "FINANCIAL_CONTEXT": "Data finansial",
    "PASSWORD": "Password / Rahasia", "OTP": "Kode OTP", "API_KEY": "API key", "ACCESS_TOKEN": "Access token",
    "PRIVATE_KEY": "Private key", "CONNECTION_STRING": "Connection string",
    "HEALTH_CONTEXT": "Data kesehatan",
    "BIOMETRIC_CONTEXT": "Biometrik", "GENETIC_CONTEXT": "Genetik",
    "GPS_COORDINATE": "Koordinat GPS", "LOCATION_CONTEXT": "Lokasi", "IP_ADDRESS": "Alamat IP", "MAC_ADDRESS": "Alamat MAC",
    "STUDENT_CONTEXT": "Data akademik", "EMPLOYEE_ID": "ID pegawai", "SALARY_CONTEXT": "Gaji",
    "LEGAL_CONTEXT": "Data hukum", "PRIVATE_COMMUNICATION": "Komunikasi pribadi",
    "CONFIDENTIAL_CONTEXT": "Rahasia bisnis", "CUSTOM": "Aturan kustom",
}

RISK = {
    **{k: "CRITICAL" for k in ["PASSWORD", "OTP", "API_KEY", "ACCESS_TOKEN", "PRIVATE_KEY", "CONNECTION_STRING", "CVV_PIN"]},
    **{k: "HIGH" for k in [
        "NIK", "NPWP", "NOMOR_KK", "PASSPORT", "BPJS_ID", "BANK_ACCOUNT", "CREDIT_CARD",
        "HEALTH_CONTEXT", "BIOMETRIC_CONTEXT", "GENETIC_CONTEXT", "GPS_COORDINATE",
        "LEGAL_CONTEXT", "SALARY_CONTEXT", "CONFIDENTIAL_CONTEXT", "LOCATION_CONTEXT", "FINANCIAL_CONTEXT",
    ]},
    **{k: "MEDIUM" for k in [
        "EMAIL", "PHONE", "ADDRESS", "PERSON_CONTEXT", "DATE_OF_BIRTH", "STUDENT_CONTEXT",
        "EMPLOYEE_ID", "PRIVATE_COMMUNICATION", "SIM", "NISN", "NIM", "PLATE_NUMBER",
        "IP_ADDRESS", "MAC_ADDRESS",
    ]},
    "CUSTOM": "HIGH",
}
RISK_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

# Entitas wadah/kalimat utuh yang jika melingkupi entitas lebih kecil (misal email di dalam pesan pribadi/alamat)
# tetap dipertahankan penuh agar sisa kalimat sensitif tidak bocor.
_CONTAINER_ENTITIES = {
    "PRIVATE_KEY", "CONNECTION_STRING", "ADDRESS", "HEALTH_CONTEXT", "LEGAL_CONTEXT",
    "BIOMETRIC_CONTEXT", "GENETIC_CONTEXT", "LOCATION_CONTEXT",
    "PRIVATE_COMMUNICATION", "CONFIDENTIAL_CONTEXT", "DATE_OF_BIRTH",
}

# ------------------------------------------------------------------ validator
_PROVINCE = {
    *range(11, 22), 31, 32, 33, 34, 35, 36, 51, 52, 53,
    61, 62, 63, 64, 65, 71, 72, 73, 74, 75, 76, 81, 82, 91, 92, 93, 94, 95, 96, 97,
}

_NON_PERSON_FIRST = {
    "kota", "negara", "pertiwi", "jari", "kandung", "rumah", "mertua", "angkat", "tiri",
    "hamil", "menyusui", "bangsa", "dokter", "guru", "pimpinan", "direktur", "karyawan",
    "nasabah", "pasien", "pelanggan", "pengguna", "admin", "sistem", "hukum", "kantor",
    "perusahaan", "dinas", "kementerian", "presiden", "menteri", "gubernur", "bupati",
}

_SERIAL_CONTEXT = re.compile(r"(?i)\b(?:seri|serial|produk|sku|invoice|resi|order|tracking|barcode|imei|referensi|ref)\b")
_NIK_CONTEXT = re.compile(r"(?i)\b(?:nik|ktp|no\.?\s*ktp|nomor\s+induk\s+kependudukan)\b")
_VERSION_CONTEXT = re.compile(r"(?i)(?:v|ver|versi|version|release)\s*[:=]?\s*$")


def valid_nik(s: str) -> bool:
    """16 digit: provinsi valid, tanggal lahir (+40 untuk perempuan) dan bulan valid."""
    if not re.fullmatch(r"\d{16}", s) or int(s[:2]) not in _PROVINCE:
        return False
    day, month = int(s[6:8]), int(s[8:10])
    day = day - 40 if day > 40 else day
    return 1 <= day <= 31 and 1 <= month <= 12


def luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _valid_gps(val: str) -> bool:
    try:
        parts = re.split(r"\s*[,;]\s*", val.strip())
        if len(parts) != 2:
            return False
        lat, lon = float(parts[0]), float(parts[1])
        return -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0 and not (lat == 0.0 and lon == 0.0)
    except ValueError:
        return False


def _valid_ipv4(val: str) -> bool:
    try:
        ipaddress.IPv4Address(val)
        return True
    except ValueError:
        return False


def _first_group(m: re.Match, pat: re.Pattern) -> tuple[int, int]:
    for idx in range(1, pat.groups + 1):
        if m.group(idx) is not None:
            return m.start(idx), m.end(idx)
    return m.start(), m.end()


# ------------------------------------------------------------------ pola regex langsung
REGEX = {
    "NIK": re.compile(r"(?<!\d)\d{16}(?!\d)"),
    "EMAIL": re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+(?![\w.-])", re.I),
    "PHONE": re.compile(
        r"(?<!\d)(?<!\d\.)(?:\+62[\s.-]?|62[\s.-]?|0)8\d{1,3}[\s.-]?\d{3,4}[\s.-]?\d{2,5}(?!\d)(?!\.\d)"
        r"|(?<!\d)(?<!\d\.)(?:\(0[2-79]\d{1,2}\)|(?:\+62[\s.-]?|0)[2-79]\d{1,2})[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?!\d)(?!\.\d)"
    ),
    "GPS_COORDINATE": re.compile(r"(?<!\d)-?\d{1,2}\.\d{4,}\s*[,;]\s*-?\d{1,3}\.\d{4,}(?!\d)"),
    "NPWP": re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}(?!\d)"),
    "IP_ADDRESS": re.compile(r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])"),
    "MAC_ADDRESS": re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
    "API_KEY": re.compile(
        r"\b(?:sk-(?:proj-|live_|test_)?[A-Za-z0-9_-]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}"
        r"|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,}"
        r"|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{16,}|glpat-[A-Za-z0-9_-]{20,}|whsec_[A-Za-z0-9]{20,})"
        r"|(?i:\b(?:api[_-]?key|apikey|x-api-key|secret[_-]?key|private[_-]?token|webhook[_-]?secret)\b)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-.]{12,})"
    ),
    "ACCESS_TOKEN": re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
        r"|(?i:\bBearer)[ \t]+([A-Za-z0-9._\-+/=]{16,})"
        r"|(?i:\b(?:access|refresh|auth|oauth|session)[_-]?(?:token|id)\b)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9._\-+/=]{12,})"
    ),
    "PRIVATE_KEY": re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{1,16384}?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        r"|-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]{1,16384}?-----END PGP PRIVATE KEY BLOCK-----"
        r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[ \t]*\r?\n[A-Za-z0-9+/=]{16,})*"
    ),
    "CONNECTION_STRING": re.compile(
        r"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?|mssql|sqlite|oracle)://[^\s'\"<>]+"
        r"|\bjdbc:[a-z0-9]+:[^\s'\"<>]+",
        re.I,
    ),
}
_CARD = re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")

_NAME_TITLE = r"[A-Z][A-Za-z'.\-]+(?:[ \t]+(?:bin|binti|al|[A-Z][A-Za-z'.\-]+)){0,4}"
_NAME_LOWER_END = r"[a-z][a-z'.\-]+(?:[ \t]+[a-z][a-z'.\-]+){0,2}(?=[ \t]*(?:[,;\n]|$))"
_SEP = r"[\"']?\s*(?:[:=]|adalah)\s*"
_NUMVAL = r"[\"']?((?:Rp\.?\s*)?\d(?:[\d.,]*\d)?)"
_ID = r"[\"']?((?=[A-Z0-9./-]*\d)[A-Z0-9./-]{5,25})"
_QUOTED_OR_LINE = r'(?:"([^"\n]{%d,%d})"|\'([^\'\n]{%d,%d})\'|([^\n;]{%d,%d}))'


def _qline(mn: int, mx: int) -> str:
    return _QUOTED_OR_LINE % (mn, mx, mn, mx, mn, mx)


CONTEXT: dict[str, list[re.Pattern]] = {
    "PERSON_CONTEXT": [
        re.compile(
            r"(?i:\bnama(?:[ \t]+(?:lengkap|pasien|nasabah|karyawan|peserta|pelanggan|pemilik|penerima|pengirim|pelapor|tersangka|saksi|pemohon|mahasiswa|siswa|ibu[ \t]+kandung))?)"
            + _SEP + r'(?:"([^"\n]{2,80})"|\'([^\'\n]{2,80})\'|(' + _NAME_TITLE + r")|(" + _NAME_LOWER_END + r"))"
        ),
        re.compile(r"(?i:\b(?:nama[ \t]+saya|atas[ \t]+nama|a\.n\.?))[ \t]+(" + _NAME_TITLE + ")"),
        re.compile(r"(?i:\b(?:pasien|nasabah|karyawan|pemohon|tersangka|pelapor|saksi|penerima|pengirim)\b)[\"']?\s*[:=]\s*(?:\"([^\"\n]{2,80})\"|\'([^\'\n]{2,80})\'|(" + _NAME_TITLE + "))"),
        re.compile(r"\b(?:Bapak|Ibu|Bpk\.?|Sdr\.?|Sdri\.?|Saudara|Saudari|Tn\.?|Ny\.?|Nn\.?|Dr\.?|Prof\.?|H\.|Hj\.)[ \t]+(" + _NAME_TITLE + ")"),
    ],
    "DATE_OF_BIRTH": [
        re.compile(r"(?i:\b(?:tanggal[ \t]+lahir|tgl\.?[ \t]*lahir|tempat(?:[ \t]*(?:,|/|dan))?[ \t]*tgl\.?[ \t]*lahir|TTL|date[ \t]+of[ \t]+birth|DOB)\b)" + _SEP + _qline(4, 80)),
    ],
    "NPWP": [re.compile(r"(?i:\bNPWP\b)[\"']?\s*(?:[:=]|adalah)?\s*[\"']?(\d{15,16})(?!\d)")],
    "NOMOR_KK": [re.compile(r"(?i:\b(?:nomor[ \t]+KK|no\.?[ \t]*KK|kartu[ \t]+keluarga)\b)[\"']?\s*[:=]?\s*[\"']?(\d{16})(?!\d)")],
    "PASSPORT": [re.compile(r"(?i:\b(?:paspor|passport)\b)\s*(?:(?i:nomor|no\.?))?\s*[\"']?\s*[:=]?\s*[\"']?((?=[A-Z0-9]*\d)[A-Z0-9]{6,12})\b")],
    "NISN": [re.compile(r"(?i:\bNISN\b)[\"']?\s*[:=]?\s*[\"']?(\d{10})(?!\d)")],
    "NIM": [re.compile(r"(?i:\bNIM\b)[\"']?\s*[:=]?\s*" + _ID)],
    "SIM": [re.compile(r"(?i:\b(?:nomor[ \t]+SIM|no\.?[ \t]*SIM|SIM[ \t]+[ABC]\d?)\b)[\"']?\s*[:=]?\s*[\"']?(\d{8,16})(?!\d)")],
    "BPJS_ID": [
        re.compile(r"(?i:\b(?:no\.?[ \t]*)?(?:BPJS(?:[ \t]+(?:Kesehatan|Ketenagakerjaan))?|KIS|nomor[ \t]+polis|no\.?[ \t]*polis)\b)[\"']?\s*[:=]?\s*[\"']?(\d{10,16})(?!\d)"),
    ],
    "PLATE_NUMBER": [
        re.compile(r"(?i:\b(?:plat[ \t]+nomor|no\.?[ \t]*(?:polisi|pol|STNK|BPKB|rangka))\b)[\"']?\s*[:=]\s*[\"']?([A-Z]{1,2}[ \t]?\d{1,4}[ \t]?[A-Z]{1,3}|[A-Z0-9-]{6,20})"),
    ],
    "PHONE": [
        re.compile(r"(?i:\b(?:telepon|telp\.?|no\.?[ \t]*(?:hp|wa|telp|telepon)|whatsapp|ponsel|phone)\b)[\"']?\s*[:=]\s*[\"']?(\+?\d[\d\s().-]{7,18}\d)"),
    ],
    "BANK_ACCOUNT": [
        re.compile(r"(?i:\b(?:nomor[ \t]+rekening|no\.?[ \t]*rek(?:ening)?|norek|rek\.|rekening(?:[ \t]+bank)?|account[ \t]+number)\b)[\"']?\s*[:=]?\s*[\"']?(?:[A-Za-z]{2,10}[ \t]+)?(\d[\d-]{6,22}\d)"),
        re.compile(r"(?i:\b(?:BCA|Mandiri|BRI|BNI|BSI|CIMB(?:[ \t]+Niaga)?|Permata|Danamon|BTN|OCBC|Maybank|Muamalat|Jenius|SeaBank|Jago)\b)[ \t]+(?:(?i:no\.?|rek\.?|rekening)[ \t]*)?[:=]?\s*[\"']?(\d[\d-]{6,18}\d)"),
        re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{11,28})\b"),
    ],
    "CVV_PIN": [
        re.compile(r"(?i:\b(?:CVV2?|CVC2?|PIN(?:[ \t]+(?:ATM|kartu|transaksi|rekening))?)\b)" + _SEP + r"[\"']?(\d{3,8})(?!\d)"),
    ],
    "PASSWORD": [
        re.compile(r'(?i:\b(?:password|passwd|pwd|kata[ \t]+sandi|sandi|kata[ \t]+laluan|passcode|passphrase|client[_-]?secret|app[_-]?secret)\b)' + _SEP + r'(?:"([^"\n]{3,128})"|\'([^\'\n]{3,128})\'|(\S{4,128}))'),
    ],
    "OTP": [re.compile(r"(?i:\b(?:OTP|kode[ \t]+(?:verifikasi|otp|otentikasi)|2FA)\b)[\"']?\s*(?:[:=]|adalah)?\s*[\"']?(\d{4,8})(?!\d)")],
    "ADDRESS": [
        re.compile(r"(?i:\b(?:alamat(?:[ \t]+rumah|[ \t]+lengkap|[ \t]+ktp|[ \t]+kantor)?|domisili)\b)[\"']?\s*[:=]\s*" + _qline(5, 180)),
        re.compile(r"(?i:\b(?:beralamat|berdomisili|tinggal)[ \t]+di\b)[ \t]+([^\n;]{5,140})"),
    ],
    "FINANCIAL_CONTEXT": [
        re.compile(r"(?i:\b(?:saldo|penghasilan|pendapatan|omzet|nominal[ \t]+transaksi|jumlah[ \t]+transfer|nilai[ \t]+investasi|pinjaman|utang|tagihan|limit[ \t]+kredit)\b)[\"']?\s*(?:[:=]|sebesar)?\s*" + _NUMVAL),
    ],
    "SALARY_CONTEXT": [
        re.compile(r"(?i:\b(?:gaji(?:[ \t]+(?:pokok|bersih|kotor))?|upah|salary|take[ \t]+home[ \t]+pay|tunjangan)\b)[\"']?\s*(?:[:=]|sebesar)?\s*" + _NUMVAL),
    ],
    "HEALTH_CONTEXT": [
        re.compile(r"(?i:\b(?:diagnosis|diagnosa|riwayat[ \t]+penyakit|keluhan[ \t]+medis|hasil[ \t]+lab(?:oratorium)?|rekam[ \t]+medis|no\.?[ \t]*rm|resep[ \t]+obat|kondisi[ \t]+kesehatan|golongan[ \t]+darah|tekanan[ \t]+darah|alergi)\b)[\"']?\s*[:=]\s*" + _qline(2, 180)),
        re.compile(r"(?i:\bdidiagnosis(?:[ \t]+menderita)?)[ \t]+([^\n;.,]{3,100})"),
    ],
    "LOCATION_CONTEXT": [
        re.compile(r"(?i:\b(?:lokasi[ \t]+sekarang|alamat[ \t]+lokasi|posisi[ \t]+terkini|lokasi[ \t]+perangkat)\b)[\"']?\s*[:=]\s*" + _qline(3, 120)),
    ],
    "EMPLOYEE_ID": [
        re.compile(r"(?i:\b(?:NIP|NIDN|NRP|ID[ \t]+pegawai|ID[ \t]+karyawan|NIK[ \t]+pegawai|no\.?[ \t]*pegawai)\b)[\"']?\s*[:=]?\s*" + _ID),
    ],
    "STUDENT_CONTEXT": [
        re.compile(r"(?i:\b(?:IPK|GPA|nilai[ \t]+akademik|nilai[ \t]+ujian|transkrip)\b)[\"']?\s*[:=]\s*" + _qline(1, 80)),
    ],
    "LEGAL_CONTEXT": [
        re.compile(r"(?i:\b(?:nomor[ \t]+perkara|no\.?[ \t]*perkara|putusan[ \t]+pengadilan|catatan[ \t]+kriminal|pasal[ \t]+dakwaan|laporan[ \t]+polisi|surat[ \t]+kuasa)\b)[\"']?\s*[:=]\s*" + _qline(3, 160)),
    ],
    "BIOMETRIC_CONTEXT": [
        re.compile(r"(?i:\b(?:sidik[ \t]+jari|pengenalan[ \t]+wajah|face[ \t]*id|iris[ \t]+mata|retina|data[ \t]+biometrik|voiceprint)\b)[\"']?\s*[:=]\s*" + _qline(2, 140)),
    ],
    "GENETIC_CONTEXT": [
        re.compile(r"(?i:\b(?:data[ \t]+genetik|hasil[ \t]+tes[ \t]+genetik|profil[ \t]+DNA|sekuens[ \t]+DNA|tes[ \t]+DNA)\b)[\"']?\s*[:=]\s*" + _qline(2, 140)),
    ],
    "PRIVATE_COMMUNICATION": [
        re.compile(r"(?i:\b(?:pesan[ \t]+pribadi|isi[ \t]+email|percakapan[ \t]+rahasia|komunikasi[ \t]+internal|catatan[ \t]+pribadi|isi[ \t]+chat|pesan[ \t]+rahasia)\b)[\"']?\s*[:=]\s*" + _qline(3, 220)),
    ],
    "CONFIDENTIAL_CONTEXT": [
        re.compile(r"(?i:\b(?:rahasia[ \t]+perusahaan|trade[ \t]+secret|strategi[ \t]+internal|kontrak[ \t]+rahasia|rencana[ \t]+akuisisi|dokumen[ \t]+rahasia|nilai[ \t]+kontrak|anggaran[ \t]+rahasia)\b)[\"']?\s*[:=]\s*" + _qline(3, 220)),
    ],
}

# header kolom CSV -> jenis entitas (seluruh sel kolom itu dianggap sensitif)
CSV_HEADERS = {
    "PERSON_CONTEXT": ("nama", "name", "nama_lengkap", "full_name", "nama_pasien", "nama_karyawan", "pemilik"),
    "DATE_OF_BIRTH": ("tanggal_lahir", "tgl_lahir", "ttl", "dob", "birth_date"),
    "ADDRESS": ("alamat", "address", "domisili", "alamat_rumah", "alamat_ktp"),
    "PHONE": ("telepon", "telp", "hp", "phone", "no_hp", "nomor_hp", "whatsapp", "no_wa"),
    "NIK": ("nik", "no_ktp", "ktp"),
    "NPWP": ("npwp", "no_npwp"),
    "NOMOR_KK": ("no_kk", "nomor_kk", "kk"),
    "PASSPORT": ("paspor", "passport", "no_paspor"),
    "SIM": ("sim", "no_sim"),
    "NISN": ("nisn",),
    "NIM": ("nim",),
    "BPJS_ID": ("bpjs", "no_bpjs", "nomor_polis", "polis"),
    "PLATE_NUMBER": ("plat_nomor", "no_polisi", "stnk"),
    "EMAIL": ("email", "e-mail", "surel"),
    "BANK_ACCOUNT": ("rekening", "no_rekening", "norek", "account_number"),
    "CREDIT_CARD": ("kartu_kredit", "credit_card", "no_kartu"),
    "CVV_PIN": ("cvv", "cvc", "pin"),
    "FINANCIAL_CONTEXT": ("saldo", "penghasilan", "pinjaman", "tagihan", "nominal"),
    "PASSWORD": ("password", "kata_sandi", "sandi", "passcode"),
    "OTP": ("otp", "kode_otp"),
    "API_KEY": ("api_key", "apikey", "secret_key"),
    "ACCESS_TOKEN": ("token", "access_token", "refresh_token"),
    "SALARY_CONTEXT": ("gaji", "salary", "upah", "tunjangan"),
    "EMPLOYEE_ID": ("nip", "id_pegawai", "id_karyawan", "nidn"),
    "STUDENT_CONTEXT": ("ipk", "gpa", "nilai"),
    "HEALTH_CONTEXT": ("diagnosis", "diagnosa", "penyakit", "rekam_medis", "golongan_darah", "alergi"),
    "BIOMETRIC_CONTEXT": ("biometrik", "sidik_jari", "voiceprint"),
    "GENETIC_CONTEXT": ("genetik", "dna", "profil_dna"),
    "GPS_COORDINATE": ("koordinat", "gps", "lat_lon"),
    "LOCATION_CONTEXT": ("lokasi", "location"),
    "IP_ADDRESS": ("ip", "ip_address", "alamat_ip"),
    "MAC_ADDRESS": ("mac", "mac_address"),
    "LEGAL_CONTEXT": ("no_perkara", "nomor_perkara", "catatan_kriminal"),
    "PRIVATE_COMMUNICATION": ("pesan_pribadi", "catatan_pribadi", "isi_chat"),
    "CONFIDENTIAL_CONTEXT": ("rahasia", "trade_secret", "strategi_internal"),
}


def _norm_header(h: str) -> str:
    return re.sub(r"[\s-]+", "_", h.strip().lower())


def csv_entity_for_header(header: str) -> str | None:
    h = _norm_header(header)
    for entity, names in CSV_HEADERS.items():
        if h in names:
            return entity
    return None


# ------------------------------------------------------------------ mesin deteksi
def _f(entity, value, start, end, source, confidence, validated=None, note=""):
    return {
        "entity_type": entity, "value": value, "start": start, "end": end,
        "source": source, "risk": RISK.get(entity, "MEDIUM"),
        "confidence": confidence, "validated": validated, "note": note,
    }


def _trim_punct(text: str, start: int, end: int, chars: str = ".,;)") -> tuple[int, int]:
    while end > start and text[end - 1] in chars:
        end -= 1
    return start, end


def _trim_wrapping_quotes(text: str, start: int, end: int) -> tuple[int, int]:
    while end - start >= 2 and text[start] == text[end - 1] and text[start] in ('"', "'"):
        start += 1
        end -= 1
    if end > start and text[end - 1] in ('"', "'") and text[start] not in ('"', "'"):
        end -= 1
    return start, end


_ENTROPY_KV = re.compile(
    r'(?i:\b[A-Za-z0-9_]*(?:secret|token|key|auth|credential|signing|webhook|bearer|salt)[A-Za-z0-9_]*\b)["\']?\s*[:=]\s*["\']?([A-Za-z0-9_\-+/=.]{12,128})'
)
_NER_PERSON_PATTERNS = [
    re.compile(r"(?i:\b(?:ditandatangani|disusun|dibuat|dikirim|diterima|diserahkan|disetujui)[ \t]+oleh)[ \t]+([A-Z][A-Za-z'.\-]+(?:[ \t]+[A-Z][A-Za-z'.\-]+){0,3})"),
    re.compile(r"(?i:\b(?:tertanda|ttd|kepada[ \t]+yth\.?|disampaikan[ \t]+kepada|penerima[ \t]+kuasa|pemberi[ \t]+kuasa|pasien[ \t]+bernama|tersangka[ \t]+bernama))[ \t.,:]*([A-Z][A-Za-z'.\-]+(?:[ \t]+[A-Z][A-Za-z'.\-]+){0,3})"),
    re.compile(r"\b(?:dr\.|Ir\.|Drs\.|Dra\.)[ \t]+([A-Z][A-Za-z'.\-]+(?:[ \t]+[A-Z][A-Za-z'.\-]+){0,3})"),
]
_NER_ORG_STOP = {
    "pt", "cv", "ud", "pd", "rs", "rsud", "universitas", "institut", "politeknik", "bank",
    "kementerian", "dinas", "departemen", "fakultas", "kota", "kabupaten", "provinsi", "negara",
    "aplikasi", "sistem", "laporan", "dokumen", "tabel", "bab", "pasal", "pemerintah",
}


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def _mixed_classes(s: str) -> int:
    return sum([
        any(c.islower() for c in s),
        any(c.isupper() for c in s),
        any(c.isdigit() for c in s),
        any(not c.isalnum() for c in s),
    ])


def detect(
    text: str,
    enabled_types: set[str] | None = None,
    custom_rules: list[dict] | None = None,
    csv_cells: list[tuple[int, int, str]] | None = None,
) -> list[dict]:
    found: list[dict] = []

    for entity, pat in REGEX.items():
        for m in pat.finditer(text):
            start, end = _first_group(m, pat)
            if entity in ("API_KEY", "ACCESS_TOKEN"):
                start, end = _trim_wrapping_quotes(text, start, end)
                start, end = _trim_punct(text, start, end, ".,;)\"'")
            value = text[start:end]
            if not value:
                continue

            if entity == "NIK":
                before = text[max(0, start - 32):start]
                if valid_nik(value):
                    found.append(_f("NIK", value, start, end, "regex", 0.97, True, "Struktur NIK valid"))
                elif _NIK_CONTEXT.search(before):
                    found.append(_f("NIK", value, start, end, "regex", 0.85, False, "16 digit dengan konteks NIK (struktur tidak standar)"))
                elif _SERIAL_CONTEXT.search(before):
                    continue  # jelas nomor seri/referensi produk, bukan NIK
                else:
                    found.append(_f("NIK", value, start, end, "regex", 0.40, False, "16 digit tanpa konteks NIK dan struktur tidak valid"))
            elif entity == "GPS_COORDINATE":
                if _valid_gps(value):
                    found.append(_f(entity, value, start, end, "regex", 0.94, True, "Koordinat GPS valid"))
            elif entity == "IP_ADDRESS":
                before = text[max(0, start - 16):start]
                if not _VERSION_CONTEXT.search(before) and _valid_ipv4(value):
                    found.append(_f(entity, value, start, end, "regex", 0.90, True))
            else:
                found.append(_f(entity, value, start, end, "regex", 0.95))

    for m in _CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and luhn(digits):
            if re.fullmatch(r"\d{16}", m.group()) and valid_nik(m.group()):
                continue  # lebih mungkin NIK
            found.append(_f("CREDIT_CARD", m.group(), m.start(), m.end(), "regex", 0.93, True, "Lolos uji Luhn"))

    # Pemindai entropi tinggi untuk token/rahasia kustom tanpa awalan standar
    for m in _ENTROPY_KV.finditer(text):
        start, end = _trim_punct(text, m.start(1), m.end(1), ".,;)\"'")
        val = text[start:end]
        if len(val) >= 12 and _mixed_classes(val) >= 2:
            ent = _shannon_entropy(val)
            if ent >= 3.3:
                found.append(_f("API_KEY", val, start, end, "entropy", 0.88, None, f"Entropi tinggi ({ent:.2f} bit/karakter)"))

    # NER heuristik bahasa Indonesia untuk nama orang berbasis peran/tindakan kalimat
    for npat in _NER_PERSON_PATTERNS:
        for m in npat.finditer(text):
            start, end = _trim_punct(text, m.start(1), m.end(1), ".,;)\"'")
            val = text[start:end].strip()
            if not val:
                continue
            words = [w.strip(".,").lower() for w in val.split()]
            if words[0] in _NON_PERSON_FIRST or any(w in _NER_ORG_STOP for w in words):
                continue
            found.append(_f("PERSON_CONTEXT", val, start, end, "ner", 0.84, None, "NER konteks kalimat Indonesia"))

    for entity, pats in CONTEXT.items():
        for pat in pats:
            for m in pat.finditer(text):
                start, end = _first_group(m, pat)
                if entity == "PASSWORD":
                    start, end = _trim_wrapping_quotes(text, start, end)
                    start, end = _trim_punct(text, start, end, ".,;)\"'")
                elif entity in ("ADDRESS", "HEALTH_CONTEXT", "LEGAL_CONTEXT", "BIOMETRIC_CONTEXT",
                                "GENETIC_CONTEXT", "PRIVATE_COMMUNICATION", "CONFIDENTIAL_CONTEXT",
                                "LOCATION_CONTEXT", "STUDENT_CONTEXT", "DATE_OF_BIRTH"):
                    start, end = _trim_wrapping_quotes(text, start, end)
                    start, end = _trim_punct(text, start, end, ".,;\"'")
                elif entity in ("PERSON_CONTEXT", "PHONE", "BANK_ACCOUNT"):
                    start, end = _trim_wrapping_quotes(text, start, end)
                    start, end = _trim_punct(text, start, end, ".,;)\"'")

                value = text[start:end].strip()
                if not value:
                    continue
                if value != text[start:end]:
                    start = text.index(value, start)
                    end = start + len(value)

                if entity == "PERSON_CONTEXT":
                    first_word = value.split()[0].strip(".,").lower()
                    if first_word in _NON_PERSON_FIRST:
                        continue
                    # Hindari false positive label tunggal seperti "Nama: Alamat" atau kata sambung pendek
                    if len(value) < 2:
                        continue

                if entity == "BANK_ACCOUNT" and pat is CONTEXT["BANK_ACCOUNT"][2]:
                    # IBAN harus berawalan huruf negara valid & mengandung minimal 6 digit
                    if sum(c.isdigit() for c in value) < 6:
                        continue

                found.append(_f(entity, value, start, end, "context", 0.86))

    for start, end, header in csv_cells or []:
        entity = csv_entity_for_header(header)
        if entity and text[start:end].strip():
            found.append(_f(entity, text[start:end], start, end, "csv-column", 0.92, None, f"Kolom CSV '{header}'"))

    for rule in custom_rules or []:
        try:
            pat = re.compile(rule["pattern"])
        except re.error:
            continue
        for m in pat.finditer(text):
            if m.end() > m.start():
                item = _f("CUSTOM", m.group(), m.start(), m.end(), "custom", 0.92, None, f"Aturan: {rule['name']}")
                item["risk"] = rule.get("risk", "HIGH")
                found.append(item)

    if enabled_types is not None:
        found = [d for d in found if d["entity_type"] in enabled_types]

    # 1) Duplikat persis -> ambil confidence tertinggi
    best: dict[tuple, dict] = {}
    for d in found:
        k = (d["entity_type"], d["start"], d["end"])
        if k not in best or d["confidence"] > best[k]["confidence"]:
            best[k] = d

    candidates = sorted(best.values(), key=lambda d: (d["start"], d["end"]))
    cand_starts = [d["start"] for d in candidates]
    # 2) Penggabungan wadah (container) yang melingkupi temuan lebih kecil secara O(N log N)
    containers = [
        d for d in candidates
        if d["entity_type"] in _CONTAINER_ENTITIES or d["source"] in ("csv-column", "custom")
    ]
    suppressed: set[tuple] = set()
    for c in containers:
        ck = (c["entity_type"], c["start"], c["end"])
        contained_types: list[str] = []
        pos = bisect_left(cand_starts, c["start"])
        while pos < len(candidates) and candidates[pos]["start"] <= c["end"]:
            inner = candidates[pos]
            pos += 1
            ik = (inner["entity_type"], inner["start"], inner["end"])
            if ik == ck:
                continue
            if inner["end"] <= c["end"]:
                if RISK_ORDER.get(inner["risk"], 1) > RISK_ORDER.get(c["risk"], 1):
                    c["risk"] = inner["risk"]
                if inner["entity_type"] not in contained_types:
                    contained_types.append(inner["entity_type"])
                suppressed.add(ik)
        if contained_types:
            extra_note = "mencakup " + ", ".join(contained_types)
            c["note"] = f"{c['note']}; {extra_note}".strip("; ")

    remaining = [d for d in candidates if (d["entity_type"], d["start"], d["end"]) not in suppressed]

    prio = {"regex": 4, "custom": 3, "csv-column": 3, "entropy": 3, "ner": 2, "context": 2}
    ordered = sorted(
        remaining,
        key=lambda d: (
            -RISK_ORDER.get(d["risk"], 1),
            -prio.get(d["source"], 0),
            -d["confidence"],
            -(d["end"] - d["start"]),
            d["start"],
        ),
    )
    chosen: list[dict] = []
    starts_sorted: list[int] = []
    ends_sorted: list[int] = []
    for d in ordered:
        s, e = d["start"], d["end"]
        idx = bisect_right(ends_sorted, s)
        if idx < len(starts_sorted) and starts_sorted[idx] < e:
            continue
        starts_sorted.insert(idx, s)
        ends_sorted.insert(idx, e)
        chosen.append(d)
    chosen.sort(key=lambda d: (d["start"], d["end"]))
    for i, d in enumerate(chosen):
        d["id"] = i
        d["label"] = ENTITY_LABEL.get(d["entity_type"], d["entity_type"])
    return chosen


def all_entity_types() -> set[str]:
    return {t for ts in CATEGORY_MAP.values() for t in ts}

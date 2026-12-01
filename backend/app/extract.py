import csv
import io

import pymupdf
from docx import Document as DocxDocument

from .config import settings


class ExtractError(ValueError):
    pass


def extract(filename: str, raw: bytes) -> tuple[str, str, list[tuple[int, int, str]]]:
    """Return (text, format, csv_cells). csv_cells = (start, end, header) untuk sel tanpa kutipan."""
    if len(raw) > settings.MAX_UPLOAD_BYTES:
        raise ExtractError(f"Ukuran file melebihi {settings.MAX_UPLOAD_BYTES // 1024 // 1024} MB.")
    name = filename.lower()
    cells: list[tuple[int, int, str]] = []
    if name.endswith(".txt"):
        text, fmt = raw.decode("utf-8-sig", errors="replace"), "txt"
    elif name.endswith(".pdf"):
        try:
            pdf = pymupdf.open(stream=raw, filetype="pdf")
        except Exception as exc:
            raise ExtractError("PDF tidak dapat dibaca.") from exc
        with pdf:
            text = "\n".join(p.get_text("text") for p in pdf)
        fmt = "pdf"
        if not text.strip():
            raise ExtractError("PDF tidak berisi teks (kemungkinan hasil scan). OCR belum tersedia.")
    elif name.endswith(".docx"):
        try:
            doc = DocxDocument(io.BytesIO(raw))
        except Exception as exc:
            raise ExtractError("DOCX tidak dapat dibaca.") from exc
        parts: list[str] = []
        for sec in doc.sections:
            for p in sec.header.paragraphs:
                if p.text.strip():
                    parts.append(p.text)
        parts.extend(p.text for p in doc.paragraphs)
        for table in doc.tables:
            for row in table.rows:
                parts.append(" | ".join(c.text for c in row.cells))
        for sec in doc.sections:
            for p in sec.footer.paragraphs:
                if p.text.strip():
                    parts.append(p.text)
        text, fmt = "\n".join(parts), "docx"
    elif name.endswith(".csv"):
        text, cells = _csv(raw.decode("utf-8-sig", errors="replace"))
        fmt = "csv"
    else:
        raise ExtractError("Format tidak didukung. Gunakan TXT, PDF, DOCX, atau CSV.")
    if len(text) > settings.MAX_CHARS:
        raise ExtractError(f"Teks terlalu panjang (maks {settings.MAX_CHARS:,} karakter).")
    if not text.strip():
        raise ExtractError("Tidak ada teks yang dapat diekstrak.")
    return text, fmt, cells


def _csv(decoded: str) -> tuple[str, list[tuple[int, int, str]]]:
    rows = list(csv.reader(io.StringIO(decoded)))
    if not rows:
        return "", []
    headers = rows[0]
    out: list[str] = []
    cells: list[tuple[int, int, str]] = []
    pos = 0
    for r_i, row in enumerate(rows):
        for c_i, cell in enumerate(row):
            needs_quote = any(ch in cell for ch in [",", '"', "\n", "\r"])
            piece = '"' + cell.replace('"', '""') + '"' if needs_quote else cell
            if r_i > 0 and c_i < len(headers) and cell and '"' not in cell and "\n" not in cell and "\r" not in cell:
                off = 1 if needs_quote else 0
                cells.append((pos + off, pos + off + len(cell), headers[c_i]))
            out.append(piece)
            pos += len(piece)
            if c_i < len(row) - 1:
                out.append(",")
                pos += 1
        out.append("\n")
        pos += 1
    return "".join(out), cells

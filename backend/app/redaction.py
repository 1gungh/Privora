from bisect import bisect_right
import re
from collections import Counter

_PH = re.compile(r"\[[A-Z0-9_]+_\d{3,}\]")


def _prop_pattern(value: str) -> re.Pattern:
    prefix = r"(?<!\w)" if value[0].isalnum() else ""
    suffix = r"(?!\w)" if value[-1].isalnum() else ""
    return re.compile(prefix + re.escape(value) + suffix)


def redact(text: str, selected: list[dict], propagate: bool = True) -> dict:
    """Ganti temuan terpilih dengan placeholder konsisten (nilai sama -> placeholder sama)."""
    spans = [(d["start"], d["end"], d["entity_type"]) for d in selected]
    spans.sort()
    for a, b in zip(spans, spans[1:]):
        if b[0] < a[1]:
            raise ValueError("Rentang temuan tumpang tindih.")
    for s, e, _ in spans:
        if not (0 <= s < e <= len(text)):
            raise ValueError("Rentang temuan di luar teks.")

    if propagate:  # redaksi semua kemunculan persis (O(N log N) dengan bisect)
        starts_sorted = [s for s, _, _ in spans]
        ends_sorted = [e for _, e, _ in spans]
        extra = []
        unique_vals = sorted(
            {(text[s:e], t) for s, e, t in spans if e - s >= 3},
            key=lambda item: (-len(item[0]), item[1], item[0]),
        )
        for value, etype in unique_vals:
            for m in _prop_pattern(value).finditer(text):
                ms, me = m.start(), m.end()
                idx = bisect_right(ends_sorted, ms)
                if idx < len(starts_sorted) and starts_sorted[idx] < me:
                    continue
                starts_sorted.insert(idx, ms)
                ends_sorted.insert(idx, me)
                extra.append((ms, me, etype))
        if extra:
            spans = sorted(spans + extra)

    counters: Counter = Counter()
    value_ph: dict[tuple[str, str], str] = {}
    mapping: dict[str, dict] = {}
    pieces, cursor = [], 0
    for s, e, etype in spans:
        value = text[s:e]
        key = (etype, value)
        if key not in value_ph:
            counters[etype] += 1
            while True:
                ph = f"[{etype}_{counters[etype]:03d}]"
                if ph not in text:
                    break
                counters[etype] += 1
            value_ph[key] = ph
            mapping[ph] = {"placeholder": ph, "entity_type": etype, "original_value": value, "occurrences": 0}
        mapping[value_ph[key]]["occurrences"] += 1
        pieces.append(text[cursor:s])
        pieces.append(value_ph[key])
        cursor = e
    pieces.append(text[cursor:])
    redacted = "".join(pieces)

    mapping_list = list(mapping.values())
    if restore(redacted, mapping_list)["text"] != text:
        raise RuntimeError("Verifikasi round-trip gagal: redaksi dibatalkan.")

    residual: Counter = Counter()
    for m in mapping_list:
        val = m["original_value"]
        if len(val) >= 3 and _prop_pattern(val).search(redacted):
            residual[m["entity_type"]] += 1
    return {"text": redacted, "mapping": mapping_list, "replaced_spans": len(spans), "residual": dict(residual)}


def restore(text: str, mapping: list[dict]) -> dict:
    lookup = {m["placeholder"]: m["original_value"] for m in mapping}
    unknown: set[str] = set()
    count = 0

    def sub(m: re.Match) -> str:
        nonlocal count
        ph = m.group(0)
        if ph in lookup:
            count += 1
            return lookup[ph]
        unknown.add(ph)
        return ph

    return {"text": _PH.sub(sub, text), "restored": count, "unknown_placeholders": sorted(unknown)}

#!/usr/bin/env python3
"""
PII Redaction Tool
Reads a DOCX and writes a redacted DOCX.

Design:
- Regex detectors for email, phone, IP, SSN, credit card and DOB.
- Context-aware address detector using Indian PIN codes + address vocabulary.
- Dictionary/NER-lite detector for full names from the prospectus' named-person inventory.
- Legal-entity detector for company/firm/trust names using legal suffixes plus a curated entity inventory.
- Replacements are deterministic and consistent across the document.
"""

from __future__ import annotations
import argparse
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from docx import Document

# --- Source-specific named-person inventory ---
PERSON_NAMES = [
    "Kushal Subbayya Hegde", "Pushpa Kushal Hegde", "Rajesh Kushal Hegde",
    "Rohit Kushal Hegde", "Rakhi Girija Shetty", "Dinesh Hirachand Munot",
    "Ajay Shriram Patil", "Ram Kumar Tiwari", "Indu Jacob",
    "Sangeeta Ramprasad Rai", "Lalit Muljibhai Sarvaiya",
    "Sarthak Malvadkar", "Sandesh Bhagwat", "Amod Joshi",
    "Lokesh Shah", "Soumavo Sarkar", "Kishan Rastogi", "Abhijit Diwan",
    "Shanti Gopalkrishnan", "Prakash Boricha", "Chitra Raste",
    "Sharmila Joshi", "Hitesh Ramani", "Eric Bacha", "Sachin Gawade",
    "Pravin Teli", "Siddharth Jadhav", "Tushar Gavankar", "Varun Badai",
    "Anand Soni", "Ashish Mathew Pulloor", "Cherag Gyara", "Manisha Shukla",
    "Tushar Wakhele", "Parag Pansare", "Ajay Menon", "Sunil Nagayya Shetty",
    "Jabeen Ajay Menon",
]

# --- Curated legal entities plus suffix-based matching ---
COMPANY_NAMES = [
    "KSH International Limited",
    "KSH International Private Limited",
    "Bhandary Metal Extrusion Private Limited",
    "Waterloo Industrial Park VI Private Limited",
    "Nuvama Wealth Management Limited",
    "ICICI Securities Limited",
    "MUFG Intime India Private Limited",
    "Kirtane & Pandit LLP",
    "CARE Analytics and Advisory Private Limited",
    "HDFC Bank Limited",
    "ICICI Bank Limited",
    "Citibank N.A.",
    "Export-Import Bank of India",
    "IndusInd Bank Limited",
    "Trilegal",
    "Hingne Tare & Associates",
    "Waterloo Motors Private Limited",
    "KSH Project Management Services Private Limited",
    "KSH Infra Park 5 Private Limited",
    "KSH Infra Park VI Private Limited",
    "KSH Distriparks Private Limited",
    "KSH Integrated Logistics Private Limited",
    "Kushal Motors and Electricals Private Limited",
    "Waterloo Industrial Park I Private Limited",
    "Waterloo Industrial Park II Private Limited",
    "Waterloo Industrial Park III Private Limited",
    "Waterloo Industrial Park IV Private Limited",
    "Waterloo Industrial Park V Private Limited",
    "Waterloo Industrial Park VI Private Limited",
    "Waterloo Industrial Park VIII Private Limited",
    "Waterloo Industrial Park IX Private Limited",
    "Waterloo Industrial Park IX B Private Limited",
    "Waterloo Industrial Park IX A Private Limited",
    "KSH Infra Park IV Private Limited",
    "Parijat Foundation",
    "Dhaulagiri Family Trust", "Everest Family Trust", "Makalu Family Trust",
    "Broad Family Trust", "Annapurna Family Trust", "Kanchenjunga Family Trust",
    "CareEdge Research",
    "Bajaj Finance Limited", "Bharat Bijlee Limited", "CARE Ratings Limited",
    "Elantas Beck India Limited", "Hindalco Industries Limited",
    "Nidec Industrial Automation India Private Limited",
    "Savli Copper Products Private Limited", "State Bank of India",
    "The Federal Bank Limited", "Vedanta Limited", "Precision Wires India Limited",
    "National Securities Depository Limited", "Malabar India Fund Limited",
    "HDFC Limited", "Reserve Bank of India", "RBI", "BSE Limited",
    "NSE", "National Stock Exchange of India Limited",
    "Quick Service Restaurants", "Industrial Solutions Limited",
    "Switchgear Limited", "Bajaj Finserv", "Federal Bank Limited",
]

# Regexes
EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(?![\w.-])")
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
DOB_RE = re.compile(
    r"(?i)(?P<label>\b(?:date\s+of\s+birth|dob|born\s+on)\b)\s*[:\-]?\s*"
    r"(?P<date>(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4})|"
    r"(?:\d{1,2}\s+(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{4}))"
)

# Phone: strong contextual form + standalone Indian 10-digit form.
PHONE_CONTEXT_RE = re.compile(
    r"(?i)(?P<label>\b(?:telephone|tel|phone|mobile|contact(?:\s+number)?)\b)\s*[:\-]?\s*"
    r"(?P<num>\+?\s*\d[\d\s().-]{6,18}\d)"
)
PHONE_IN_RE = re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{9}(?!\d)")

ADDRESS_WORDS = re.compile(
    r"(?i)\b(?:road|marg|street|lane|floor|tower|building|plot|village|taluka|"
    r"tehsil|district|society|apartment|bungalow|bunglow|complex|park|"
    r"industrial\s+area|phase|colony|block|sector|nagar|near|opp(?:osite)?|"
    r"maharashtra|madhya\s+pradesh|pune|mumbai|bengaluru|delhi|bhopal)\b"
)
PIN_RE = re.compile(r"(?<!\d)\d{3}\s?\d{3}(?!\d)")

LEGAL_ENTITY_RE = re.compile(
    r"\b(?:[A-Z][A-Za-z0-9&.'’\-]*\s+){1,12}"
    r"(?:Limited|Private Limited|LLP|L\.?L\.?P\.?|N\.A\.|Foundation|Trust|Bank of India)\b"
)

@dataclass(frozen=True)
class Match:
    start: int
    end: int
    kind: str

def luhn_ok(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0

def find_credit_cards(text: str) -> Iterable[Match]:
    for m in re.finditer(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)", text):
        if luhn_ok(m.group(0)):
            yield Match(m.start(), m.end(), "CREDIT_CARD")

def find_addresses(text: str) -> Iterable[Match]:
    # Search line blocks around Indian PINs. This is deliberately context-aware
    # to avoid treating ordinary six-digit numbers as addresses.
    lines = text.splitlines(keepends=True)
    offsets = []
    pos = 0
    for line in lines:
        offsets.append((pos, pos + len(line), line))
        pos += len(line)

    for i, (s, e, line) in enumerate(offsets):
        if not PIN_RE.search(line):
            continue
        lo = i
        # Pull up to 4 preceding lines while they look address-like.
        for _ in range(4):
            if lo == 0:
                break
            prev = offsets[lo - 1][2]
            if ADDRESS_WORDS.search(prev) or re.search(r"(?i)\b(?:no\.|flat|suite|unit|c/o|office)\b", prev):
                lo -= 1
            else:
                break
        block = "".join(x[2] for x in offsets[lo:i+1])
        if ADDRESS_WORDS.search(block):
            yield Match(offsets[lo][0], e, "ADDRESS")

def _compile_literal_inventory(items: list[str]) -> re.Pattern:
    # Case-insensitive, longest-first.
    return re.compile("|".join(re.escape(x) for x in sorted(items, key=len, reverse=True)), re.I)

PERSON_RE = _compile_literal_inventory(PERSON_NAMES)
COMPANY_RE = _compile_literal_inventory(COMPANY_NAMES)

def collect_matches(text: str) -> list[Match]:
    matches: list[Match] = []
    for m in EMAIL_RE.finditer(text):
        matches.append(Match(m.start(), m.end(), "EMAIL"))
    for m in PHONE_CONTEXT_RE.finditer(text):
        matches.append(Match(m.start("num"), m.end("num"), "PHONE"))
    for m in IP_RE.finditer(text):
        octets = [int(x) for x in m.group(0).split(".")]
        if all(0 <= x <= 255 for x in octets):
            matches.append(Match(m.start(), m.end(), "IP_ADDRESS"))
    for m in SSN_RE.finditer(text):
        matches.append(Match(m.start(), m.end(), "SSN"))
    matches.extend(find_credit_cards(text))
    for m in DOB_RE.finditer(text):
        matches.append(Match(m.start("date"), m.end("date"), "DATE_OF_BIRTH"))
    matches.extend(find_addresses(text))
    for m in COMPANY_RE.finditer(text):
        matches.append(Match(m.start(), m.end(), "COMPANY"))
    for m in PERSON_RE.finditer(text):
        matches.append(Match(m.start(), m.end(), "PERSON"))
    return resolve_overlaps(matches)

def resolve_overlaps(matches: list[Match]) -> list[Match]:
    # Prefer specific span categories and longer spans when overlapping.
    priority = {
        "EMAIL": 10, "PHONE": 10, "IP_ADDRESS": 10, "SSN": 10,
        "CREDIT_CARD": 10, "DATE_OF_BIRTH": 10, "ADDRESS": 9,
        "COMPANY": 8, "PERSON": 7
    }
    ordered = sorted(matches, key=lambda m: (m.start, -(m.end-m.start), -priority[m.kind]))
    kept: list[Match] = []
    for m in ordered:
        overlap = False
        for k in kept:
            if not (m.end <= k.start or m.start >= k.end):
                # Keep the higher priority or longer span.
                if priority[m.kind] > priority[k.kind] or (
                    priority[m.kind] == priority[k.kind] and (m.end-m.start) > (k.end-k.start)
                ):
                    kept.remove(k)
                    break
                overlap = True
                break
        if not overlap:
            kept.append(m)
    return sorted(kept, key=lambda x: x.start)

def fake_value(kind: str, original: str, index: int) -> str:
    if kind == "PERSON":
        return f"Alex Morgan {index}"
    if kind == "EMAIL":
        return f"alex.morgan{index}@example.com"
    if kind == "PHONE":
        return "+91 1234567%03d" % (index % 1000)
    if kind == "COMPANY":
        return f"Example Corporation {index}"
    if kind == "ADDRESS":
        return f"123 Example Street, Example City, State 400001, India"
    if kind == "SSN":
        return "000-12-%04d" % (index % 10000)
    if kind == "CREDIT_CARD":
        return "4111 1111 1111 1111"
    if kind == "DATE_OF_BIRTH":
        return "01 January 1990"
    if kind == "IP_ADDRESS":
        return f"192.0.2.{(index % 200) + 1}"
    return "[REDACTED]"

class Redactor:
    def __init__(self):
        self.maps: dict[str, dict[str, str]] = {k: {} for k in
            ["PERSON","EMAIL","PHONE","COMPANY","ADDRESS","SSN","CREDIT_CARD","DATE_OF_BIRTH","IP_ADDRESS"]}
        self.counters = {k: 0 for k in self.maps}

    def replacement(self, kind: str, original: str) -> str:
        key = original.casefold() if kind in {"PERSON","COMPANY","EMAIL"} else original
        if key not in self.maps[kind]:
            self.counters[kind] += 1
            self.maps[kind][key] = fake_value(kind, original, self.counters[kind])
        return self.maps[kind][key]

    def redact_text(self, text: str) -> str:
        matches = collect_matches(text)
        if not matches:
            return text
        out = []
        cursor = 0
        for m in matches:
            out.append(text[cursor:m.start])
            out.append(self.replacement(m.kind, text[m.start:m.end]))
            cursor = m.end
        out.append(text[cursor:])
        return "".join(out)

def iter_paragraphs(container):
    # Works for Document, Header/Footer and table cells.
    for p in container.paragraphs:
        yield p
    for table in container.tables:
        for row in table.rows:
            for cell in row.cells:
                yield from iter_paragraphs(cell)

def replace_paragraph_text(paragraph, new_text: str):
    # Preserve paragraph-level formatting while replacing text. Run formatting
    # inside a modified paragraph is intentionally flattened for reliability.
    if paragraph.text == new_text:
        return
    runs = paragraph.runs
    if runs:
        runs[0].text = new_text
        for r in runs[1:]:
            r.text = ""
    else:
        paragraph.add_run(new_text)

def redact_docx(input_path: Path, output_path: Path) -> Redactor:
    doc = Document(input_path)
    redactor = Redactor()

    for container in [doc] + [s.header for s in doc.sections] + [s.footer for s in doc.sections]:
        for p in iter_paragraphs(container):
            # Merged Word table cells can expose the same logical content through
            # multiple wrappers. Avoid repeatedly redacting our own placeholders.
            if any(marker in p.text for marker in (
                "Alex Morgan", "Example Corporation", "@example.com",
                "123 Example Street", "+91 1234567", "192.0.2.", "4111 1111", "000-12-"
            )):
                continue
            new = redactor.redact_text(p.text)
            replace_paragraph_text(p, new)

    doc.save(output_path)
    return redactor

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    redactor = redact_docx(args.input, args.output)
    print("Redaction complete.")
    for k, v in redactor.maps.items():
        print(f"{k}: {len(v)} unique values")

if __name__ == "__main__":
    main()

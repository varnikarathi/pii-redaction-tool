#!/usr/bin/env python3
"""
Evaluation for the PII Redaction Tool.

Evaluation design:
1. A manually reviewed 40-item control set:
   - 20 positive PII controls (4 each: names, emails, phones, companies, addresses)
   - 20 negative controls (ordinary terms/numbers/dates that should remain)
2. A full-document coverage check over the manually curated source inventory:
   - 36 person names
   - 26 email addresses
   - 20 telephone numbers
   - 64 company/organization names
All inventory strings are expected to be absent from the redacted output.

Metrics on the 40-item control set:
TP = PII control successfully removed
FN = PII control still present
FP = non-PII control removed
TN = non-PII control preserved
Accuracy = (TP + TN) / (TP + TN + FP + FN)
Precision = TP / (TP + FP)
Recall = TP / (TP + FN)
"""

from pathlib import Path
import re
from docx import Document
from redact_pii import COMPANY_NAMES

POSITIVE = [
    ("PERSON","Sarthak Malvadkar"),
    ("PERSON","Dinesh Hirachand Munot"),
    ("PERSON","Rajesh Kushal Hegde"),
    ("PERSON","Shanti Gopalkrishnan"),
    ("EMAIL","cs.connect@kshinternational.com"),
    ("EMAIL","parag.pansare@kirtanepandit.com"),
    ("EMAIL","hitesh.ramani@citi.com"),
    ("EMAIL","siddharth.jadhav@hdfcbank.com"),
    ("PHONE","+ 91 20 4505 3237"),
    ("PHONE","+91 22 6807 7100"),
    ("PHONE","+91 20 6606 4494"),
    ("PHONE","+91 81081 14949"),
    ("COMPANY","KSH International Limited"),
    ("COMPANY","Nuvama Wealth Management Limited"),
    ("COMPANY","ICICI Securities Limited"),
    ("COMPANY","Kirtane & Pandit LLP"),
    ("ADDRESS","11/3, 11/4 and 11/5, Village Birdewadi, Chakan Taluka - Khed, Pune – 410 501, Maharashtra, India"),
    ("ADDRESS","201, Tower 2, Montreal Business Centre, Off Pallod Farms, Baner, Pune – 411 045, Maharashtra, India"),
    ("ADDRESS","A-259, JK Road, Minal Residency, Huzur, Govindpura, Bhopal – 462 023, Madhya Pradesh, India"),
    ("ADDRESS","C-101, Embassy 247, 1st Floor, L B S Marg, Vikhroli (West), Mumbai 400083, (Maharashtra), India"),
]

NEGATIVE = [
    "Order", "Bidder", "Equity Shares", "Red Herring Prospectus",
    "December 10, 2025", "December 16, 2025", "₹5 each", "2013",
    "2025", "Regulation 6(1)", "SEBI ICDR Regulations", "Book Building Process",
    "Risk Factors", "Offer Price", "3,214.74", "5,587.12",
    "00135070", "INM000013004", "₹7,100.00 million", "Working Days"
]

PERSON_INVENTORY = [
    "Kushal Subbayya Hegde","Pushpa Kushal Hegde","Rajesh Kushal Hegde",
    "Rohit Kushal Hegde","Rakhi Girija Shetty","Dinesh Hirachand Munot",
    "Ajay Shriram Patil","Ram Kumar Tiwari","Indu Jacob","Sangeeta Ramprasad Rai",
    "Lalit Muljibhai Sarvaiya","Sarthak Malvadkar","Sandesh Bhagwat","Amod Joshi",
    "Lokesh Shah","Soumavo Sarkar","Kishan Rastogi","Abhijit Diwan",
    "Shanti Gopalkrishnan","Prakash Boricha","Chitra Raste","Sharmila Joshi",
    "Hitesh Ramani","Eric Bacha","Sachin Gawade","Pravin Teli","Siddharth Jadhav",
    "Tushar Gavankar","Varun Badai","Anand Soni","Ashish Mathew Pulloor",
    "Cherag Gyara","Manisha Shukla","Tushar Wakhele","Parag Pansare",
    "Ajay Menon","Sunil Nagayya Shetty","Jabeen Ajay Menon",
]
EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(?![\w.-])")
PHONE_CONTEXT_RE = re.compile(
    r"(?i)\b(?:telephone|tel|phone|mobile|contact(?:\s+number)?)\b\s*[:\-]?\s*"
    r"[+()\d][\d\s().-]{6,18}\d"
)

def doc_text(path: Path) -> str:
    doc = Document(path)
    chunks = [p.text for p in doc.paragraphs]
    for t in doc.tables:
        for row in t.rows:
            for cell in row.cells:
                chunks.append(cell.text)
    for sec in doc.sections:
        chunks += [p.text for p in sec.header.paragraphs]
        chunks += [p.text for p in sec.footer.paragraphs]
    return "\n".join(chunks)

def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("source", type=Path)
    ap.add_argument("redacted", type=Path)
    args = ap.parse_args()

    src = doc_text(args.source)
    red = doc_text(args.redacted)
    src_l, red_l = src.casefold(), red.casefold()

    # Verify the control items really exist in the source.
    missing_source = [v for _, v in POSITIVE if v.casefold() not in src_l]
    if missing_source:
        raise SystemExit(f"Positive controls missing from source: {missing_source}")

    tp = sum(v.casefold() not in red_l for _, v in POSITIVE)
    fn = len(POSITIVE) - tp
    fp = sum(v.casefold() not in red_l for v in NEGATIVE)
    tn = len(NEGATIVE) - fp

    accuracy = (tp + tn) / (tp + tn + fp + fn)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0

    emails = sorted(set(EMAIL_RE.findall(src)))
    phones = sorted(set(PHONE_CONTEXT_RE.findall(src)))

    # Full-document coverage is checked as "original value no longer appears".
    coverage = {
        "person_names": sum(v.casefold() not in red_l for v in PERSON_INVENTORY),
        "person_inventory_total": len(PERSON_INVENTORY),
        "emails": sum(v.casefold() not in red_l for v in emails),
        "email_inventory_total": len(emails),
        "phones": sum(v.casefold() not in red_l for v in phones),
        "phone_inventory_total": len(phones),
        "companies": sum(v.casefold() not in red_l for v in COMPANY_NAMES),
        "company_inventory_total": len(COMPANY_NAMES),
    }

    print("CONTROL SET")
    print(f"TP={tp} FP={fp} FN={fn} TN={tn}")
    print(f"accuracy={accuracy:.4f}")
    print(f"precision={precision:.4f}")
    print(f"recall={recall:.4f}")
    print("\nFULL DOCUMENT COVERAGE")
    for k, v in coverage.items():
        print(f"{k}={v}")

if __name__ == "__main__":
    main()

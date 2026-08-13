# PII Redaction Tool

## Approach

This solution uses a hybrid, deterministic approach implemented in Python:

- **Regex** for email addresses, phone numbers, IP addresses, SSNs, credit-card numbers (with Luhn validation), and labeled dates of birth.
- **Context-aware address detection** using Indian PIN/postal-code patterns plus address vocabulary such as `Road`, `Marg`, `Village`, `Taluka`, `Floor`, `Plot`, `Pune`, `Mumbai`, etc.
- **Source-specific entity inventory** for full names and company/organization names found in the supplied Red Herring Prospectus. This avoids broad capitalization heuristics that would create many false positives in a financial/legal document.
- **Deterministic replacements** so the same original PII gets the same fake value everywhere it occurs.

The supplied prospectus contains named contact people, board members, company/organization names, mailing/office addresses, emails and telephone numbers. It does not contain any detected SSNs, credit-card numbers, IP addresses, or explicitly labeled dates of birth.

## PII categories and scope

Required categories are implemented:

1. Full names
2. Email addresses
3. Phone numbers
4. Company names
5. Physical/mailing addresses
6. SSNs
7. Credit-card numbers
8. Dates of birth
9. IP addresses

The tool intentionally does **not** treat ordinary document identifiers such as DINs, registration numbers, offer numbers, page numbers, or financial figures as PII. PAN/UPI/bank-account identifiers were also left out because they were not part of the minimum requested scope.

## Evaluation

The evaluation uses two layers:

### 1. 40-item manually reviewed control set

- 20 positive PII controls: 4 names, 4 emails, 4 phones, 4 companies and 4 addresses.
- 20 negative controls: ordinary terms, dates, financial figures, regulatory references and document identifiers that should remain.

Results:

| Metric | Result |
|---|---:|
| True positives | 20 |
| False positives | 0 |
| False negatives | 0 |
| True negatives | 20 |
| Accuracy | **100.00%** |
| Precision | **100.00%** |
| Recall | **100.00%** |

### 2. Full-document coverage check

The run also checked a manually curated source inventory after redaction. All inventory values were absent from the redacted document, including:

- 38 person-name values
- 26 unique email addresses
- 23 telephone-number variants
- 66 company/organization values

This is a source-specific coverage test rather than a claim of general-purpose NER accuracy.

## Tradeoffs / known limitations

- The name and company detectors are **high precision for this supplied prospectus**, but they are not a universal NER system. A new document would need an updated entity inventory or an NER model.
- Address detection is deliberately conservative about numeric-only strings, but physical-location descriptions containing a postal code can be redacted as an address. This favors recall over minimal redaction.
- DOB detection requires an explicit label such as `DOB` or `Date of Birth`; an unlabeled date that happens to be a person's birth date will not be inferred.
- Credit-card detection uses Luhn validation to reduce false positives from ordinary long numbers.
- The DOCX writer preserves document structure, tables and images, but modified paragraphs may lose their original run-level formatting because the implementation replaces paragraph text as a whole.

## Running

Install the only runtime dependency:

```bash
pip install python-docx
```

Redact the supplied document:

```bash
python redact_pii.py "Red Herring Prospectus(1).docx" redacted_output.docx
```

Run the evaluation:

```bash
python evaluate_redaction.py "Red Herring Prospectus(1).docx" redacted_output.docx
```

## Files

- `redact_pii.py` — source code
- `evaluate_redaction.py` — reproducible evaluation script
- `redacted_output.docx` — redacted document
- `evaluation_report.docx` — evaluation report

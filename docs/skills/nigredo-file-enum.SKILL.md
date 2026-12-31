---
name: nigredo-file-enum
description: >-
  Nigredo document/secret enumeration — salt (SerpApi filetype dorks → download → content scan) and the
  GSAW standalone. Use when running/validating file-enum or reading the documents/secrets sheet.
---
# Nigredo file / document enumeration
- **salt** — SerpApi `filetype:` dorks (pdf/docx/xlsx/pptx) over the target domains → downloads hits →
  content-scans for secrets. Categories: `aws_access_key`, `unc_path`, `internal_url`, `jwt`,
  `private_key`, etc. A few SerpApi credits/run (capped).
- **GSAW** (standalone) — the dork+download+scan engine salt wraps; run directly for deeper doc hunts.
- **Supported:** modern OOXML (docx/xlsx/pptx) + pdf text layer. **Legacy binary Office (.doc/.xls/.ppt)
  is unsupported** (skipped, not scanned).
- **Fixture/extraction gotchas:** a UNC path containing `\f`/`\t` becomes a form-feed/tab in a pdf text
  layer (mis-categorized); a secret planted in a pptx XML *comment* isn't slide text → 0 chars. These are
  input-fixture bugs, not scanner bugs — verify the extractor on clean input before blaming it.
Triage the hits per nigredo-interpret (demo vs real-length key, etc.).

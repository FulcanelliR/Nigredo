---
name: nigredo-report
description: >-
  How Nigredo assembles the consolidated final_report.xlsx (report.py): the sheets, embedded raw files,
  and the partial-on-stop behavior. Use when debugging report build/formatting; pair with nigredo-interpret to read it.
---
# Nigredo report build
`report.py` consolidates every stage that produced data into ONE `results/<eng>/final_report.xlsx`
(openpyxl): an **At-a-Glance / Summary** sheet (per-section counts + run metadata) plus a per-stage sheet
for each populated stage. Absent stages (no key/tool/finding) simply don't get a sheet.
- **Raw files are embedded** in the .xlsx (it's a zip) — `unzip final_report.xlsx` to recover the
  underlying logs/JSON a stage produced.
- A **graceful stop** (SIGTERM) still builds `final_report.partial.xlsx` from whatever completed — so an
  interrupted run (e.g. VPN-stalled nmap) isn't a total loss.
- Known hermetic-suite artifacts: `test_report_save` + `test_report_build_integration` hit a sibling's
  module-level `_stub_openpyxl` collection poisoning — run with `--continue-on-collection-errors`; they
  pass in isolation (3/3), NOT a regression.
To READ/triage the finished workbook, use nigredo-interpret.

# AGENTS.md — HeyJournal

> **Global Operating System**: This project follows **[SoftwarePrinter](https://github.com/mile357/SoftwarePrinter)** (read `PRINTER.md` first, then load `core/collaboration.md`, `core/blind-spots.md`, and task-relevant playbooks in `core/`).
>
> This file contains **only project-specific rules, paths, and verification gates** that extend or specialize SoftwarePrinter.

---

## 1. Project Overview & Target Hardware

- **Purpose**: Self-hosted, zero-knowledge encrypted personal journal, custom metric tracker, and clinical self-report quiz vault. Not a cloud SaaS, social app, or medical diagnosis tool.
- **Target Form Factor(s)**: Phone, tablet, and desktop (fast daily journaling, one-tap quiz stepping, smart numeric keypads, quick timestamp editing).
- **Primary Audience**: Solo users and household members running private, isolated encrypted vaults on a single self-hosted server.

---

## 2. Project-Specific Sources of Truth

- **Institutional Memory**: [`docs/solutions/README.md`](docs/solutions/README.md) *(scan before non-trivial changes; add a note after non-obvious fixes)*
- **Key Entry Points**:
  - Backend: `server.py` (Python 3 stdlib + SQLite WAL)
  - Frontend: `public/index.html`, `public/app.js`, `public/crypto.js`, `public/charts.js`, `public/quiz-engine.js`, `public/export.js`, `public/theme-boot.js`, `public/theme-engine.js`, `public/sw.js`
  - Drop-In Quizzes: `quizzes/*.json` (self-contained, one quiz per file, auto-discovered by `server.py`; see [`quizzes/README.md`](quizzes/README.md))
  - Drop-In Themes: `public/themes/<theme-id>/` (auto-discovered via `GET /api/themes`, compatible with the 20-theme token engine; see [`public/themes/README.md`](public/themes/README.md))

---

## 3. Project-Specific Verification Gate

Before finishing any change, run:

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

- **Asset Cache-Busting Files** *(keep `?v=N` / `ASSET_VERSION` / `CACHE_NAME` in sync across all 8 files)*:
  - `public/sw.js`, `public/index.html`, `public/theme-boot.js`, `public/theme-engine.js`, `public/app.js`, `public/charts.js`, `public/export.js`, `public/manifest.json`

---

## 4. Project-Specific Constraints & Edge Cases

- **Visual System Strategy**: Drop-In Multi-Theme Engine (`public/themes/<theme-id>/`, 20 themes) with zero-flash pre-paint boot (`public/theme-boot.js`).
- **Zero-Knowledge Encryption Boundary**:
  - Plaintext journal entries, metric values, and quiz responses are encrypted client-side before leaving the browser and decrypted only in memory on the user's device. The server never sees or stores raw passwords, recovery keys, KEKs, DEKs, or plaintext content.
  - Both Web Crypto (`crypto.subtle`) and the NIST-verified pure-JS fallback (`public/crypto.js` for plain-HTTP LAN deployments) MUST share the exact same wire format and AAD strings (see [`docs/solutions/zero-knowledge-dual-crypto.md`](docs/solutions/zero-knowledge-dual-crypto.md)).
- **Domain-Specific Edge Cases to Check**:
  - Missing/partial quiz answers, password change / wrong password / lost session key / recovery key flows, `<3` vs. `>=3` chart points (keep subtle first-time cue explaining why a metric isn't graphed yet), duplicate metric names, min/max chart bounds, and editing or deleting past entries.
  - Multi-device sync: 3-way merge `vaultMeta` on HTTP `409` and handle per-entry conflicts cleanly without clobbering edits across phone and laptop.

# Cyber Security Awareness Platform

**Community Project • Syllabus Sl. No. 19**  
**VTU Engineering Curriculum | PO 5 & PO 6 Aligned | UN SDG 16**

A zero-login, 100% client-side web platform for real-time risk analysis of **website links**, **suspicious images & QR codes**, **digital arrest scams**, and **malicious APKs**.

## Files
- `index.html` — Single-page interactive web app with 5 working security tools, MHA fraud loss data (2022–2024), curriculum/SDG alignment, 15-week execution plan, CIE/SEE rubric, and 1930 incident report builder.
- `styles.css` — Navy, cobalt, and crimson responsive styling.
- `analyzer.js` — Website link, URL, UPI deep-link, keyword, APK, and digital arrest heuristic scoring engine (IDN/punycode homoglyphs, `@` authority spoofing, Levenshtein typosquatting, obfuscated IPs, open redirects, deceptive TLDs).
- `image-analyzer.js` — 5-layer client-side image forensics engine (binary magic-byte & extension mismatch check, polyglot/trailing payload scanner, SVG `<script>`/XSS detection, PNG/JPEG EXIF/GPS metadata extraction, QR finder & payload scanning, and Canvas Error Level Analysis tampering heatmap).
- `app.js` — Interactive UI wiring, drag/drop/paste image upload, live ELA map toggle, URL & image sample generators, local scan history, and 1930 report generator.

## Quick Start
Open `index.html` in Chrome, Edge, Firefox, or Safari — or serve the folder over any local HTTP server. No backend or login required.

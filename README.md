# ZoneGuard — Stateless PHP 8 DNS Zone & SPF/DMARC Auditor (`php-dns-zone-spf-auditor`)

A zero-dependency, database-free **RFC 1035 DNS Zone File Validator, RFC 7208 SPF 10-Lookup Budget Auditor, and DMARC Alignment Analyzer** built with pure PHP 8.

## Core Engineering Features
- **RFC 1035 / 1912 Zone File Linter (`src/ZoneParser.php`):** Parses `$ORIGIN`, `$TTL`, `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SRV`, and `CAA` records while catching zone-apex `CNAME` violations and `CNAME` coexistence conflicts.
- **RFC 7208 SPF Lookup Budget Counter (`src/SpfDmarcAuditor.php`):** Audits SPF TXT records against the strict 10-DNS-lookup ceiling (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) and flags dangerous `+all` qualifiers.
- **DMARC Alignment Inspector & JSON API (`GET /api/dns-audit`):** Evaluates `p=reject`/`quarantine`, `pct=`, `adkim=`, and `aspf=` tags in a stateless JSON response.

## Running Locally
```bash
php -S 127.0.0.1:8093 -t public
```
Open `http://127.0.0.1:8093` in your browser, or run the CLI test suite:
```bash
php tests/run_all.php
```

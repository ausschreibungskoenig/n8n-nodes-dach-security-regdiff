# n8n-nodes-dach-security-regdiff

n8n Community Node for **official BSI CERT-Bund WID security advisories (NIS2)**, the **German Federal Gazette (Bundesgesetzblatt Teil I, recht.bund.de)** and **EU EUR-Lex legislation** — straight inside your n8n workflows, with CVSS/severity filters, keyword matching, table-ready output and **AI Agent Tool support (`usableAsTool: true`)**.

Powered by the HTTP-first Apify Actor **[DACH Security & RegDiff Tracker (`ausschreibungskoenig/dach-security-regdiff-tracker`)](https://apify.com/ausschreibungskoenig/dach-security-regdiff-tracker)**.

## Features

- **BSI CERT-Bund WID (`bsi-wid`):** CVSS score (0–10), normalized severity (`low` / `medium` / `high` / `critical`), CVE IDs, affected products, unpatched flag.
- **Bundesgesetzblatt I (`bgbl-1`):** official ELI link, Fundstelle, issuing ministry, subject areas.
- **EU EUR-Lex (`eur-lex`):** CELEX ID, issuing institution, direct EUR-Lex link.
- **Filters:** minimum severity, keywords (AND/OR), lookback days (1–30), `maxResults` budget guard applied **before** billing.
- **Zero-Silent-Failure pricing:** the Actor only charges for validated, deduplicated records (`$0` on empty or failed runs).
- **Table-ready:** optional flat columns `cveIdsText`, `primaryCve`, `affectedProductsText`, `subjectAreasText`.

## Installation

n8n → **Settings → Community Nodes → Install** → `n8n-nodes-dach-security-regdiff`

or `npm install n8n-nodes-dach-security-regdiff` (self-hosted).

## Credentials

Create an **Apify API (DACH Security & RegDiff)** credential with your Personal API Token from [Apify Console → Settings → API & Integrations](https://console.apify.com/settings/integrations). The credential test calls `GET https://api.apify.com/v2/users/me`.

## Workflow templates (`templates/`)

1. `01-daily-bsi-nis2-security-alert.json` – Mon–Fri 08:00 (`Europe/Berlin`) BSI High/Critical alert digest → Slack & Email.
2. `02-bgbl-eurlex-compliance-sheet.json` – daily 07:30 BGBl I + EUR-Lex feed → Google Sheets upsert on `id`.

Import via workflow menu → **Import from File**, then assign your Apify credential.

## Related tools

- [German & EU Public Tenders Extractor](https://apify.com/ausschreibungskoenig/de-eu-public-tenders-extractor) / `n8n-nodes-de-eu-public-tenders`
- [EU VAT & Impressum KYB Verifier](https://apify.com/ausschreibungskoenig/eu-vat-impressum-kyb-verifier)

## Development

```bash
npm install && npm test && npm run build && npm pack --dry-run
```

## Sources & attribution

BSI CERT-Bund WID (wid.cert-bund.de) · Bundesgesetzblatt (amtliche Werke, § 5 UrhG, recht.bund.de) · EUR-Lex (© European Union). Technical monitoring feed only – no legal advice.

---

## Quick API Reference (BSI CERT-Bund WID + BGBl I + EUR-Lex)

Developers searching for **`BSI CERT-Bund WID JSON API`**, **`NIS2 CVE feed Germany`**, or **`recht.bund.de BGBl I RSS`**:

### Run Directly via `curl` (Managed Apify Cloud — Zero Maintenance)
```bash
curl -X POST "https://api.apify.com/v2/acts/ausschreibungskoenig~dach-security-regdiff-tracker/run-sync-get-dataset-items?token=YOUR_APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"sources":["bsi-wid"],"minSeverity":"high","lookbackDays":14,"maxResults":10}'
```

### Use Inside AI Agents (Claude / Cursor / MCP)
Connect via Apify MCP Server: `https://mcp.apify.com/?actors=ausschreibungskoenig/dach-security-regdiff-tracker`

*Notice: Normalized official public feeds for monitoring — verify critical security advisories and laws directly on official portals.*

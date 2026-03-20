# Feedly CVE Insights Extractor

Fetches articles from a **saved view in the Feedly Vulnerability Agent**, extracts every CVE ID referenced, and enriches each one with its full **CVE insights card** via a secondary API call to `/v3/entities/{entityId}`.

The goal is to go beyond the article list and surface the structured intelligence Feedly holds on each vulnerability — CVSS scores, exploitation status, affected products, patch availability, CWE classifications, and more.

---

## How it works

```
Saved View (stream)
        │
        ▼
GET /v3/streams/contents          ← Primary call: fetch articles
        │
        ▼
Extract CVE IDs from each article
  • entities[] array (structured)
  • vulnerabilities[] array (enterprise)
  • Regex fallback on title / summary / content
        │
        ▼
For each unique CVE:
GET /v3/entities/{entityId}       ← Secondary call: fetch insights card
        │
        ▼
Combined enriched report (JSON / Markdown / CSV)
```

---

## Requirements

- Python 3.8+
- Feedly Enterprise or Pro API token
- The saved view must exist in your Vulnerability Agent

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Authentication

The script looks for your API token in this order:

1. `--token YOUR_TOKEN` CLI argument
2. `FEEDLY_API_KEY` environment variable
3. `.env` file in the current or script directory containing `FEEDLY_API_KEY=YOUR_TOKEN`
4. `config.yaml` (if you adapt the template)

---

## Usage

### Find your saved view stream ID

```bash
python feedly_cve_insights.py --token YOUR_TOKEN --list-streams
```

This prints all your tags, saved views, and collections with their stream IDs.

---

### Basic run — last 24 hours, print summary

```bash
python feedly_cve_insights.py --token YOUR_TOKEN --stream "user/USER_ID/tag/TAG_ID"
```

---

### Save a JSON report

```bash
python feedly_cve_insights.py \
  --stream "user/USER_ID/tag/TAG_ID" \
  --format json \
  --output cve_insights.json
```

---

### Save a Markdown report

```bash
python feedly_cve_insights.py \
  --stream "user/USER_ID/tag/TAG_ID" \
  --format markdown \
  --output cve_report.md
```

---

### Save a CSV report

```bash
python feedly_cve_insights.py \
  --stream "user/USER_ID/tag/TAG_ID" \
  --format csv \
  --output cve_report.csv
```

---

### Look back further in time

```bash
python feedly_cve_insights.py \
  --stream "user/USER_ID/tag/TAG_ID" \
  --since-hours 72 \
  --max-articles 500
```

---

### Debug mode (inspect raw API responses)

```bash
python feedly_cve_insights.py \
  --stream "user/USER_ID/tag/TAG_ID" \
  --debug
```

---

## All CLI options

| Flag | Default | Description |
|------|---------|-------------|
| `--token` | *(env var)* | Feedly API token |
| `--stream` | *(required)* | Stream ID of the saved view |
| `--list-streams` | — | List all saved views and exit |
| `--since-hours` | `24` | How far back to look (hours) |
| `--max-articles` | `200` | Max articles to fetch from the stream |
| `--output / -o` | *(console)* | Output file path |
| `--format / -f` | `json` | Output format: `json`, `markdown`, `csv` |
| `--debug` | — | Verbose output for troubleshooting |

---

## Output fields

Each CVE in the output contains:

### From the stream (article context)
| Field | Description |
|-------|-------------|
| `source_articles` | List of articles from the saved view that referenced this CVE |
| `source_articles[].title` | Article title |
| `source_articles[].url` | Article URL |
| `source_articles[].published` | Publication date (ISO 8601) |
| `source_articles[].source` | Publisher name |

### From the insights card (`/v3/entities/{entityId}`)
| Field | Description |
|-------|-------------|
| `cvss_score` | CVSS base score (float) |
| `cvss_severity` | Critical / High / Medium / Low / None / Unknown |
| `cvss_vector` | CVSS vector string |
| `exploitation_status` | Feedly's exploitation intelligence signal |
| `patch_available` | Whether a patch exists |
| `affected_products` | List of affected vendor/product names |
| `cwe` | CWE classification IDs |
| `published_date` | NVD published date |
| `last_modified_date` | NVD last modified date |
| `related_article_count` | Number of articles about this CVE in Feedly |
| `description` | CVE description |
| `references` | NVD / vendor advisory URLs (up to 10) |
| `raw_insights` | Full unmodified API response |

---

## Configuration file

Copy the template and edit your values:

```bash
cp config.yaml.template config.yaml
```

The script does not auto-load `config.yaml` at the moment — use CLI flags or environment variables. The template is provided as a reference and for teams who want to extend the script to support file-based config loading (following the pattern used in other scripts in this repo).

---

## Notes

- The insights card endpoint (`/v3/entities`) requires an **Enterprise** Feedly subscription. If you see 403 errors, check your subscription tier.
- Rate limiting is handled automatically with retry logic and a 1-second delay between API calls.
- CVE IDs with no insights card (404) are still included in the output with `null` insight fields — the article context is preserved.
- The `--list-streams` output includes both **tags** (saved views / boards) and **collections** (feed categories). Vulnerability Agent saved views will typically appear as tags.

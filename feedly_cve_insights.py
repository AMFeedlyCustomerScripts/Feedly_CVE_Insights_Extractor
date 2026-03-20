#!/usr/bin/env python3
"""
Feedly CVE Insights Extractor

Fetches articles from a saved view in the Feedly Vulnerability Agent, extracts
CVE IDs from each article, and enriches them with full CVE insights data by
calling the Feedly entity API (/v3/entities/{entityId}) for each CVE found.

Usage:
    # Fetch insights from a saved view stream
    python feedly_cve_insights.py --stream "user/USER_ID/tag/TAG_ID"

    # List available saved views to find your stream ID
    python feedly_cve_insights.py --list-streams

    # Save output to file
    python feedly_cve_insights.py --stream "user/.../tag/..." --output results.json

    # Markdown report output
    python feedly_cve_insights.py --stream "user/.../tag/..." --format markdown --output report.md

    # Look back further in time
    python feedly_cve_insights.py --stream "user/.../tag/..." --since-hours 72

© 2025 Feedly, Inc. All rights reserved.

DISCLAIMERS. THE API SCRIPTS ARE PROVIDED "AS IS" FOR YOUR INTERNAL BUSINESS
USE ONLY. THE ENTIRE RISK AS TO THE QUALITY AND PERFORMANCE OF THE API SCRIPTS
IS WITH YOU. YOU AGREE THAT YOUR USE OF THE API SCRIPTS WILL BE AT YOUR SOLE
RISK. TO THE FULLEST EXTENT PERMITTED BY LAW, FEEDLY DISCLAIMS ALL WARRANTIES,
EXPRESS OR IMPLIED, IN CONNECTION WITH THE API SCRIPTS AND YOUR USE THEREOF,
INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE, AND NON-INFRINGEMENT. FEEDLY MAKES NO
WARRANTIES OR REPRESENTATIONS ABOUT THE ACCURACY OR COMPLETENESS OF THE API
SCRIPTS AND NO REPRESENTATIONS THAT THE API SCRIPTS ARE NOT OTHERWISE
ENCUMBERED BY ANY THIRD PARTY LICENSE, INCLUDING ANY OPEN-SOURCE LICENSE.
FEEDLY ASSUMES NO LIABILITY OR RESPONSIBILITY FOR ANY: (1) ERRORS, MISTAKES,
OR INACCURACIES; (2) PERSONAL INJURY OR PROPERTY DAMAGE, OF ANY NATURE
WHATSOEVER, RESULTING FROM YOUR USE OF THE API SCRIPTS; (3) ANY UNAUTHORIZED
ACCESS TO OR USE OF API SCRIPTS; (4) ANY INTERRUPTION OR CESSATION OF
TRANSMISSION TO OR FROM THE API SCRIPTS; (5) ANY BUGS, VIRUSES, TROJAN HORSES,
OR THE LIKE WHICH MAY BE TRANSMITTED TO OR THROUGH THE API SCRIPTS BY ANY
THIRD PARTY; OR (6) ANY ERRORS OR OMISSIONS IN THE API SCRIPTS OR FOR ANY LOSS
OR DAMAGE OF ANY KIND INCURRED AS A RESULT OF THE USE OF THE API SCRIPTS.

LIMITATION OF LIABILITY. IN NO EVENT SHALL FEEDLY BE LIABLE FOR ANY DAMAGES.
FURTHER, IN NO EVENT SHALL FEEDLY BE LIABLE FOR ANY CONSEQUENTIAL, INCIDENTAL
OR INDIRECT DAMAGES, INCLUDING, WITHOUT LIMITATION, ANY LOSS OF DATA, OR LOSS
OF PROFITS OR LOST SAVINGS, ARISING OUT OF USE OF OR INABILITY TO USE THE
LICENSED PRODUCT, EVEN IF FEEDLY HAS BEEN ADVISED OF THE POSSIBILITY OF SUCH
DAMAGES, OR FOR ANY CLAIM BY ANY THIRD PARTY.

YOU ACKNOWLEDGE THAT YOU HAVE READ AND UNDERSTAND THESE TERMS AND AGREE TO BE
BOUND BY THEM. YOU FURTHER AGREE THAT THESE TERMS ARE THE COMPLETE AND
EXCLUSIVE STATEMENT OF THE AGREEMENT BETWEEN YOU AND FEEDLY FOR THE USE OF THE
API SCRIPTS, AND THESE TERMS SUPERSEDE ANY PRIOR AGREEMENT, ORAL OR WRITTEN,
AND ANY OTHER COMMUNICATIONS RELATING TO THE SUBJECT MATTER HEREOF.
"""

# =============================================================================
# IMPORTS
# =============================================================================

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from html import unescape
from typing import Any, Dict, List, Optional
from urllib.parse import quote

try:
    import requests
except ImportError:
    print("ERROR: 'requests' library is required. Install with: pip install requests")
    sys.exit(1)

try:
    import yaml
except ImportError:
    yaml = None
    print("WARNING: PyYAML not installed. Config file loading disabled.")
    print("         Install with: pip install pyyaml")


# =============================================================================
# CONFIGURATION
# =============================================================================

# API Configuration
BASE_URL = "https://api.feedly.com"
MAX_RETRIES = 3
RETRY_DELAY = 2  # seconds
RATE_LIMIT_DELAY = 1  # seconds between API calls
REQUEST_TIMEOUT = 30  # seconds

# CVE regex pattern
CVE_RE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.IGNORECASE)

# Feedly CVE entity ID prefix
CVE_ENTITY_PREFIX = "nlp/f/topic/cve/"


# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def load_api_key() -> str:
    """
    Load API key from environment variable or .env file.
    Priority: FEEDLY_API_KEY env var > .env file > fallback placeholder
    """
    api_key = os.environ.get("FEEDLY_API_KEY")
    if api_key:
        return api_key

    env_locations = [
        os.path.join(os.getcwd(), ".env"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
    ]

    for env_path in env_locations:
        if os.path.exists(env_path):
            try:
                with open(env_path, "r") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("FEEDLY_API_KEY=") and not line.startswith("#"):
                            key = line.split("=", 1)[1].strip()
                            if (key.startswith('"') and key.endswith('"')) or \
                               (key.startswith("'") and key.endswith("'")):
                                key = key[1:-1]
                            if key:
                                return key
            except Exception:
                pass

    return "APIKEYHERE"  # Fallback placeholder


def _request(
    session: requests.Session,
    method: str,
    endpoint: str,
    data=None,
    params=None,
    retries: int = MAX_RETRIES
) -> Optional[requests.Response]:
    """Make an API request with retry logic and rate limiting."""
    url = f"{BASE_URL}{endpoint}" if endpoint.startswith("/") else endpoint

    for attempt in range(retries):
        try:
            response = session.request(
                method=method,
                url=url,
                json=data,
                params=params,
                timeout=REQUEST_TIMEOUT
            )

            if response.status_code == 429:
                retry_after = int(response.headers.get("Retry-After", RETRY_DELAY * (attempt + 1)))
                print(f"  Rate limited. Waiting {retry_after}s...")
                time.sleep(retry_after)
                continue

            if response.status_code >= 500:
                if attempt < retries - 1:
                    wait_time = RETRY_DELAY * (attempt + 1)
                    print(f"  Server error {response.status_code}. Retrying in {wait_time}s...")
                    time.sleep(wait_time)
                    continue

            return response

        except requests.exceptions.RequestException as e:
            if attempt < retries - 1:
                wait_time = RETRY_DELAY * (attempt + 1)
                print(f"  Connection error: {e}. Retrying in {wait_time}s...")
                time.sleep(wait_time)
                continue
            raise

    return None


def strip_html(html_content: str) -> str:
    """Remove HTML tags and decode entities."""
    if not html_content:
        return ""
    clean = re.sub(r'<[^>]+>', ' ', html_content)
    clean = unescape(clean)
    clean = re.sub(r'\s+', ' ', clean).strip()
    return clean


def ms_to_iso(timestamp_ms: int) -> str:
    """Convert millisecond timestamp to ISO 8601 string."""
    try:
        return datetime.fromtimestamp(int(timestamp_ms) / 1000, tz=timezone.utc).isoformat()
    except (TypeError, ValueError):
        return ""


def cvss_severity_label(score: Optional[float]) -> str:
    """Convert a CVSS score to a severity label."""
    if score is None:
        return "Unknown"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "None"


# =============================================================================
# CVE EXTRACTION
# =============================================================================

def extract_cve_ids_from_article(article: Dict[str, Any]) -> List[str]:
    """
    Extract all CVE IDs from a Feedly article using multiple sources:
      1. article['entities'] — structured CVE entity objects
      2. article['vulnerabilities'] — structured vulnerability metadata
      3. Regex search across title, summary, and content text (fallback)
    Returns a deduplicated list of uppercase CVE IDs (e.g. ["CVE-2024-1234"]).
    """
    seen = set()
    cves = []

    def add(cve_id: str):
        upper = cve_id.upper()
        if upper not in seen:
            seen.add(upper)
            cves.append(upper)

    # Source 1: entities array
    for entity in article.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        entity_id = entity.get("id", "")
        entity_label = entity.get("label", "")
        entity_type = (entity.get("type") or "").lower()

        # Match by entity type containing "cve" or label matching CVE pattern
        if "cve" in entity_type or CVE_RE.match(entity_label):
            if CVE_RE.match(entity_label):
                add(entity_label)
            # Also try to parse from entity ID (e.g. "nlp/f/topic/cve/CVE-2024-1234")
            if entity_id:
                match = CVE_RE.search(entity_id)
                if match:
                    add(match.group())

    # Source 2: vulnerabilities array (Feedly enterprise structured field)
    for vuln in article.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        for field in ("cveId", "cve_id", "id", "label"):
            val = vuln.get(field, "")
            if val and CVE_RE.match(val):
                add(val)
                break

    # Source 3: regex over text fields (fallback)
    text_parts = [
        article.get("title", ""),
        strip_html(
            (article.get("summary") or {}).get("content", "") if isinstance(article.get("summary"), dict)
            else article.get("summary", "") or ""
        ),
        strip_html(
            (article.get("content") or {}).get("content", "") if isinstance(article.get("content"), dict)
            else article.get("content", "") or ""
        ),
    ]
    combined_text = " ".join(text_parts)
    for match in CVE_RE.finditer(combined_text):
        add(match.group())

    return cves


def build_entity_id(cve_id: str) -> str:
    """Build the Feedly entity ID for a CVE."""
    return f"{CVE_ENTITY_PREFIX}{cve_id.upper()}"


# =============================================================================
# API FUNCTIONS
# =============================================================================

def get_stream_contents(
    session: requests.Session,
    stream_id: str,
    count: int = 100,
    newer_than: Optional[int] = None,
    continuation: Optional[str] = None
) -> Dict[str, Any]:
    """Fetch articles from a Feedly stream (saved view)."""
    params: Dict[str, Any] = {
        "streamId": stream_id,
        "count": min(count, 100)
    }
    if newer_than:
        params["newerThan"] = newer_than
    if continuation:
        params["continuation"] = continuation

    response = _request(session=session, method="GET", endpoint="/v3/streams/contents", params=params)
    if response is None:
        return {"items": []}
    response.raise_for_status()
    return response.json()


def get_cve_insights(session: requests.Session, cve_id: str, debug: bool = False) -> Optional[Dict[str, Any]]:
    """
    Fetch the Feedly insights card for a CVE via GET /v3/entities/{entityId}.
    The entity ID is URL-encoded (e.g. nlp%2Ff%2Ftopic%2Fcve%2FCVE-2024-1234).
    """
    entity_id = build_entity_id(cve_id)
    encoded_id = quote(entity_id, safe="")
    endpoint = f"/v3/entities/{encoded_id}"

    if debug:
        print(f"  [DEBUG] Fetching entity: {entity_id}")
        print(f"  [DEBUG] Endpoint: {endpoint}")

    response = _request(session=session, method="GET", endpoint=endpoint)

    if response is None:
        print(f"  WARNING: No response for {cve_id}")
        return None

    if response.status_code == 404:
        if debug:
            print(f"  No insights card found for {cve_id} (404)")
        return None

    if response.status_code == 403:
        print(f"  WARNING: Access denied for {cve_id} insights (403). Check your subscription tier.")
        return None

    if response.status_code != 200:
        print(f"  WARNING: Unexpected status {response.status_code} for {cve_id}")
        return None

    return response.json()


def list_saved_views(session: requests.Session) -> List[Dict[str, Any]]:
    """Fetch tags (saved views / boards) from the user's Feedly account."""
    views = []

    # Tags endpoint (covers saved views, boards, and categories)
    tag_resp = _request(session=session, method="GET", endpoint="/v3/tags")
    if tag_resp and tag_resp.status_code == 200:
        for tag in tag_resp.json():
            views.append({
                "id": tag.get("id", ""),
                "label": tag.get("label", tag.get("id", "")),
                "type": "tag"
            })

    # Collections endpoint (covers feeds grouped as categories)
    col_resp = _request(session=session, method="GET", endpoint="/v3/collections")
    if col_resp and col_resp.status_code == 200:
        for col in col_resp.json():
            views.append({
                "id": col.get("id", ""),
                "label": col.get("label", col.get("id", "")),
                "type": "collection"
            })

    return views


# =============================================================================
# CORE ENRICHMENT LOGIC
# =============================================================================

def parse_insights_card(cve_id: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    """
    Normalise the raw insights card API response into a clean dict.
    Handles variations in field naming across Feedly API versions.
    """
    # CVSS score — look in multiple possible locations
    cvss_score = None
    cvss_vector = None
    cvss_version = None

    cvss_obj = raw.get("cvssScore") or raw.get("cvss") or {}
    if isinstance(cvss_obj, dict):
        cvss_score = cvss_obj.get("score") or cvss_obj.get("baseScore") or cvss_obj.get("value")
        cvss_vector = cvss_obj.get("vector") or cvss_obj.get("vectorString")
        cvss_version = cvss_obj.get("version")
    elif isinstance(cvss_obj, (int, float)):
        cvss_score = float(cvss_obj)

    # Try top-level score fields as fallback
    if cvss_score is None:
        for field in ("baseScore", "cvss3Score", "cvss2Score"):
            if raw.get(field) is not None:
                cvss_score = float(raw[field])
                break

    # Exploitation status
    exploitation = (
        raw.get("exploitationStatus")
        or raw.get("exploitStatus")
        or raw.get("exploited")
        or raw.get("exploitation")
    )

    # Affected products
    products = []
    for prod in raw.get("affectedProducts") or raw.get("affected_products") or []:
        if isinstance(prod, dict):
            name = prod.get("productName") or prod.get("name") or prod.get("label") or ""
            vendor = prod.get("vendorName") or prod.get("vendor") or ""
            if name:
                products.append(f"{vendor} {name}".strip() if vendor else name)
        elif isinstance(prod, str):
            products.append(prod)

    # CWE IDs
    cwes = []
    for cwe in raw.get("cwe") or raw.get("cwes") or []:
        if isinstance(cwe, dict):
            cwes.append(cwe.get("cweId") or cwe.get("id") or cwe.get("label") or str(cwe))
        elif isinstance(cwe, str):
            cwes.append(cwe)

    # Patch / fix available
    patch_available = raw.get("patchAvailable") or raw.get("patch_available") or raw.get("hasPatch")

    # Published / modified dates
    published = raw.get("publishedDate") or raw.get("published") or raw.get("nvdPublishedDate") or ""
    modified = raw.get("lastModifiedDate") or raw.get("lastModified") or raw.get("updated") or ""

    # Trending / article count signals
    article_count = None
    trending = raw.get("trending")
    related = raw.get("relatedArticles") or raw.get("articles") or {}
    if isinstance(related, dict):
        article_count = related.get("count") or related.get("total")
    elif isinstance(related, list):
        article_count = len(related)

    # Description
    description = raw.get("description") or raw.get("summary") or ""

    # References (NVD, vendor advisories, etc.)
    references = []
    for ref in raw.get("references") or []:
        if isinstance(ref, dict):
            url = ref.get("url") or ref.get("href") or ""
            if url:
                references.append(url)
        elif isinstance(ref, str):
            references.append(ref)

    return {
        "cve_id": cve_id,
        "entity_id": raw.get("id", build_entity_id(cve_id)),
        "description": description,
        "cvss_score": cvss_score,
        "cvss_severity": cvss_severity_label(cvss_score),
        "cvss_vector": cvss_vector,
        "cvss_version": cvss_version,
        "exploitation_status": exploitation,
        "patch_available": patch_available,
        "affected_products": products,
        "cwe": cwes,
        "published_date": published,
        "last_modified_date": modified,
        "trending": trending,
        "related_article_count": article_count,
        "references": references[:10],  # cap at 10 for readability
        "raw_insights": raw
    }


def fetch_cve_insights_from_stream(
    api_token: str,
    stream_id: str,
    since_hours: int = 24,
    max_articles: int = 200,
    debug: bool = False
) -> List[Dict[str, Any]]:
    """
    Main pipeline:
      1. Page through the saved view stream
      2. Extract CVE IDs from each article
      3. Enrich each unique CVE with its insights card
      4. Return a list of enriched result records
    """
    session = requests.Session()
    session.headers.update({
        "Authorization": f"Bearer {api_token}",
        "Accept": "application/json"
    })

    print("\n" + "=" * 70)
    print("Feedly CVE Insights Extractor")
    print("=" * 70)

    # Verify connection
    profile_resp = _request(session, "GET", "/v3/profile")
    if profile_resp is None:
        print("ERROR: Failed to connect to Feedly API")
        return []

    if profile_resp.status_code == 200:
        print(f"Connected as: {profile_resp.json().get('email', 'unknown')}")
    elif profile_resp.status_code == 401:
        print("ERROR: Invalid API token (401 Unauthorized)")
        return []
    else:
        print(f"WARNING: Profile check returned {profile_resp.status_code}")

    print(f"\nStream:      {stream_id}")
    print(f"Time range:  Last {since_hours} hours")
    print(f"Max articles: {max_articles}")

    newer_than = int(
        (datetime.now(timezone.utc) - timedelta(hours=since_hours)).timestamp() * 1000
    )

    # ----------------------------------------------------------------
    # Step 1: Collect all articles from the stream
    # ----------------------------------------------------------------
    print(f"\n[Step 1] Fetching articles from stream...")

    all_articles: List[Dict[str, Any]] = []
    continuation = None

    while len(all_articles) < max_articles:
        try:
            data = get_stream_contents(
                session=session,
                stream_id=stream_id,
                count=100,
                newer_than=newer_than,
                continuation=continuation
            )
        except requests.exceptions.HTTPError as e:
            if hasattr(e, "response") and e.response.status_code == 404:
                print(f"ERROR: Stream not found: {stream_id}")
                print("       Use --list-streams to see available saved views.")
            else:
                print(f"ERROR: Failed to fetch stream: {e}")
            return []
        except requests.exceptions.RequestException as e:
            print(f"ERROR: Connection error: {e}")
            return []

        items = data.get("items", [])
        if not items:
            print("  No more articles in this time range.")
            break

        all_articles.extend(items)
        print(f"  Fetched {len(items)} articles (total: {len(all_articles)})")

        continuation = data.get("continuation")
        if not continuation:
            break

    print(f"  Total articles fetched: {len(all_articles)}")

    # ----------------------------------------------------------------
    # Step 2: Extract CVE IDs from all articles
    # ----------------------------------------------------------------
    print(f"\n[Step 2] Extracting CVE IDs from articles...")

    # Map: CVE ID -> list of articles it appeared in
    cve_to_articles: Dict[str, List[Dict[str, Any]]] = {}

    for article in all_articles:
        cves = extract_cve_ids_from_article(article)
        title = article.get("title", "No title")[:60]
        pub_ms = article.get("published", 0)

        article_summary = {
            "id": article.get("id", ""),
            "title": title,
            "url": article.get("canonicalUrl") or (
                ((article.get("alternate") or [{}])[0]).get("href", "")
            ),
            "published": ms_to_iso(pub_ms),
            "source": (article.get("origin") or {}).get("title", ""),
            "cve_ids_found": cves
        }

        if debug and cves:
            print(f"  [{title[:40]}...] -> {cves}")

        for cve_id in cves:
            if cve_id not in cve_to_articles:
                cve_to_articles[cve_id] = []
            cve_to_articles[cve_id].append(article_summary)

    unique_cves = sorted(cve_to_articles.keys())
    print(f"  Found {len(unique_cves)} unique CVE IDs across {len(all_articles)} articles")

    if not unique_cves:
        print("\n  No CVE IDs found in this stream/time range.")
        print("  Try --since-hours to look further back, or check the stream has CVE content.")
        return []

    if debug:
        print(f"  CVEs found: {', '.join(unique_cves[:20])}")
        if len(unique_cves) > 20:
            print(f"  ... and {len(unique_cves) - 20} more")

    # ----------------------------------------------------------------
    # Step 3: Fetch CVE insights card for each unique CVE
    # ----------------------------------------------------------------
    print(f"\n[Step 3] Fetching insights cards for {len(unique_cves)} CVEs...")

    results = []
    no_insights = []

    for i, cve_id in enumerate(unique_cves, 1):
        print(f"  [{i}/{len(unique_cves)}] {cve_id}", end="", flush=True)
        raw_insights = get_cve_insights(session, cve_id, debug=debug)

        if raw_insights:
            insights = parse_insights_card(cve_id, raw_insights)
            score_str = f"  CVSS {insights['cvss_score']} ({insights['cvss_severity']})" \
                if insights["cvss_score"] is not None else ""
            exploit_str = f"  Exploitation: {insights['exploitation_status']}" \
                if insights["exploitation_status"] else ""
            print(f"{score_str}{exploit_str}")
        else:
            insights = {
                "cve_id": cve_id,
                "entity_id": build_entity_id(cve_id),
                "description": None,
                "cvss_score": None,
                "cvss_severity": "Unknown",
                "cvss_vector": None,
                "cvss_version": None,
                "exploitation_status": None,
                "patch_available": None,
                "affected_products": [],
                "cwe": [],
                "published_date": None,
                "last_modified_date": None,
                "trending": None,
                "related_article_count": None,
                "references": [],
                "raw_insights": None
            }
            no_insights.append(cve_id)
            print("  (no insights card available)")

        results.append({
            "cve_id": cve_id,
            "source_articles": cve_to_articles[cve_id],
            "insights": insights
        })

        time.sleep(RATE_LIMIT_DELAY)

    if no_insights:
        print(f"\n  Note: {len(no_insights)} CVE(s) had no insights card: {', '.join(no_insights[:5])}")

    return results


# =============================================================================
# OUTPUT FORMATTERS
# =============================================================================

def format_json(results: List[Dict[str, Any]], stream_id: str, since_hours: int) -> str:
    """Format results as JSON."""
    output = {
        "extracted_at": datetime.now(timezone.utc).isoformat(),
        "stream_id": stream_id,
        "since_hours": since_hours,
        "total_cves": len(results),
        "cves_with_insights": sum(1 for r in results if r["insights"].get("raw_insights")),
        "results": results
    }
    return json.dumps(output, indent=2, default=str)


def format_markdown(results: List[Dict[str, Any]], stream_id: str, since_hours: int) -> str:
    """Format results as a Markdown report."""
    lines = [
        "# Feedly CVE Insights Report",
        "",
        f"**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}  ",
        f"**Stream:** `{stream_id}`  ",
        f"**Time Range:** Last {since_hours} hours  ",
        f"**Total CVEs:** {len(results)}  ",
        f"**CVEs with Insights:** {sum(1 for r in results if r['insights'].get('raw_insights'))}",
        "",
        "---",
        ""
    ]

    # Sort by CVSS score descending (None last)
    sorted_results = sorted(
        results,
        key=lambda r: (r["insights"]["cvss_score"] is not None, r["insights"]["cvss_score"] or 0),
        reverse=True
    )

    for r in sorted_results:
        cve_id = r["cve_id"]
        ins = r["insights"]
        articles = r["source_articles"]

        # Section header with severity badge
        severity = ins.get("cvss_severity", "Unknown")
        score = ins.get("cvss_score")
        score_str = f" — CVSS {score} ({severity})" if score is not None else " — CVSS Unknown"
        lines.append(f"## {cve_id}{score_str}")
        lines.append("")

        # Description
        if ins.get("description"):
            lines.append(f"{ins['description']}")
            lines.append("")

        # Key details table
        lines.append("| Field | Value |")
        lines.append("|-------|-------|")

        if score is not None:
            lines.append(f"| CVSS Score | **{score}** ({severity}) |")
        if ins.get("cvss_vector"):
            lines.append(f"| CVSS Vector | `{ins['cvss_vector']}` |")
        if ins.get("exploitation_status"):
            lines.append(f"| Exploitation Status | {ins['exploitation_status']} |")
        if ins.get("patch_available") is not None:
            lines.append(f"| Patch Available | {'Yes' if ins['patch_available'] else 'No'} |")
        if ins.get("published_date"):
            lines.append(f"| Published | {ins['published_date']} |")
        if ins.get("last_modified_date"):
            lines.append(f"| Last Modified | {ins['last_modified_date']} |")
        if ins.get("related_article_count") is not None:
            lines.append(f"| Related Articles | {ins['related_article_count']} |")

        lines.append("")

        # Affected products
        if ins.get("affected_products"):
            lines.append("**Affected Products:**")
            for prod in ins["affected_products"][:10]:
                lines.append(f"- {prod}")
            if len(ins["affected_products"]) > 10:
                lines.append(f"- *(and {len(ins['affected_products']) - 10} more)*")
            lines.append("")

        # CWE
        if ins.get("cwe"):
            lines.append(f"**CWE:** {', '.join(ins['cwe'])}")
            lines.append("")

        # References
        if ins.get("references"):
            lines.append("**References:**")
            for ref in ins["references"][:5]:
                lines.append(f"- {ref}")
            lines.append("")

        # Source articles from the saved view
        lines.append(f"**Found in {len(articles)} article(s) from this saved view:**")
        for art in articles[:5]:
            pub = art.get("published", "")[:10] if art.get("published") else ""
            title = art.get("title", "No title")
            url = art.get("url", "")
            src = art.get("source", "")
            if url:
                lines.append(f"- [{title}]({url})" + (f" — {src}" if src else "") + (f" ({pub})" if pub else ""))
            else:
                lines.append(f"- {title}" + (f" — {src}" if src else "") + (f" ({pub})" if pub else ""))
        if len(articles) > 5:
            lines.append(f"- *(and {len(articles) - 5} more)*")

        lines.append("")
        lines.append("---")
        lines.append("")

    return "\n".join(lines)


def format_csv(results: List[Dict[str, Any]]) -> str:
    """Format results as CSV."""
    import csv
    import io

    output = io.StringIO()
    fieldnames = [
        "cve_id", "cvss_score", "cvss_severity", "cvss_vector",
        "exploitation_status", "patch_available",
        "affected_products", "cwe",
        "published_date", "last_modified_date",
        "related_article_count",
        "description", "references",
        "source_article_count", "source_article_titles"
    ]

    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()

    for r in results:
        ins = r["insights"]
        articles = r["source_articles"]
        writer.writerow({
            "cve_id": r["cve_id"],
            "cvss_score": ins.get("cvss_score", ""),
            "cvss_severity": ins.get("cvss_severity", ""),
            "cvss_vector": ins.get("cvss_vector", ""),
            "exploitation_status": ins.get("exploitation_status", ""),
            "patch_available": ins.get("patch_available", ""),
            "affected_products": "; ".join(ins.get("affected_products") or []),
            "cwe": "; ".join(ins.get("cwe") or []),
            "published_date": ins.get("published_date", ""),
            "last_modified_date": ins.get("last_modified_date", ""),
            "related_article_count": ins.get("related_article_count", ""),
            "description": (ins.get("description") or "")[:300],
            "references": "; ".join(ins.get("references") or []),
            "source_article_count": len(articles),
            "source_article_titles": "; ".join(a.get("title", "") for a in articles[:5])
        })

    return output.getvalue()


# =============================================================================
# MAIN ENTRY POINT
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description=(
            "Fetch CVE insights from a Feedly Vulnerability Agent saved view.\n"
            "Performs a primary call to the stream, then a secondary call to\n"
            "the CVE insights card endpoint for each CVE found."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--token",
        help="Feedly API token (overrides env var and .env file)"
    )
    parser.add_argument(
        "--stream",
        help='Stream ID of the saved view (e.g. "user/USER_ID/tag/TAG_ID")'
    )
    parser.add_argument(
        "--list-streams",
        action="store_true",
        help="List all available saved views / boards and their stream IDs, then exit"
    )
    parser.add_argument(
        "--since-hours",
        type=int,
        default=24,
        help="Fetch articles from the last N hours (default: 24)"
    )
    parser.add_argument(
        "--max-articles",
        type=int,
        default=200,
        help="Maximum articles to fetch from the stream (default: 200)"
    )
    parser.add_argument(
        "--output", "-o",
        help="Output file path (default: print summary to console)"
    )
    parser.add_argument(
        "--format", "-f",
        choices=["json", "markdown", "csv"],
        default="json",
        help="Output format (default: json)"
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable verbose debug output"
    )

    args = parser.parse_args()

    # Resolve API token
    api_token = args.token or load_api_key()

    if not api_token or api_token == "APIKEYHERE":
        print("\nERROR: Feedly API token required.")
        print("\nProvide it via:")
        print("  1. --token YOUR_TOKEN")
        print("  2. FEEDLY_API_KEY environment variable")
        print("  3. .env file with FEEDLY_API_KEY=YOUR_TOKEN")
        sys.exit(1)

    session = requests.Session()
    session.headers.update({
        "Authorization": f"Bearer {api_token}",
        "Accept": "application/json"
    })

    # --list-streams mode
    if args.list_streams:
        print("\nFetching available saved views and collections...")
        views = list_saved_views(session)
        if not views:
            print("No saved views found.")
            sys.exit(0)

        print(f"\n{'TYPE':<12} {'LABEL':<40} STREAM ID")
        print("-" * 100)
        for v in views:
            label = v.get("label", "")[:38]
            vtype = v.get("type", "")
            vid = v.get("id", "")
            print(f"{vtype:<12} {label:<40} {vid}")
        sys.exit(0)

    # Require stream ID for main mode
    if not args.stream:
        print("\nERROR: --stream is required (or use --list-streams to find stream IDs).")
        print("\nExample:")
        print('  python feedly_cve_insights.py --stream "user/USER_ID/tag/TAG_ID"')
        sys.exit(1)

    # Run main pipeline
    results = fetch_cve_insights_from_stream(
        api_token=api_token,
        stream_id=args.stream,
        since_hours=args.since_hours,
        max_articles=args.max_articles,
        debug=args.debug
    )

    # Summary
    print("\n" + "=" * 70)
    print("SUMMARY")
    print("=" * 70)
    print(f"Total unique CVEs found:        {len(results)}")
    with_insights = [r for r in results if r["insights"].get("raw_insights")]
    print(f"CVEs with insights cards:       {len(with_insights)}")

    if results:
        # CVSS breakdown
        severity_counts: Dict[str, int] = {}
        for r in results:
            sev = r["insights"].get("cvss_severity", "Unknown")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        print("\nSeverity breakdown:")
        for sev in ["Critical", "High", "Medium", "Low", "None", "Unknown"]:
            count = severity_counts.get(sev, 0)
            if count:
                print(f"  {sev:<10}: {count}")

        # Exploitation status
        exploited = [
            r for r in results
            if r["insights"].get("exploitation_status") and
            "exploit" in str(r["insights"]["exploitation_status"]).lower()
        ]
        if exploited:
            print(f"\nCVEs with exploitation activity: {len(exploited)}")
            for r in exploited[:5]:
                print(f"  - {r['cve_id']}: {r['insights']['exploitation_status']}")

    if not results:
        return

    # Format and output
    try:
        if args.format == "json":
            output_text = format_json(results, args.stream, args.since_hours)
        elif args.format == "markdown":
            output_text = format_markdown(results, args.stream, args.since_hours)
        elif args.format == "csv":
            output_text = format_csv(results)
        else:
            output_text = format_json(results, args.stream, args.since_hours)
    except Exception as e:
        print(f"\nERROR: Failed to format output: {e}")
        sys.exit(1)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output_text)
        print(f"\nResults written to: {args.output}")
    else:
        print("\n" + "-" * 70)
        print("PREVIEW (top 3 CVEs by CVSS score):")
        print("-" * 70)

        preview = sorted(
            results,
            key=lambda r: (r["insights"]["cvss_score"] is not None, r["insights"]["cvss_score"] or 0),
            reverse=True
        )[:3]

        for r in preview:
            ins = r["insights"]
            print(f"\n  CVE:         {r['cve_id']}")
            if ins.get("cvss_score") is not None:
                print(f"  CVSS:        {ins['cvss_score']} ({ins['cvss_severity']})")
            if ins.get("exploitation_status"):
                print(f"  Exploitation:{ins['exploitation_status']}")
            if ins.get("affected_products"):
                print(f"  Products:    {', '.join(ins['affected_products'][:3])}")
            if ins.get("description"):
                print(f"  Description: {ins['description'][:120]}...")
            print(f"  Articles:    {len(r['source_articles'])} in this saved view")

        if len(results) > 3:
            print(f"\n  ... and {len(results) - 3} more CVEs")

        print(f"\nUse --output FILE --format {args.format} to save full results.")


if __name__ == "__main__":
    main()

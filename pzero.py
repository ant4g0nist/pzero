#!/usr/bin/env python3
"""
Google Project Zero Issue Tracker Scraper
==========================================
Scrapes vulnerability data from https://project-zero.issues.chromium.org

Search:
  pzero search "xnu"                              Free text search
  pzero search "finder:ianbeer"                    Issues found by ianbeer
  pzero search "vendor:Apple"                      Issues reported to Apple
  pzero search "vendor:Apple product:XNU"          Combined filters
  pzero search "heap overflow vendor:Google"       Text + field filter
  pzero search "" -n 10                            Recent 10 issues
  pzero search "xnu" -f json -o results.json       Export as JSON
  pzero search "xnu" -f csv -o results.csv         Export as CSV

Fetch single issue:
  pzero fetch 42451563                             Print full report + comments
  pzero fetch 42451563 -f json                     Output as JSON
  pzero fetch 42451563 -f markdown                 Output as markdown
  pzero fetch 42451563 --save                      Save to ./issues/<slug>/report.md + attachments

Search + save all results:
  pzero search "vendor:Apple" --save               Fetch & save all results to ./issues/
  pzero search "vendor:Apple" --save my_dir        Save to custom directory
  pzero search "vendor:Apple" --save -w 4          Parallel fetch with 4 workers

Each saved issue gets a folder like:
  issues/42451563-wfc-pkt-router-can-wrongly-bind-to-external-network/
    report.md
    poc.txt
    exploit.bin
"""

import argparse
import csv
import io
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Optional

import requests

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BASE_URL = "https://project-zero.issues.chromium.org"
API_URL = f"{BASE_URL}/action/issues/list"
ISSUE_DETAIL_URL = f"{BASE_URL}/action/issues/{{issue_id}}?currentTrackerId={{tracker_id}}"
ISSUE_UPDATES_URL = f"{BASE_URL}/action/issues/{{issue_id}}/updates?currentTrackerId={{tracker_id}}"
ATTACHMENT_URL = f"{BASE_URL}/action/issues/{{issue_id}}/attachments/{{attachment_id}}?download=true"
ISSUE_URL = f"{BASE_URL}/issues/{{issue_id}}"
PROJECT_ID = "365"
MAX_RESULTS = 50  # API hard cap

HEADERS = {
    "accept": "application/json, text/plain, */*",
    "content-type": "application/json",
    "origin": BASE_URL,
    "referer": f"{BASE_URL}/",
    "user-agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/146.0.0.0 Safari/537.36"
    ),
    "x-xsrf-token": "",
}

# Custom field IDs → human-readable names
FIELD_IDS = {
    1352754: "finder",
    1352755: "product",
    1352780: "grace_extension",
    1352808: "vendor",
    1352833: "vendor_id",
    1352834: "fixed_date",
    1352835: "reported_date",
    1352857: "cve_id",
    1352858: "deadline_exceeded",
    1352883: "deadline",
    1352884: "security_bulletin_date",
    1352909: "methodology",
    1414772: "racy",
}

# Status code → label mapping (observed from data)
STATUS_MAP = {
    1: "New",
    2: "Assigned",
    3: "Accepted",
    4: "Fixed",
    5: "Verified",
    9: "Won't Fix",
    10: "Duplicate",
}

PRIORITY_MAP = {
    1: "P1",
    2: "P2",
    3: "P3",
    4: "P4",
}

ACCESS_MAP = {
    1: "Restricted",
    2: "Public",
    3: "Limited",
    4: "Full Public",
    5: "Confidential",
}

MAX_SLUG_LEN = 80

# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------


def _slugify(issue_id: int, title: str) -> str:
    """Turn an issue ID + title into a filesystem-safe folder name."""
    slug = title.lower()
    slug = re.sub(r"[^\w\s-]", "", slug)       # strip non-alphanum
    slug = re.sub(r"[\s_]+", "-", slug).strip("-")  # spaces/underscores → hyphens
    if len(slug) > MAX_SLUG_LEN:
        slug = slug[:MAX_SLUG_LEN].rstrip("-")
    return f"{issue_id}-{slug}"


def _strip_xssi(text: str) -> str:
    """Strip the XSSI protection prefix )]}' from response text."""
    if text.startswith(")]}'"):
        text = text[text.index("\n") + 1:].strip()
    return text


def _api_request(method: str, url: str, **kwargs) -> Optional[requests.Response]:
    """Make an API request with retries."""
    max_retries = 3
    resp = None
    headers = dict(HEADERS)
    if method.upper() == "GET":
        headers.pop("content-type", None)
        headers.pop("origin", None)
    for attempt in range(max_retries):
        try:
            resp = requests.request(method, url, headers=headers, timeout=30, **kwargs)
            resp.raise_for_status()
            return resp
        except requests.RequestException as e:
            if attempt < max_retries - 1 and (resp is None or resp.status_code in (429, 500, 502, 503)):
                wait = 2 ** attempt
                print(f"Retry {attempt + 1}/{max_retries} after {wait}s ({e})", file=sys.stderr)
                time.sleep(wait)
            else:
                print(f"API error: {e}", file=sys.stderr)
                return None
    return None


def _parse_json_response(resp: requests.Response) -> Optional[list]:
    """Parse a JSON response, stripping XSSI prefix."""
    try:
        return json.loads(_strip_xssi(resp.text))
    except json.JSONDecodeError as e:
        print(f"Error parsing response: {e}", file=sys.stderr)
        return None


def _ts_to_iso(ts_field: Any) -> Optional[str]:
    """Convert a timestamp field [epoch_seconds, nanos?] → ISO string."""
    if not ts_field or not isinstance(ts_field, list):
        return None
    epoch = ts_field[0]
    if epoch is None:
        return None
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, ValueError):
        return None


def _date_array_to_str(d: Any) -> Optional[str]:
    """Convert [year, month, day] → 'YYYY-MM-DD'."""
    if not d or not isinstance(d, list) or len(d) < 3:
        return None
    try:
        return f"{d[0]:04d}-{d[1]:02d}-{d[2]:02d}"
    except (TypeError, ValueError):
        return None


def _safe_get(obj: Any, *indices) -> Any:
    """Safely traverse nested lists by index."""
    for idx in indices:
        if not isinstance(obj, list) or idx >= len(obj):
            return None
        obj = obj[idx]
    return obj


def _extract_custom_fields(fields_list: list) -> dict:
    """Parse the custom fields array from an issue into a dict."""
    result = {}
    if not fields_list:
        return result
    for field in fields_list:
        if not isinstance(field, list) or len(field) < 2:
            continue
        fid = field[0]
        name = FIELD_IDS.get(fid, f"field_{fid}")

        # The field value can be at various positions depending on type
        # Position [9] typically has the display string
        display_val = field[9] if len(field) > 9 else None

        # For date fields, position [2] has [year, month, day]
        if name in ("fixed_date", "reported_date", "security_bulletin_date"):
            date_arr = field[2] if len(field) > 2 else None
            val = _date_array_to_str(date_arr)
        # For multi-value fields, position [5] has [[val1], [val2]]
        elif name in ("finder", "product", "vendor", "cve_id", "vendor_id", "methodology"):
            raw = field[5] if len(field) > 5 else None
            if raw and isinstance(raw, list):
                vals = []
                for item in raw:
                    if isinstance(item, list) and item:
                        vals.append(item[0])
                    elif isinstance(item, str):
                        vals.append(item)
                val = ", ".join(str(v) for v in vals if v)
            else:
                val = display_val
        # For enum fields, position [3] or [7] has the value
        elif name in ("grace_extension", "deadline_exceeded", "racy"):
            val = field[3] if len(field) > 3 and field[3] is not None else display_val
        elif name == "deadline":
            raw = field[7] if len(field) > 7 else None
            if raw and isinstance(raw, list):
                val = ", ".join(str(v[0]) for v in raw if isinstance(v, list) and v)
            else:
                val = display_val
        else:
            val = display_val

        result[name] = val
    return result


def parse_issue(raw_issue: list) -> dict:
    """Parse a single raw issue array from search results into a clean dict."""
    issue_id = raw_issue[1]
    detail = raw_issue[2]  # the main detail array

    # detail layout: [project_id, ?, status, priority, access_level, title, reporter, assignee, ?, cc_list, ...]
    title = detail[5] if len(detail) > 5 else ""
    status_code = detail[2] if len(detail) > 2 else None
    priority_code = detail[3] if len(detail) > 3 else None
    access_code = detail[4] if len(detail) > 4 else None

    reporter = None
    if len(detail) > 6 and detail[6] and isinstance(detail[6], list):
        reporter = detail[6][1]  # [null, "email", flag]

    assignee = None
    if len(detail) > 7 and detail[7] and isinstance(detail[7], list):
        assignee = detail[7][1]

    # CC list
    cc_list = []
    if len(detail) > 9 and detail[9] and isinstance(detail[9], list):
        for cc in detail[9]:
            if isinstance(cc, list) and len(cc) > 1 and cc[1]:
                cc_list.append(cc[1])

    # Custom fields at detail[14] (position varies, look for the array of field arrays)
    custom_fields = {}
    if len(detail) > 14 and detail[14] and isinstance(detail[14], list):
        custom_fields = _extract_custom_fields(detail[14])

    # Timestamps from outer issue array
    created = _ts_to_iso(raw_issue[4] if len(raw_issue) > 4 else None)
    updated = _ts_to_iso(raw_issue[5] if len(raw_issue) > 5 else None)
    closed = _ts_to_iso(raw_issue[6] if len(raw_issue) > 6 else None)

    # Comment count
    comment_count = raw_issue[9] if len(raw_issue) > 9 and isinstance(raw_issue[9], int) else None
    reply_count = raw_issue[11] if len(raw_issue) > 11 and isinstance(raw_issue[11], int) else None

    return {
        "issue_id": issue_id,
        "url": ISSUE_URL.format(issue_id=issue_id),
        "title": title,
        "status": STATUS_MAP.get(status_code, str(status_code)),
        "priority": PRIORITY_MAP.get(priority_code, str(priority_code)),
        "access": ACCESS_MAP.get(access_code, str(access_code)),
        "reporter": reporter,
        "assignee": assignee,
        "cc": "; ".join(cc_list) if cc_list else None,
        "created": created,
        "updated": updated,
        "closed": closed,
        "comment_count": comment_count,
        "reply_count": reply_count,
        # Custom fields flattened into the dict
        "finder": custom_fields.get("finder"),
        "vendor": custom_fields.get("vendor"),
        "product": custom_fields.get("product"),
        "cve_id": custom_fields.get("cve_id"),
        "reported_date": custom_fields.get("reported_date"),
        "fixed_date": custom_fields.get("fixed_date"),
        "deadline": custom_fields.get("deadline"),
        "deadline_exceeded": custom_fields.get("deadline_exceeded"),
        "grace_extension": custom_fields.get("grace_extension"),
        "methodology": custom_fields.get("methodology"),
        "vendor_id": custom_fields.get("vendor_id"),
        "security_bulletin_date": custom_fields.get("security_bulletin_date"),
        "racy": custom_fields.get("racy"),
    }


# ---------------------------------------------------------------------------
# API interaction
# ---------------------------------------------------------------------------


def search_issues(query: str = "", page_size: int = MAX_RESULTS) -> list[dict]:
    """Search Project Zero issues."""
    page_size = min(page_size, MAX_RESULTS)
    payload = [None, None, None, None, None, [PROJECT_ID], [query, None, page_size]]

    resp = _api_request("POST", API_URL, json=payload)
    if resp is None:
        return []

    data = _parse_json_response(resp)
    if data is None:
        return []

    try:
        wrapper = data[0]
        search_resp = wrapper[6]
        raw_issues = search_resp[0]
        total = search_resp[2]
        has_more = search_resp[3]
    except (IndexError, TypeError) as e:
        print(f"Unexpected response structure: {e}", file=sys.stderr)
        return []

    issues = [parse_issue(ri) for ri in raw_issues]

    print(
        f"Found {len(issues)} issues (total matching: {total}"
        f"{'+' if has_more else ''})",
        file=sys.stderr,
    )
    return issues


def fetch_issue_detail(issue_id: int) -> Optional[dict]:
    """Fetch full detail for a single issue including body text."""
    url = ISSUE_DETAIL_URL.format(issue_id=issue_id, tracker_id=PROJECT_ID)
    resp = _api_request("GET", url)
    if resp is None:
        return None

    data = _parse_json_response(resp)
    if data is None:
        return None

    try:
        issue_block = data[0][1][22]
        detail = issue_block[2]
    except (IndexError, TypeError) as e:
        print(f"Unexpected issue detail structure: {e}", file=sys.stderr)
        return None

    # Parse metadata (same as search results)
    title = _safe_get(detail, 5) or ""
    status_code = _safe_get(detail, 2)
    priority_code = _safe_get(detail, 3)
    access_code = _safe_get(detail, 4)

    reporter = _safe_get(detail, 6, 1)
    assignee = _safe_get(detail, 7, 1)

    cc_list = []
    cc_raw = _safe_get(detail, 9)
    if isinstance(cc_raw, list):
        for cc in cc_raw:
            if isinstance(cc, list) and len(cc) > 1 and cc[1]:
                cc_list.append(cc[1])

    custom_fields = {}
    fields_raw = _safe_get(detail, 14)
    if isinstance(fields_raw, list):
        custom_fields = _extract_custom_fields(fields_raw)

    created = _ts_to_iso(_safe_get(issue_block, 4))
    updated = _ts_to_iso(_safe_get(issue_block, 5))
    closed = _ts_to_iso(_safe_get(issue_block, 6))

    # Body text is at issue_block[43][0]
    body = _safe_get(issue_block, 43, 0) or ""

    # Attachments from the initial post at issue_block[43][1]
    attachments = []
    attach_raw = _safe_get(issue_block, 43, 1)
    if isinstance(attach_raw, list):
        for a in attach_raw:
            if isinstance(a, list):
                attachments.append(_parse_attachment(a))

    return {
        "issue_id": issue_id,
        "url": ISSUE_URL.format(issue_id=issue_id),
        "title": title,
        "status": STATUS_MAP.get(status_code, str(status_code)),
        "priority": PRIORITY_MAP.get(priority_code, str(priority_code)),
        "access": ACCESS_MAP.get(access_code, str(access_code)),
        "reporter": reporter,
        "assignee": assignee,
        "cc": "; ".join(cc_list) if cc_list else None,
        "created": created,
        "updated": updated,
        "closed": closed,
        "body": body,
        "attachments": attachments,
        **{k: custom_fields.get(k) for k in (
            "finder", "vendor", "product", "cve_id", "reported_date",
            "fixed_date", "deadline", "deadline_exceeded", "grace_extension",
            "methodology", "vendor_id", "security_bulletin_date", "racy",
        )},
    }


def _parse_attachment(raw: list) -> dict:
    """Parse a raw attachment array into a dict.

    Structure: [attachment_id, content_type, size, filename, [download_keys], ...]
    """
    return {
        "attachment_id": _safe_get(raw, 0),
        "content_type": _safe_get(raw, 1) or "unknown",
        "size": _safe_get(raw, 2),
        "filename": _safe_get(raw, 3) or "unknown",
        "download_key": _safe_get(raw, 4, 0),
    }


def download_attachment(issue_id: int, attachment: dict, dest_dir: str) -> Optional[str]:
    """Download an attachment to dest_dir. Returns the saved filepath or None."""
    att_id = attachment.get("attachment_id")
    filename = attachment.get("filename", f"attachment_{att_id}")
    if not att_id:
        return None

    url = ATTACHMENT_URL.format(issue_id=issue_id, attachment_id=att_id)
    resp = _api_request("GET", url, allow_redirects=True, stream=True)
    if resp is None:
        return None

    filepath = os.path.join(dest_dir, filename)
    # Handle duplicate filenames
    base, ext = os.path.splitext(filepath)
    counter = 1
    while os.path.exists(filepath):
        filepath = f"{base}_{counter}{ext}"
        counter += 1

    with open(filepath, "wb") as f:
        for chunk in resp.iter_content(chunk_size=8192):
            f.write(chunk)

    return filepath


def fetch_issue_comments(issue_id: int) -> list[dict]:
    """Fetch all comments/updates for an issue."""
    url = ISSUE_UPDATES_URL.format(issue_id=issue_id, tracker_id=PROJECT_ID)
    resp = _api_request("POST", url, json=[issue_id, "ASC", 1100, None, 2])
    if resp is None:
        return []

    data = _parse_json_response(resp)
    if data is None:
        return []

    try:
        updates_list = data[0][1][0]
    except (IndexError, TypeError) as e:
        print(f"Unexpected updates structure: {e}", file=sys.stderr)
        return []

    comments = []
    for update in updates_list:
        comment_block = update[2]
        if comment_block is None:
            continue

        text = _safe_get(comment_block, 0) or ""
        author = _safe_get(comment_block, 2, 1) or "unknown"
        timestamp = _ts_to_iso(_safe_get(comment_block, 3))
        seq = _safe_get(update, 3)

        # Attachments at comment_block[1]: list of [id, content_type, size, filename, ...]
        attachments = []
        attach_raw = _safe_get(comment_block, 1)
        if isinstance(attach_raw, list):
            for a in attach_raw:
                if isinstance(a, list):
                    attachments.append(_parse_attachment(a))

        # Field changes
        changes = []
        changes_raw = _safe_get(update, 5)
        if isinstance(changes_raw, list):
            for change in changes_raw:
                if isinstance(change, list) and change:
                    field_name = change[0] if isinstance(change[0], str) else str(change[0])
                    changes.append(field_name)

        comments.append({
            "seq": seq,
            "author": author,
            "timestamp": timestamp,
            "text": text,
            "attachments": attachments,
            "changes": changes,
        })

    return comments


# ---------------------------------------------------------------------------
# Output formatters
# ---------------------------------------------------------------------------

# Columns for table/CSV output
TABLE_COLUMNS = [
    "issue_id", "title", "status", "finder", "vendor", "product",
    "cve_id", "reported_date", "fixed_date", "deadline", "methodology",
]

ALL_COLUMNS = [
    "issue_id", "url", "title", "status", "priority", "access",
    "reporter", "assignee", "finder", "vendor", "product", "cve_id",
    "reported_date", "fixed_date", "deadline", "deadline_exceeded",
    "grace_extension", "methodology", "vendor_id", "security_bulletin_date",
    "racy", "created", "updated", "closed", "comment_count", "reply_count", "cc",
]


def format_table(issues: list[dict], columns: list[str] = TABLE_COLUMNS, max_title: int = 60) -> str:
    """Format issues as a readable text table."""
    if not issues:
        return "No issues found."

    # Compute column widths
    rows = []
    for issue in issues:
        row = {}
        for col in columns:
            val = str(issue.get(col) or "\u2014")
            if col == "title" and len(val) > max_title:
                val = val[: max_title - 1] + "\u2026"
            row[col] = val
        rows.append(row)

    widths = {}
    for col in columns:
        widths[col] = max(len(col), max(len(r[col]) for r in rows))

    # Header
    header = " \u2502 ".join(col.upper().ljust(widths[col]) for col in columns)
    separator = "\u2500\u253c\u2500".join("\u2500" * widths[col] for col in columns)
    lines = [header, separator]

    for row in rows:
        line = " \u2502 ".join(row[col].ljust(widths[col]) for col in columns)
        lines.append(line)

    return "\n".join(lines)


def format_csv(issues: list[dict], columns: list[str] = ALL_COLUMNS) -> str:
    """Format issues as CSV."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for issue in issues:
        writer.writerow({k: issue.get(k, "") for k in columns})
    return buf.getvalue()


def format_json(issues: list[dict]) -> str:
    """Format issues as a JSON array."""
    return json.dumps(issues, indent=2, ensure_ascii=False, default=str)


def format_jsonl(issues: list[dict]) -> str:
    """Format issues as JSON Lines (one JSON object per line)."""
    return "\n".join(json.dumps(i, ensure_ascii=False, default=str) for i in issues)


def format_issue_detail(issue: dict, comments: list[dict]) -> str:
    """Format a full issue detail as readable text."""
    lines = []
    lines.append(f"{'=' * 80}")
    lines.append(f"Issue {issue['issue_id']}: {issue['title']}")
    lines.append(f"{'=' * 80}")
    lines.append(f"URL:      {issue['url']}")
    lines.append(f"Status:   {issue['status']}")
    lines.append(f"Priority: {issue['priority']}")
    lines.append(f"Reporter: {issue.get('reporter') or '\u2014'}")
    lines.append(f"Assignee: {issue.get('assignee') or '\u2014'}")

    for field in ("finder", "vendor", "product", "cve_id", "reported_date",
                   "fixed_date", "deadline", "methodology"):
        val = issue.get(field)
        if val:
            label = field.replace("_", " ").title()
            lines.append(f"{label + ':':10s}{val}")

    lines.append(f"\n{'─' * 80}")
    lines.append("REPORT BODY")
    lines.append(f"{'─' * 80}")
    lines.append(issue.get("body", ""))

    if issue.get("attachments"):
        lines.append(f"\n{'─' * 80}")
        lines.append("ATTACHMENTS")
        lines.append(f"{'─' * 80}")
        for a in issue["attachments"]:
            size = a.get('size')
            size_str = f", {size} bytes" if size else ""
            lines.append(f"  - {a['filename']} ({a.get('content_type', 'unknown')}{size_str})")

    if comments:
        lines.append(f"\n{'─' * 80}")
        lines.append("COMMENTS / UPDATES")
        lines.append(f"{'─' * 80}")
        for c in comments:
            # Skip the initial post (seq=1) since we already show the body
            if c["seq"] == 1 and not c["text"]:
                continue
            if c["seq"] == 1 and c["text"] == issue.get("body", ""):
                continue
            lines.append(f"\n--- #{c['seq']} by {c['author']} at {c['timestamp'] or 'unknown'} ---")
            if c["changes"]:
                lines.append(f"  [Changed: {', '.join(c['changes'])}]")
            if c["text"]:
                lines.append(c["text"])
            if c["attachments"]:
                for a in c["attachments"]:
                    size = a.get('size')
                    size_str = f", {size} bytes" if size else ""
                    lines.append(f"  Attachment: {a['filename']} ({a.get('content_type', 'unknown')}{size_str})")

    return "\n".join(lines)


def format_issue_markdown(issue: dict, comments: list[dict]) -> str:
    """Format a full issue as markdown."""
    lines = []
    lines.append(f"# {issue['issue_id']}: {issue['title']}\n")
    lines.append(f"- **URL:** {issue['url']}")
    lines.append(f"- **Status:** {issue['status']}")
    lines.append(f"- **Priority:** {issue['priority']}")
    lines.append(f"- **Reporter:** {issue.get('reporter') or '\u2014'}")
    lines.append(f"- **Assignee:** {issue.get('assignee') or '\u2014'}")

    for field in ("finder", "vendor", "product", "cve_id", "reported_date",
                   "fixed_date", "deadline", "methodology"):
        val = issue.get(field)
        if val:
            label = field.replace("_", " ").title()
            lines.append(f"- **{label}:** {val}")

    lines.append(f"\n## Report\n")
    lines.append(issue.get("body", ""))

    if issue.get("attachments"):
        lines.append(f"\n## Attachments\n")
        for a in issue["attachments"]:
            lines.append(f"- `{a['filename']}` ({a.get('content_type', 'unknown type')})")

    if comments:
        has_comments = False
        for c in comments:
            if c["seq"] == 1 and (not c["text"] or c["text"] == issue.get("body", "")):
                continue
            if not has_comments:
                lines.append(f"\n## Comments\n")
                has_comments = True
            lines.append(f"### #{c['seq']} by {c['author']} ({c['timestamp'] or 'unknown'})\n")
            if c["changes"]:
                lines.append(f"*Changed: {', '.join(c['changes'])}*\n")
            if c["text"]:
                lines.append(c["text"])
            if c["attachments"]:
                lines.append("")
                for a in c["attachments"]:
                    lines.append(f"- Attachment: `{a['filename']}`")
            lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Scrape Google Project Zero issues from the public issue tracker.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = p.add_subparsers(dest="command")

    # search subcommand
    search_p = sub.add_parser(
        "search", help="Search for issues",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Query examples:
  "xnu"                          Free text search
  "finder:ianbeer"               Issues found by ianbeer
  "vendor:Apple"                 Issues reported to Apple
  "product:Chrome"               Issues in Chrome
  "vendor:Apple product:XNU"     Combined filter
  "heap overflow vendor:Google"  Text + field filter
  ""                             All recent issues (empty query)

Note: The API returns a maximum of 50 results per query.
        """,
    )
    search_p.add_argument("query", nargs="?", default="", help="Search query (default: all recent issues)")
    search_p.add_argument(
        "-f", "--format",
        choices=["table", "csv", "json", "jsonl"],
        default="table",
        help="Output format (default: table)",
    )
    search_p.add_argument("-o", "--output", help="Write output to file instead of stdout")
    search_p.add_argument("-n", "--limit", type=int, default=50, help="Max results to return (max 50)")
    search_p.add_argument(
        "--all-columns",
        action="store_true",
        help="Show all columns in table mode (default shows key columns only)",
    )
    search_p.add_argument("--raw", action="store_true", help="Print raw API response for debugging")
    search_p.add_argument(
        "--save", nargs="?", const="issues", metavar="DIR",
        help="Fetch full detail + attachments for each result and save to directory (default: ./issues/)",
    )
    search_p.add_argument(
        "-w", "--workers", type=int, default=1,
        help="Number of parallel workers for --save (default: 1)",
    )

    # fetch subcommand
    fetch_p = sub.add_parser("fetch", help="Fetch full issue detail with body and comments")
    fetch_p.add_argument("issue_id", type=int, help="Issue ID to fetch")
    fetch_p.add_argument(
        "-f", "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output format (default: text)",
    )
    fetch_p.add_argument("-o", "--output", help="Write output to file instead of stdout")
    fetch_p.add_argument(
        "--save", nargs="?", const="issues", metavar="DIR",
        help="Save as markdown to directory (default: ./issues/)",
    )
    fetch_p.add_argument("--raw", action="store_true", help="Print raw API response for debugging")

    return p


def cmd_search(args):
    if args.raw:
        payload = [None, None, None, None, None, [PROJECT_ID], [args.query, None, min(args.limit, 50)]]
        resp = _api_request("POST", API_URL, json=payload)
        if resp:
            print(json.dumps(_parse_json_response(resp), indent=2))
        return

    issues = search_issues(args.query, page_size=args.limit)

    if args.save:
        base_dir = args.save
        workers = getattr(args, "workers", 1)
        total = len(issues)
        print(f"Saving {total} issues to {base_dir}/ (workers={workers})...", file=sys.stderr)

        if workers <= 1:
            for i, s in enumerate(issues, 1):
                _save_issue(s["issue_id"], base_dir, label=f"[{i}/{total}] ")
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {
                    pool.submit(_save_issue, s["issue_id"], base_dir, label=f"[{i}/{total}] "): s
                    for i, s in enumerate(issues, 1)
                }
                for f in as_completed(futures):
                    exc = f.exception()
                    if exc:
                        iid = futures[f]["issue_id"]
                        print(f"Error saving {iid}: {exc}", file=sys.stderr)

        print(f"Done. Saved to {base_dir}/", file=sys.stderr)
        return

    if args.format == "table":
        cols = ALL_COLUMNS if args.all_columns else TABLE_COLUMNS
        output = format_table(issues, columns=cols)
    elif args.format == "csv":
        output = format_csv(issues)
    elif args.format == "json":
        output = format_json(issues)
    elif args.format == "jsonl":
        output = format_jsonl(issues)
    else:
        output = format_table(issues)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output)
        print(f"Wrote {len(issues)} issues to {args.output}", file=sys.stderr)
    else:
        print(output)


def _collect_all_attachments(issue: dict, comments: list[dict]) -> list[dict]:
    """Collect all attachments from issue detail and all comments."""
    seen = set()
    all_attachments = []
    for source in [issue.get("attachments", [])] + [c.get("attachments", []) for c in comments]:
        for a in source:
            att_id = a.get("attachment_id")
            if att_id and att_id not in seen:
                seen.add(att_id)
                all_attachments.append(a)
    return all_attachments


def _save_issue(issue_id: int, base_dir: str, label: str = "") -> Optional[str]:
    """Fetch, save report + attachments for one issue. Returns saved dir or None."""
    issue = fetch_issue_detail(issue_id)
    if issue is None:
        print(f"{label}Failed to fetch {issue_id}", file=sys.stderr)
        return None

    comments = fetch_issue_comments(issue_id)

    folder_name = _slugify(issue_id, issue.get("title", ""))
    issue_dir = os.path.join(base_dir, folder_name)
    os.makedirs(issue_dir, exist_ok=True)

    report_path = os.path.join(issue_dir, "report.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(format_issue_markdown(issue, comments))

    all_attachments = _collect_all_attachments(issue, comments)
    for a in all_attachments:
        saved = download_attachment(issue_id, a, issue_dir)
        if saved:
            print(f"{label}  {os.path.basename(saved)}", file=sys.stderr)

    att_str = f" + {len(all_attachments)} attachment(s)" if all_attachments else ""
    print(f"{label}{folder_name}/{att_str}", file=sys.stderr)
    return issue_dir


def cmd_fetch(args):
    issue_id = args.issue_id

    if args.raw:
        url = ISSUE_DETAIL_URL.format(issue_id=issue_id, tracker_id=PROJECT_ID)
        resp = _api_request("GET", url)
        if resp:
            print(json.dumps(_parse_json_response(resp), indent=2))
        return

    if args.save:
        _save_issue(issue_id, args.save)
        return

    print(f"Fetching issue {issue_id}...", file=sys.stderr)
    issue = fetch_issue_detail(issue_id)
    if issue is None:
        print(f"Failed to fetch issue {issue_id}", file=sys.stderr)
        sys.exit(1)

    print(f"Fetching comments...", file=sys.stderr)
    comments = fetch_issue_comments(issue_id)
    print(f"Got {len(comments)} updates", file=sys.stderr)

    if args.format == "json":
        output = json.dumps({"issue": issue, "comments": comments}, indent=2, ensure_ascii=False, default=str)
    elif args.format == "markdown":
        output = format_issue_markdown(issue, comments)
    else:
        output = format_issue_detail(issue, comments)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output)
        print(f"Wrote to {args.output}", file=sys.stderr)
    else:
        print(output)


def main():
    parser = build_parser()
    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)
    args = parser.parse_args()

    if args.command == "search":
        cmd_search(args)
    elif args.command == "fetch":
        cmd_fetch(args)
    else:
        parser.print_help()
        sys.exit(0)


if __name__ == "__main__":
    main()

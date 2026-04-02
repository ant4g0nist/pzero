# pzero

CLI tool to scrape Google Project Zero issues from the public issue tracker at https://project-zero.issues.chromium.org

## Install

```
uv pip install -e .
```

## Usage

### Search issues

```bash
pzero search "xnu"                              # Free text search
pzero search "finder:ianbeer"                    # Issues found by ianbeer
pzero search "vendor:Apple"                      # Issues reported to Apple
pzero search "vendor:Apple product:XNU"          # Combined filters
pzero search "heap overflow vendor:Google"       # Text + field filter
pzero search "" -n 10                            # Recent 10 issues
```

Output formats:

```bash
pzero search "xnu" -f table                      # Default: readable table
pzero search "xnu" -f json -o results.json        # JSON
pzero search "xnu" -f csv -o results.csv          # CSV
pzero search "xnu" -f jsonl                       # JSON Lines
pzero search "xnu" --all-columns                  # Show all fields in table
```

### Fetch a single issue

Fetches the full report body, comments, and attachments.

```bash
pzero fetch 42451563                             # Print full report + comments
pzero fetch 42451563 -f json                     # Output as JSON
pzero fetch 42451563 -f markdown                 # Output as markdown
pzero fetch 42451563 --save                      # Save to ./issues/<slug>/
```

### Search + save all results

Fetches full detail and downloads attachments for every search result.

```bash
pzero search "vendor:Apple" --save               # Save all to ./issues/
pzero search "vendor:Apple" --save my_dir        # Save to custom directory
pzero search "vendor:Apple" --save -w 4          # Parallel fetch with 4 workers
```

Each saved issue gets its own folder:

```
issues/
  42451563-wfc-pkt-router-can-wrongly-bind-to-external-network/
    report.md
    poc.txt
    exploit.bin
  42451556-shannon-baseband-negative-size-memcpy-and-oob-read/
    report.md
    sip_frag_negmemcpy.txt
    sip_frag_oobread.txt
```

### Search filters

| Filter | Example |
|---|---|
| Free text | `"heap overflow"` |
| Finder | `"finder:ianbeer"` |
| Vendor | `"vendor:Apple"` |
| Product | `"product:Chrome"` |
| Combined | `"vendor:Apple product:XNU"` |
| Text + filter | `"heap overflow vendor:Google"` |

The API returns a maximum of 50 results per query.

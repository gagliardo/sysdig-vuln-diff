# Sysdig Host Vulnerability Diff Tool

Compares two **Host Vulnerability Findings** reports from Sysdig (same environment, different dates) and produces a CSV showing each vulnerability's status:

| Status | Meaning |
|---|---|
| `NEW` | Present in the newer report but **not** in the previous one |
| `STILL_PRESENT` | Present in both reports (not yet fixed) |
| `FIXED` | Present in the previous report but **gone** from the newer one |

A vulnerability is uniquely identified by the combination of:
**Vulnerability Name + Host Name + Package Name + Package Path**

> **Important:** This tool only works with scheduled reports in **CSV format**. Non-CSV schedules (JSON, PDF, etc.) are automatically detected and skipped.

---

## Requirements

- Python 3.8+
- Dependencies: `pandas`, `requests`

```bash
pip install -r requirements.txt
```

---

## Configuration

The script reads credentials from a `config.env` file placed in the same directory. If the file exists, it is loaded automatically — no need to export variables manually.

Environment variables already set in the shell always take precedence over values in `config.env`.

### Setup

```bash
cp config.env.example config.env
# Edit config.env with your values
```

### Supported variables

| Variable | Description | Required |
|---|---|---|
| `SYSDIG_API_TOKEN` | Sysdig API token | Yes (for API modes) |
| `SYSDIG_BASE_URL` | Sysdig API endpoint | No (default: `https://api.in1.sysdig.com`) |
| `SYSDIG_SCHEDULE_ID` | Report schedule ID | Only for single-schedule mode (use `--list-schedules` to find it) |

> **Note:** `--local` and `--all` modes do not require `SYSDIG_SCHEDULE_ID`. Only `--local` mode skips API credentials entirely.

---

## Quick start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Configure credentials
cp config.env.example config.env
# Edit config.env with your Sysdig API token

# 3. Find your schedule ID
python3 compare_host_vulns.py --list-schedules

# 4. Run the comparison
python3 compare_host_vulns.py --schedule-id <ID> --output-dir ./reports/
```

---

## Usage

### List scheduled reports

Show all scheduled reports configured in your Sysdig account, with their name, report name, and schedule ID:

```bash
python3 compare_host_vulns.py --list-schedules
```

Example output:

```
  Schedule Name              Report Name                   Format  Schedule ID
  -------------------------  ----------------------------  ------  ---------------------------
  Daily Host Vuln Report     Host Vulnerability Findings   CSV     3BXR9sUZQk2kwPtg2ya4TIAKULe
  Weekly Workload Scan       Workload Vuln Summary         CSV     7AXt2pKZRm4nwQtg9zb5UIBKVMf

  CSV reports: 2  |  Skipped (non-CSV): 1  |  Total: 3
```

Only CSV schedules are shown. This is useful to find the correct `SCHEDULE_ID` for your reports.

### All schedules mode (batch comparison)

Download and compare the 2 most recent reports for **every CSV scheduled report** in the account, in one go (non-CSV schedules are automatically skipped):

```bash
python3 compare_host_vulns.py --all --output-dir ./reports/
```

The script creates a subdirectory per schedule inside the output directory:

```
reports/
├── Daily_Host_Vuln_Report/
│   ├── <old_report>.csv
│   ├── <new_report>.csv
│   └── comparison_2026-03-28_vs_2026-04-07.csv
├── Weekly_Workload_Scan/
│   ├── <old_report>.csv
│   ├── <new_report>.csv
│   └── comparison_2026-03-21_vs_2026-04-07.csv
└── ...
```

Schedules with fewer than 2 completed jobs are automatically skipped with a warning.

### Automatic mode (single schedule, download and compare)

Downloads the 2 most recent reports from the Sysdig API, decompresses them (`.gz` / `.zip`), and produces the comparison CSV:

```bash
python3 compare_host_vulns.py --output-dir ./reports/
```

You can also specify a different schedule ID at runtime:

```bash
python3 compare_host_vulns.py --schedule-id 7AXt2pKZRm4nwQtg9zb5UIBKVMf --output-dir ./reports/
```

The output is saved as `host_comparison_YYYY-MM-DD_vs_YYYY-MM-DD.csv` in the specified directory.

### Local mode (pre-downloaded files)

Compare two CSV files already on disk (no API credentials needed):

```bash
python3 compare_host_vulns.py --local old_report.csv new_report.csv
```

To specify a custom output name:

```bash
python3 compare_host_vulns.py --local old.csv new.csv my_output.csv
```

---

## Output format

The output CSV contains all original Sysdig report columns, with a `Status` column added as the first column. Rows are sorted by status: `NEW` first, then `STILL_PRESENT`, then `FIXED`.

Example:

```
Status,Vulnerability Name,Vulnerability Severity,Package Name,...
NEW,CVE-2026-12345,Critical,openssl,...
STILL_PRESENT,CVE-2025-67890,High,Go,...
FIXED,CVE-2025-11111,Medium,curl,...
```

---

## CLI reference

```
python3 compare_host_vulns.py [OPTIONS] [FILES...]
```

| Option | Description |
|---|---|
| `--list-schedules` | List all scheduled reports and exit |
| `--all` | Download and compare all scheduled reports at once |
| `--schedule-id ID` | Override the schedule ID (instead of env/config value) |
| `--local` | Compare two local CSV files instead of downloading |
| `--output-dir DIR`, `-o DIR` | Directory for downloads and output (default: `.`) |
| `FILES` | In `--local` mode: `<old.csv> <new.csv> [output.csv]` |

---

## Project structure

```
sysdig-vuln-diff/
├── compare_host_vulns.py   # Main script
├── requirements.txt        # Python dependencies
├── config.env.example      # Configuration template (copy as config.env)
└── README.md               # This documentation
```

#!/usr/bin/env python3
"""
compare_host_vulns.py
---------------------
Downloads the 2 most recent Host Vulnerability Findings reports from the
Sysdig API and produces a comparison CSV with each vulnerability's status:
  - NEW            : present in the newer report but not in the previous one
  - STILL_PRESENT  : present in both reports (not yet fixed)
  - FIXED          : present in the previous report but gone from the newer one

Uniqueness key:
  Vulnerability Name + Host Name + Package Name + Package Path

Usage:
    # List all scheduled reports (shows name, report name, schedule ID)
    python3 compare_host_vulns.py --list-schedules

    # Automatic mode: download the 2 most recent reports and compare
    python3 compare_host_vulns.py

    # Automatic mode with a specific schedule ID
    python3 compare_host_vulns.py --schedule-id <ID> --output-dir ./reports/

    # Compare all scheduled reports at once
    python3 compare_host_vulns.py --all --output-dir ./reports/

    # Local mode: compare two existing CSV files
    python3 compare_host_vulns.py --local <old_file.csv> <new_file.csv> [output.csv]

Configuration:
    API_TOKEN, BASE_URL and SCHEDULE_ID can be set via environment variables
    or via a config.env file placed in the same directory as the script.
"""

import sys
import os
import re
import gzip
import zipfile
import time
import argparse
from datetime import datetime

try:
    import pandas as pd
except ImportError:
    print("Error: pandas not installed. Run: pip install pandas")
    sys.exit(1)

try:
    import requests
except ImportError:
    print("Error: requests not installed. Run: pip install requests")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Load config.env if present (same directory as the script)
# ---------------------------------------------------------------------------
def load_env_file():
    """Load key=value pairs from config.env into os.environ (does not override existing vars)."""
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.env")
    if not os.path.isfile(env_path):
        return
    with open(env_path, "r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()
            # Do not override variables already set in the environment
            if key not in os.environ:
                os.environ[key] = value

load_env_file()

# ---------------------------------------------------------------------------
# Sysdig API configuration
# ---------------------------------------------------------------------------
API_TOKEN   = os.environ.get("SYSDIG_API_TOKEN", "")
BASE_URL    = os.environ.get("SYSDIG_BASE_URL", "https://api.in1.sysdig.com")
SCHEDULE_ID = os.environ.get("SYSDIG_SCHEDULE_ID", "")

# ---------------------------------------------------------------------------
# Comparison configuration
# ---------------------------------------------------------------------------
KEY_COLS = [
    "Vulnerability Name",
    "Host Name",
    "Package Name",
    "Package Path",
]
STATUS_COL           = "Status"
STATUS_NEW           = "NEW"
STATUS_STILL_PRESENT = "STILL_PRESENT"
STATUS_FIXED         = "FIXED"


# ===========================================================================
# Sysdig API functions
# ===========================================================================
def create_session() -> requests.Session:
    """Create an authenticated requests session."""
    session = requests.Session()
    session.headers.update({"Authorization": f"Bearer {API_TOKEN}"})
    return session


def get_all_schedules(session: requests.Session, csv_only: bool = False) -> list:
    """Fetch all scheduled reports. Returns a list of dicts with name, reportName, id, format.

    If csv_only is True, only schedules with CSV format are returned.
    """
    resp = session.get(f"{BASE_URL}/platform/reporting/v1/schedules")
    resp.raise_for_status()
    data = resp.json().get("data", [])

    schedules = []
    for s in data:
        fmt  = s.get("reportFormat", "N/A").upper()
        is_secure = s.get("isSecure", False)

        schedules.append({
            "name":       s.get("name", "N/A"),
            "reportName": s.get("reportName", s.get("report", {}).get("name", "N/A")),
            "id":         s.get("id", "N/A"),
            "format":     fmt,
            "isSecure":   is_secure,
        })

    if csv_only:
        schedules = [s for s in schedules
                     if s["format"] == "CSV" and s["isSecure"] is True]

    schedules.sort(key=lambda r: r["name"].lower())
    return schedules


def list_schedules(session: requests.Session) -> None:
    """Fetch all scheduled reports and print them as a formatted table (CSV only)."""
    all_schedules = get_all_schedules(session, csv_only=False)
    csv_schedules = [s for s in all_schedules
                     if s["format"] == "CSV" and s["isSecure"] is True]
    skipped       = len(all_schedules) - len(csv_schedules)

    if not all_schedules:
        print("No scheduled reports found.")
        return

    if not csv_schedules:
        print(f"No CSV scheduled reports found ({len(all_schedules)} schedule(s) skipped — non-CSV format).")
        return

    # Build display rows
    headers = ["Schedule Name", "Report Name", "Format", "Schedule ID"]
    rows = [
        {
            "Schedule Name": s["name"],
            "Report Name":   s["reportName"],
            "Format":        s["format"],
            "Schedule ID":   s["id"],
        }
        for s in csv_schedules
    ]

    # Calculate column widths for aligned output
    widths = {h: max(len(h), max((len(str(r[h])) for r in rows), default=0)) for h in headers}

    # Print table
    header_line = "  ".join(h.ljust(widths[h]) for h in headers)
    separator   = "  ".join("-" * widths[h] for h in headers)
    print(f"\n  {header_line}")
    print(f"  {separator}")
    for r in rows:
        line = "  ".join(str(r[h]).ljust(widths[h]) for h in headers)
        print(f"  {line}")
    print(f"\n  CSV reports: {len(csv_schedules)}  |  Skipped (non-CSV): {skipped}  |  Total: {len(all_schedules)}\n")


def get_completed_jobs(session: requests.Session, schedule_id: str) -> list:
    """Retrieve all COMPLETED jobs for the given schedule."""
    params = {
        "scheduleId": schedule_id,
        "status": "COMPLETED",
    }
    resp = session.get(f"{BASE_URL}/platform/reporting/v1/jobs", params=params)
    resp.raise_for_status()
    data = resp.json().get("data", [])
    if not data:
        raise RuntimeError(
            "No COMPLETED jobs found for this schedule in the last 14 days"
        )
    # Sort by completedOn descending (handles both ISO strings and ms timestamps)
    data.sort(key=lambda j: str(j["completedOn"]), reverse=True)
    return data


def download_report(session: requests.Session, file_url: str, output_dir: str) -> str:
    """Download a report and decompress it. Returns the path to the CSV file."""
    print(f"  Downloading: {file_url}")
    r = session.get(file_url, stream=True)
    r.raise_for_status()

    # Determine filename from URL
    filename = file_url.split("/")[-1].split("?")[0]
    if not filename:
        filename = "report.csv.gz"
    download_path = os.path.join(output_dir, filename)

    with open(download_path, "wb") as f:
        for chunk in r.iter_content(chunk_size=8192):
            f.write(chunk)

    # Decompress if needed
    csv_path = decompress_file(download_path, output_dir)
    print(f"  CSV ready: {os.path.basename(csv_path)}")
    return csv_path


def decompress_file(filepath: str, output_dir: str) -> str:
    """Decompress .gz or .zip and return the path to the resulting CSV."""
    if filepath.endswith(".gz"):
        csv_path = filepath[:-3]  # strip .gz
        with gzip.open(filepath, "rb") as f_in:
            with open(csv_path, "wb") as f_out:
                while True:
                    chunk = f_in.read(8192)
                    if not chunk:
                        break
                    f_out.write(chunk)
        os.remove(filepath)
        return csv_path

    elif filepath.endswith(".zip"):
        with zipfile.ZipFile(filepath, "r") as zf:
            csv_files = [n for n in zf.namelist() if n.endswith(".csv")]
            if not csv_files:
                raise RuntimeError(f"No CSV file found inside {filepath}")
            extracted = zf.extract(csv_files[0], output_dir)
        os.remove(filepath)
        return extracted

    else:
        # Might already be a plain CSV
        return filepath


def download_two_latest(output_dir: str, session: requests.Session = None,
                        schedule_id: str = None) -> tuple:
    """Download the 2 most recent reports. Returns (old_path, new_path, date_old, date_new)."""
    if session is None:
        session = create_session()
    if schedule_id is None:
        schedule_id = SCHEDULE_ID
    jobs = get_completed_jobs(session, schedule_id)

    if len(jobs) < 2:
        raise RuntimeError(
            f"At least 2 completed jobs are needed for comparison, found: {len(jobs)}. "
            "Try again when a second report is available."
        )

    job_new = jobs[0]
    job_old = jobs[1]

    def parse_completed_date(val) -> str:
        """Extract YYYY-MM-DD from a completedOn field (ISO string or ms timestamp)."""
        s = str(val)
        # Try as ISO date string (e.g. "2026-04-07T17:30:11.156758Z")
        if "T" in s or "-" in s[:10]:
            return s[:10]
        # Otherwise treat as millisecond timestamp
        return time.strftime("%Y-%m-%d", time.gmtime(int(s) / 1000))

    ts_new = parse_completed_date(job_new["completedOn"])
    ts_old = parse_completed_date(job_old["completedOn"])

    print(f"\n  Older report : completed on {ts_old}")
    print(f"  Newer report : completed on {ts_new}\n")

    path_old = download_report(session, job_old["filePath"], output_dir)
    path_new = download_report(session, job_new["filePath"], output_dir)

    return path_old, path_new, ts_old, ts_new


# ===========================================================================
# CSV comparison functions
# ===========================================================================
def extract_date_from_filename(path: str) -> str:
    """Extract a YYYY-MM-DD date from a filename, if present."""
    basename = os.path.basename(path)
    match = re.search(r"(\d{4}-\d{2}-\d{2})", basename)
    return match.group(1) if match else "unknown"


def load_csv(path: str) -> pd.DataFrame:
    """Load a CSV file into a DataFrame with all columns as strings."""
    print(f"  Loading: {os.path.basename(path)}")
    df = pd.read_csv(path, low_memory=False, dtype=str)
    df = df.fillna("")
    df.columns = df.columns.str.strip()
    return df


def build_key(df: pd.DataFrame, key_cols: list) -> pd.Series:
    """Build a composite key column by joining the specified columns."""
    missing = [c for c in key_cols if c not in df.columns]
    if missing:
        raise ValueError(f"Missing columns in CSV: {missing}")
    return df[key_cols].agg("|".join, axis=1)


def sanitize_filename(name: str) -> str:
    """Replace characters that are unsafe for filenames."""
    return re.sub(r'[^\w\s\-.]', '_', name).strip().replace(" ", "_")


def run_all_schedules(output_dir: str) -> None:
    """Download and compare the 2 most recent reports for every CSV scheduled report."""
    session = create_session()
    all_schedules = get_all_schedules(session, csv_only=False)
    schedules     = [s for s in all_schedules
                     if s["format"] == "CSV" and s["isSecure"] is True]
    non_csv       = len(all_schedules) - len(schedules)

    if not all_schedules:
        print("No scheduled reports found.")
        return

    if not schedules:
        print(f"No CSV scheduled reports found ({non_csv} schedule(s) skipped — non-CSV format).")
        return

    if non_csv > 0:
        print(f"\nSkipping {non_csv} non-CSV schedule(s).")
    print(f"Processing {len(schedules)} CSV scheduled report(s)...\n")
    print("=" * 60)

    succeeded = 0
    skipped = 0

    for i, sched in enumerate(schedules, 1):
        sched_id   = sched["id"]
        sched_name = sched["name"]
        print(f"\n[{i}/{len(schedules)}] {sched_name}  (ID: {sched_id})")
        print("-" * 60)

        # Create a subdirectory per schedule to keep things organized
        safe_name = sanitize_filename(sched_name)
        sched_dir = os.path.join(output_dir, safe_name)
        os.makedirs(sched_dir, exist_ok=True)

        try:
            old_path, new_path, ts_old, ts_new = download_two_latest(
                sched_dir, session=session, schedule_id=sched_id
            )
            out_path = os.path.join(sched_dir, f"comparison_{ts_old}_vs_{ts_new}.csv")
            compare(old_path, new_path, out_path)
            succeeded += 1
        except RuntimeError as e:
            print(f"  Skipped: {e}")
            skipped += 1
        except Exception as e:
            print(f"  Error: {e}")
            skipped += 1

    print("\n" + "=" * 60)
    print(f"\nDone. Processed: {succeeded}  |  Skipped: {skipped}  |  Total: {len(schedules)}")
    print(f"Output directory: {output_dir}\n")


def compare(old_path: str, new_path: str, out_path: str) -> None:
    """Compare two vulnerability CSVs and write the diff report."""
    print(f"\n=== Host Vulnerability Diff Report ===")
    print(f"  Old file : {os.path.basename(old_path)}")
    print(f"  New file : {os.path.basename(new_path)}")
    print(f"  Output   : {os.path.basename(out_path)}\n")

    df_old = load_csv(old_path)
    df_new = load_csv(new_path)

    # Build composite keys for set comparison
    df_old["_key"] = build_key(df_old, KEY_COLS)
    df_new["_key"] = build_key(df_new, KEY_COLS)

    old_keys = set(df_old["_key"])
    new_keys = set(df_new["_key"])

    new_only = new_keys - old_keys          # new vulnerabilities
    still    = new_keys & old_keys          # still present (unfixed)
    fixed    = old_keys - new_keys          # fixed (resolved)

    print(f"  Rows in old file       : {len(df_old):>8,}")
    print(f"  Rows in new file       : {len(df_new):>8,}")
    print(f"  ----------------------------------------")
    print(f"  NEW                    : {len(new_only):>8,}")
    print(f"  STILL_PRESENT          : {len(still):>8,}")
    print(f"  FIXED                  : {len(fixed):>8,}")
    print(f"  ----------------------------------------\n")

    # Tag new and still-present rows from the newer report
    df_new_out = df_new.copy()
    df_new_out[STATUS_COL] = df_new_out["_key"].map(
        lambda k: STATUS_NEW if k in new_only else STATUS_STILL_PRESENT
    )

    # Tag fixed rows from the older report
    df_fixed = df_old[df_old["_key"].isin(fixed)].copy()
    df_fixed[STATUS_COL] = STATUS_FIXED

    # Merge everything into a single output
    combined = pd.concat([df_new_out, df_fixed], ignore_index=True)
    combined = combined.drop(columns=["_key"])

    # Move Status to the first column
    cols = [STATUS_COL] + [c for c in combined.columns if c != STATUS_COL]
    combined = combined[cols]

    # Sort: NEW first, then STILL_PRESENT, then FIXED
    order = {STATUS_NEW: 0, STATUS_STILL_PRESENT: 1, STATUS_FIXED: 2}
    combined["_sort"] = combined[STATUS_COL].map(order)
    combined = combined.sort_values("_sort").drop(columns=["_sort"])

    combined.to_csv(out_path, index=False)
    print(f"  Saved: {out_path}")
    print(f"  Total rows in output: {len(combined):,}\n")


# ===========================================================================
# Main
# ===========================================================================
def main():
    parser = argparse.ArgumentParser(
        description="Compare Host Vulnerability Findings between two Sysdig reports"
    )
    parser.add_argument(
        "--list-schedules", action="store_true",
        help="List all scheduled reports (name, report name, schedule ID) and exit"
    )
    parser.add_argument(
        "--all", action="store_true",
        help="Download and compare the 2 most recent reports for ALL scheduled reports"
    )
    parser.add_argument(
        "--schedule-id", default=None,
        help="Override the schedule ID to use (instead of the default/env value)"
    )
    parser.add_argument(
        "--local", action="store_true",
        help="Use local files instead of downloading from the API"
    )
    parser.add_argument(
        "--output-dir", "-o", default=".",
        help="Directory for downloaded files and output (default: current directory)"
    )
    parser.add_argument(
        "files", nargs="*",
        help="In --local mode: <old_file.csv> <new_file.csv> [output.csv]"
    )

    args = parser.parse_args()

    # ----- List schedules mode -----
    if args.list_schedules:
        if not API_TOKEN:
            print("Error: SYSDIG_API_TOKEN is not set.")
            print("Export it as an environment variable or configure it in config.env.")
            sys.exit(1)
        session = create_session()
        list_schedules(session)
        return

    # ----- All schedules mode -----
    if args.all:
        if not API_TOKEN:
            print("Error: SYSDIG_API_TOKEN is not set.")
            print("Export it as an environment variable or configure it in config.env.")
            sys.exit(1)
        output_dir = os.path.abspath(args.output_dir)
        os.makedirs(output_dir, exist_ok=True)
        run_all_schedules(output_dir)
        return

    # Allow runtime override of schedule ID
    if args.schedule_id:
        global SCHEDULE_ID
        SCHEDULE_ID = args.schedule_id

    if args.local:
        # ----- Local mode -----
        if len(args.files) < 2:
            print("Usage: python3 compare_host_vulns.py --local <old.csv> <new.csv> [output.csv]")
            sys.exit(1)

        old_path = args.files[0]
        new_path = args.files[1]

        if len(args.files) >= 3:
            out_path = args.files[2]
        else:
            date_old = extract_date_from_filename(old_path)
            date_new = extract_date_from_filename(new_path)
            out_dir  = os.path.dirname(os.path.abspath(new_path))
            out_path = os.path.join(out_dir, f"host_comparison_{date_old}_vs_{date_new}.csv")

        for p in [old_path, new_path]:
            if not os.path.isfile(p):
                print(f"Error: file not found: {p}")
                sys.exit(1)

    else:
        # ----- Automatic mode (download from API) -----
        if not API_TOKEN:
            print("Error: SYSDIG_API_TOKEN is not set.")
            print("Export it as an environment variable or configure it in config.env.")
            sys.exit(1)
        if not SCHEDULE_ID:
            print("Error: SYSDIG_SCHEDULE_ID is not set.")
            print("Use --list-schedules to find the ID, then pass it via")
            print("--schedule-id <ID> or set the SYSDIG_SCHEDULE_ID environment variable.")
            sys.exit(1)

        output_dir = os.path.abspath(args.output_dir)
        os.makedirs(output_dir, exist_ok=True)

        print("Fetching the 2 most recent reports from the Sysdig API...")
        old_path, new_path, ts_old, ts_new = download_two_latest(output_dir)
        out_path = os.path.join(output_dir, f"host_comparison_{ts_old}_vs_{ts_new}.csv")

    compare(old_path, new_path, out_path)


if __name__ == "__main__":
    main()

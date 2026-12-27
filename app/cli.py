"""Command-line helpers: load CSV data and download the CISA master CSV."""

import argparse
import shutil
import urllib.request
from pathlib import Path

from .database import (
    SAMPLE_ADVISORIES,
    SAMPLE_INVENTORY,
    default_db_path,
    load_data,
)

CISA_MASTER_URL = (
    "https://raw.githubusercontent.com/icsadvprj/ICS-Advisory-Project/main/"
    "ICS-CERT_ADV/CISA_ICS_ADV_Master.csv"
)


def fetch_cisa(output):
    """Download the CISA ICS advisory master CSV from the ICS Advisory Project."""
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(
        CISA_MASTER_URL,
        headers={"User-Agent": "FactoryRiskCheck/1.0"},
    )
    with urllib.request.urlopen(request, timeout=180) as response:
        with output.open("wb") as handle:
            shutil.copyfileobj(response, handle)
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="Load factory assets and advisories into SQLite.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    load_parser = commands.add_parser(
        "load", help="Replace the database with the given CSV files."
    )
    load_parser.add_argument(
        "inventory", nargs="?", default=str(SAMPLE_INVENTORY),
        help="Asset inventory CSV (default: sample_data/inventory.csv)",
    )
    load_parser.add_argument(
        "advisories", nargs="?", default=str(SAMPLE_ADVISORIES),
        help="Advisory CSV (default: sample_data/advisories.csv)",
    )

    fetch_parser = commands.add_parser(
        "fetch-cisa", help="Download the current CISA ICS advisory master CSV."
    )
    fetch_parser.add_argument(
        "output", nargs="?", default="data/cisa_advisories.csv",
        help="Output CSV path (default: data/cisa_advisories.csv)",
    )

    args = parser.parse_args(argv)

    if args.command == "fetch-cisa":
        path = fetch_cisa(args.output)
        size_mb = path.stat().st_size / (1024 * 1024)
        print(f"Downloaded CISA CSV to {path} ({size_mb:.1f} MB)")
        return 0

    stats = load_data(default_db_path(), args.inventory, args.advisories)
    print(f"Database: {default_db_path()}")
    print(
        f"Loaded {stats['assets']} devices, {stats['advisories']} advisories, "
        f"and {stats['matches']} possible matches."
    )
    print("Confirmations were reset because the data set was replaced.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

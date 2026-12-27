"""SQLite storage, CSV loading, and query helpers."""

import csv
import os
import sqlite3
from contextlib import contextmanager
from datetime import date
from pathlib import Path

from .matching import match_asset, prepare_advisories
from .scoring import recommended_action, risk_band, risk_score

BASE_DIR = Path(__file__).resolve().parent.parent
SAMPLE_INVENTORY = BASE_DIR / "sample_data" / "inventory.csv"
SAMPLE_ADVISORIES = BASE_DIR / "sample_data" / "advisories.csv"

ASSET_COLUMNS = [
    "asset_id", "device_type", "vendor", "product", "model", "firmware",
    "zone", "owner", "criticality", "reachability", "maintenance_window",
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    device_type TEXT NOT NULL,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    model TEXT NOT NULL,
    firmware TEXT NOT NULL,
    zone TEXT NOT NULL,
    owner TEXT NOT NULL,
    criticality INTEGER NOT NULL CHECK (criticality BETWEEN 1 AND 5),
    reachability REAL NOT NULL CHECK (reachability BETWEEN 0.2 AND 1.0),
    maintenance_window TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    affected_products TEXT NOT NULL,
    cve TEXT NOT NULL,
    severity REAL NOT NULL CHECK (severity BETWEEN 0 AND 10),
    published TEXT NOT NULL,
    url TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS matches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id TEXT NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
    advisory_id TEXT NOT NULL REFERENCES advisories(advisory_id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'possible'
        CHECK (status IN ('possible', 'confirmed')),
    firmware_note TEXT NOT NULL,
    UNIQUE (asset_id, advisory_id)
);

CREATE INDEX IF NOT EXISTS idx_matches_asset ON matches(asset_id);
CREATE INDEX IF NOT EXISTS idx_matches_advisory ON matches(advisory_id);
"""


def default_db_path():
    """Return the database path, configurable with FACTORY_DB_PATH."""
    configured = os.environ.get("FACTORY_DB_PATH")
    return Path(configured) if configured else BASE_DIR / "data" / "factory.db"


def _connect(db_path):
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def db_session(db_path):
    """Open one connection and commit or roll it back."""
    connection = _connect(db_path)
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init_db(db_path):
    """Create all tables if they do not exist yet."""
    with db_session(db_path) as connection:
        connection.executescript(SCHEMA)


def _read_csv(path):
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"CSV file not found: {path}")
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError(f"{path}: the CSV file has no header row")
        rows = []
        for line_number, raw in enumerate(reader, start=2):
            row = {
                str(key or "").strip().lower(): str(value or "").strip()
                for key, value in raw.items()
            }
            if any(row.values()):
                rows.append((line_number, row))
    return rows


def _first(row, *names):
    for name in names:
        value = row.get(name.lower(), "")
        if value:
            return value
    return ""


def _to_float(raw_value):
    return float(raw_value.replace(",", "."))


def _load_assets(path):
    rows = _read_csv(path)
    assets = []
    seen = set()
    for line_number, row in rows:
        missing = [column for column in ASSET_COLUMNS if not row.get(column)]
        if missing:
            raise ValueError(
                f"{path}, line {line_number}: missing column value(s): "
                + ", ".join(missing)
            )
        asset_id = row["asset_id"]
        if asset_id in seen:
            raise ValueError(
                f"{path}, line {line_number}: duplicate asset_id '{asset_id}'"
            )
        seen.add(asset_id)

        try:
            criticality = int(row["criticality"])
        except ValueError as exc:
            raise ValueError(
                f"{path}, line {line_number}: criticality must be an integer from 1 to 5"
            ) from exc
        if not 1 <= criticality <= 5:
            raise ValueError(
                f"{path}, line {line_number}: criticality must be an integer from 1 to 5"
            )

        try:
            reachability = _to_float(row["reachability"])
        except ValueError as exc:
            raise ValueError(
                f"{path}, line {line_number}: reachability must be a number from 0.2 to 1.0"
            ) from exc
        if not 0.2 <= reachability <= 1.0:
            raise ValueError(
                f"{path}, line {line_number}: reachability must be from 0.2 to 1.0"
            )

        try:
            date.fromisoformat(row["maintenance_window"])
        except ValueError as exc:
            raise ValueError(
                f"{path}, line {line_number}: maintenance_window must be an ISO date (YYYY-MM-DD)"
            ) from exc

        assets.append({
            "asset_id": asset_id,
            "device_type": row["device_type"],
            "vendor": row["vendor"],
            "product": row["product"],
            "model": row["model"],
            "firmware": row["firmware"],
            "zone": row["zone"],
            "owner": row["owner"],
            "criticality": criticality,
            "reachability": reachability,
            "maintenance_window": row["maintenance_window"],
        })
    if not assets:
        raise ValueError(f"{path}: no asset rows found")
    return assets


def _load_advisories(path):
    rows = _read_csv(path)
    advisories = {}
    for _line_number, row in rows:
        vendor = _first(row, "vendor")
        title = _first(row, "ics-cert_advisory_title", "title")
        if not vendor or not title:
            continue

        try:
            severity = _to_float(
                _first(row, "cumulative_cvss", "severity")
            )
        except ValueError:
            continue
        if not 0.0 <= severity <= 10.0:
            continue

        number = _first(row, "ics-cert_number", "advisory_id")
        icsad_id = _first(row, "icsad_id")
        if number:
            advisory_id = number
        elif icsad_id:
            advisory_id = f"ICSAD-{icsad_id}"
        else:
            continue

        url = _first(row, "url")
        if not url and advisory_id.upper().startswith("ICSA-"):
            url = (
                "https://www.cisa.gov/news-events/ics-advisories/"
                + advisory_id.lower()
            )

        advisories[advisory_id] = {
            "advisory_id": advisory_id,
            "title": title,
            "vendor": vendor,
            "product": _first(row, "product") or title,
            "affected_products": _first(row, "products_affected"),
            "cve": _first(row, "cve_number", "cve"),
            "severity": severity,
            "published": _first(row, "original_release_date", "published"),
            "url": url,
        }
    if not advisories:
        raise ValueError(f"{path}: no usable advisory rows found")
    return list(advisories.values())


def load_data(db_path, inventory_path=SAMPLE_INVENTORY, advisories_path=SAMPLE_ADVISORIES):
    """Replace the database content with the two CSV files and rebuild matches."""
    assets = _load_assets(inventory_path)
    advisories = _load_advisories(advisories_path)

    prepared = prepare_advisories(advisories)
    matches = []
    for asset in assets:
        for hit in match_asset(asset, prepared):
            matches.append((
                asset["asset_id"],
                hit["advisory_id"],
                "possible",
                hit["firmware_note"],
            ))

    init_db(db_path)
    with db_session(db_path) as connection:
        connection.execute("DELETE FROM matches")
        connection.execute("DELETE FROM assets")
        connection.execute("DELETE FROM advisories")
        connection.executemany(
            """
            INSERT INTO assets (
                asset_id, device_type, vendor, product, model, firmware,
                zone, owner, criticality, reachability, maintenance_window
            ) VALUES (
                :asset_id, :device_type, :vendor, :product, :model, :firmware,
                :zone, :owner, :criticality, :reachability, :maintenance_window
            )
            """,
            assets,
        )
        connection.executemany(
            """
            INSERT INTO advisories (
                advisory_id, title, vendor, product, affected_products,
                cve, severity, published, url
            ) VALUES (
                :advisory_id, :title, :vendor, :product, :affected_products,
                :cve, :severity, :published, :url
            )
            """,
            advisories,
        )
        connection.executemany(
            """
            INSERT INTO matches (asset_id, advisory_id, status, firmware_note)
            VALUES (?, ?, ?, ?)
            """,
            matches,
        )

    return {
        "assets": len(assets),
        "advisories": len(advisories),
        "matches": len(matches),
    }


def ensure_database(db_path=None, inventory_path=SAMPLE_INVENTORY, advisories_path=SAMPLE_ADVISORIES):
    """Create the database, and load the sample data only when it is empty."""
    db_path = Path(db_path or default_db_path())
    init_db(db_path)
    with db_session(db_path) as connection:
        asset_count = connection.execute(
            "SELECT COUNT(*) FROM assets"
        ).fetchone()[0]
    if asset_count == 0:
        load_data(db_path, inventory_path, advisories_path)


def get_zones(db_path):
    with db_session(db_path) as connection:
        rows = connection.execute(
            "SELECT DISTINCT zone FROM assets ORDER BY zone"
        ).fetchall()
    return [row["zone"] for row in rows]


def get_summary(db_path, zone=None):
    """Return dashboard counters, optionally limited to one zone."""
    asset_where = " WHERE a.zone = ?" if zone else ""
    params = (zone,) if zone else ()
    match_where = " WHERE a.zone = ?" if zone else ""

    with db_session(db_path) as connection:
        asset_count = connection.execute(
            "SELECT COUNT(*) FROM assets a" + asset_where, params
        ).fetchone()[0]
        advisory_count = connection.execute(
            "SELECT COUNT(*) FROM advisories"
        ).fetchone()[0]
        match_row = connection.execute(
            """
            SELECT
                COUNT(*) AS match_count,
                COALESCE(SUM(CASE WHEN m.status = 'confirmed' THEN 1 ELSE 0 END), 0)
                    AS confirmed_count,
                COALESCE(SUM(CASE WHEN m.status = 'possible' THEN 1 ELSE 0 END), 0)
                    AS possible_count
            FROM matches m
            JOIN assets a ON a.asset_id = m.asset_id
            """ + match_where,
            params,
        ).fetchone()
        zones = [
            row["zone"] for row in connection.execute(
                "SELECT DISTINCT zone FROM assets ORDER BY zone"
            ).fetchall()
        ]

    return {
        "asset_count": asset_count,
        "advisory_count": advisory_count,
        "match_count": match_row["match_count"],
        "possible_count": match_row["possible_count"],
        "confirmed_count": match_row["confirmed_count"],
        "zone_count": len(zones),
        "zones": zones,
    }


def get_risks(db_path, zone=None, limit=10):
    """Return risk rows sorted from highest score to lowest."""
    query = """
        SELECT
            m.id AS match_id, m.status, m.firmware_note,
            ad.advisory_id, ad.title, ad.vendor AS advisory_vendor,
            ad.product AS advisory_product, ad.affected_products,
            ad.cve, ad.severity, ad.published, ad.url,
            a.asset_id, a.device_type, a.vendor, a.product, a.model,
            a.firmware, a.zone, a.owner, a.criticality, a.reachability,
            a.maintenance_window
        FROM matches m
        JOIN assets a ON a.asset_id = m.asset_id
        JOIN advisories ad ON ad.advisory_id = m.advisory_id
    """
    params = ()
    if zone:
        query += " WHERE a.zone = ?"
        params = (zone,)

    with db_session(db_path) as connection:
        rows = connection.execute(query, params).fetchall()

    items = []
    for row in rows:
        item = dict(row)
        score = risk_score(
            item["severity"], item["criticality"], item["reachability"]
        )
        item["score"] = score
        item["band"] = risk_band(score)
        item["action"] = recommended_action(item["severity"])
        items.append(item)

    items.sort(key=lambda item: (
        -item["score"], -item["severity"], item["asset_id"], item["advisory_id"]
    ))
    if limit is not None:
        items = items[:limit]
    return items


def set_match_status(db_path, match_id, status):
    """Set one match to 'possible' or 'confirmed'. Return False if it is missing."""
    if status not in ("possible", "confirmed"):
        raise ValueError("status must be 'possible' or 'confirmed'")
    with db_session(db_path) as connection:
        cursor = connection.execute(
            "UPDATE matches SET status = ? WHERE id = ?",
            (status, match_id),
        )
        return cursor.rowcount > 0

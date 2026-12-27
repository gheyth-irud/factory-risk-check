# Factory Risk Check


**The story behind it :** As a cybersecurity student in Germany, my goal is to build a career in the German IT industry. Given Germany's strong automotive and manufacturing sectors, I became particularly interested in the intersection of cybersecurity and industrial environments.
While exploring different cybersecurity domains, I discovered OT Security, which sparked my curiosity and motivated me to put my knowledge into practice by developing this basic hands-on project.



**The idea in one sentence:** A factory has many devices with software, and this app shows which devices exist, which ones may have a known security vulnerability, and which ones the team should check first.

A small FastAPI app with SQLite, a browser dashboard, and a PDF report for the maintenance team.

---

## 1. What it does

1. **Inventory:** You store each device in a CSV file: device ID, type, vendor, product, model, firmware, zone, owner, criticality, reachability, and maintenance window.
2. **Advisory matching:** The app compares each device with a CSV of CISA ICS advisories. It uses vendor and product names. Every hit starts as a **possible** match, not a fact.
3. **Risk score:** The app calculates:

   `risk score = severity (0–10) × criticality (1–5) × reachability (0.2–1.0) × 2`

   The result is between 0 and 100. This is a simple project model, **not an official standard**.
4. **Dashboard:** Shows device count, possible and confirmed matches, top 10 risks, and a zone filter. A person can confirm or undo a match.
5. **PDF report:** A simple maintenance report with the device, the possible problem, the first action, and the maintenance window date.

### Example from start to finish

The fictional **Press Shop** has device `HMI-003` from `Company1`, product `Panel View 200`, firmware `4.1`, criticality `4`, reachability `0.8`.

- The app finds a possible match with severity `7.5`.
- Score: `7.5 × 4 × 0.8 × 2 = 48.0`.
- The dashboard lists it first.
- The PDF says: check the firmware, plan the update for the next maintenance window, due by `2027-01-12`.
- A person opens the advisory and confirms the match.

More sample scores:

| Device | Severity | Criticality | Reachability | Score |
|---|---:|---:|---:|---:|
| HMI-003, reachable from the office network | 7.5 | 4 | 0.8 | 48.0 |
| SPS-014, strongly isolated | 9.8 | 5 | 0.4 | 39.2 |
| IPC-007, open in the network | 5.3 | 2 | 1.0 | 21.2 |

The HMI comes first, although the SPS advisory is more severe. The SPS is harder to reach and has lower exposure. That is the purpose of the score. It helps set the order of review; it does not replace a human decision.

---

## 2. Quick start

Open a terminal in this folder:

```bash
cd ~/Desktop/factory-risk-check
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** in your browser.

On the first start, the app creates `data/factory.db` and loads the sample data from `sample_data/`.

### How to test it

Run the 5 automated tests:

```bash
pytest -q
```

Then test by hand:

1. Open the dashboard. You should see **10 devices**, **9 possible matches**, **0 confirmed matches**, and **8 advisories**.
2. The first row should be `HMI-003` with score **48**. The second row should be `SPS-014` with score **39.2**.
3. Choose zone **Press Shop**. You should see **3 devices** and **3 matches** (`HMI-003`, `SPS-014`, `SPS-015`).
4. Choose **All zones** again. Click **Confirm match** on the first row. "Possible matches" goes down by one and "Confirmed matches" goes up by one. Click **Undo confirmation** to reverse it.
5. Click **Download PDF**. Check that the report lists device, possible problem, action, due date, and status. With a zone selected, the PDF contains only that zone.
6. Optional API check:

   ```bash
   curl http://127.0.0.1:8000/api/summary
   curl "http://127.0.0.1:8000/api/risks?zone=Press%20Shop"
   ```

To reload the sample data from the command line:

```bash
python -m app.cli load
```

`load` replaces the database content and resets all confirmations.

---

## 3. Sample data and real data

### Important note about names

The files in `sample_data/` are **fictional** and use only **Company1** and **Company2**. They exist so that the project can be tested without real company names. The CISA column format is kept, but the rows are synthetic and are not real security advisories.

For a real factory, the vendor and product names in your inventory must be **real and close to the names in the CISA advisory**. The app cannot match a fictional vendor to a real advisory. Use the real manufacturer name and the exact product family, for example a product name that appears in the advisory title or affected-products text.

### Inventory CSV columns

| Column | Meaning | Example |
|---|---|---|
| `asset_id` | Unique device ID in your factory | `SPS-014` |
| `device_type` | Short type | `PLC`, `HMI`, `Robot`, `Industrial PC` |
| `vendor` | Manufacturer name | `Company1` |
| `product` | Product family used for matching | `Press Control 100` |
| `model` | Model or order number, shown to people | `PC-100` |
| `firmware` | Installed firmware/version text | `2.8` |
| `zone` | Network or factory zone | `Press Shop` |
| `owner` | Responsible team | `Maintenance` |
| `criticality` | How important the device is, 1–5 | `5` |
| `reachability` | How easy it is to reach, 0.2–1.0 | `0.4` |
| `maintenance_window` | Date for the next maintenance window, `YYYY-MM-DD` | `2027-01-18` |

Do not put the firmware version into `product`. Put it into `firmware`. The `product` value is used as the complete product name for matching: **all of its words must appear in the advisory text**.

### Advisory CSV format

The app accepts the column format of the CISA ICS Advisory Project master CSV. The main columns it reads are:

- `ICS-CERT_Number` (or `advisory_id`)
- `ICS-CERT_Advisory_Title` (or `title`)
- `Vendor`
- `Product`
- `Products_Affected`
- `CVE_Number`
- `Cumulative_CVSS` (or `severity`)
- `Original_Release_Date`
- `url` (optional; the app builds the CISA URL from an `ICS-A...` number when it is missing)
- `icsad_ID` (fallback ID when `ICS-CERT_Number` is empty)

Rows with a missing title, vendor, ID, or invalid severity are skipped. A simple two-column test CSV with `advisory_id,title,vendor,product,affected_products,cve,severity,published,url` also works.

### Load the real CISA list

The data source is the **ICS Advisory Project** from CISA ICS advisories:

<https://github.com/icsadvprj/ICS-Advisory-Project>

The app can download its current master CSV:

```bash
source .venv/bin/activate
python -m app.cli fetch-cisa
```

This writes `data/cisa_advisories.csv`.

Next:

1. Copy `sample_data/inventory.csv` to `data/inventory.csv`.
2. Replace the device rows with your real devices. Keep the same headers. Use real vendor and product names.
3. Load both files:

   ```bash
   python -m app.cli load data/inventory.csv data/cisa_advisories.csv
   ```

4. Refresh the dashboard. If the app is already running, you do not need to restart it.
5. Open the dashboard and check possible matches by hand. Confirm only the matches that make sense.

The `data/` folder is ignored by git. Advisory data has its own source license; check the ICS Advisory Project repository for the current data license.

---

## 4. How it works

```text
inventory.csv ─┐
               ├─> Python loader ─> matching ─> SQLite ─> FastAPI ─> dashboard
advisories.csv ┘                                      └──────────────> PDF
```

### Step 1: Load the CSVs

`app/database.py` reads both CSV files, validates the inventory rows, and writes three SQLite tables:

- `assets`: the devices
- `advisories`: the advisory list
- `matches`: one row for each asset/advisory pair, with status `possible` or `confirmed`

The database is one file: `data/factory.db`. Set `FACTORY_DB_PATH` to use another path.

### Step 2: Match vendor and product

`app/matching.py` does a simple, explainable check:

- Text is lowercased and reduced to letters and numbers.
- Legal suffixes such as `AG`, `Inc.`, `Ltd`, `GmbH`, and `LLC` are removed from vendor names. So `Company1 AG` matches `Company1`.
- All meaningful words of the asset's `product` must appear in the advisory title, product, or affected-products text. So `Panel View 200` matches an advisory that mentions all three words.
- A vendor must match too. `Company2` does not match a `Company1` advisory.
- Firmware is checked only to create a note:
  - If the firmware text appears in the advisory, the note says so.
  - If it does not appear, the note tells the person to check the affected range.
- A hit is saved as `possible`. The app does **not** prove that the firmware is affected.

Limits of this simple matcher:

- Different names that are not legal suffixes are not matched automatically, for example a product renamed by the vendor.
- Generic or very short product names can cause false hits. Use the full product family name.
- Version ranges in free text are not compared with real version rules.
- A real CISA row may list several products or versions in one text field. A word match is still only a hint.

For these reasons, a person must confirm every match in the dashboard before maintenance uses it.

### Step 3: Score the risk

`app/scoring.py` calculates the score and a short recommendation:

- Severity comes from the advisory CSV (`Cumulative_CVSS`).
- Criticality comes from the inventory (1–5).
- Reachability comes from the inventory (0.2–1.0).
- Score = severity × criticality × reachability × 2, rounded to one decimal.
- Bands: `high` from 40, `medium` from 20, `low` below 20.
- The first action depends on severity: check now/test next window from 9.0; check/plan next window from 7.0; otherwise review and plan.
- The due date is the inventory's `maintenance_window`.

### Step 4: Serve the dashboard

`app/main.py` exposes:

| Route | Purpose |
|---|---|
| `GET /` | Dashboard page |
| `GET /health` | Simple health check |
| `GET /api/summary?zone=...` | Counters and zone list |
| `GET /api/risks?zone=...&limit=10` | Sorted risk rows, top 10 by default |
| `POST /api/matches/{id}/status` | Set a match to `possible` or `confirmed` |
| `GET /report.pdf?zone=...` | PDF maintenance report |

The browser page is plain HTML, CSS, and JavaScript. It uses `fetch` to call the JSON endpoints.

### Step 5: Build the PDF

`app/pdf.py` uses ReportLab to create a landscape A4 PDF. It lists every match for the selected zone, sorted by score, with:

- asset and device details,
- zone,
- advisory title, ID, CVE, severity, score, and firmware note,
- recommended action,
- due date (maintenance window),
- status: possible or confirmed.

---

## 5. Project files

```text
factory-risk-check/
├── app/
│   ├── __init__.py
│   ├── main.py        FastAPI routes and app factory
│   ├── database.py    SQLite, CSV loading, queries
│   ├── matching.py    vendor/product matching
│   ├── scoring.py     risk score and advice
│   ├── pdf.py         PDF report
│   └── cli.py         load data / fetch CISA CSV
├── static/
│   ├── index.html     dashboard markup
│   ├── style.css      dashboard styles
│   └── app.js         dashboard logic
├── sample_data/
│   ├── inventory.csv  10 fictional devices
│   └── advisories.csv 8 fictional advisories in CISA format
├── tests/
│   └── test_app.py    5 focused tests
├── data/              SQLite database and real data (local, ignored)
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

---

## 6. Docker

Docker is optional. It gives the same Python, FastAPI, and ReportLab environment on another machine.

```bash
docker compose up --build
```

Then open <http://127.0.0.1:8000>. The `data/` folder on your machine is mounted into the container, so `data/factory.db` stays on the host.

To load real data in the Docker setup:

```bash
python -m app.cli fetch-cisa
# Put your real inventory at data/inventory.csv
docker compose run --rm app python -m app.cli load /app/data/inventory.csv /app/data/cisa_advisories.csv
docker compose up
```

The Docker image was not built in the environment where this project was created because Docker was not installed there. The plain Python setup was tested.

---

## 7. Tests

`tests/test_app.py` contains 5 tests:

1. Score examples and limit checks.
2. Vendor suffix matching, product matching, and firmware notes.
3. Sample CSV to SQLite pipeline, risk order, and zone filter.
4. Dashboard API, zone filter, confirmation, and error handling.
5. PDF output.

Run:

```bash
pytest -q
```

The tests use only Company1 and Company2 and temporary SQLite files. They do not need internet access.

---

## 8. Short explanation for a conversation

> In production, we cannot patch every device immediately because the line would stop. This tool compares our device list with known CISA advisories and shows which devices should be checked first. It gives a simple risk score and a maintenance PDF, and a person confirms every possible match before work starts.

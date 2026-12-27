"use strict";

const els = {
  assetCount: document.getElementById("asset-count"),
  zoneCount: document.getElementById("zone-count"),
  possibleCount: document.getElementById("possible-count"),
  confirmedCount: document.getElementById("confirmed-count"),
  advisoryCount: document.getElementById("advisory-count"),
  zoneFilter: document.getElementById("zone-filter"),
  riskBody: document.getElementById("risk-body"),
  pdfLink: document.getElementById("pdf-link"),
  error: document.getElementById("error"),
};

let currentZone = "";
let zonesLoaded = false;
let requestNumber = 0;

function make(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function formatScore(score) {
  return Number.isInteger(score) ? String(score) : Number(score).toFixed(1);
}

function showError(message) {
  els.error.textContent = message;
  els.error.hidden = false;
}

function hideError() {
  els.error.hidden = true;
  els.error.textContent = "";
}

async function api(url, options) {
  const response = await fetch(url, options);
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      if (body && body.detail) detail = String(body.detail);
    } catch (_error) {
      // Keep the status message if the response is not JSON.
    }
    throw new Error(detail);
  }
  return response.json();
}

function populateZones(zones) {
  if (zonesLoaded) return;
  for (const zone of zones || []) {
    const option = document.createElement("option");
    option.value = zone;
    option.textContent = zone;
    els.zoneFilter.append(option);
  }
  zonesLoaded = true;
}

function renderSummary(summary) {
  els.assetCount.textContent = summary.asset_count;
  els.zoneCount.textContent = `${summary.zone_count} zone${summary.zone_count === 1 ? "" : "s"} in total`;
  els.possibleCount.textContent = summary.possible_count;
  els.confirmedCount.textContent = summary.confirmed_count;
  els.advisoryCount.textContent = summary.advisory_count;
}

async function changeStatus(matchId, status, button) {
  button.disabled = true;
  try {
    await api(`/api/matches/${matchId}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    });
    await load();
  } catch (error) {
    showError(`Could not update the match: ${error.message}`);
    button.disabled = false;
  }
}

function renderRisks(items) {
  els.riskBody.replaceChildren();

  if (!items.length) {
    const row = make("tr");
    const cell = make("td", "empty", "No possible matches were found for this zone.");
    cell.colSpan = 7;
    row.append(cell);
    els.riskBody.append(row);
    return;
  }

  items.forEach((item, index) => {
    const row = make("tr");

    row.append(make("td", "rank", `#${index + 1}`));

    const assetCell = make("td");
    assetCell.append(
      make("strong", "", item.asset_id),
      make("span", "sub", item.device_type),
    );
    row.append(assetCell);

    const zoneCell = make("td");
    zoneCell.append(
      make("span", "", item.zone),
      make("span", "sub", `Owner: ${item.owner}`),
    );
    row.append(zoneCell);

    const deviceCell = make("td");
    deviceCell.append(
      make("span", "", `${item.vendor} ${item.product}`),
      make("span", "sub", `${item.model} · Firmware ${item.firmware}`),
    );
    row.append(deviceCell);

    const problemCell = make("td");
    problemCell.append(make("strong", "", item.title));
    const meta = make("span", "sub");
    meta.append(document.createTextNode(item.advisory_id));
    if (item.cve) meta.append(document.createTextNode(` · ${item.cve}`));
    if (item.url) {
      const link = make("a", "inline-link", "Open advisory");
      link.href = item.url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      meta.append(document.createTextNode(" · "), link);
    }
    problemCell.append(meta);
    problemCell.append(make(
      "span",
      "sub",
      `Advisory severity ${item.severity} · ${item.firmware_note}`,
    ));
    row.append(problemCell);

    const scoreCell = make("td");
    scoreCell.append(
      make("span", `score ${item.band}`, formatScore(item.score)),
      make("span", "sub", "of 100"),
    );
    row.append(scoreCell);

    const actionCell = make("td");
    actionCell.append(
      make("span", "", item.action),
      make("span", "sub", `Due by ${item.maintenance_window}`),
    );
    const button = make(
      "button",
      "button small primary",
      item.status === "confirmed" ? "Undo confirmation" : "Confirm match",
    );
    button.type = "button";
    button.addEventListener("click", () => {
      const nextStatus = item.status === "confirmed" ? "possible" : "confirmed";
      changeStatus(item.match_id, nextStatus, button);
    });
    actionCell.append(button);
    row.append(actionCell);

    els.riskBody.append(row);
  });
}

async function load() {
  const requestId = ++requestNumber;
  const query = currentZone ? `?zone=${encodeURIComponent(currentZone)}` : "";

  try {
    const [summary, riskData] = await Promise.all([
      api(`/api/summary${query}`),
      api(`/api/risks${query}`),
    ]);
    if (requestId !== requestNumber) return;

    populateZones(summary.zones);
    hideError();
    renderSummary(summary);
    renderRisks(riskData.items);
    els.pdfLink.href = `/report.pdf${query}`;
  } catch (error) {
    if (requestId === requestNumber) {
      showError(`Could not load the dashboard: ${error.message}`);
    }
  }
}

els.zoneFilter.addEventListener("change", () => {
  currentZone = els.zoneFilter.value;
  load();
});

load();

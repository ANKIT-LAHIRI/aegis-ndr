// api/static/app.js — the dashboard's only script. Plain JavaScript, no libraries.
//
// 1. On load, GET /health and say whether a trained model is loaded.
// 2. On submit, POST the chosen file to /analyze as multipart form data
//    (the same request `curl -F "file=@capture.pcap"` makes).
// 3. Draw the JSON response: counts per class, then one table row per flow.
//
// Every value from the server is put into the page with textContent, never
// innerHTML. The filename and endpoints come from the uploaded capture, so
// treating them as text (not HTML) means a crafted file cannot inject script.

const form = document.getElementById("upload-form");
const fileInput = document.getElementById("pcap");
const statusLine = document.getElementById("status");
const alertsOnly = document.getElementById("alerts-only");

let lastResult = null;   // kept so the "alerts only" checkbox can redraw without re-uploading

// Small helper: make an element with some text in it.
function cell(tag, text, className) {
  const el = document.createElement(tag);
  el.textContent = text;
  if (className) el.className = className;
  return el;
}

async function showHealth() {
  const line = document.getElementById("health");
  try {
    const health = await (await fetch("/health")).json();
    if (health.model_loaded) {
      const m = health.model;
      line.textContent = `Service up. Model loaded: trained on ${m.trained_on} (${m.rows} rows), ` +
        `classes: ${m.classes.join(", ")}.`;
      if (m.trained_on === "synthetic") {
        line.textContent += " Synthetic training data: predictions only show the plumbing works.";
      }
    } else {
      line.textContent = "Service up. No trained model found, so only the hand-written rules run. " +
        "Run python train_and_save.py and restart to add the model.";
    }
  } catch (err) {
    line.textContent = "Could not reach the service: " + err;
    line.className = "error";
  }
}

// Fill a two-column table (name, count) from an object like {"portscan": 20}.
function fillCounts(tableId, counts) {
  const table = document.getElementById(tableId);
  table.replaceChildren();
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  if (entries.length === 0) {
    const row = table.insertRow();
    row.appendChild(cell("td", "none", "muted"));
    return;
  }
  for (const [name, count] of entries) {
    const row = table.insertRow();
    row.appendChild(cell("td", name));
    row.appendChild(cell("td", String(count), "num"));
  }
}

function drawSummary(result) {
  const s = result.summary;
  const alertCount = result.alerts.length;
  document.getElementById("summary-line").textContent =
    `${result.filename}: ${s.flows} flows, ${alertCount} alert${alertCount === 1 ? "" : "s"}.` +
    (result.model ? "" : " (rules only, no model loaded)");
  fillCounts("by-model", s.by_model);
  fillCounts("by-rule", s.by_rule);
  fillCounts("by-severity", s.alerts_by_severity);
  document.getElementById("results").hidden = false;
}

function drawFlows(result) {
  // flow_index -> the alert's reasons, so a severity cell can explain itself
  const reasons = {};
  for (const alert of result.alerts) reasons[alert.flow_index] = alert.reasons.join("\n");

  const body = document.querySelector("#flows tbody");
  body.replaceChildren();
  result.flows.forEach((flow, i) => {
    if (alertsOnly.checked && !flow.severity) return;

    const row = document.createElement("tr");
    if (flow.severity) row.className = "sev-" + flow.severity;

    row.appendChild(cell("td", String(i), "num"));
    row.appendChild(cell("td", flow.endpoints));
    row.appendChild(cell("td", flow.proto));
    row.appendChild(cell("td", String(flow.dst_port), "num"));
    row.appendChild(cell("td", String(flow.packets), "num"));
    row.appendChild(cell("td", String(flow.bytes), "num"));
    row.appendChild(cell("td", Number(flow.duration).toFixed(2), "num"));
    row.appendChild(cell("td", flow.model_label ?? "–"));
    row.appendChild(cell("td",
      flow.model_confidence == null ? "–" : Math.round(flow.model_confidence * 100) + "%", "num"));
    row.appendChild(cell("td", flow.rule === "normal" ? "none" : flow.rule));

    const sev = cell("td", "");
    if (flow.severity) {
      sev.appendChild(cell("span", flow.severity, "badge badge-" + flow.severity));
      sev.title = reasons[i] || "";
    }
    row.appendChild(sev);
    body.appendChild(row);
  });
  document.getElementById("flows-section").hidden = false;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();   // stop the browser doing a full-page form post
  const file = fileInput.files[0];
  if (!file) return;

  const data = new FormData();
  data.append("file", file);   // field name must match the API's "file" parameter

  statusLine.className = "muted";
  statusLine.textContent = `Analyzing ${file.name}…`;
  try {
    const response = await fetch("/analyze", { method: "POST", body: data });
    let result;
    try {
      result = await response.json();
    } catch {
      throw new Error(`server returned ${response.status} without JSON`);
    }
    if (!response.ok) {
      // FastAPI puts the error message in "detail"
      throw new Error(typeof result.detail === "string" ? result.detail : response.statusText);
    }
    lastResult = result;
    statusLine.textContent = "";
    drawSummary(result);
    drawFlows(result);
  } catch (err) {
    statusLine.className = "error";
    statusLine.textContent = "Analysis failed: " + err.message;
  }
});

alertsOnly.addEventListener("change", () => {
  if (lastResult) drawFlows(lastResult);
});

showHealth();

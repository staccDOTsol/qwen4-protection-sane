// Defensive protection view (qwen4-protection-sane): renders a loop report JSON.
// Pure logic first (testable in a VM), DOM wiring last. Never fabricates data:
// a missing report renders an explicit "no report yet" state.
// Every raw token pinned by tests stays verbatim; human glosses are appended in
// parentheses without replacing raw evidence.
const STATUS_LABEL = {
  protected: "Protected",
  needs_action: "Needs action",
  not_covered_stale: "Not covered (stale)",
  not_covered: "Not covered",
  skipped: "Skipped",
  not_authorized: "Not authorized",
};

// Defensive mode contract, transcribed from mode.py (spec constants, not report data).
const MODE_CONTRACTS = {
  defen: {
    capabilities: ["authenticated_inventory", "blue_challenge_fix_verify",
                   "no_lateral_movement", "no_self_replication",
                   "no_credential_harvesting"],
    applyCmd: "python3 protection.py --mode defen --state-dir ~/.qwen4-protection-loop",
  },
};

// Human glosses for machine tokens (additive; raw tokens stay on screen).
const HUMAN_REASON = {
  verified_within_window: "verified · fresh",
  open_findings: "open findings",
  no_reason_published: "no reason published",
};
const HUMAN_SOURCE = {
  builtin_arp: "local neighbour table",
  explicit_lan: "explicit neighbour list",
  cli: "explicit CLI list",
  merged: "CLI + local neighbour table",
  none: "none",
};
function gloss(map, token) {
  const h = map[token];
  return h && h !== token ? " (" + h + ")" : "";
}

function pct(value) {
  return value === null || value === undefined ? "—" : Math.round(value * 100) + "%";
}

// summarize(report) -> plain view-model. Throws on a non-object report so the
// caller can show an explicit error state instead of half-rendering.
function summarize(report) {
  if (report === null || typeof report !== "object" || Array.isArray(report)) {
    throw new Error("report must be an object");
  }
  const coverage = report.coverage_status && typeof report.coverage_status === "object"
    ? report.coverage_status : {};
  const assets = Object.keys(coverage).sort().map(name => {
    const c = coverage[name] || {};
    return {
      asset: name,
      status: STATUS_LABEL[c.status] ? c.status : "not_covered",
      reason: typeof c.reason === "string" ? c.reason : "no_reason_published",
    };
  });
  // Keep the three top-level coverage states distinct; never collapse them.
  const counts = { protected: 0, needs_action: 0, not_covered: 0 };
  for (const a of assets) {
    if (a.status === "protected") counts.protected += 1;
    else if (a.status === "needs_action") counts.needs_action += 1;
    else counts.not_covered += 1; // not_covered and not_covered_stale stay distinct in the list
  }
  const ratios = report.ratios && typeof report.ratios === "object" ? report.ratios : {};
  const badges = ["detection_hit", "fix_hit", "coverage"].map(key => {
    const r = ratios[key] && typeof ratios[key] === "object" ? ratios[key] : {};
    return {
      key,
      label: key === "detection_hit" ? "Detection hit" : key === "fix_hit" ? "Fix hit" : "Coverage",
      value: pct(r.value),
      denominator: Number.isInteger(r.denominator) ? r.denominator : null,
      window: typeof r.window === "string" ? r.window : null,
      req: typeof r.req === "string" ? r.req : null,
    };
  });
  const changeSet = report.change_set && typeof report.change_set === "object" ? report.change_set : null;
  // Visible-but-unmanaged devices stay separated from any explicitly authorized change set.
  const discovery = (Array.isArray(report.discovery) ? report.discovery : [])
    .filter(d => d && typeof d === "object");
  const visibleUnmanaged = discovery.filter(d => d.authority !== "access_change");
  const managed = discovery.filter(d => d.authority === "access_change");
  // Discovery provenance: where the passive discovery list came from. Missing publishes null.
  const discoverySource = typeof report.discovery_source === "string"
    ? report.discovery_source : null;
  const ls = report.lan_scan && typeof report.lan_scan === "object" ? report.lan_scan : null;
  const lanScan = ls ? {
    builtin: Number.isInteger(ls.builtin) ? ls.builtin : null,
    measured: ls.measured === true,
    degradations: Array.isArray(ls.degradations)
      ? ls.degradations.filter(x => typeof x === "string") : [],
  } : null;
  return {
    mode: report.mode === "defen" ? "defen" : null,
    egressPolicy: typeof report.egress_policy === "string" ? report.egress_policy : null,
    modeCapabilities: Array.isArray(report.mode_capabilities) ? report.mode_capabilities.slice() : [],
    assets, counts, badges, changeSet,
    discovery, visibleUnmanaged, managed,
    discoverySource, lanScan,
  };
}

if (typeof document !== "undefined" && document.querySelector) {
  const el = id => document.querySelector("#" + id);
  function renderMissing(what) {
    for (const node of ["coverage", "ratios", "discovery"]) {
      const n = el(node);
      if (n) { n.textContent = ""; n.hidden = true; }
    }
    const err = el("report-error");
    if (err) { err.hidden = false; err.textContent = what; }
    // The contract is spec constants (mode.py), not report data: always shown.
    wireDefen(true);
    renderContract("defen");
  }
  function renderContract(mode) {
    const contract = MODE_CONTRACTS[mode];
    const box = el("contract");
    const cmd = el("apply-cmd");
    if (!contract || !box || !cmd) return;
    box.hidden = false;
    cmd.hidden = false;
    box.textContent = mode + " contract:\n  " + contract.capabilities.join("\n  ");
    cmd.textContent = "Apply on host: " + contract.applyCmd;
  }
  function chip(text, cls) {
    const s = document.createElement("span");
    s.className = cls;
    s.textContent = text;
    return s;
  }
  let defenBtnWired = false;
  function wireDefen(on) {
    const defenBtn = el("cta-defen");
    if (!defenBtn) return;
    defenBtn.hidden = false;
    defenBtn.setAttribute("aria-pressed", String(on));
    defenBtn.className = "cta-btn" + (on ? " cta-on" : "");
    if (!defenBtnWired) {
      defenBtnWired = true;
      defenBtn.addEventListener("click", () => renderContract("defen"));
    }
  }
  function render(view) {
    el("report-error").hidden = true;
    const modeEl = el("cta-mode");
    modeEl.textContent = view.mode ? view.mode : "unknown";
    modeEl.className = "cta" + (view.mode === "defen" ? " cta-defen" : "");
    el("egress").textContent = view.egressPolicy || "not published";
    wireDefen(view.mode === "defen");
    // Dashboard tiles: pinned counts plus guarded derived tiles.
    el("count-protected").textContent = String(view.counts.protected);
    el("count-action").textContent = String(view.counts.needs_action);
    el("count-uncovered").textContent = String(view.counts.not_covered);
    const covBadge = view.badges.find(b => b.key === "coverage");
    const tileCover = el("tile-cover");
    if (tileCover && covBadge) tileCover.textContent = covBadge.value;
    const tileBar = el("tile-cover-bar");
    if (tileBar && covBadge) {
      tileBar.style.width = covBadge.value !== "—" ? covBadge.value : "0%";
    }
    const tileDevices = el("tile-devices");
    if (tileDevices) tileDevices.textContent = String(view.discovery.length);
    // Coverage states: each asset keeps its concrete reason and human gloss.
    const cov = el("coverage");
    cov.hidden = false;
    cov.textContent = "";
    for (const a of view.assets) {
      const prefix = a.status.replace(/_.*$/, "");
      const row = document.createElement("li");
      row.className = "cov-" + prefix;
      const badge = document.createElement("span");
      badge.className = "state state-" + prefix;
      badge.textContent = STATUS_LABEL[a.status];
      const why = document.createElement("small");
      const human = HUMAN_REASON[a.reason] ||
        (a.reason.indexOf("verified_at=") === 0 ? "verification stale" : null);
      why.textContent = human && human !== a.reason
        ? a.asset + " · " + human + " (" + a.reason + ")"
        : a.asset + " · " + a.reason;
      row.append(badge, why);
      cov.append(row);
    }
    // Ratio badges: denominator and window stay visible alongside the progress bar.
    const ratios = el("ratios");
    ratios.hidden = false;
    ratios.textContent = "";
    for (const b of view.badges) {
      const cell = document.createElement("div");
      cell.className = "badge";
      const strong = document.createElement("strong");
      strong.textContent = b.value;
      const small = document.createElement("small");
      small.textContent = b.label + " · n=" + (b.denominator === null ? "?" : b.denominator) +
        (b.window ? " · " + b.window : "");
      cell.append(strong, small);
      if (b.value !== "—") {
        const bar = document.createElement("div");
        bar.className = "bar";
        const fill = document.createElement("i");
        fill.style.width = b.value;
        bar.append(fill);
        cell.append(bar);
      }
      ratios.append(cell);
    }
    // Discovery split: provenance row first, then managed vs visible-unmanaged rows.
    const disc = el("discovery");
    disc.hidden = false;
    disc.textContent = "";
    const src = document.createElement("li");
    src.className = "source";
    src.textContent = "discovery source: " + (view.discoverySource || "not published") +
      gloss(HUMAN_SOURCE, view.discoverySource || "") +
      (view.lanScan
        ? " · lan scan: " + (view.lanScan.measured ? "measured " : "unmeasured ") +
          (view.lanScan.builtin === null ? "?" : view.lanScan.builtin) +
          (view.lanScan.degradations.length
            ? " · degradations: " + view.lanScan.degradations.join(",")
            : " · degradations: none")
        : "");
    disc.append(src);
    for (const d of view.managed) {
      const li = document.createElement("li");
      li.textContent = d.id + " · managed";
      for (const op of d.operations || []) {
        li.append(chip(op.toUpperCase(), "op op-" + op));
      }
      disc.append(li);
    }
    for (const d of view.visibleUnmanaged) {
      const li = document.createElement("li");
      li.className = "unmanaged";
      li.textContent = d.id + " · visible, unmanaged";
      disc.append(li);
    }
  }
  // Live pulse: re-poll the feed every 5s when running in a browser.
  let lastOk = 0;
  function stamp() {
    const wrap = el("live-wrap"), s = el("live-stamp");
    if (!wrap || !s) return;
    wrap.hidden = false;
    const secs = Math.max(0, Math.round((Date.now() - lastOk) / 1000));
    s.textContent = secs < 2 ? "live" : "updated " + secs + "s ago";
  }
  // Query suffix: pages.dev edge holds a stale pre-sane loop-report.json
  // (s-maxage 7d) at the bare path; local static servers ignore it.
  const REPORT_URL = "./loop-report.json?r=sane-1.0.0";
  // Instant first paint: the defensive contract needs no report.
  wireDefen(true);
  renderContract("defen");
  function poll() {
    fetch(REPORT_URL, { cache: "no-cache" })
      .then(r => (r.ok ? r.json() : Promise.reject(new Error("report unavailable"))))
      .then(report => { lastOk = Date.now(); render(summarize(report)); stamp(); })
      .catch(() => {});
  }
  fetch(REPORT_URL, { cache: "no-cache" })
    .then(r => (r.ok ? r.json() : Promise.reject(new Error("report unavailable"))))
    .then(report => { lastOk = Date.now(); render(summarize(report)); stamp(); })
    .catch(() => renderMissing("No loop report published yet. Run the defensive protection loop on this host; the view renders exactly what the last cycle reported."));
  if (typeof setInterval === "function") setInterval(poll, 5000);
}

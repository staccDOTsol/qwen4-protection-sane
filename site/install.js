// Verified download gate for qwen4-protection-sane (staccDOTsol/qwen4-protection-sane).
const select = document.querySelector("#platform");
const title = document.querySelector("#build-title");
const detail = document.querySelector("#build-detail");
const link = document.querySelector("#installer");
const trust = document.querySelector("#build-trust");
const verifyBox = document.querySelector("#build-verify");
const shaEl = document.querySelector("#build-sha");
const sidecarsEl = document.querySelector("#build-sidecars");
const cmdEl = document.querySelector("#build-cmd");
let builds = {};

const ARCHIVE_PATH = /^downloads\/[a-zA-Z0-9._-]+\.(dmg|pkg|msi|exe|deb|rpm|AppImage|zip|tar\.gz)$/;
const SIDECAR_PATH = /^downloads\/[a-zA-Z0-9._-]+$/;
const RELEASE_URL = /^https:\/\/github\.com\/staccDOTsol\/qwen4-protection-sane(?:\/[^\s"'<>]*)?$/;
const SIDECAR_SPECS = [
  ["sigstore", "Sigstore bundle", "local"],
  ["sha256_file", "SHA-256 file", "local"],
  ["sums", "SHA256SUMS", "local"],
  ["sums_sig", "SSH sig", "local"],
  ["allowed_signers", "allowed_signers", "local"],
  ["release_url", "GitHub release", "release"],
];

const ua = navigator.userAgent;
if (/iPhone|iPod/i.test(ua)) select.value = "ios";
else if (/Windows/i.test(ua)) select.value = /ARM64/i.test(ua) ? "win-arm64" : "win-x64";
else if (/Linux/i.test(ua) && !/Android/i.test(ua)) select.value = /aarch64|arm64/i.test(ua) ? "linux-arm64" : "linux-x64";
// macOS user agent does not reliably identify CPU architecture.
// Default selection stays editable; never start a download automatically.

function safeHref(value, kind) {
  if (typeof value !== "string" || !value) return null;
  if (kind === "release") return RELEASE_URL.test(value) ? value : null;
  if (!SIDECAR_PATH.test(value) || value.includes("..")) return null;
  return new URL(value, document.baseURI).href;
}

function clearVerify() {
  if (trust) trust.hidden = true;
  if (verifyBox) verifyBox.hidden = true;
  if (shaEl) {
    shaEl.textContent = "";
    shaEl.removeAttribute?.("title");
    shaEl.removeAttribute?.("data-sha256");
  }
  if (sidecarsEl) {
    sidecarsEl.textContent = "";
    sidecarsEl.hidden = true;
  }
  if (cmdEl) cmdEl.textContent = "";
}

function renderVerify(build) {
  if (!verifyBox) return;
  if (trust) trust.hidden = false;
  verifyBox.hidden = false;
  if (shaEl) {
    shaEl.textContent = build.sha256.slice(0, 12) + "…" + build.sha256.slice(-8);
    shaEl.setAttribute?.("title", build.sha256);
    shaEl.setAttribute?.("data-sha256", build.sha256);
  }
  if (sidecarsEl && typeof document.createElement === "function") {
    sidecarsEl.textContent = "";
    let count = 0;
    for (const [key, label, kind] of SIDECAR_SPECS) {
      const raw = Object.hasOwn(build, key) ? build[key]
        : Object.hasOwn(builds, key) ? builds[key] : null;
      const href = safeHref(raw, kind);
      if (!href) continue;
      const a = document.createElement("a");
      a.className = "sidecar";
      a.href = href;
      a.textContent = label;
      if (kind === "release") a.setAttribute?.("rel", "noopener noreferrer");
      sidecarsEl.append(a);
      count += 1;
    }
    sidecarsEl.hidden = count === 0;
  }
  if (cmdEl) {
    const file = build.path.slice("downloads/".length);
    cmdEl.textContent = "shasum -a 256 " + file + " && gh attestation verify " + file + " --repo staccDOTsol/qwen4-protection-sane";
  }
}

function render() {
  const build = Object.hasOwn(builds, select.value) ? builds[select.value] : null;
  link.hidden = true;
  link.removeAttribute("href");
  clearVerify();
  title.textContent = "No public archive";
  detail.textContent = typeof build?.detail === "string" ? build.detail : "Build availability couldn’t be confirmed.";
  if (build?.status === "released" && build.verified === true &&
      /^[a-f0-9]{64}$/.test(build.sha256 ?? "") &&
      ARCHIVE_PATH.test(build.path ?? "") && !build.path.includes("..")) {
    title.textContent = "Verified archive ready";
    link.href = new URL(build.path, document.baseURI).href;
    link.hidden = false;
    renderVerify(build);
  }
}

if (shaEl && typeof shaEl.addEventListener === "function") {
  shaEl.addEventListener("click", () => {
    const full = shaEl.getAttribute?.("data-sha256");
    if (full && navigator.clipboard?.writeText) navigator.clipboard.writeText(full).catch(() => {});
  });
}

select.addEventListener("change", render);
fetch("./builds.json", { cache: "no-cache" }).then(async r => {
  if (!r.ok) throw Error("manifest unavailable");
  builds = await r.json();
}).catch(() => { builds = {}; }).finally(render);

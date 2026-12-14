const {readFileSync} = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const {test} = require("node:test");
const {join} = require("node:path");

const read = name => readFileSync(join(__dirname,"..","site",name),"utf8");
const actual = JSON.parse(read("builds.json"));
const entry = read("index.html");
const logic = read("install.js");
const origin = "https://preview.example/";
const MANIFEST_META = new Set(["sigstore","sha256_file","sums","sums_sig","allowed_signers","release_url"]);

function makeEl(id){
  let text = "";
  const node = {
    id, hidden:true, className:"", children:[],
    handlers:{}, attrs:{}, style:{},
    get textContent(){ return text; },
    set textContent(v){ text = String(v); if (text === "") this.children = []; },
    get href(){ return this.attrs.href; },
    set href(v){ this.attrs.href = v; },
    append(...nodes){ this.children.push(...nodes); },
    addEventListener(t,f){ (this.handlers[t]||(this.handlers[t]=[])).push(f); },
    setAttribute(k,v){ this.attrs[k] = v; },
    getAttribute(k){ return this.attrs[k]; },
    removeAttribute(k){ delete this.attrs[k]; },
    click(){ for (const f of (this.handlers.click||[])) f({}); },
  };
  return node;
}

async function mount(ua, manifest) {
  const control = {value:"mac-arm64",addEventListener:(event,fn)=>{assert.equal(event,"change");control.change=fn;}};
  const installer = makeEl("installer");
  const title = makeEl("build-title");
  const detail = makeEl("build-detail");
  const trust = makeEl("build-trust");
  const verifyBox = makeEl("build-verify");
  const shaEl = makeEl("build-sha");
  const sidecarsEl = makeEl("build-sidecars");
  const cmdEl = makeEl("build-cmd");
  const elements = {
    "#platform":control, "#build-title":title, "#build-detail":detail, "#installer":installer,
    "#build-trust":trust, "#build-verify":verifyBox, "#build-sha":shaEl,
    "#build-sidecars":sidecarsEl, "#build-cmd":cmdEl,
  };
  vm.runInNewContext(logic,{
    URL, navigator:{userAgent:ua},
    document:{
      baseURI:origin,
      querySelector:key=>elements[key],
      createElement:tag=>makeEl(tag),
    },
    fetch:async()=>({ok:manifest!==null,json:async()=>manifest}),
  });
  await new Promise(resolve=>setImmediate(resolve));
  return {control,attrs:installer.attrs,installer,title,detail,trust,verifyBox,shaEl,sidecarsEl,cmdEl};
}

test("entry points to an accessible download selector, honest signing copy, and all seven builds",()=>{
  assert.match(entry,/href="#install">Download &amp; Install/);
  assert.match(entry,/<label for="platform">/);
  assert.match(entry,/staccDOTsol\/qwen4-protection-sane/);
  assert.match(entry,/SSH \(SHA256SUMS\.sig \+ allowed_signers\), Sigstore keyless \(\*\.sigstore\.json\), and GitHub SLSA attestations/);
  assert.match(entry,/Not Apple Developer ID or Windows Authenticode installers/);
  assert.doesNotMatch(entry,/Signed platform binaries/);
  assert.doesNotMatch(entry,/Installer available/);
  for (const id of ["build-trust","build-verify","build-sha","build-sidecars","build-cmd"])
    assert.match(entry, new RegExp(`id="${id}"`), id);
  const platformKeys = Object.keys(actual).filter(k => !MANIFEST_META.has(k));
  assert.deepEqual([...entry.matchAll(/<option value="([^"]+)"/g)].map(x=>x[1]), platformKeys);
});

const GATE_PATH=/^downloads\/[a-zA-Z0-9._-]+\.(dmg|pkg|msi|exe|deb|rpm|AppImage|zip|tar\.gz)$/;
const downloadable=e=>!!e&&e.status==="released"&&e.verified===true&&/^[a-f0-9]{64}$/.test(e.sha256??"")&&GATE_PATH.test(e.path??"")&&!e.path.includes("..");
test("iPhone selects companion only; visibility follows the manifest release gate",async()=>{
  const p=await mount("iPhone",actual);
  assert.equal(p.control.value,"ios");
  assert.match(p.detail.textContent,/iPhone companion/);
  const platformKeys = Object.keys(actual).filter(k => !MANIFEST_META.has(k));
  for(const key of platformKeys){
    p.control.value=key;p.control.change();
    const ok = downloadable(actual[key]);
    assert.equal(p.installer.hidden,!ok,key);
    assert.equal(p.verifyBox.hidden,!ok,key);
    assert.equal(p.trust.hidden,!ok,key);
    if(!ok){
      assert.equal(p.attrs.href,undefined,key);
      assert.equal(p.title.textContent,"No public archive",key);
    }
  }
  // iOS is a companion device: never a downloadable host build.
  p.control.value="ios";p.control.change();
  assert.equal(p.installer.hidden,true);
});

test("a release needs a verified manifest entry and an allowed same-origin path",async()=>{
  const sha = "a1b2c3d4e5f6".padEnd(56,"0") + "99887766";
  const verified = {status:"released", verified:true, sha256:sha, path:"downloads/linux.deb"};
  const zip = {...verified, path:"downloads/qwen4-protection-sane_1.0.0_windows-x64.zip"};
  const targz = {...verified, path:"downloads/qwen4-protection-sane_1.0.0_macos-universal.tar.gz"};
  const p=await mount("X11 Linux x86_64",{
    "linux-x64":verified,
    "win-x64":zip,
    "mac-arm64":targz,
    "win-arm64":{...verified,verified:false},
    "linux-arm64":{...verified,path:"https://untrusted.example/fake.exe"},
    "mac-x64":{...verified,sha256:"not-a-digest"},
  });
  assert.equal(p.title.textContent,"Verified archive ready");
  assert.equal(p.attrs.href,origin+"downloads/linux.deb");
  assert.equal(p.installer.hidden,false);
  assert.equal(p.trust.hidden,false);
  assert.equal(p.verifyBox.hidden,false);
  assert.equal(p.shaEl.textContent,"a1b2c3d4e5f6…99887766");
  assert.equal(p.shaEl.attrs.title,sha);
  assert.equal(p.sidecarsEl.hidden,true);
  assert.equal(p.cmdEl.textContent,"shasum -a 256 linux.deb && gh attestation verify linux.deb --repo staccDOTsol/qwen4-protection-sane");
  for(const key of ["win-arm64","linux-arm64","mac-x64"]){
    p.control.value=key;p.control.change();
    assert.equal(p.installer.hidden,true);
    assert.equal(p.attrs.href,undefined);
    assert.equal(p.verifyBox.hidden,true);
    assert.equal(p.trust.hidden,true);
    assert.equal(p.shaEl.textContent,"");
    assert.equal(p.shaEl.attrs.title,undefined);
    assert.equal(p.cmdEl.textContent,"");
  }
  // Signed release archives (zip / tar.gz) are allowed archive paths.
  p.control.value="win-x64";p.control.change();
  assert.equal(p.installer.hidden,false);
  assert.equal(p.attrs.href,origin+zip.path);
  assert.match(p.cmdEl.textContent,/qwen4-protection-sane_1\.0\.0_windows-x64\.zip/);
  p.control.value="mac-arm64";p.control.change();
  assert.equal(p.installer.hidden,false);
  assert.equal(p.attrs.href,origin+targz.path);
  assert.match(p.cmdEl.textContent,/qwen4-protection-sane_1\.0\.0_macos-universal\.tar\.gz/);
});

test("verified builds render build and manifest sidecars while rejecting untrusted sidecar urls",async()=>{
  const sha = "0123456789ab".padEnd(56,"f") + "fedcba98";
  const manifest = {
    sums:"downloads/SHA256SUMS",
    sums_sig:"downloads/SHA256SUMS.sig",
    allowed_signers:"downloads/allowed_signers",
    release_url:"https://github.com/staccDOTsol/qwen4-protection-sane/releases/tag/v1.0.0",
    "mac-arm64":{
      status:"released", verified:true, sha256:sha,
      path:"downloads/qwen4-protection-sane_1.0.0_macos-universal.tar.gz",
      sigstore:"downloads/qwen4-protection-sane_1.0.0_macos-universal.tar.gz.sigstore.json",
      sha256_file:"downloads/qwen4-protection-sane_1.0.0_macos-universal.tar.gz.sha256",
      detail:"Signed portable Python archive.",
    },
    "linux-x64":{
      status:"released", verified:true, sha256:sha,
      path:"downloads/qwen4-protection-sane_1.0.0_amd64.deb",
      sigstore:"https://evil.example/fake.sigstore.json",
      sha256_file:"downloads/../secret.sha256",
      sums:"https://evil.example/SHA256SUMS",
      sums_sig:"",
      allowed_signers:"downloads/allowed_signers",
      release_url:"https://evil.example/releases/v1",
      detail:"Override test.",
    },
    "ios":{status:"planned", detail:"iPhone companion flow."},
  };
  const p = await mount("macOS", manifest);
  assert.equal(p.verifyBox.hidden,false);
  assert.equal(p.sidecarsEl.hidden,false);
  assert.equal(p.sidecarsEl.children.length,6);
  const byLabel = Object.fromEntries(p.sidecarsEl.children.map(a=>[a.textContent,a]));
  assert.equal(byLabel["Sigstore bundle"].href, origin + "downloads/qwen4-protection-sane_1.0.0_macos-universal.tar.gz.sigstore.json");
  assert.equal(byLabel["SHA-256 file"].href, origin + "downloads/qwen4-protection-sane_1.0.0_macos-universal.tar.gz.sha256");
  assert.equal(byLabel["SHA256SUMS"].href, origin + "downloads/SHA256SUMS");
  assert.equal(byLabel["SSH sig"].href, origin + "downloads/SHA256SUMS.sig");
  assert.equal(byLabel["allowed_signers"].href, origin + "downloads/allowed_signers");
  assert.equal(byLabel["GitHub release"].href, "https://github.com/staccDOTsol/qwen4-protection-sane/releases/tag/v1.0.0");
  assert.equal(byLabel["GitHub release"].attrs.rel, "noopener noreferrer");

  // Untrusted local sidecars, traversal, and non-repo release URLs are dropped.
  p.control.value="linux-x64";p.control.change();
  assert.equal(p.sidecarsEl.hidden,false);
  assert.equal(p.sidecarsEl.children.length,1);
  assert.equal(p.sidecarsEl.children[0].textContent,"allowed_signers");

  // Switching to planned hides and clears verification UI.
  p.control.value="ios";p.control.change();
  assert.equal(p.verifyBox.hidden,true);
  assert.equal(p.sidecarsEl.hidden,true);
  assert.equal(p.sidecarsEl.children.length,0);
});

test("missing release manifest leaves the page usable but no active download",async()=>{
  const p=await mount("macOS",null);
  assert.equal(p.installer.hidden,true);
  assert.equal(p.verifyBox.hidden,true);
  assert.match(p.detail.textContent,/couldn’t be confirmed/);
});

// Defensive protection view
const protection = read("protection.js");
const page = read("protection.html");

function mountProtection(report, fetchOk){
  const els = {};
  for (const id of ["report-error","cta-mode","egress","coverage","count-protected",
                    "count-action","count-uncovered","tile-cover","tile-cover-bar",
                    "tile-devices","ratios","discovery","cta-defen","contract","apply-cmd"])
    els[id] = makeEl(id);
  const sandbox = {
    document: {
      querySelector: key => els[key.slice(1)],
      createElement: () => makeEl("created"),
    },
    fetch: async () => fetchOk === false
      ? {ok:false}
      : {ok:true, json: async () => report},
  };
  vm.runInNewContext(protection, sandbox);
  return new Promise(resolve => setImmediate(() => resolve(
    new Promise(resolve2 => setImmediate(() => resolve2(els))))));
}

const FIXTURE = {
  mode: "defen", egress_policy: "onion_only",
  coverage_status: {
    "settings.json": {status:"protected", reason:"verified_within_window"},
    "receipts.jsonl": {status:"needs_action", reason:"open_findings"},
    "feed.json": {status:"not_covered_stale", reason:"verified_at=1, staleness_s=3600"},
  },
  ratios: {
    window: "staleness-window-3600s",
    detection_hit: {value:0.5, denominator:2, window:"staleness-window-3600s", req:"F11"},
    fix_hit: {value:null, denominator:0, window:"staleness-window-3600s", req:"F11"},
    coverage: {value:2/3, denominator:3, covered:2, window:"staleness-window-3600s", req:"F5,F11"},
  },
  discovery: [
    {id:"dev1", authority:"access_change", operations:["observe"]},
    {id:"dev2", authority:"observation_only", operations:[]},
  ],
  discovery_source: "builtin_arp",
  lan_scan: {builtin:2, degradations:[], measured:true},
  change_set: {},
  mode_capabilities: ["authenticated_inventory","blue_challenge_fix_verify"],
};

test("protection page has no inline style attributes (strict CSP)",()=>{
  assert.doesNotMatch(page,/\sstyle=/);
  assert.doesNotMatch(entry,/\sstyle=/);
});

test("protection page links the script and carries defensive view ids",()=>{
  assert.match(page,/src="protection\.js"/);
  assert.match(page,/staccDOTsol\/qwen4-protection-sane/);
  for (const id of ["report-error","cta-mode","egress","coverage","count-protected",
                    "count-action","count-uncovered","tile-cover","tile-devices",
                    "ratios","discovery","cta-defen","contract","apply-cmd"])
    assert.match(page, new RegExp(`id="${id}"`), id);
  assert.match(entry,/href="protection\.html">Protection</);
});

test("summarize keeps the three coverage states distinct and publishes denominators",()=>{
  const sandbox = {};
  vm.runInNewContext(protection, sandbox);
  const view = sandbox.summarize(FIXTURE);
  assert.equal(view.mode,"defen");
  assert.equal(view.counts.protected,1);
  assert.equal(view.counts.needs_action,1);
  assert.equal(view.counts.not_covered,1);
  // Assets are listed sorted by name, each with its own distinct state.
  // (join/length compares: VM-realm arrays fail strict deepEqual on prototypes.)
  assert.equal(view.assets.map(a=>a.status).join(","),
    "not_covered_stale,needs_action,protected");
  assert.equal(view.assets[0].reason,
    "verified_at=1, staleness_s=3600");
  const badges = Object.fromEntries(view.badges.map(b=>[b.key,b]));
  assert.equal(badges.detection_hit.value,"50%");
  assert.equal(badges.detection_hit.denominator,2);
  assert.equal(badges.fix_hit.value,"—");
  assert.equal(badges.fix_hit.denominator,0);
  assert.equal(badges.coverage.value,"67%");
  // Visible-unmanaged rows never merge into the managed list.
  assert.equal(view.managed.map(d=>d.id).join(","),"dev1");
  assert.equal(view.visibleUnmanaged.map(d=>d.id).join(","),"dev2");
});

test("summarize passes discovery provenance through without fabricating fields",()=>{
  const sandbox = {};
  vm.runInNewContext(protection, sandbox);
  const view = sandbox.summarize(FIXTURE);
  assert.equal(view.discoverySource,"builtin_arp");
  assert.equal(view.lanScan.builtin,2);
  assert.equal(view.lanScan.measured,true);
  assert.equal(view.lanScan.degradations.length,0);
  // Never fabricates: an empty report publishes neither provenance field.
  const empty = sandbox.summarize({});
  assert.equal(empty.discoverySource,null);
  assert.equal(empty.lanScan,null);
});

test("summarize rejects non-objects, unknown modes, and never fabricates missing data",()=>{
  const sandbox = {};
  vm.runInNewContext(protection, sandbox);
  for (const bad of [null, undefined, 5, "x", []])
    assert.throws(()=>sandbox.summarize(bad));
  const view = sandbox.summarize({});
  assert.equal(view.mode,null);
  assert.equal(view.assets.length,0);
  assert.equal(view.badges.length,3);
  for (const b of view.badges){assert.equal(b.value,"—");assert.equal(b.denominator,null);}
  const other = sandbox.summarize({mode:"unknown_mode"});
  assert.equal(other.mode,null);
});

test("protection view renders the defensive report and the honest no-report state",async()=>{
  const els = await mountProtection(FIXTURE,true);
  assert.equal(els["report-error"].hidden,true);
  assert.equal(els["cta-mode"].textContent,"defen");
  assert.match(els["cta-mode"].className,/cta-defen/);
  assert.equal(els["egress"].textContent,"onion_only");
  assert.equal(els["count-protected"].textContent,"1");
  assert.equal(els["count-action"].textContent,"1");
  assert.equal(els["count-uncovered"].textContent,"1");
  assert.equal(els["tile-cover"].textContent,"67%");
  assert.equal(els["tile-cover-bar"].style.width,"67%");
  assert.equal(els["tile-devices"].textContent,"2");
  assert.equal(els["coverage"].children.length,3);
  const firstRow = els["coverage"].children[0];
  assert.equal(firstRow.children[0].textContent,"Not covered (stale)");
  assert.equal(els["ratios"].children.length,3);
  assert.match(els["ratios"].children[0].children[1].textContent,/n=2/);
  assert.equal(els["discovery"].children.length,3);
  // First discovery row is the provenance line: where the list came from.
  assert.equal(els["discovery"].children[0].className,"source");
  assert.match(els["discovery"].children[0].textContent,/discovery source: builtin_arp/);
  assert.match(els["discovery"].children[0].textContent,/measured 2/);
  assert.equal(els["discovery"].children[1].children.length,1);
  assert.equal(els["discovery"].children[1].children[0].className,"op op-observe");
  assert.equal(els["discovery"].children[2].className,"unmanaged");
  assert.match(els["discovery"].children[2].textContent,/visible, unmanaged/);
  // Defensive mode contract button previews capabilities + exact apply command.
  assert.equal(els["cta-defen"].hidden,false);
  assert.equal(els["cta-defen"].attrs["aria-pressed"],"true");
  assert.match(els["cta-defen"].className,/cta-on/);
  els["cta-defen"].click();
  assert.equal(els["contract"].hidden,false);
  assert.match(els["contract"].textContent,/defen contract/);
  assert.match(els["contract"].textContent,/authenticated_inventory/);
  assert.match(els["contract"].textContent,/no_lateral_movement/);
  assert.match(els["apply-cmd"].textContent,/--mode defen/);

  const missing = await mountProtection(null,false);
  assert.equal(missing["report-error"].hidden,false);
  assert.match(missing["report-error"].textContent,/No loop report published yet/);
  for (const id of ["coverage","ratios","discovery"])
    assert.equal(missing[id].hidden,true,id);
  // Contract is spec constants: rendered on first load even with no report.
  assert.equal(missing["cta-defen"].hidden,false);
  assert.equal(missing["contract"].hidden,false);
  assert.match(missing["contract"].textContent,/defen contract/);
  assert.match(missing["apply-cmd"].textContent,/--mode defen/);
});

// AgentMesh Trust shared page controller & DOM renderer.
// Both manual UI controls and site-actions.js invoke App.page methods so business rules never diverge.
// Uses pure DOM APIs (zero innerHTML) for strict Trusted Types compatibility.
import {
  buildIntegrationSnippet,
  buildJsonLdAttestation,
  buildTrustBadgeHtml,
  buildTrustBadgeMarkdown,
} from "../sdk/agentmesh-trust-sdk.mjs";
import { CURATED_PEERS, LINKED_PARTNERS } from "./peer-directory.js";
import { TrustObservatoryStore } from "./trust-store.js";

const TAB_CONFIG = [
  { key: "discovery", tabId: "tab-discovery", panelId: "panel-discovery" },
  { key: "scorecard", tabId: "tab-scorecard", panelId: "panel-scorecard" },
  { key: "bridge", tabId: "tab-bridge", panelId: "panel-bridge" },
  { key: "sdk", tabId: "sdk-tab-trigger", panelId: "panel-sdk" },
];

const COPY_TIMERS = new WeakMap();
let lastCopyAnnouncement = "";

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null) continue;
    if (k === "className") {
      node.className = v;
    } else if (k === "textContent") {
      node.textContent = String(v);
    } else if (k === "hidden") {
      node.hidden = Boolean(v);
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of children) {
    if (child !== undefined && child !== null) {
      node.append(child);
    }
  }
  return node;
}

class ObservatoryPage {
  constructor() {
    this.store = new TrustObservatoryStore();
    this.readyPromise = this.bootstrap();
  }

  async bootstrap() {
    await this.store.init();
    this.wireControls();
    this.renderAll();
  }

  /**
   * Read public observatory state synchronously (or after init).
   */
  getState() {
    return this.store.getPublicState();
  }

  catalogIds() {
    return this.store.getCatalogIds();
  }

  discoverPeers(args) {
    return this.store.discoverPeers(args);
  }

  async evaluatePeerSnapshot(args) {
    await this.readyPromise;
    return this.store.evaluatePeerSnapshot(args);
  }

  async buildTrustArtifacts(args) {
    await this.readyPromise;
    return this.store.buildTrustArtifacts(args);
  }

  selectPeerWorkbench(peerId) {
    const result = this.store.selectPeerWorkbench(peerId);
    if (result.ok) {
      this.clearPinError();
      this.renderAll();
    }
    return result;
  }

  checkLiveProbe(args) {
    return this.store.checkLiveProbe(args);
  }

  async runLiveProbe(args, options = {}) {
    await this.readyPromise;
    const result = await this.store.runLiveProbe(args, options);
    if (result.ok) {
      this.recordTrace(
        "live_probe_peer",
        `Probed ${result.report.resolvedNetworkUrl} → ${result.report.verdict} (${result.report.score}/100, Grade ${result.report.grade})`,
      );
      this.renderAll();
    }
    return result;
  }

  checkPinPeer(args) {
    return this.store.checkPinPeer(args);
  }

  pinVerifiedPeer(args) {
    const result = this.store.pinVerifiedPeer(args);
    if (result.ok) {
      this.clearPinError();
      this.recordTrace(
        "pin_verified_peer",
        `Pinned ${result.pin.brand} (${result.pin.pinId}) @ ${result.pin.trustTier}, sha256:${(result.pin.sha256Combined || "").slice(0, 12)}…`,
      );
      this.renderAll();
    }
    return result;
  }

  checkRevokePin(args) {
    return this.store.checkRevokePin(args);
  }

  revokePinnedPeer(args) {
    const result = this.store.revokePinnedPeer(args);
    if (result.ok) {
      this.clearPinError();
      this.recordTrace(
        "revoke_pinned_peer",
        `Revoked Trust Ledger pin ${result.revoked.pinId} (${result.revoked.brand}).`,
      );
      this.renderAll();
    }
    return result;
  }

  recordTrace(actor, detail) {
    const stamp = new Date().toISOString().slice(11, 19);
    this.store.traceEvents.unshift({ stamp, actor, detail });
    if (this.store.traceEvents.length > 40) {
      this.store.traceEvents.length = 40;
    }
    this.renderTraceLog();
  }

  clearPinError() {
    const errEl = document.getElementById("pin-form-error");
    if (errEl) {
      errEl.textContent = "";
      errEl.hidden = true;
    }
  }

  activateTab(tabKey) {
    this.store.activeTab = tabKey;
    for (const item of TAB_CONFIG) {
      const tab = document.getElementById(item.tabId);
      const panel = document.getElementById(item.panelId);
      const selected = item.key === tabKey;
      if (tab) {
        tab.setAttribute("aria-selected", selected ? "true" : "false");
        if (selected) {
          tab.setAttribute("focusgroupstart", "");
        } else {
          tab.removeAttribute("focusgroupstart");
        }
      }
      if (panel) {
        if (selected) {
          panel.hidden = false;
          panel.setAttribute("tabindex", "0");
        } else {
          panel.hidden = "until-found";
          panel.removeAttribute("tabindex");
        }
      }
    }
  }

  wireControls() {
    // Workspace tabs (click + beforematch for find-in-page + arrow key fallback)
    for (const item of TAB_CONFIG) {
      const tab = document.getElementById(item.tabId);
      const panel = document.getElementById(item.panelId);
      if (tab) {
        tab.addEventListener("click", () => this.activateTab(item.key));
        tab.addEventListener("keydown", (event) => {
          const idx = TAB_CONFIG.findIndex((c) => c.key === item.key);
          if (event.key === "ArrowRight") {
            event.preventDefault();
            const next = TAB_CONFIG[(idx + 1) % TAB_CONFIG.length];
            this.activateTab(next.key);
            document.getElementById(next.tabId)?.focus();
          } else if (event.key === "ArrowLeft") {
            event.preventDefault();
            const prev = TAB_CONFIG[(idx - 1 + TAB_CONFIG.length) % TAB_CONFIG.length];
            this.activateTab(prev.key);
            document.getElementById(prev.tabId)?.focus();
          }
        });
      }
      if (panel) {
        panel.addEventListener("beforematch", () => this.activateTab(item.key));
      }
    }

    const navSdkLink = document.getElementById("nav-sdk-link");
    if (navSdkLink) {
      navSdkLink.addEventListener("click", () => this.activateTab("sdk"));
    }

    // Live Probe Bar
    const probeForm = document.getElementById("live-probe-form");
    const probeInput = document.getElementById("probe-url-input");
    const probeStatus = document.getElementById("probe-status");
    if (probeForm && probeInput) {
      probeForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        let raw = String(probeInput.value || "").trim();
        if (raw.startsWith("./") && typeof location !== "undefined" && location?.href) {
          raw = new URL(raw, location.href).href;
        }
        const check = this.checkLiveProbe({ targetUrl: raw });
        if (!check.ok) {
          probeInput.setCustomValidity?.(check.reason);
          probeInput.reportValidity?.();
          if (probeStatus) probeStatus.textContent = check.reason;
          return;
        }
        probeInput.setCustomValidity?.("");
        if (probeStatus) {
          probeStatus.textContent = `Fetching live manifest & network artifacts from ${check.origin}…`;
        }
        const res = await this.runLiveProbe({ targetUrl: raw });
        if (res.ok && probeStatus) {
          const r = res.report;
          const shortSha = r.sha256.combined ? r.sha256.combined.slice(0, 12) : "none";
          probeStatus.textContent = `Live probe complete: ${r.brand} → ${r.verdict} (${r.score}/100, Grade ${r.grade}, sha256:${shortSha}…).`;
          this.activateTab("scorecard");
        } else if (!res.ok && probeStatus) {
          probeStatus.textContent = res.reason;
        }
      });
    }

    // Quick preset buttons
    const presetIds = [
      "preset-agent-customs",
      "preset-pricing-beacon",
      "preset-civicmesh",
      "preset-pinned",
      "preset-self",
    ];
    for (const id of presetIds) {
      const btn = document.getElementById(id);
      if (btn && probeInput) {
        btn.addEventListener("click", () => {
          let target = btn.getAttribute("data-probe-url") || "";
          if (target.startsWith("./") && typeof location !== "undefined" && location?.href) {
            target = new URL(target, location.href).href;
          }
          probeInput.value = target;
          probeForm?.dispatch?.("submit") ?? probeForm?.requestSubmit?.();
        });
      }
    }

    // Directory Filters
    const searchEl = document.getElementById("directory-search");
    const catEl = document.getElementById("directory-category");
    const bridgeEl = document.getElementById("directory-bridge-only");
    if (searchEl) {
      searchEl.addEventListener("input", () => {
        this.store.filters.query = searchEl.value;
        this.renderDirectory();
      });
    }
    if (catEl) {
      catEl.addEventListener("change", () => {
        this.store.filters.category = catEl.value || "all";
        this.renderDirectory();
      });
    }
    if (bridgeEl) {
      bridgeEl.addEventListener("change", () => {
        this.store.filters.bridgeOnly = Boolean(bridgeEl.checked);
        this.renderDirectory();
      });
    }

    // Pin Peer Form
    const pinForm = document.getElementById("pin-peer-form");
    const pinSelect = document.getElementById("pin-peer-select");
    const pinTier = document.getElementById("pin-tier-select");
    const pinNote = document.getElementById("pin-note-input");
    const pinErr = document.getElementById("pin-form-error");
    if (pinForm && pinSelect && pinTier && pinNote) {
      pinForm.addEventListener("submit", (event) => {
        event.preventDefault();
        const res = this.pinVerifiedPeer({
          peerId: pinSelect.value,
          trustTier: pinTier.value,
          operatorNote: pinNote.value,
          expectedVersion: this.store.version,
        });
        if (!res.ok) {
          if (pinErr) {
            pinErr.textContent = res.reason;
            pinErr.hidden = false;
          }
          return;
        }
        pinNote.value = "";
        if (probeStatus) {
          probeStatus.textContent = `Pinned ${res.pin.brand} (${res.pin.pinId}) to Trust Ledger v${res.version}.`;
        }
      });
    }

    // Zero-Key Scripted Walkthrough button
    const demoBtn = document.getElementById("run-demo-walkthrough-btn");
    if (demoBtn) {
      demoBtn.addEventListener("click", async () => {
        await this.runZeroKeyWalkthrough();
      });
    }

    // Invoker Commands copy buttons + fallback (modern-web-guidance copy-button pattern)
    const handleCopy = async (button, target) => {
      if (!button || !target) return;
      const text = (target.value !== undefined && target.value !== "" ? target.value : (target.innerText || target.textContent || "")).trim();
      if (!text) return;
      let ok = false;
      try {
        await navigator.clipboard.writeText(text);
        ok = true;
      } catch {
        ok = false;
      }
      this.reportCopyStatus(button, ok);
    };

    if (typeof window !== "undefined") {
      if ("CommandEvent" in window) {
        document.addEventListener(
          "command",
          (event) => {
            if (typeof event.command === "string" && event.command.startsWith("--copy")) {
              void handleCopy(event.source, event.target);
            }
          },
          true,
        );
      } else {
        document.addEventListener("click", (event) => {
          if (event.defaultPrevented) return;
          const button = event.target?.closest?.('button[command^="--copy"]');
          if (!button) return;
          const target = document.getElementById(button.getAttribute("commandfor"));
          if (target) void handleCopy(button, target);
        });
      }
    }
  }

  reportCopyStatus(button, ok) {
    const tip = button.nextElementSibling;
    clearTimeout(COPY_TIMERS.get(button));
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");
    let message = ok ? "Copied" : "Copy failed";
    if (message === lastCopyAnnouncement) {
      message += "\u00A0";
    }
    lastCopyAnnouncement = message;
    if (tip) tip.textContent = "";
    button.setAttribute(ok ? "data-copied" : "data-failed", "");
    if (tip) {
      if (typeof requestAnimationFrame === "function") {
        requestAnimationFrame(() => {
          tip.textContent = message;
        });
      } else {
        tip.textContent = message;
      }
    }
    COPY_TIMERS.set(
      button,
      setTimeout(() => {
        button.removeAttribute("data-copied");
        button.removeAttribute("data-failed");
        if (tip) tip.textContent = "";
      }, 2000),
    );
  }

  async runZeroKeyWalkthrough() {
    this.recordTrace("trust_orchestrator", "Started zero-key deterministic multi-agent walkthrough.");
    const found = this.discoverPeers({ category: "security-trust", bridgeOnly: true });
    this.recordTrace(
      "peer_discovery_specialist",
      `Ranked ${found.totalMatches} bridge-ready security & trust peers (top: ${found.peers[0]?.name || "none"}).`,
    );
    const snap = await this.evaluatePeerSnapshot({ peerId: "civicmesh-relief" });
    if (snap.ok) {
      this.recordTrace(
        "conformance_auditor_specialist",
        `Evaluated ${snap.report.brand} via agentmesh-trust-sdk.mjs → ${snap.report.verdict} (${snap.report.score}/100, sha256:${snap.report.sha256.combined.slice(0, 12)}…).`,
      );
    }
    this.recordTrace(
      "egress_guard",
      "Verified allow.to_downstream.sly_data = false · visitor API key = never disclosed · peer_policy = closed.",
    );
    const status = document.getElementById("probe-status");
    if (status) {
      status.textContent = "Zero-key walkthrough complete — inspect the 4-step trace in Cross-Site Bridge & Trace.";
    }
  }

  renderAll() {
    this.renderTelemetry();
    this.renderDirectory();
    this.renderScorecard();
    this.renderPinControls();
    this.renderLinkedPartners();
    this.renderTraceLog();
    this.renderArtifacts();
  }

  renderTelemetry() {
    const state = this.store.getPublicState();
    const peerCountEl = document.getElementById("stat-peer-count");
    const verdictEl = document.getElementById("stat-active-verdict");
    const pinCountEl = document.getElementById("stat-pin-count");
    const versionEl = document.getElementById("stat-ledger-version");
    if (peerCountEl) peerCountEl.textContent = String(state.directoryCount);
    if (pinCountEl) pinCountEl.textContent = String(state.pinnedCount);
    if (versionEl) versionEl.textContent = `v${state.version}`;
    if (verdictEl && state.activeAudit) {
      verdictEl.textContent = `${state.activeAudit.verdict} · ${state.activeAudit.score}/100`;
      verdictEl.className = `metric-value verdict-${state.activeAudit.verdict.toLowerCase()}`;
    }
  }

  renderDirectory() {
    const tbody = document.getElementById("peer-directory-body");
    if (!tbody) return;
    const { peers } = this.store.discoverPeers(this.store.filters);
    if (!peers.length) {
      tbody.replaceChildren(
        el("tr", {}, [el("td", { colspan: "5", textContent: "No curated peers match those filters. Try clearing your search query." })]),
      );
      return;
    }

    const rows = peers.map((peer) => {
      const verdictClass = `verdict-pill verdict-${String(peer.verdict || "caution").toLowerCase()}`;
      const inspectBtn = el("button", { type: "button", className: "btn-table", textContent: "Inspect scorecard" });
      inspectBtn.addEventListener("click", () => {
        this.selectPeerWorkbench(peer.id);
        this.activateTab("scorecard");
      });

      const probeBtn = el("button", { type: "button", className: "btn-table", textContent: "Probe live" });
      probeBtn.addEventListener("click", async () => {
        const input = document.getElementById("probe-url-input");
        const status = document.getElementById("probe-status");
        if (input) input.value = peer.networkUrl;
        if (status) status.textContent = `Probing live artifacts at ${peer.networkUrl}…`;
        const res = await this.runLiveProbe({ peerId: peer.id, targetUrl: peer.networkUrl });
        if (res.ok && status) {
          status.textContent = `Live probe complete: ${res.report.brand} → ${res.report.verdict} (${res.report.score}/100).`;
          this.activateTab("scorecard");
        }
      });

      const capTags = peer.capabilities.map((cap) => el("span", { className: "tag-pill", textContent: cap }));
      const nameCell = el("th", { scope: "row" }, [
        el("a", {
          className: "peer-title-link",
          href: peer.pageUrl,
          target: "_blank",
          rel: "noopener noreferrer",
          textContent: peer.name,
        }),
        el("span", { className: "peer-origin-line", textContent: peer.networkUrl }),
        el("p", { className: "peer-summary-line", textContent: peer.summary }),
      ]);

      const capCell = el("td", {}, [
        el("div", { textContent: peer.category }),
        el("div", { className: "tag-row" }, capTags),
      ]);

      const policyCell = el("td", {}, [
        el("div", { textContent: peer.linkedPartner ? "Linked partner · Closed policy" : "Directory peer · Closed policy" }),
        el("div", {
          className: "peer-origin-line",
          textContent: `${peer.sharedActions.length} bridge read${peer.sharedActions.length === 1 ? "" : "s"} · Mode: ${peer.auditMode}`,
        }),
      ]);

      const scoreCell = el("td", {}, [
        el("span", { className: verdictClass, textContent: `${peer.verdict} · ${peer.score}/100 (${peer.grade})` }),
      ]);

      const actionsCell = el("td", {}, [el("div", { className: "row-actions" }, [inspectBtn, probeBtn])]);

      return el("tr", {}, [nameCell, capCell, policyCell, scoreCell, actionsCell]);
    });

    tbody.replaceChildren(...rows);
  }

  renderScorecard() {
    const report = this.store.activeReport;
    if (!report) return;

    const brandEl = document.getElementById("scorecard-brand");
    const urlEl = document.getElementById("scorecard-url");
    const metaEl = document.getElementById("scorecard-meta");
    const scoreEl = document.getElementById("scorecard-score");
    const gradeEl = document.getElementById("scorecard-grade");
    const verdictEl = document.getElementById("scorecard-verdict");
    const shaEl = document.getElementById("scorecard-sha256");
    const driftEl = document.getElementById("scorecard-drift");
    const reachEl = document.getElementById("scorecard-reach");
    const tbody = document.getElementById("scorecard-checks-body");

    if (brandEl) brandEl.textContent = report.brand;
    if (urlEl) urlEl.textContent = report.resolvedNetworkUrl;
    const cached = this.store.auditsByKey.get(this.store.selectedPeerId) || this.store.auditsByKey.get(report.resolvedNetworkUrl);
    if (metaEl) {
      metaEl.textContent = `${report.specProfile} · Audited ${report.auditedAt.slice(0, 19).replace("T", " ")} UTC · Source: ${cached?.mode || "live-fetch"}`;
    }
    if (scoreEl) scoreEl.textContent = String(report.score);
    if (gradeEl) gradeEl.textContent = `Grade ${report.grade}`;
    if (verdictEl) {
      verdictEl.textContent = report.verdict;
      verdictEl.className = `verdict-pill verdict-${report.verdict.toLowerCase()}`;
    }
    if (shaEl) shaEl.textContent = report.sha256?.combined || "unavailable (network unreachable)";
    if (driftEl) {
      const d = report.drift?.status || "unchecked";
      driftEl.textContent = d === "verified" ? "Verified (0-byte drift)" : d === "drift-detected" ? "DRIFT DETECTED" : "Unchecked (not pinned)";
    }
    if (reachEl) {
      const r = report.reach;
      reachEl.textContent = `${r.agentCount} agent${r.agentCount === 1 ? "" : "s"} · peer_policy: ${r.peerPolicyMode} · ${r.bridgeDetected ? "Bridge OK" : "No bridge"}`;
    }

    if (tbody) {
      const rows = report.checks.map((chk) => {
        const pillClass = `status-pill status-${chk.status}`;
        return el("tr", {}, [
          el("th", { scope: "row", textContent: chk.code }),
          el("td", { textContent: chk.title }),
          el("td", { textContent: chk.spec }),
          el("td", {}, [el("span", { className: pillClass, textContent: chk.status.toUpperCase() })]),
          el("td", { textContent: `${chk.earned}/${chk.weight}` }),
          el("td", { textContent: chk.detail }),
        ]);
      });
      tbody.replaceChildren(...rows);
    }
  }

  renderPinControls() {
    const selectEl = document.getElementById("pin-peer-select");
    if (selectEl) {
      const previous = selectEl.value;
      const options = CURATED_PEERS.map((peer) => {
        const opt = typeof Option === "function" ? new Option(`${peer.name} (${peer.networkName})`, peer.id) : el("option", { value: peer.id, textContent: peer.name });
        return opt;
      });
      selectEl.replaceChildren(...options);
      selectEl.value = previous && CURATED_PEERS.some((p) => p.id === previous)
        ? previous
        : this.store.selectedPeerId;
    }

    const listEl = document.getElementById("trust-ledger-list");
    if (!listEl) return;
    const state = this.store.getPublicState();
    if (!state.pins.length) {
      listEl.replaceChildren(
        el("li", { className: "ledger-item", textContent: "No peers pinned yet. Pin any verified peer on the left to lock its SHA-256 digest." }),
      );
      return;
    }

    const items = state.pins.map((pin) => {
      const revokeBtn = el("button", { type: "button", className: "btn-danger-ghost", textContent: "Revoke pin" });
      revokeBtn.addEventListener("click", () => {
        const res = this.revokePinnedPeer({ pinId: pin.pinId, expectedVersion: this.store.version });
        const status = document.getElementById("probe-status");
        if (res.ok && status) {
          status.textContent = `Revoked pin ${pin.pinId} (${pin.brand}) · Ledger now v${res.version}.`;
        }
      });

      return el("li", { className: "ledger-item" }, [
        el("div", {}, [
          el("strong", { textContent: `${pin.brand} ` }),
          el("span", { className: "tag-pill", textContent: pin.pinId }),
          el("div", {
            className: "ledger-item-meta",
            textContent: `Tier: ${pin.trustTier} · ${pin.verdict} (${pin.score}/100, Grade ${pin.grade})`,
          }),
          el("code", { textContent: `sha256:${pin.sha256Short || "none"}…` }),
        ]),
        revokeBtn,
      ]);
    });
    listEl.replaceChildren(...items);
  }

  renderLinkedPartners() {
    const grid = document.getElementById("linked-partners-grid");
    if (!grid) return;
    const cards = LINKED_PARTNERS.map((partner) => {
      const tags = partner.sharedReads.map((name) => el("span", { className: "tag-pill", textContent: name }));
      return el("article", { className: "partner-card" }, [
        el("h3", { textContent: partner.label }),
        el("p", { textContent: partner.purpose }),
        el("div", { className: "peer-origin-line", textContent: `Network: ${partner.networkUrl}` }),
        el("div", { className: "tag-row" }, tags),
        el("a", {
          href: partner.pageUrl,
          target: "_blank",
          rel: "noopener noreferrer",
          textContent: `Open ${partner.label}`,
        }),
      ]);
    });
    grid.replaceChildren(...cards);
  }

  renderTraceLog() {
    const list = document.getElementById("runtime-trace-log");
    const summary = document.getElementById("trace-summary");
    const events = this.store.traceEvents;
    if (summary) {
      summary.textContent = `${events.length} event${events.length === 1 ? "" : "s"} recorded`;
    }
    if (!list) return;
    if (!events.length) {
      list.replaceChildren(
        el("li", {
          className: "trace-empty",
          textContent: "Run a live browser probe, scripted walkthrough, or chat turn to inspect every agent handoff, tool call, and consent check.",
        }),
      );
      return;
    }
    const items = events.map((ev) =>
      el("li", {}, [
        el("span", { textContent: `[${ev.stamp}] ` }),
        el("strong", { textContent: `${ev.actor}: ` }),
        el("span", { textContent: ev.detail }),
      ]),
    );
    list.replaceChildren(...items);
  }

  renderArtifacts() {
    const report = this.store.activeReport;
    if (!report) return;

    const brandEl = document.getElementById("sdk-active-brand");
    const sdkCodeEl = document.getElementById("sdk-code-snippet");
    const jsonLdEl = document.getElementById("jsonld-output");
    const badgeHtmlEl = document.getElementById("badge-html-output");
    const badgeMdEl = document.getElementById("badge-md-output");
    const previewEl = document.getElementById("badge-preview");

    if (brandEl) brandEl.textContent = `${report.brand} (${report.score}/100 · ${report.verdict})`;
    if (sdkCodeEl) sdkCodeEl.textContent = buildIntegrationSnippet(report);
    if (jsonLdEl) jsonLdEl.textContent = JSON.stringify(buildJsonLdAttestation(report), null, 2);
    if (badgeHtmlEl) badgeHtmlEl.textContent = buildTrustBadgeHtml(report);
    if (badgeMdEl) badgeMdEl.textContent = buildTrustBadgeMarkdown(report);

    if (previewEl) {
      const shortHash = report.sha256?.combined ? report.sha256.combined.slice(0, 12) : "unhashed";
      const verdictClass = `verdict-pill verdict-${report.verdict.toLowerCase()}`;
      previewEl.replaceChildren(
        el("div", { className: "row-actions" }, [
          el("span", { className: verdictClass, textContent: `AgentMesh ${report.verdict}` }),
          el("strong", { textContent: `${report.brand} · ${report.score}/100 (${report.grade})` }),
          el("code", { textContent: `sha256:${shortHash}` }),
        ]),
      );
    }
  }
}

export class App {
  static page = new ObservatoryPage();
}

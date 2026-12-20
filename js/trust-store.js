// Pure domain store for AgentMesh Trust Observatory.
// Shared identically by the interactive UI, site-actions.js, bridge-actions.js, and Node tests.
import {
  auditPeerSite,
  buildIntegrationSnippet,
  buildJsonLdAttestation,
  buildTrustBadgeHtml,
  buildTrustBadgeMarkdown,
  evaluateArtifacts,
  parsePeerNetworkUrl,
  SDK_VERSION,
  SPEC_PROFILE,
  TRUST_CHECKS,
} from "../sdk/agentmesh-trust-sdk.mjs";
import {
  CATEGORIES,
  CURATED_PEERS,
  findPeerById,
  findPeerByUrl,
  LINKED_PARTNERS,
  PAGE_FACTS,
  PEER_IDS,
} from "./peer-directory.js";

const VALID_TRUST_TIERS = new Set(["verified-read", "sandbox-review"]);
const MAX_NOTE_LEN = 180;
const MAX_URL_LEN = 300;
const MAX_PINS = 24;

export class TrustObservatoryStore {
  constructor() {
    this.version = 1;
    this.selectedPeerId = CURATED_PEERS[0].id;
    this.activeTab = "discovery";
    this.filters = {
      query: "",
      category: "all",
      minScore: 0,
      bridgeOnly: false,
    };
    this.auditsByKey = new Map();
    this.activeReport = null;
    this.pins = [];
    this.privateNotesByPinId = new Map();
    this.pinCounter = 1;
    this.lastReceipt = null;
    this.traceEvents = [];
    this.initialized = false;
  }

  /**
   * Populate deterministic baseline evaluations for all curated peers and seed 1 baseline pin
   * so visitors can immediately inspect scorecards, drift checks, and revocation flows with zero API key.
   */
  async init() {
    if (this.initialized) {
      return;
    }
    for (const peer of CURATED_PEERS) {
      const report = await TrustObservatoryStore.evaluateCuratedBaseline(peer);
      this.auditsByKey.set(peer.id, { mode: "baseline-snapshot", report });
    }
    const primary = this.auditsByKey.get(this.selectedPeerId);
    this.activeReport = primary ? primary.report : null;

    if (primary && this.pins.length === 0) {
      this.pins.push({
        pinId: "PIN-BASE-01",
        peerId: "agent-customs",
        brand: primary.report.brand,
        networkUrl: primary.report.resolvedNetworkUrl,
        origin: primary.report.origin,
        trustTier: "verified-read",
        score: primary.report.score,
        grade: primary.report.grade,
        verdict: primary.report.verdict,
        sha256Combined: primary.report.sha256.combined,
        pinnedAt: "2026-12-20T00:00:00.000Z",
        sourceMode: "baseline-snapshot",
      });
    }
    this.initialized = true;
  }

  /**
   * Compute a deterministic offline baseline AuditReport for a curated peer using the real SDK engine.
   */
  static async evaluateCuratedBaseline(peer) {
    const manifestText = JSON.stringify(peer.baselineManifest, null, 2);
    const networkText = JSON.stringify(peer.baselineNetwork, null, 2);
    const headers = { "access-control-allow-origin": "*" };
    return evaluateArtifacts({
      targetUrl: peer.networkUrl,
      manifestResponse: { ok: true, status: 200, headers, text: manifestText },
      networkResponse: { ok: true, status: 200, headers, text: networkText },
      linksResponse: { ok: true, status: 200, headers, text: JSON.stringify({ version: 1, networks: {} }) },
      bridgeResponse: peer.bridgeReady ? { ok: true, status: 200, headers: {}, text: "<!doctype html>" } : null,
      callerOrigin: "https://caller.example",
    });
  }

  /**
   * Synchronous fallback summary used before async init() completes or in pure getters.
   */
  getCatalogIds() {
    return [...PEER_IDS];
  }

  /**
   * Return a plain JSON copy of public observatory state (never exposes private operator notes).
   */
  getPublicState() {
    const directory = CURATED_PEERS.map((peer) => {
      const cached = this.auditsByKey.get(peer.id);
      const report = cached?.report || null;
      const pinned = this.pins.find((p) => p.networkUrl === peer.networkUrl) || null;
      return {
        id: peer.id,
        name: peer.name,
        networkName: peer.networkName,
        frontMan: peer.frontMan,
        origin: peer.origin,
        pageUrl: peer.pageUrl,
        networkUrl: peer.networkUrl,
        category: peer.category,
        linkedPartner: peer.linkedPartner,
        corsReady: peer.corsReady,
        bridgeReady: peer.bridgeReady,
        peerPolicy: peer.peerPolicy,
        agentCount: peer.agentCount,
        sharedActions: [...peer.sharedActions],
        capabilities: [...peer.capabilities],
        summary: peer.summary,
        auditMode: cached?.mode || "unprobed",
        score: report ? report.score : null,
        grade: report ? report.grade : null,
        verdict: report ? report.verdict : null,
        sha256Short: report?.sha256?.combined ? report.sha256.combined.slice(0, 16) : null,
        pinnedPinId: pinned ? pinned.pinId : null,
      };
    });

    const active = this.activeReport
      ? {
          brand: this.activeReport.brand,
          targetUrl: this.activeReport.targetUrl,
          resolvedNetworkUrl: this.activeReport.resolvedNetworkUrl,
          origin: this.activeReport.origin,
          score: this.activeReport.score,
          grade: this.activeReport.grade,
          verdict: this.activeReport.verdict,
          sha256Combined: this.activeReport.sha256?.combined || null,
          driftStatus: this.activeReport.drift?.status || "unchecked",
          checksPassed: this.activeReport.checks.filter((c) => c.status === "pass").length,
          checksTotal: this.activeReport.checks.length,
        }
      : null;

    return {
      version: this.version,
      sdkVersion: SDK_VERSION,
      specProfile: SPEC_PROFILE,
      selectedPeerId: this.selectedPeerId,
      activeAudit: active,
      pinnedCount: this.pins.length,
      pins: this.pins.map((pin) => ({
        pinId: pin.pinId,
        peerId: pin.peerId,
        brand: pin.brand,
        networkUrl: pin.networkUrl,
        trustTier: pin.trustTier,
        score: pin.score,
        grade: pin.grade,
        verdict: pin.verdict,
        sha256Short: pin.sha256Combined ? pin.sha256Combined.slice(0, 16) : null,
        pinnedAt: pin.pinnedAt,
      })),
      directoryCount: directory.length,
      directory,
      linkedPartners: LINKED_PARTNERS.map((p) => ({ ...p, sharedReads: [...p.sharedReads] })),
      rubricChecks: TRUST_CHECKS.map((c) => ({ ...c })),
      pageFacts: structuredClone(PAGE_FACTS),
      lastReceipt: this.lastReceipt ? { ...this.lastReceipt } : null,
    };
  }

  /**
   * Filter and rank curated Open Agentic Web peers (pure read, mutates nothing).
   */
  discoverPeers({ query = "", category = "all", minScore = 0, bridgeOnly = false } = {}) {
    const q = String(query ?? "").trim().toLowerCase();
    const cat = String(category || "all").trim().toLowerCase();
    const floor = Number.isFinite(Number(minScore)) ? Number(minScore) : 0;
    const needBridge = Boolean(bridgeOnly);

    const results = [];
    for (const peer of CURATED_PEERS) {
      if (cat !== "all" && peer.category !== cat) {
        continue;
      }
      if (needBridge && !peer.bridgeReady) {
        continue;
      }
      const cached = this.auditsByKey.get(peer.id);
      const report = cached?.report || null;
      const score = report ? report.score : 0;
      if (score < floor) {
        continue;
      }

      const haystack = [
        peer.id,
        peer.name,
        peer.networkName,
        peer.category,
        peer.summary,
        peer.origin,
        ...peer.capabilities,
        ...peer.sharedActions,
      ].join(" ").toLowerCase();

      let relevance = 0;
      if (q) {
        const tokens = q.split(/\s+/).filter(Boolean);
        let matchedTokens = 0;
        for (const token of tokens) {
          if (haystack.includes(token)) {
            matchedTokens += 1;
            if (peer.name.toLowerCase().includes(token)) relevance += 20;
            if (peer.capabilities.some((cap) => cap.includes(token))) relevance += 15;
            if (peer.summary.toLowerCase().includes(token)) relevance += 8;
          }
        }
        if (matchedTokens === 0) {
          continue;
        }
      } else {
        relevance = 10;
      }

      const rankScore = score + relevance + (peer.bridgeReady ? 6 : 0) + (peer.linkedPartner ? 4 : 0);
      results.push({
        id: peer.id,
        name: peer.name,
        networkUrl: peer.networkUrl,
        pageUrl: peer.pageUrl,
        category: peer.category,
        linkedPartner: peer.linkedPartner,
        bridgeReady: peer.bridgeReady,
        sharedActions: [...peer.sharedActions],
        capabilities: [...peer.capabilities],
        summary: peer.summary,
        score,
        grade: report?.grade || "N/A",
        verdict: report?.verdict || "UNPROBED",
        auditMode: cached?.mode || "unprobed",
        rankScore,
      });
    }

    results.sort((a, b) => b.rankScore - a.rankScore || a.name.localeCompare(b.name));
    return {
      ok: true,
      totalMatches: results.length,
      filtersApplied: { query: q, category: cat, minScore: floor, bridgeOnly: needBridge },
      categories: CATEGORIES.map((c) => ({ ...c })),
      peers: results,
    };
  }

  /**
   * Pure offline deterministic evaluation of a curated peer snapshot or supplied manifest + network JSON.
   * Performs zero outbound network requests.
   */
  async evaluatePeerSnapshot({ peerId = "", targetUrl = "", manifestJson = "", networkJson = "" } = {}) {
    if (manifestJson || networkJson) {
      const effectiveUrl = String(targetUrl || "https://custom-peer.example/custom_network").trim();
      const parsed = parsePeerNetworkUrl(effectiveUrl);
      if (!parsed.ok) {
        return { ok: false, reason: parsed.issues.join(" "), field: "targetUrl" };
      }
      const report = await evaluateArtifacts({
        targetUrl: effectiveUrl,
        manifestResponse: manifestJson
          ? { ok: true, status: 200, headers: { "access-control-allow-origin": "*" }, text: String(manifestJson) }
          : null,
        networkResponse: networkJson
          ? { ok: true, status: 200, headers: { "access-control-allow-origin": "*" }, text: String(networkJson) }
          : null,
        callerOrigin: "https://caller.example",
      });
      return { ok: true, mode: "custom-snapshot", report };
    }

    const peer = peerId ? findPeerById(peerId) : findPeerByUrl(targetUrl);
    if (!peer) {
      return {
        ok: false,
        reason: `Unknown peer "${peerId || targetUrl}". Pick a curated peer ID or pass manifestJson + networkJson.`,
        field: peerId ? "peerId" : "targetUrl",
      };
    }

    const cached = this.auditsByKey.get(peer.id);
    const report = cached?.report || await TrustObservatoryStore.evaluateCuratedBaseline(peer);
    return {
      ok: true,
      mode: cached?.mode || "baseline-snapshot",
      peerId: peer.id,
      report: structuredClone(report),
    };
  }

  /**
   * Build copyable JSON-LD, HTML badge, Markdown badge, and SDK guard code for a curated or active audited peer.
   */
  async buildTrustArtifacts({ peerId = "" } = {}) {
    let report = null;
    if (peerId) {
      const peer = findPeerById(peerId);
      if (!peer) {
        return { ok: false, reason: `Unknown peer ID "${peerId}".`, field: "peerId" };
      }
      const cached = this.auditsByKey.get(peer.id);
      report = cached?.report || await TrustObservatoryStore.evaluateCuratedBaseline(peer);
    } else {
      report = this.activeReport;
    }

    if (!report) {
      return { ok: false, reason: "No audited peer report is available yet.", field: "peerId" };
    }

    return {
      ok: true,
      peerBrand: report.brand,
      resolvedNetworkUrl: report.resolvedNetworkUrl,
      score: report.score,
      grade: report.grade,
      verdict: report.verdict,
      sha256Combined: report.sha256?.combined || null,
      jsonLd: buildJsonLdAttestation(report),
      badgeHtml: buildTrustBadgeHtml(report),
      badgeMarkdown: buildTrustBadgeMarkdown(report),
      sdkSnippet: buildIntegrationSnippet(report),
    };
  }

  /**
   * Reversible write: switch the active peer showcased in the workbench scorecard.
   */
  selectPeerWorkbench(peerId) {
    const peer = findPeerById(peerId);
    if (!peer) {
      return { ok: false, reason: `Unknown peer ID "${peerId}". Choose an ID from get_observatory_state.`, field: "peerId" };
    }
    this.selectedPeerId = peer.id;
    const cached = this.auditsByKey.get(peer.id);
    if (cached) {
      this.activeReport = cached.report;
    }
    this.version += 1;
    return {
      ok: true,
      version: this.version,
      selectedPeerId: this.selectedPeerId,
      brand: peer.name,
      networkUrl: peer.networkUrl,
      score: this.activeReport?.score ?? null,
      grade: this.activeReport?.grade ?? null,
      verdict: this.activeReport?.verdict ?? null,
    };
  }

  /**
   * Read-only validation check for live_probe_peer (called before confirmation dialog and execution).
   */
  checkLiveProbe({ targetUrl = "", peerId = "" } = {}) {
    let resolvedUrl = String(targetUrl ?? "").trim();
    let matchedPeer = null;
    if (peerId) {
      matchedPeer = findPeerById(peerId);
      if (!matchedPeer) {
        return { ok: false, reason: `Unknown peer ID "${peerId}".`, field: "peerId" };
      }
      if (!resolvedUrl) {
        resolvedUrl = matchedPeer.networkUrl;
      }
    }
    if (!resolvedUrl) {
      return { ok: false, reason: "Provide a targetUrl (HTTPS peer URL) or a curated peerId to probe.", field: "targetUrl" };
    }
    if (resolvedUrl.length > MAX_URL_LEN) {
      return { ok: false, reason: `Target URL must be at most ${MAX_URL_LEN} characters.`, field: "targetUrl" };
    }
    const parsed = parsePeerNetworkUrl(resolvedUrl);
    if (!parsed.ok) {
      return { ok: false, reason: parsed.issues.join(" "), field: "targetUrl" };
    }
    if (!parsed.isHttps && !parsed.isLoopback) {
      return { ok: false, reason: "Live browser probes only allow https:// origins (or loopback for local dev).", field: "targetUrl" };
    }
    const existingPin = this.pins.find((p) => p.networkUrl === resolvedUrl || p.origin === parsed.origin) || null;
    return {
      ok: true,
      targetUrl: resolvedUrl,
      origin: parsed.origin,
      manifestUrl: parsed.manifestUrl,
      peerId: matchedPeer?.id || findPeerByUrl(resolvedUrl)?.id || null,
      peerLabel: matchedPeer?.name || findPeerByUrl(resolvedUrl)?.name || parsed.hostname,
      pinnedFingerprint: existingPin?.sha256Combined || null,
    };
  }

  /**
   * Execute a live browser/Node fetch conformance probe via sdk/agentmesh-trust-sdk.mjs.
   */
  async runLiveProbe(args, { fetchImpl, callerOrigin, timeoutMs = 7000 } = {}) {
    const check = this.checkLiveProbe(args);
    if (!check.ok) {
      return check;
    }
    const report = await auditPeerSite(check.targetUrl, {
      fetchImpl,
      callerOrigin,
      timeoutMs,
      expectedFingerprint: check.pinnedFingerprint,
    });
    const key = check.peerId || report.resolvedNetworkUrl;
    this.auditsByKey.set(key, { mode: "live-fetch", report });
    if (check.peerId) {
      this.selectedPeerId = check.peerId;
    }
    this.activeReport = report;
    this.version += 1;
    const receipt = {
      type: "live-probe",
      targetUrl: check.targetUrl,
      resolvedNetworkUrl: report.resolvedNetworkUrl,
      brand: report.brand,
      score: report.score,
      grade: report.grade,
      verdict: report.verdict,
      sha256Combined: report.sha256.combined,
      driftStatus: report.drift.status,
      auditedAt: report.auditedAt,
      version: this.version,
    };
    this.lastReceipt = receipt;
    return {
      ok: true,
      mode: "live-fetch",
      version: this.version,
      receipt,
      report,
    };
  }

  /**
   * Read-only validation check for pin_verified_peer (shared by UI form, site.js dialog, and operation).
   */
  checkPinPeer({ peerId = "", trustTier = "", operatorNote = "", expectedVersion } = {}) {
    if (typeof expectedVersion !== "number" || !Number.isInteger(expectedVersion) || expectedVersion !== this.version) {
      return {
        ok: false,
        reason: `Observatory state changed (expected version ${expectedVersion}, current version is ${this.version}). Read the latest state and try again.`,
        field: "expectedVersion",
      };
    }
    const peer = findPeerById(String(peerId ?? "").trim());
    if (!peer) {
      return { ok: false, reason: `Unknown peer ID "${peerId}". Select a verified peer from the directory.`, field: "peerId" };
    }
    const tier = String(trustTier ?? "").trim();
    if (!VALID_TRUST_TIERS.has(tier)) {
      return { ok: false, reason: `Trust tier must be "verified-read" or "sandbox-review".`, field: "trustTier" };
    }
    const note = String(operatorNote ?? "").trim();
    if (note.length > MAX_NOTE_LEN) {
      return { ok: false, reason: `Operator note must be ${MAX_NOTE_LEN} characters or fewer.`, field: "operatorNote" };
    }
    const cached = this.auditsByKey.get(peer.id);
    if (!cached?.report) {
      return { ok: false, reason: `No audit report available for ${peer.name} yet.`, field: "peerId" };
    }
    if (cached.report.verdict === "BLOCKED") {
      return { ok: false, reason: `Cannot pin ${peer.name}: current verdict is BLOCKED (${cached.report.score}/100).`, field: "peerId" };
    }
    if (this.pins.length >= MAX_PINS) {
      return { ok: false, reason: `Trust Ledger is at its ${MAX_PINS}-pin limit. Revoke an unused pin first.`, field: "peerId" };
    }
    return {
      ok: true,
      peer,
      trustTier: tier,
      operatorNote: note,
      report: cached.report,
      sourceMode: cached.mode,
    };
  }

  /**
   * Irreversible operation: pin a verified peer's SHA-256 fingerprint into the Trust Ledger.
   * Private operator note & pin receipt code stay in sly_data, never leaked to external peers.
   */
  pinVerifiedPeer(args) {
    const check = this.checkPinPeer(args);
    if (!check.ok) {
      return check;
    }
    this.pinCounter += 1;
    const suffix = String(this.pinCounter).padStart(2, "0");
    const slug = check.peer.id.split("-")[0].toUpperCase().slice(0, 6);
    const pinId = `PIN-${slug}-${suffix}`;
    const pinnedAt = new Date().toISOString();
    const record = {
      pinId,
      peerId: check.peer.id,
      brand: check.report.brand,
      networkUrl: check.report.resolvedNetworkUrl,
      origin: check.report.origin,
      trustTier: check.trustTier,
      score: check.report.score,
      grade: check.report.grade,
      verdict: check.report.verdict,
      sha256Combined: check.report.sha256.combined,
      pinnedAt,
      sourceMode: check.sourceMode,
    };
    this.pins.unshift(record);
    if (check.operatorNote) {
      this.privateNotesByPinId.set(pinId, check.operatorNote);
    }
    this.version += 1;
    const receipt = {
      type: "pin-created",
      pinId,
      peerId: record.peerId,
      brand: record.brand,
      networkUrl: record.networkUrl,
      trustTier: record.trustTier,
      score: record.score,
      grade: record.grade,
      sha256Short: record.sha256Combined ? record.sha256Combined.slice(0, 16) : null,
      pinnedAt,
      version: this.version,
    };
    this.lastReceipt = receipt;
    return {
      ok: true,
      version: this.version,
      pin: { ...record },
      receipt,
      sly_data: {
        trust_pin_receipt: `${pinId} (${record.brand} @ ${record.trustTier})`,
        pin_fingerprint_sha256: record.sha256Combined,
      },
    };
  }

  /**
   * Read-only validation check for revoke_pinned_peer.
   */
  checkRevokePin({ pinId = "", expectedVersion } = {}) {
    if (typeof expectedVersion !== "number" || !Number.isInteger(expectedVersion) || expectedVersion !== this.version) {
      return {
        ok: false,
        reason: `Observatory state changed (expected version ${expectedVersion}, current version is ${this.version}). Read the latest state and try again.`,
        field: "expectedVersion",
      };
    }
    const id = String(pinId ?? "").trim();
    if (!id) {
      return { ok: false, reason: "Provide the pinId of the pinned peer to revoke.", field: "pinId" };
    }
    const index = this.pins.findIndex((p) => p.pinId === id);
    if (index === -1) {
      return { ok: false, reason: `No active Trust Ledger pin found with ID "${id}".`, field: "pinId" };
    }
    return {
      ok: true,
      index,
      pin: { ...this.pins[index] },
    };
  }

  /**
   * Irreversible operation: revoke an active Trust Ledger pin.
   */
  revokePinnedPeer(args) {
    const check = this.checkRevokePin(args);
    if (!check.ok) {
      return check;
    }
    this.pins.splice(check.index, 1);
    this.privateNotesByPinId.delete(check.pin.pinId);
    this.version += 1;
    const receipt = {
      type: "pin-revoked",
      pinId: check.pin.pinId,
      brand: check.pin.brand,
      networkUrl: check.pin.networkUrl,
      revokedAt: new Date().toISOString(),
      version: this.version,
    };
    this.lastReceipt = receipt;
    return {
      ok: true,
      version: this.version,
      revoked: check.pin,
      receipt,
    };
  }
}

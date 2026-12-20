// Registers AgentMesh Trust's 8 grounded site actions with the browser runtime.
// Must import ./js/observatory-page.js by the exact same URL index.html uses (no query string).
import { App } from "./js/observatory-page.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getObservatoryStateAction());
    actions.register(SiteActions.discoverPeersAction());
    actions.register(SiteActions.evaluatePeerSnapshotAction());
    actions.register(SiteActions.buildTrustArtifactsAction());
    actions.register(SiteActions.selectPeerWorkbenchAction());
    actions.register(SiteActions.liveProbePeerAction());
    actions.register(SiteActions.pinVerifiedPeerAction());
    actions.register(SiteActions.revokePinnedPeerAction());
  }

  static getObservatoryStateAction() {
    return {
      name: "get_observatory_state",
      description: "Read the curated Open Agentic Web peer directory, active scorecard summary, current Trust Ledger version, active pins, 12-check rubric metadata, and linked partner URLs. Changes nothing. Call before answering about peers, scores, or Trust Ledger state, and again in any turn that pins or revokes.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: async () => {
        await App.page.readyPromise;
        return App.page.getState();
      },
    };
  }

  static discoverPeersAction() {
    return {
      name: "discover_peers",
      description: "Search and rank curated Open Agentic Web peers by keyword, category, minimum conformance score, or action-bridge support. Changes nothing on the page. Call when the visitor asks to find or compare peers by capability.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          query: {
            type: "string",
            maxLength: 100,
            description: "Keyword to match against peer names, summaries, capabilities, or bridge actions.",
          },
          category: {
            type: "string",
            enum: ["all", "security-trust", "registry-data", "civic-safety", "dev-governance"],
            description: "Directory category filter.",
          },
          minScore: {
            type: "integer",
            minimum: 0,
            maximum: 100,
            description: "Minimum 0-100 conformance score.",
          },
          bridgeOnly: {
            type: "boolean",
            description: "Set true to require a verified cross-origin action bridge.",
          },
        },
      },
      execute: async (args) => {
        await App.page.readyPromise;
        return App.page.discoverPeers(args || {});
      },
    };
  }

  static evaluatePeerSnapshotAction() {
    return {
      name: "evaluate_peer_snapshot",
      description: "Run the deterministic 12-check MVP 0.3 SDK rubric (0-100 score, grade, verdict, SHA-256 digest, sly_data boundary, prompt-safety scan) offline on a curated peerId or supplied manifestJson and networkJson without contacting any external host. Changes nothing.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          peerId: {
            type: "string",
            enum: App.page.catalogIds(),
            description: "Curated peer ID from website_get_observatory_state.",
          },
          targetUrl: {
            type: "string",
            maxLength: 300,
            description: "Peer network URL when evaluating supplied manifestJson/networkJson.",
          },
          manifestJson: {
            type: "string",
            maxLength: 16000,
            description: "Optional raw agent-manifest.json string to audit offline.",
          },
          networkJson: {
            type: "string",
            maxLength: 24000,
            description: "Optional raw .network.json string to audit offline.",
          },
        },
      },
      execute: async (args) => App.page.evaluatePeerSnapshot(args || {}),
    };
  }

  static buildTrustArtifactsAction() {
    return {
      name: "build_trust_artifacts",
      description: "Generate a copyable Schema.org/AgentFacts JSON-LD attestation, zero-script HTML trust badge, Markdown verification summary, and agentmesh-trust-sdk.mjs guard snippet for a curated peerId or the currently active audited peer. Changes nothing.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          peerId: {
            type: "string",
            enum: App.page.catalogIds(),
            description: "Optional curated peer ID; omit to use the currently active audited peer.",
          },
        },
      },
      execute: async (args) => App.page.buildTrustArtifacts(args || {}),
    };
  }

  static selectPeerWorkbenchAction() {
    return {
      name: "select_peer_workbench",
      description: "Call it only when the visitor asks, with a peerId from website_get_observatory_state. Switches the active peer highlighted in the visible Observatory scorecard and artifact generator, incrementing version. Does not fetch external URLs or create Trust Ledger pins.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["peerId"],
        properties: {
          peerId: {
            type: "string",
            enum: App.page.catalogIds(),
            description: "Curated peer ID from website_get_observatory_state.",
          },
        },
      },
      execute: async (args) => {
        await App.page.readyPromise;
        return App.page.selectPeerWorkbench(args.peerId);
      },
    };
  }

  static liveProbePeerAction() {
    return {
      name: "live_probe_peer",
      description: "Perform a live cross-origin browser fetch conformance audit of a peer HTTPS URL (agent-manifest.json, .network.json, CORS, sly_data, instruction safety, and SHA-256 digest) and update the Observatory scorecard. Ask for the HTTPS URL or curated peerId if missing. The browser asks the visitor to confirm the destination origin before any network contact.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["targetUrl"],
        properties: {
          targetUrl: {
            type: "string",
            minLength: 8,
            maxLength: 300,
            description: "Full HTTPS peer site or network URL to probe live.",
          },
          peerId: {
            type: "string",
            enum: App.page.catalogIds(),
            description: "Optional curated peer ID matching targetUrl.",
          },
        },
      },
      execute: async (args) => App.page.runLiveProbe(args),
    };
  }

  static pinVerifiedPeerAction() {
    return {
      name: "pin_verified_peer",
      description: "Pin a curated peer's verified SHA-256 manifest and network fingerprint into the Trust Ledger. First ask which peer and trustTier (verified-read or sandbox-review). In the same turn, call website_get_observatory_state first to read the current version for expectedVersion; earlier turn results are not kept. The browser asks the visitor to confirm. Stores receipt privately in sly_data.",
      effect: "irreversible",
      slyData: {
        reads: [],
        writes: ["trust_pin_receipt", "pin_fingerprint_sha256"],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["peerId", "trustTier", "expectedVersion"],
        properties: {
          peerId: {
            type: "string",
            enum: App.page.catalogIds(),
            description: "Curated peer ID from website_get_observatory_state.",
          },
          trustTier: {
            type: "string",
            enum: ["verified-read", "sandbox-review"],
            description: "Trust policy tier chosen by the visitor.",
          },
          operatorNote: {
            type: "string",
            maxLength: 180,
            description: "Optional private browser-local operator note (never sent to external peers).",
          },
          expectedVersion: {
            type: "integer",
            minimum: 1,
            description: "Latest version from website_get_observatory_state or select_peer_workbench in this turn.",
          },
        },
      },
      execute: async (args) => {
        await App.page.readyPromise;
        return App.page.pinVerifiedPeer(args);
      },
    };
  }

  static revokePinnedPeerAction() {
    return {
      name: "revoke_pinned_peer",
      description: "Permanently revoke an active Trust Ledger pin by pinId. In the same turn, call website_get_observatory_state first to read the exact pinId and current version for expectedVersion; earlier turn results are not kept. The browser asks the visitor to confirm.",
      effect: "irreversible",
      slyData: {
        reads: ["trust_pin_receipt"],
        writes: [],
      },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["pinId", "expectedVersion"],
        properties: {
          pinId: {
            type: "string",
            minLength: 4,
            maxLength: 40,
            description: "Active pinId from website_get_observatory_state.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 1,
            description: "Latest version from website_get_observatory_state in this turn.",
          },
        },
      },
      execute: async (args) => {
        await App.page.readyPromise;
        return App.page.revokePinnedPeer(args);
      },
    };
  }
}

export const registerActions = SiteActions.registerActions;

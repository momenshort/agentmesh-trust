// Public read-only actions AgentMesh Trust shares with any calling Open Agentic Website.
// Runs inside a hidden frame on this site's origin with a fresh store (zero page DOM or visitor notes).
import { PEER_IDS } from "../js/peer-directory.js";
import { TrustObservatoryStore } from "../js/trust-store.js";

class BridgeActions {
  static EVERY_SITE = ["*"];
  static storePromise = null;

  static async getStore() {
    if (!BridgeActions.storePromise) {
      BridgeActions.storePromise = (async () => {
        const store = new TrustObservatoryStore();
        await store.init();
        return store;
      })();
    }
    return BridgeActions.storePromise;
  }

  static registerActions(actions) {
    actions.register({
      name: "get_observatory_state",
      description: "Read AgentMesh Trust's public curated Open Agentic Web peer directory, 12-check rubric metadata, SDK version, and linked partner URLs. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: async () => {
        const store = await BridgeActions.getStore();
        const state = store.getPublicState();
        // Exclude tab-local pin mutations from cross-origin public snapshot
        return {
          sdkVersion: state.sdkVersion,
          specProfile: state.specProfile,
          directoryCount: state.directoryCount,
          directory: state.directory,
          linkedPartners: state.linkedPartners,
          rubricChecks: state.rubricChecks,
          pageFacts: state.pageFacts,
        };
      },
    });

    actions.register({
      name: "discover_peers",
      description: "Search and rank curated Open Agentic Web peers by keyword, category, minimum conformance score, or action-bridge support. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          query: { type: "string", maxLength: 100, description: "Capability or keyword query." },
          category: {
            type: "string",
            enum: ["all", "security-trust", "registry-data", "civic-safety", "dev-governance"],
            description: "Directory category filter.",
          },
          minScore: { type: "integer", minimum: 0, maximum: 100, description: "Minimum 0-100 score." },
          bridgeOnly: { type: "boolean", description: "Require verified action bridge." },
        },
      },
      execute: async (args) => {
        const store = await BridgeActions.getStore();
        return store.discoverPeers(args || {});
      },
    });

    actions.register({
      name: "evaluate_peer_snapshot",
      description: "Run AgentMesh Trust's deterministic 12-check MVP 0.3 conformance rubric offline on a curated peerId or supplied manifestJson and networkJson. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          peerId: { type: "string", enum: [...PEER_IDS], description: "Curated peer ID." },
          targetUrl: { type: "string", maxLength: 300, description: "Target peer URL." },
          manifestJson: { type: "string", maxLength: 16000, description: "Optional raw agent-manifest.json text." },
          networkJson: { type: "string", maxLength: 24000, description: "Optional raw .network.json text." },
        },
      },
      execute: async (args) => {
        const store = await BridgeActions.getStore();
        return store.evaluatePeerSnapshot(args || {});
      },
    });

    actions.register({
      name: "build_trust_artifacts",
      description: "Generate a copyable JSON-LD attestation, HTML trust badge, Markdown summary, and agentmesh-trust-sdk.mjs guard snippet for a curated peerId. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          peerId: { type: "string", enum: [...PEER_IDS], description: "Curated peer ID." },
        },
      },
      execute: async (args) => {
        const store = await BridgeActions.getStore();
        return store.buildTrustArtifacts(args || {});
      },
    });
  }
}

export const registerActions = BridgeActions.registerActions;

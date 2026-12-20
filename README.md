# AgentMesh Trust — Open Agentic Discovery, Live Peer Verifier & Reusable Conformance SDK

**AgentMesh Trust** is a browser-native Open Agentic Web discovery observatory, live protocol conformance auditor, and reusable zero-dependency ESM trust SDK built to the **Worldwide Agentic Web MVP Profile 0.3** specification.

As websites begin publishing multi-agent networks that delegate tasks across origins, callers face a foundational infrastructure question: *how does an agent (or developer) discover capable peers, verify their CORS/manifest/privacy boundaries before contacting them, detect 1-byte tampering, and enforce fail-closed trust policies without a centralized gatekeeper?*

**AgentMesh Trust** solves this with zero backend servers, zero build-step bloat, and zero required API keys for core verification:

- **Zero-Key Live Browser Observatory:** Search and rank curated Open Agentic Web peers, run real browser-side `fetch()` audits against any HTTPS peer URL (`agent-manifest.json`, `.network.json`, `links.json`, `bridge/action-bridge.html`), compute deterministic `0–100` Trust & Conformance Scores across 12 MVP 0.3 checks, pin Web Crypto SHA-256 digests in the Trust Ledger, and copy Schema.org/AgentFacts JSON-LD attestations, zero-script HTML badges, and Markdown reports.
- **Reusable Zero-Dependency ESM SDK (`sdk/agentmesh-trust-sdk.mjs`):** Drop a single pure-ESM module (works identically in browsers and Node.js 22+) into any Open Agentic Website or CI pipeline to enforce `assertPeerSafeForDelegation()` fail-closed gating, SHA-256 artifact drift checks, wildcard `sly_data` rejection, and static indirect prompt-injection / BiDi Trojan scanning.
- **4-Agent Browser Network (`agentmesh_trust`):** Connect any Bring-Your-Own-Key (BYOK) LLM provider (Mozilla Otari, OpenRouter, OpenAI, Anthropic, Gemini, or local Ollama) to interact with 4 specialized Neuro SAN agents backed by 8 grounded site actions, human-owned `<dialog>` confirmations, and live cross-origin composition with 3 verified peer websites.

---

## Multi-Agent Network Architecture (`agentmesh_trust`)

- **Network URL (once hosted):** `https://<your-host>/agentmesh_trust` (resolved from `agent-manifest.json` + network name `agentmesh_trust`).
- **Agents (4):**
  1. `trust_orchestrator` *(Front Agent)* — Coordinates peer discovery, conformance lookups, workbench selection, specialist handoffs, and cross-origin peer consultations. Holds **zero irreversible tools** and enforces `allow.to_downstream.sly_data: false` and `allow.to_upstream.sly_data: ["trust_pin_receipt", "pin_fingerprint_sha256"]`.
  2. `peer_discovery_specialist` — Searches, filters, and ranks curated Open Agentic Web peers by capability, category, conformance score, and action-bridge readiness.
  3. `conformance_auditor_specialist` — Runs deterministic 12-check offline snapshot audits, human-confirmed live browser HTTPS probes, and JSON-LD / HTML badge / Markdown / SDK code generation.
  4. `trust_ledger_steward` — Dedicated commit specialist holding exclusive custody of irreversible SHA-256 Trust Ledger pins (`website_pin_verified_peer`) and permanent pin revocations (`website_revoke_pinned_peer`) behind human confirmation dialogs and optimistic `expectedVersion` checks.
- **Site Actions (`site-actions.js`, 8 actions):**
  - `get_observatory_state` (`read`, also shared publicly via `bridge/bridge-actions.js`)
  - `discover_peers` (`read`, also shared publicly via `bridge/bridge-actions.js`)
  - `evaluate_peer_snapshot` (`read`, also shared publicly via `bridge/bridge-actions.js`)
  - `build_trust_artifacts` (`read`, also shared publicly via `bridge/bridge-actions.js`)
  - `select_peer_workbench` (`write`, local-only — switches visible scorecard peer)
  - `live_probe_peer` (`irreversible`, local-only — asks visitor to confirm exact destination origin before any browser `fetch()`)
  - `pin_verified_peer` (`irreversible`, local-only — locks SHA-256 digest with optimistic `expectedVersion`, stores receipt & digest in private `sly_data`)
  - `revoke_pinned_peer` (`irreversible`, local-only — permanently removes a Trust Ledger pin after `expectedVersion` verification)

---

## Reusable Zero-Dependency SDK (`sdk/agentmesh-trust-sdk.mjs`)

Any Open Agentic Website or Node 22+ project can import `sdk/agentmesh-trust-sdk.mjs` directly with zero npm dependencies:

```js
import {
  auditPeerSite,
  assertPeerSafeForDelegation,
  buildJsonLdAttestation,
  buildTrustBadgeHtml,
} from "./sdk/agentmesh-trust-sdk.mjs";

// Fail-closed 1-line delegation guard before contacting any peer network
const { allowed, report } = await assertPeerSafeForDelegation(
  "https://montbaga.github.io/agent-customs/agent_customs",
  {
    minScore: 85,
    requireClosedPeerPolicy: true,
    requireBridge: true,
    // Optional: lock SHA-256 fingerprint to fail closed on 1-byte tampering
    // expectedFingerprint: "6eacc203d3b94675...",
  },
);

console.log(allowed, report.verdict, report.score, report.grade, report.sha256.combined);
const jsonLd = buildJsonLdAttestation(report);
const badgeHtml = buildTrustBadgeHtml(report);
```

### 12 Deterministic Checks (0–100 Score, Mapped to MVP Profile 0.3)
| Code | Spec | Weight | What It Verifies |
| --- | --- | --- | --- |
| `S1` | §3.2, §3.3 | 8 | HTTPS transport & canonical peer network URL |
| `M1` | §3.3 | 10 | `agent-manifest.json` HTTP 200 & JSON object schema *(critical)* |
| `M2` | §3.2, §3.3 | 10 | Cross-origin browser readability (`Access-Control-Allow-Origin`) *(critical)* |
| `M3` | §3.2, §3.3 | 8 | Exact `networks[]` match with `front_man` & `hocon` |
| `M4` | §3.3, §4 | 6 | Non-mock pluggable inference router (BYOK or publisher-funded) |
| `M5` | §3.3, §5 | 8 | Closed peer policy (`peer_policy.mode: "closed"`) & `allowed_peers` |
| `N1` | §3.3 | 10 | Resolved `.network.json` HTTP 200, CORS & valid JSON *(critical)* |
| `N2` | §2, §2.2, §4 | 10 | Data-only hygiene: zero `${...}`, `demo_mode`, local paths, or leaked API keys *(critical)* |
| `N3` | §2.1, §3.1 | 8 | Unique agent names, LLM definitions, and `front_man` instructions |
| `N4` | §2.1, §5 | 8 | Deny-by-default `sly_data` boundary (forbids `true` or `"*"`) *(critical)* |
| `N5` | §5 | 6 | Static indirect prompt-injection, credential-elicitation & BiDi Trojan scan *(critical)* |
| `B1` | §3.2, §3.3 | 8 | Same-origin `actions.bridge` reachability & framing compatibility |

---

## Linked Sites (Cross-Origin Composition)

AgentMesh Trust enforces `"peer_policy": { "mode": "closed" }` and links to three live, CORS-enabled Open Agentic Web peers in `allowed_peers`:

1. **Agent Customs** — `https://montbaga.github.io/agent-customs/agent_customs` (`https://montbaga.github.io`)
   - Consulted for second-opinion passport control and instruction-injection screening.
2. **Pricing Beacon** — `https://pricing-beacon-hub.github.io/pricing_beacon` (`https://pricing-beacon-hub.github.io`)
   - Consulted for verified AI model rate cards and cloud compute cost quotes.
3. **CivicMesh Relief** — `https://momenshort.github.io/civicmesh-relief/civicmesh_relief` (`https://momenshort.github.io`)
   - Consulted to demonstrate live cross-origin interoperability with an operational community resilience agent network.

**Consent & Privacy Guarantees:**
- Before contacting any linked peer, the runtime renders a **Consent Card** showing the partner label, host, and first 140 characters of the request. Nothing is sent until the visitor clicks **Allow** or **Always allow** (which remembers approval for that host until page reload).
- The assistant is instructed never to place names, emails, phone numbers, keys, or private notes in peer requests, and `allow.to_downstream.sly_data` is set to `false`. Because the runtime does not redact arbitrary free-text prompts, visitors always inspect the request text on the Consent Card before allowing.
- Each peer's network executes locally in this browser tab on the visitor's active LLM router, model, and step limit, using only the read actions that peer's own bridge exposes. Actual token cost is higher than the card's request-only estimate.
- **Visitor data disclosure:** When chatting with the assistant, your messages and the page data it reads are sent only to the LLM provider you configure in **⚙ AI model settings**. When testing locally with your own key, use a key with a low spending limit, then select **Delete setup** under **Advanced settings (optional)** and close the tab when done.

**Calling AgentMesh Trust from Another Agent Website:**
- Other Open Agentic Websites can invoke `agentmesh_trust` via its published `agent-manifest.json`, `agentmesh_trust.network.json`, and `bridge/action-bridge.html`.
- `bridge/bridge-actions.js` shares four public read-only trust & discovery actions (`get_observatory_state`, `discover_peers`, `evaluate_peer_snapshot`, `build_trust_artifacts`) with `callerOrigins: ["*"]`. Tab-local Trust Ledger pins and private operator notes never leave the visitor's browser. A calling site's visitor will also see a Consent Card if `trust_orchestrator` consults any of its three linked peers.

---

## Project Layout

```text
hackathons/open-agentic-web-trustmesh/
├── index.html                    # Dark-glass Observatory UI, Workspace Tabs & always-visible #assistant mount
├── spec-rubric.html              # Public 12-check MVP 0.3 rubric & security charter page
├── styles.css                    # Dark-glass obsidian editorial stylesheet, @container tables & dark #agent-app theme
├── favicon.svg                   # AgentMesh Trust geometric shield emblem
├── _headers                      # Static hosting CORS headers + sandbox-worker CSP
├── sdk/
│   └── agentmesh-trust-sdk.mjs   # Zero-dependency reusable ESM verifier, drift detector & delegation guard
├── js/
│   ├── peer-directory.js         # Curated live verified Open Agentic Web peer registry & rubric metadata
│   ├── trust-store.js            # Pure domain store: discovery ranking, live probing, SHA-256 Trust Ledger & versioning
│   └── observatory-page.js       # Shared App.page controller & Trusted-Types-safe DOM renderer (zero innerHTML)
├── site-actions.js               # Registers all 8 grounded site actions with JSON Schemas & slyData rules
├── site.js                       # Boots unchanged runtime/, custom <dialog> confirmations, consent focus & trace mirror
├── agentmesh_trust.hocon         # 4-agent Neuro SAN HOCON source of truth
├── agentmesh_trust.network.json  # Generated portable JSON network definition (build_network.mjs)
├── agent-manifest.json           # Open Agentic Web MVP 0.3 site manifest
├── links.json                    # Published peer-network link map
├── agent-mcp.json                # Generated discovery metadata
├── .well-known/
│   ├── nsdeploy.json             # Generated linking discovery file
│   └── nsdeploy-agent.json       # Generated agent-mcp discovery file
├── bridge/
│   ├── action-bridge.html        # Generated cross-origin hidden-frame bridge
│   ├── agent-manifest.json       # Generated bridge manifest pointing to bridge-actions.js
│   └── bridge-actions.js         # 4 public read-only trust actions shared with callerOrigins: ["*"]
├── runtime/                      # Official Open Agentic Web reference browser runtime (unchanged)
├── tests/
│   ├── sdk.test.mjs              # Unit tests for sdk/agentmesh-trust-sdk.mjs (8 tests)
│   ├── trust_store.test.mjs      # Unit tests for TrustObservatoryStore (5 tests)
│   └── agentified.test.mjs       # Full runtime & multi-agent integration suite (11 tests)
├── README.md                     # This guide
└── DEVPOST_SUBMISSION.md         # Devpost entry narrative & <2:00 demo video shot-list
```

---

## Local Run, Testing & Conformance Verification

Requires **Node.js 22+** (zero `npm install` needed). Run from the repository root:

1. **Validate network & generated files (`0 errors, 0 warnings`):**
   ```shell
   node workdirs/specs/agentic-web/skills/agentify-website/scripts/build_network.mjs \
     hackathons/open-agentic-web-trustmesh/agentmesh_trust.hocon \
     --manifest hackathons/open-agentic-web-trustmesh/agent-manifest.json --check
   ```

2. **Run all 24 automated SDK, store, and runtime integration tests:**
   ```shell
   node --test "hackathons/open-agentic-web-trustmesh/tests/*.test.mjs"
   ```

3. **Serve locally with full CORS & bridge headers:**
   ```shell
   node workdirs/specs/agentic-web/skills/agentify-website/scripts/serve_site.mjs \
     hackathons/open-agentic-web-trustmesh --port 8092
   ```
   Open `http://127.0.0.1:8092/` in your browser.

4. **Verify cross-origin partner callability (`check_partner.mjs`):**
   ```shell
   node workdirs/specs/agentic-web/skills/agentify-website/scripts/check_partner.mjs \
     http://127.0.0.1:8092/agentmesh_trust
   ```

5. **Run the official Stage 1 Conformance Checker (files + real headless Chrome):**
   ```shell
   node workdirs/specs/agentic-web/conformance/check_site.mjs \
     http://127.0.0.1:8092/ --local-site --scripted-only
   ```
   *(Set `CONFORMANCE_OTARI_API_KEY` and omit `--scripted-only` to also run the live provider model request.)*

---

## Static Hosting Headers

Deploy directly to GitHub Pages, Cloudflare Pages, Netlify, or any static HTTPS host. Serve `agent-manifest.json`, `agentmesh_trust.network.json`, `links.json`, `agent-mcp.json`, `.well-known/nsdeploy.json`, `.well-known/nsdeploy-agent.json`, and `sdk/agentmesh-trust-sdk.mjs` with `Access-Control-Allow-Origin: *`, do not set `X-Frame-Options` or restrictive `frame-ancestors` on `bridge/`, and serve `runtime/sandbox-worker.js` with `Content-Security-Policy: default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'` (pre-configured in `_headers`).

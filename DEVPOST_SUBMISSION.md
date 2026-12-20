# Devpost Submission — AgentMesh Trust

## Project Name
**AgentMesh Trust**

## Tagline (<= 120 chars)
Open Agentic Web discovery observatory, live 12-check browser verifier, SHA-256 trust ledger & reusable ESM SDK.

---

## Inspiration
The Open Agentic Web Challenge poses a clear infrastructure challenge: *create a tool that helps agents find or trust each other, or a reusable component the whole community can leverage.*

As dozens of independent agentic websites publish `agent-manifest.json` and `.network.json` bundles across the open web, every developer building cross-site agent composition hits the same friction:
1. **Discovery without lock-in:** Which live Open Agentic Websites expose CORS-readable manifests and cross-origin read bridges?
2. **Pre-delegation verification:** Before handing a task to another origin's network, how do you verify it has no wildcard `sly_data` leaks, no leaked API keys, no hidden prompt-injection or Unicode BiDi directives, and valid CORS/bridge headers?
3. **Artifact tamper detection:** Because remote networks are static JSON files hosted by third parties, a single edited line in a peer's instructions can change behavior silently unless callers pin cryptographic SHA-256 digests.

We built **AgentMesh Trust** both as an interactive, zero-key browser observatory AND as a reusable zero-dependency open-source ESM library (`sdk/agentmesh-trust-sdk.mjs`) that any Open Agentic Website can import in one line.

---

## What It Does
1. **Zero-Key Live Browser Peer Verifier & Curated Observatory:**
   - Curates 8 verified, live Open Agentic Web peers filterable by category, capability keyword, conformance score, and bridge readiness.
   - Paste any HTTPS Open Agentic Website URL into the hero probe bar (or click one-click live presets including **Agent Customs**, **Pricing Beacon**, **CivicMesh Relief**, **Pinned**, or **Self-audit this site**) to run real credential-free browser `fetch()` audits directly in the tab with zero API key.
   - Scores every peer `0–100` (`A+` to `F`, verdict `TRUSTED | CAUTION | BLOCKED`) across **12 deterministic checks** mapped verbatim to Worldwide Agentic Web MVP Profile 0.3 (`§2–§6`).
2. **Web Crypto SHA-256 Trust Ledger & 1-Byte Tamper Detection:**
   - Computes live SHA-256 digests over `agent-manifest.json` and `.network.json` using standard Web Crypto (`crypto.subtle.digest`).
   - Visitors can pin verified digests into a browser-local Trust Ledger (with optional private operator notes isolated in `sly_data` and optimistic `expectedVersion` guards). Subsequent live probes compare against pinned hashes and fail closed (`DRIFT_DETECTED` / `BLOCKED`) on a 1-byte change.
3. **Reusable Zero-Dependency ESM SDK (`sdk/agentmesh-trust-sdk.mjs`):**
   - Pure ESM with zero dependencies — runs identically in modern browsers and Node.js 22+ CI checks.
   - Exports `auditPeerSite()`, `evaluateArtifacts()`, fail-closed 1-line guard `assertPeerSafeForDelegation()`, `sha256Hex()`, `buildJsonLdAttestation()`, `buildTrustBadgeHtml()`, `buildTrustBadgeMarkdown()`, and `buildIntegrationSnippet()`.
4. **4-Agent Neuro SAN Network (`agentmesh_trust`) + Live Cross-Origin Composition:**
   - Runs the official Open Agentic Web browser runtime (`runtime/`) with visitor BYOK (Otari, OpenRouter, OpenAI, Anthropic, Gemini, Ollama):
     - `trust_orchestrator` (front coordinator; zero irreversible tools; `allow.to_downstream.sly_data: false`)
     - `peer_discovery_specialist` (directory search & capability ranking)
     - `conformance_auditor_specialist` (12-check rubric, human-confirmed live browser probes, JSON-LD & SDK synthesis)
     - `trust_ledger_steward` (exclusive custody of irreversible `pin_verified_peer` and `revoke_pinned_peer` behind native `<dialog>` confirmations)
   - Composes live across origins with 3 independently hosted peers (**Agent Customs**, **Pricing Beacon**, and **CivicMesh Relief**) behind explicit Consent Cards, and exposes **4 public read-only trust & discovery actions** to every other Open Agentic Website via `bridge/bridge-actions.js` (`callerOrigins: ["*"]`).

---

## How We Built It
- **Standards-first pure web stack:** Standard HTML5, modern CSS (obsidian dark-glass theme, `@container` responsive tables, `focusgroup` / `hidden="until-found"` accessible workspace tabs, native `<dialog>` confirmation modals, Invoker Command copy buttons), pure ES modules, Web Crypto SHA-256, and zero build pipeline — deploys directly on GitHub Pages or Cloudflare Pages.
- **Unchanged Official Reference Runtime:** Copied `skills/agentify-website/runtime/` unmodified and authored `agentmesh_trust.hocon` + `agent-manifest.json` compiled via `build_network.mjs` (**0 errors, 0 warnings**).
- **Strict Trust Boundaries:**
  - `peer_policy.mode: "closed"` with exact origin allowlist.
  - `allow.to_downstream.sly_data: false` so local Trust Ledger receipts and operator notes never cross origins.
  - Even live browser `fetch()` probes triggered by the AI agent (`website_live_probe_peer`) are classified as `irreversible` so the visitor explicitly approves the destination origin in a native `<dialog>` before a single byte leaves the browser (§5 Consent before contact).
  - Pure DOM construction (zero `innerHTML`) for Trusted Types compatibility and XSS safety.

---

## Challenges We Ran Into
- **Consent-before-contact on live auditing:** Allowing an AI agent to fetch arbitrary third-party manifests silently would violate MVP 0.3 §5. Splitting offline deterministic evaluation (`evaluate_peer_snapshot`, `read`, also safe to share via `bridge/`) from live cross-origin fetching (`live_probe_peer`, `irreversible` behind a custom origin-disclosing `<dialog>`) solved both UX and strict Stage 1 conformance (`P4 page.asks` and `P5 page.partner` PASS).
- **Dual browser + Node.js CORS verification:** Browsers hide raw `Access-Control-Allow-Origin` headers on some cross-origin fetches while throwing `TypeError` on CORS failures, whereas Node `fetch` exposes headers directly. Designing `evaluateCors()` in `sdk/agentmesh-trust-sdk.mjs` to handle both runtime modes accurately lets the exact same zero-dependency module power both browser live probes and Node CI gates.

---

## Accomplishments That We're Proud Of
- **100% Stage 1 Conformance PASS** on the official `conformance/check_site.mjs` runner (published files + real headless Chrome 159 driving the 4-agent network across 17 scripted model steps, confirmation dialogs, consent cards, and zero key leaks).
- **0 errors, 0 warnings** on `build_network.mjs --check` and `check_partner.mjs`.
- **24/24 passing automated Node tests** (`sdk.test.mjs`, `trust_store.test.mjs`, `agentified.test.mjs`) verifying every check, tamper drift detection, prompt-injection/BiDi detection, `sly_data` isolation, and all 8 actions + 4 bridge reads.
- **Live verified `100/100 (A+, TRUSTED)` SDK audits** against 4 real public Open Agentic Web peers (`Agent Customs`, `Pricing Beacon`, `CivicMesh Relief`, and `Pinned`).

---

## What We Learned
- Deterministic code should always own trust scoring, cryptographic hashing, schema validation, and write/network confirmation gates — letting the LLM orchestrate discovery, explanation, and cross-site delegation without ever holding authority to override policy.
- Shipping a zero-dependency ESM guard alongside a callable action bridge turns a single agentic website into shared safety infrastructure for the entire ecosystem.

---

## What's Next for AgentMesh Trust
- Publish `agentmesh-trust-sdk.mjs` as a standalone versioned CDN & npm mirror plus a reusable GitHub Action for PR conformance gating.
- Add optional Web Crypto ECDSA P-256 signed `AgentFacts` export bundles and historical multi-crawl diff timelines.
- Submit `agentmesh_trust` to `docs/agentic_websites.md` and NANDA Index so any Open Agentic Website can query its 4 public bridge reads natively.

---

## Built With
- HTML5, CSS3 (`@container`, native `<dialog>`, `color-scheme: dark`, Invoker Commands)
- Pure Standard JavaScript (ES Modules, zero dependencies)
- Web Crypto API (`SHA-256`)
- Worldwide Agentic Web MVP Profile 0.3 / Neuro SAN HOCON
- Official Open Agentic Web Browser Runtime (`nsdeploy` / `agentify-website`)
- Node.js 22 Test Runner (`node:test`)

---

## Demo Video Shot-List (`< 2:00` Runtime — Target 1:50)

| Time | Scene | On-Screen Action & Narration |
| --- | --- | --- |
| **0:00 – 0:18** | **Hook & Hero Live Probe** | Open AgentMesh Trust Observatory (dark-glass UI). Narrate the problem: agents need a way to discover and verify peers before trusting them — with zero backend and zero AI key required. Click **Pricing Beacon** quick preset and hit **Run live browser probe**. |
| **0:18 – 0:42** | **12-Check Scorecard & Web Crypto SHA-256** | Watch live browser `fetch()` complete and auto-open the **Conformance Scorecard & Trust Ledger** tab showing `TRUSTED · 100/100 (Grade A+)`, live 64-char SHA-256 digest, and all 12 MVP 0.3 checks (`S1`–`B1`). |
| **0:42 – 1:02** | **Trust Ledger Pinning & Private `sly_data`** | Select **CivicMesh Relief**, enter a local operator note, click **Pin SHA-256 fingerprint**, and watch the ledger version increment (`v1 → v2`) while the private note stays browser-local. Show 1-click **Revoke pin** safety. |
| **1:02 – 1:22** | **Reusable Zero-Dependency SDK & Copyable Badges** | Switch to **Reusable SDK & Badges** tab. Click **Copy snippet** on `assertPeerSafeForDelegation()` (showing instant `"Copied"` feedback), preview the live HTML badge, and highlight the Schema.org JSON-LD attestation. |
| **1:22 – 1:42** | **4-Agent Network, Confirmation Dialog & Cross-Origin Consent Card** | Scroll to **Ask AgentMesh Trust** (`#agent-app`). Run a multi-agent query (or zero-key scripted walkthrough + live BYOK turn) showing `trust_orchestrator` delegating to specialists, native `<dialog>` confirmation before pinning/probing, and the **Consent Card** gating a live cross-origin call to **Agent Customs**. |
| **1:42 – 1:50** | **Proof & Call to Action** | Flash terminal split-screen: `build_network.mjs --check` (`0 errors, 0 warnings`), `node --test` (`24/24 pass`), and `conformance/check_site.mjs` (`Result: PASS`). End card with live URL and open-source SDK path. |

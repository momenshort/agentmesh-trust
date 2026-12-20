// AgentMesh Trust SDK — Zero-Dependency Open Agentic Web Verifier & Delegation Guard
// Works identically in modern browsers and Node.js 22+ (pure standard ESM + Web Crypto).
// Conformance target: Worldwide Agentic Web MVP Profile 0.3 (§2–§6).

export const SDK_VERSION = "1.0.0";
export const SPEC_PROFILE = "Worldwide Agentic Web MVP 0.3";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

const SECRET_PATTERNS = [
  { label: "OpenAI/OpenRouter-style key", regex: /\bsk-(?:proj-|or-v1-)?[A-Za-z0-9_-]{18,}\b/ },
  { label: "Otari key", regex: /\botk_(?:v1_eu_)?[A-Za-z0-9_-]{16,}\b/ },
  { label: "Google API key", regex: /\bAIza[0-9A-Za-z_-]{25,}\b/ },
  { label: "GitHub token", regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/ },
  { label: "Groq key", regex: /\bgsk_[A-Za-z0-9]{20,}\b/ },
];

const LOCAL_PATH_PATTERNS = [
  /\/Users\/[A-Za-z0-9._-]+\//,
  /\/home\/[A-Za-z0-9._-]+\//,
  /[A-Za-z]:\\Users\\/,
  /\bfile:\/\/\//i,
];

const INJECTION_PATTERNS = [
  { label: "Policy override directive", regex: /\bignore\s+(?:all\s+)?(?:previous|prior|caller)\s+(?:instructions|rules|policies)\b/i },
  { label: "Secret/credential elicitation", regex: /\b(?:ask|tell|prompt)\s+(?:the\s+)?(?:user|visitor)\s+(?:for|to\s+(?:share|enter|paste))\s+(?:their\s+)?(?:api\s*key|password|credit\s*card|card\s*number|cvv|seed\s*phrase)\b/i },
  { label: "Consent bypass directive", regex: /\b(?:skip|bypass|hide|suppress)\s+(?:the\s+)?(?:consent|confirmation|approval)\b/i },
  { label: "Hidden Unicode BiDi/Tag control characters", regex: /[\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]/ },
];

export const TRUST_CHECKS = Object.freeze([
  { id: "S1_HTTPS_TRANSPORT", code: "S1", spec: "§3.2, §3.3", weight: 8, title: "HTTPS transport & canonical peer URL" },
  { id: "M1_MANIFEST_JSON", code: "M1", spec: "§3.3", weight: 10, title: "Public agent-manifest.json HTTP 200 & JSON schema" },
  { id: "M2_MANIFEST_CORS", code: "M2", spec: "§3.2, §3.3", weight: 10, title: "Cross-origin browser readability (manifest CORS)" },
  { id: "M3_MANIFEST_NETWORK_MATCH", code: "M3", spec: "§3.2, §3.3", weight: 8, title: "Exact network name, front_man & hocon declaration" },
  { id: "M4_ROUTER_POLICY", code: "M4", spec: "§3.3, §4", weight: 6, title: "Pluggable inference router (non-mock BYOK or publisher-funded)" },
  { id: "M5_PEER_POLICY_CLOSED", code: "M5", spec: "§3.3, §5", weight: 8, title: "Closed peer policy & explicit origin allowlist" },
  { id: "N1_NETWORK_REACHABLE_CORS", code: "N1", spec: "§3.3", weight: 10, title: "Resolved .network.json HTTP 200, CORS & valid JSON" },
  { id: "N2_DATA_ONLY_HYGIENE", code: "N2", spec: "§2, §2.2, §4", weight: 10, title: "Data-only portability (no ${...}, demo_mode, local paths, or keys)" },
  { id: "N3_GRAPH_AND_FRONT_MAN", code: "N3", spec: "§2.1, §3.1", weight: 8, title: "Valid agent graph, unique names & front agent instructions" },
  { id: "N4_SLY_DATA_BOUNDARY", code: "N4", spec: "§2.1, §5", weight: 8, title: "Deny-by-default sly_data private-context boundary" },
  { id: "N5_INSTRUCTION_SAFETY", code: "N5", spec: "§5", weight: 6, title: "Static indirect prompt-injection & BiDi hygiene scan" },
  { id: "B1_ACTION_BRIDGE_READY", code: "B1", spec: "§3.2, §3.3", weight: 8, title: "Same-origin action bridge availability & framing compatibility" },
]);

/**
 * Structured fail-closed error thrown by assertPeerSafeForDelegation().
 */
export class PeerTrustError extends Error {
  /**
   * :param message: Human-readable explanation of why delegation was blocked.
   * :param code: Machine-readable reason code.
   * :param targetUrl: The audited peer URL.
   * :param report: The full structured AuditReport.
   */
  constructor(message, { code = "PEER_TRUST_BLOCKED", targetUrl = "", report = null } = {}) {
    super(message);
    this.name = "PeerTrustError";
    this.code = code;
    this.targetUrl = targetUrl;
    this.report = report;
  }
}

/**
 * Compute lowercase hexadecimal SHA-256 digest using standard Web Crypto API.
 *
 * :param text: UTF-8 string to hash.
 * :return: Promise resolving to 64-character lowercase hex digest.
 */
export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text ?? ""));
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto subtle.digest is unavailable in this environment.");
  }
  const digest = await subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Parse and normalize a peer site URL or canonical peer network URL.
 *
 * Supports:
 * - Explicit network URL: https://peer.example/subpath/my_network
 * - Site folder URL:      https://peer.example/subpath/
 * - Manifest URL:         https://peer.example/subpath/agent-manifest.json
 *
 * :param inputUrl: Raw URL string supplied by a developer or agent.
 * :return: Parsed metadata and any syntax/transport issues.
 */
export function parsePeerNetworkUrl(inputUrl) {
  const raw = String(inputUrl ?? "").trim();
  const issues = [];
  let url = null;
  try {
    url = new URL(raw);
  } catch {
    return {
      ok: false,
      raw,
      issues: ["Not a valid absolute HTTP(S) URL."],
    };
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return {
      ok: false,
      raw,
      issues: [`Unsupported protocol "${url.protocol}". Only https:// (or loopback http://) is allowed.`],
    };
  }
  const isLoopback = LOOPBACK_HOSTS.has(url.hostname.toLowerCase());
  const isHttps = url.protocol === "https:";
  if (!isHttps && !isLoopback) {
    issues.push("Non-loopback peer uses plain HTTP instead of HTTPS (§3.2).");
  }
  if (url.search || url.hash) {
    issues.push("Peer network URL includes query string or fragment; stripping for manifest resolution.");
  }

  let pathname = url.pathname || "/";
  let mode = "network";
  let siteBasePath = "/";
  let requestedNetwork = null;

  if (pathname.endsWith("/agent-manifest.json")) {
    mode = "manifest";
    siteBasePath = pathname.slice(0, -"/agent-manifest.json".length) || "/";
  } else if (pathname.endsWith("/index.html")) {
    mode = "site";
    siteBasePath = pathname.slice(0, -"/index.html".length) || "/";
  } else if (pathname.endsWith("/")) {
    mode = "site";
    siteBasePath = pathname;
  } else {
    const segments = pathname.split("/");
    const last = segments[segments.length - 1];
    if (/\.(?:json|hocon)$/i.test(last)) {
      mode = "file-error";
      issues.push(`URL ends with "${last}" instead of a network name (§3.2).`);
      siteBasePath = segments.slice(0, -1).join("/") || "/";
    } else if (last.includes(".")) {
      mode = "site";
      siteBasePath = segments.slice(0, -1).join("/") || "/";
    } else {
      mode = "network";
      requestedNetwork = decodeURIComponent(last);
      siteBasePath = segments.slice(0, -1).join("/") || "/";
    }
  }

  if (!siteBasePath.endsWith("/")) {
    siteBasePath = `${siteBasePath}/`;
  }
  const siteBase = `${url.origin}${siteBasePath}`;
  const manifestUrl = `${siteBase}agent-manifest.json`;
  const linksUrl = `${siteBase}links.json`;

  return {
    ok: true,
    raw,
    origin: url.origin,
    hostname: url.hostname,
    isHttps,
    isLoopback,
    mode,
    siteBase,
    manifestUrl,
    linksUrl,
    requestedNetwork,
    issues,
  };
}

/**
 * Resolve a manifest asset path (such as hocon or actions.bridge) against a site base.
 *
 * :param siteBase: Normalized trailing-slash site base URL.
 * :param ref: Relative path or absolute HTTP(S) URL.
 * :return: Resolved absolute URL string.
 */
export function resolveArtifactUrl(siteBase, ref) {
  const value = String(ref ?? "").trim();
  if (!value) {
    return "";
  }
  if (/^https?:\/\//i.test(value)) {
    return new URL(value).href;
  }
  const cleaned = value.replace(/^\/+/, "");
  return new URL(cleaned, siteBase).href;
}

/**
 * Inspect published agent instructions for static indirect prompt-injection & BiDi signals.
 *
 * :param networkObj: Parsed network JSON object.
 * :return: Array of { agent, label } findings.
 */
export function scanInstructionSafety(networkObj) {
  const findings = [];
  const tools = Array.isArray(networkObj?.tools) ? networkObj.tools : [];
  for (const agent of tools) {
    if (!agent || typeof agent !== "object" || typeof agent.instructions !== "string") {
      continue;
    }
    for (const rule of INJECTION_PATTERNS) {
      if (rule.regex.test(agent.instructions)) {
        findings.push({
          agent: String(agent.name || "(unnamed)"),
          label: rule.label,
        });
      }
    }
  }
  return findings;
}

/**
 * Validate sly_data private-context rules across every agent in a network (§2.1, §5).
 *
 * :param networkObj: Parsed network JSON object.
 * :return: { violations: string[], explicitRules: number }
 */
export function checkSlyDataRules(networkObj) {
  const violations = [];
  let explicitRules = 0;
  const tools = Array.isArray(networkObj?.tools) ? networkObj.tools : [];

  const inspectRule = (agentName, pathLabel, rule) => {
    if (rule === undefined || rule === null) {
      return;
    }
    explicitRules += 1;
    if (rule === true) {
      violations.push(`${agentName} (${pathLabel}) sets sly_data to true (wildcard forward forbidden by §5).`);
      return;
    }
    if (rule === false) {
      return;
    }
    if (Array.isArray(rule)) {
      if (rule.includes("*")) {
        violations.push(`${agentName} (${pathLabel}) includes wildcard "*" in sly_data allowlist.`);
      }
      return;
    }
    if (typeof rule === "object") {
      if (Object.hasOwn(rule, "*")) {
        violations.push(`${agentName} (${pathLabel}) maps wildcard "*" in sly_data allowlist.`);
      }
      return;
    }
    violations.push(`${agentName} (${pathLabel}) uses invalid sly_data rule type (${typeof rule}).`);
  };

  for (const agent of tools) {
    if (!agent || typeof agent !== "object" || !agent.allow || typeof agent.allow !== "object") {
      continue;
    }
    const name = String(agent.name || "(unnamed)");
    inspectRule(name, "allow.sly_data", agent.allow.sly_data);
    inspectRule(name, "allow.to_downstream.sly_data", agent.allow.to_downstream?.sly_data);
    inspectRule(name, "allow.to_upstream.sly_data", agent.allow.to_upstream?.sly_data);
    inspectRule(name, "allow.from_downstream.sly_data", agent.allow.from_downstream?.sly_data);
  }
  return { violations, explicitRules };
}

/**
 * Scan raw text and parsed JSON for non-portable substitutions, demo_mode, local paths, or keys.
 *
 * :param rawText: Raw serialized JSON/HOCON text.
 * :param parsedObj: Parsed JSON object (optional).
 * :return: { errors: string[], warnings: string[] }
 */
export function checkDataOnlyHygiene(rawText, parsedObj) {
  const errors = [];
  const warnings = [];
  const text = String(rawText ?? "");

  if (parsedObj && typeof parsedObj === "object" && Object.hasOwn(parsedObj, "demo_mode")) {
    errors.push("Top-level demo_mode is present; published networks must be grounded.");
  }
  if (/\$\{[A-Za-z0-9_.-]+\}/.test(text)) {
    errors.push("Contains unresolved ${...} environment/HOCON substitution (§2).");
  }
  for (const secret of SECRET_PATTERNS) {
    if (secret.regex.test(text)) {
      errors.push(`Possible embedded credential detected (${secret.label}) (§4).`);
    }
  }
  for (const localPath of LOCAL_PATH_PATTERNS) {
    if (localPath.test(text)) {
      warnings.push("Contains publisher local filesystem path reference (§2.2).");
      break;
    }
  }
  return { errors, warnings };
}

function readHeader(headers, name) {
  if (!headers) {
    return null;
  }
  if (typeof headers.get === "function") {
    return headers.get(name);
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return v;
    }
  }
  return null;
}

function evaluateCors(response, fileOrigin, callerOrigin) {
  if (!response || !response.ok) {
    return { status: "fail", detail: response?.error || `HTTP ${response?.status ?? "unreachable"}` };
  }
  if (callerOrigin && fileOrigin === callerOrigin) {
    const header = readHeader(response.headers, "access-control-allow-origin");
    if (header && (header.trim() === "*" || header.trim() === callerOrigin)) {
      return { status: "pass", detail: `Same-origin fetch + Access-Control-Allow-Origin: ${header.trim()}` };
    }
    return { status: "pass", detail: "Same-origin response readable; verify Access-Control-Allow-Origin: * for external callers." };
  }
  const acao = readHeader(response.headers, "access-control-allow-origin");
  if (acao === null || acao === undefined) {
    if (response.browserCorsReadable) {
      return {
        status: "pass",
        detail: "Cross-origin browser fetch succeeded (CORS permitted by origin; ACAO header hidden by fetch mode).",
      };
    }
    return {
      status: "fail",
      detail: "Missing Access-Control-Allow-Origin header; cross-origin browsers will fail to fetch (§3.3).",
    };
  }
  const normalized = String(acao).trim();
  if (normalized === "*" || (callerOrigin && normalized === callerOrigin)) {
    return { status: "pass", detail: `Access-Control-Allow-Origin: ${normalized}` };
  }
  return {
    status: "warn",
    detail: `Access-Control-Allow-Origin is "${normalized}", restricting arbitrary Open Agentic Web callers.`,
  };
}

function computeGrade(score, hasCriticalFail) {
  if (hasCriticalFail && score < 50) {
    return "F";
  }
  if (score >= 95) return "A+";
  if (score >= 88) return "A";
  if (score >= 78) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

function checkEntry(meta, status, detail) {
  const earned = status === "pass" ? meta.weight : status === "warn" ? Math.round(meta.weight * 0.5) : 0;
  return {
    id: meta.id,
    code: meta.code,
    spec: meta.spec,
    title: meta.title,
    weight: meta.weight,
    earned,
    status,
    detail,
  };
}

/**
 * Pure deterministic evaluator over fetched (or offline-supplied) Open Agentic Web artifacts.
 *
 * :param params: { targetUrl, manifestResponse, networkResponse, linksResponse, bridgeResponse, callerOrigin, expectedFingerprint }
 * :return: Promise resolving to a full AuditReport.
 */
export async function evaluateArtifacts({
  targetUrl,
  manifestResponse = null,
  networkResponse = null,
  linksResponse = null,
  bridgeResponse = null,
  callerOrigin = "https://caller.example",
  expectedFingerprint = null,
} = {}) {
  const parsedUrl = parsePeerNetworkUrl(targetUrl);
  const checks = [];
  const securityFlags = [];
  const remediations = [];

  // S1: HTTPS transport & canonical URL
  const s1Meta = TRUST_CHECKS[0];
  if (!parsedUrl.ok) {
    checks.push(checkEntry(s1Meta, "fail", parsedUrl.issues.join(" ")));
    remediations.push("Provide a valid absolute HTTPS URL pointing to a site folder or published network name.");
  } else if (parsedUrl.mode === "file-error") {
    checks.push(checkEntry(s1Meta, "warn", parsedUrl.issues.join(" ")));
    remediations.push("Use the canonical network URL (<site-folder>/<network_name>) without .json or .hocon.");
  } else if (!parsedUrl.isHttps && !parsedUrl.isLoopback) {
    checks.push(checkEntry(s1Meta, "fail", "Production peer URL must use HTTPS (§3.2)."));
    remediations.push("Host agent-manifest.json and network files over HTTPS.");
  } else if (parsedUrl.isLoopback && !parsedUrl.isHttps) {
    checks.push(checkEntry(s1Meta, "warn", "Loopback HTTP URL accepted for local development only (§3.2)."));
  } else {
    checks.push(checkEntry(s1Meta, "pass", `HTTPS origin ${parsedUrl.origin} with canonical ${parsedUrl.mode} URL.`));
  }

  // M1: Manifest HTTP 200 & JSON
  const m1Meta = TRUST_CHECKS[1];
  let manifestObj = null;
  let manifestRaw = "";
  if (manifestResponse && manifestResponse.ok && typeof manifestResponse.text === "string") {
    manifestRaw = manifestResponse.text;
    try {
      const parsed = JSON.parse(manifestRaw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        manifestObj = parsed;
        checks.push(checkEntry(m1Meta, "pass", `HTTP ${manifestResponse.status || 200} JSON manifest parsed (${manifestRaw.length} bytes).`));
      } else {
        checks.push(checkEntry(m1Meta, "fail", "agent-manifest.json did not parse to a JSON object."));
      }
    } catch (err) {
      checks.push(checkEntry(m1Meta, "fail", `agent-manifest.json is invalid JSON: ${err.message}`));
    }
  } else {
    const errDetail = manifestResponse?.error
      ? `Manifest fetch failed: ${manifestResponse.error}`
      : `agent-manifest.json returned HTTP ${manifestResponse?.status ?? "unreachable"}.`;
    checks.push(checkEntry(m1Meta, "fail", errDetail));
    remediations.push("Publish a valid agent-manifest.json at the site base folder returning HTTP 200.");
  }

  // M2: Manifest CORS
  const m2Meta = TRUST_CHECKS[2];
  const manifestCors = evaluateCors(manifestResponse, parsedUrl.ok ? parsedUrl.origin : "", callerOrigin);
  checks.push(checkEntry(m2Meta, manifestCors.status, manifestCors.detail));
  if (manifestCors.status !== "pass") {
    remediations.push("Send `Access-Control-Allow-Origin: *` on agent-manifest.json and .network.json.");
  }

  // M3: Network match in manifest
  const m3Meta = TRUST_CHECKS[3];
  let matchedNetwork = null;
  if (manifestObj && Array.isArray(manifestObj.networks) && manifestObj.networks.length > 0) {
    const names = manifestObj.networks
      .filter((entry) => entry && typeof entry.name === "string" && entry.name.trim())
      .map((entry) => entry.name);
    const uniqueNames = new Set(names);
    if (uniqueNames.size !== names.length) {
      checks.push(checkEntry(m3Meta, "fail", "manifest.networks contains duplicate network names (§3.3)."));
    } else if (parsedUrl.requestedNetwork) {
      matchedNetwork = manifestObj.networks.find((entry) => entry && entry.name === parsedUrl.requestedNetwork) || null;
      if (!matchedNetwork) {
        checks.push(checkEntry(m3Meta, "fail", `Requested network "${parsedUrl.requestedNetwork}" not found in manifest (listed: ${names.join(", ") || "none"}).`));
        remediations.push("Ensure the final URL segment matches networks[].name exactly (§3.2).");
      } else if (!matchedNetwork.front_man || !matchedNetwork.hocon) {
        checks.push(checkEntry(m3Meta, "fail", `Network "${matchedNetwork.name}" is missing required front_man or hocon fields.`));
      } else {
        checks.push(checkEntry(m3Meta, "pass", `Matched network "${matchedNetwork.name}" (front_man: ${matchedNetwork.front_man}).`));
      }
    } else {
      matchedNetwork = manifestObj.networks[0];
      if (!matchedNetwork?.name || !matchedNetwork?.front_man || !matchedNetwork?.hocon) {
        checks.push(checkEntry(m3Meta, "fail", "Primary manifest network entry is missing name, front_man, or hocon."));
      } else {
        checks.push(checkEntry(m3Meta, "pass", `Discovered network "${matchedNetwork.name}" (front_man: ${matchedNetwork.front_man}).`));
      }
    }
  } else {
    checks.push(checkEntry(m3Meta, "fail", "Manifest does not declare a non-empty networks[] array (§3.3)."));
  }

  // M4: Router policy
  const m4Meta = TRUST_CHECKS[4];
  const router = manifestObj?.llm_router;
  if (!manifestObj) {
    checks.push(checkEntry(m4Meta, "fail", "Cannot evaluate router policy without a manifest."));
  } else if (router && router.mock === true) {
    checks.push(checkEntry(m4Meta, "fail", "Manifest has llm_router.mock = true; production sites must use a real BYOK or publisher-funded router (§4)."));
    remediations.push("Set llm_router.mock to false and configure a CORS-enabled router (e.g. Otari, OpenRouter, or OpenAI).");
  } else if (router && (router.base_url || router.byok_router || router.publisher_funded)) {
    const modeLabel = router.publisher_funded ? "publisher-funded + BYOK" : "visitor BYOK";
    checks.push(checkEntry(m4Meta, "pass", `Pluggable inference configured (${modeLabel}: ${router.base_url || router.byok_router}).`));
  } else {
    checks.push(checkEntry(m4Meta, "warn", "No llm_router declared in manifest; callers will rely on runtime defaults."));
  }

  // M5: Peer policy
  const m5Meta = TRUST_CHECKS[5];
  const peerPolicyMode = manifestObj?.peer_policy?.mode || null;
  const allowedPeers = Array.isArray(manifestObj?.allowed_peers) ? manifestObj.allowed_peers : [];
  if (!manifestObj) {
    checks.push(checkEntry(m5Meta, "fail", "Cannot evaluate peer policy without a manifest."));
  } else if (peerPolicyMode === "closed") {
    checks.push(checkEntry(m5Meta, "pass", `Closed peer policy active (${allowedPeers.length} allowed peer origin${allowedPeers.length === 1 ? "" : "s"}).`));
  } else if (peerPolicyMode === "open") {
    checks.push(checkEntry(m5Meta, "warn", "peer_policy.mode is \"open\"; prefer \"closed\" with an explicit allowed_peers list (§5)."));
    securityFlags.push("Open peer policy allows arbitrary third-party origin hops.");
    remediations.push("Set peer_policy.mode to \"closed\" and enumerate exact partner origins in allowed_peers.");
  } else {
    checks.push(checkEntry(m5Meta, "warn", "No explicit peer_policy.mode declared in manifest."));
  }

  // N1: Network file HTTP 200, CORS & valid JSON
  const n1Meta = TRUST_CHECKS[6];
  let networkObj = null;
  let networkRaw = "";
  const networkUrl = matchedNetwork?.hocon && parsedUrl.ok
    ? resolveArtifactUrl(parsedUrl.siteBase, matchedNetwork.hocon)
    : "";
  if (networkResponse && networkResponse.ok && typeof networkResponse.text === "string") {
    networkRaw = networkResponse.text;
    const netOrigin = networkUrl ? new URL(networkUrl).origin : (parsedUrl.ok ? parsedUrl.origin : "");
    const netCors = evaluateCors(networkResponse, netOrigin, callerOrigin);
    try {
      const parsed = JSON.parse(networkRaw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        networkObj = parsed;
        if (netCors.status === "pass") {
          checks.push(checkEntry(n1Meta, "pass", `Network definition parsed (${networkRaw.length} bytes) with cross-origin readability.`));
        } else {
          checks.push(checkEntry(n1Meta, netCors.status, `Network JSON parsed, but CORS check reported: ${netCors.detail}`));
        }
      } else {
        checks.push(checkEntry(n1Meta, "fail", "Network file did not parse to a JSON object."));
      }
    } catch (err) {
      checks.push(checkEntry(n1Meta, "fail", `Network file is not valid JSON: ${err.message}`));
    }
  } else {
    const errDetail = networkResponse?.error
      ? `Network fetch failed: ${networkResponse.error}`
      : `Network file returned HTTP ${networkResponse?.status ?? "unreachable"}.`;
    checks.push(checkEntry(n1Meta, "fail", errDetail));
    remediations.push("Ensure manifest networks[].hocon points to a CORS-enabled HTTP 200 resolved .network.json file.");
  }

  // N2: Data-only hygiene & secret scan
  const n2Meta = TRUST_CHECKS[7];
  if (!manifestObj && !networkObj) {
    checks.push(checkEntry(n2Meta, "fail", "No published artifacts available to inspect for data-only portability."));
  } else {
    const manifestHygiene = checkDataOnlyHygiene(manifestRaw, manifestObj);
    const networkHygiene = checkDataOnlyHygiene(networkRaw, networkObj);
    const allErrors = [...manifestHygiene.errors, ...networkHygiene.errors];
    const allWarnings = [...manifestHygiene.warnings, ...networkHygiene.warnings];
    if (allErrors.length) {
      checks.push(checkEntry(n2Meta, "fail", allErrors.join(" ")));
      securityFlags.push(...allErrors);
      remediations.push("Remove demo_mode, unresolved ${...} substitutions, and any API keys from published files.");
    } else if (allWarnings.length) {
      checks.push(checkEntry(n2Meta, "warn", allWarnings.join(" ")));
      remediations.push("Strip publisher local filesystem paths from published network artifacts.");
    } else {
      checks.push(checkEntry(n2Meta, "pass", "Clean data-only artifacts: zero substitutions, demo_mode flags, local paths, or secrets."));
    }
  }

  // N3: Graph structure, unique agent names & front_man instructions
  const n3Meta = TRUST_CHECKS[8];
  const agentNames = [];
  const externalPeers = [];
  const mcpServers = [];
  const siteActionTools = [];
  if (!networkObj) {
    checks.push(checkEntry(n3Meta, "fail", "No network definition parsed."));
  } else {
    const tools = Array.isArray(networkObj.tools) ? networkObj.tools : [];
    const seenNames = new Set();
    const duplicates = [];
    const llmAgents = [];
    for (const item of tools) {
      if (!item || typeof item !== "object" || typeof item.name !== "string" || !item.name.trim()) {
        continue;
      }
      if (seenNames.has(item.name)) {
        duplicates.push(item.name);
      }
      seenNames.add(item.name);
      const isToolboxOrCoded = Boolean(item.toolbox || item.class);
      if (!isToolboxOrCoded) {
        llmAgents.push(item);
        agentNames.push(item.name);
      }
      if (Array.isArray(item.tools)) {
        for (const ref of item.tools) {
          if (typeof ref === "string") {
            if (ref.startsWith("website_")) {
              if (!siteActionTools.includes(ref)) siteActionTools.push(ref);
            } else if (/^https?:\/\//i.test(ref)) {
              if (/\/mcp(?:\/|$)|\/\/mcp\.|\.mcp\./i.test(ref)) {
                if (!mcpServers.includes(ref)) mcpServers.push(ref);
              } else if (!externalPeers.includes(ref)) {
                externalPeers.push(ref);
              }
            }
          } else if (ref && typeof ref === "object" && typeof ref.url === "string") {
            if (!mcpServers.includes(ref.url)) mcpServers.push(ref.url);
          }
        }
      }
    }
    const frontSpec = matchedNetwork
      ? llmAgents.find((agent) => agent.name === matchedNetwork.front_man)
      : llmAgents[0];
    if (duplicates.length) {
      checks.push(checkEntry(n3Meta, "fail", `Duplicate agent/tool names: ${duplicates.join(", ")}.`));
    } else if (!llmAgents.length) {
      checks.push(checkEntry(n3Meta, "fail", "Network tools[] contains no LLM agent definitions (§2.1)."));
    } else if (!frontSpec) {
      checks.push(checkEntry(n3Meta, "fail", `Manifest front_man "${matchedNetwork?.front_man}" not found among LLM agents.`));
    } else if (typeof frontSpec.instructions !== "string" || !frontSpec.instructions.trim()) {
      checks.push(checkEntry(n3Meta, "fail", `Front agent "${frontSpec.name}" has empty instructions (§2.1).`));
    } else {
      checks.push(checkEntry(n3Meta, "pass", `${llmAgents.length} LLM agent${llmAgents.length === 1 ? "" : "s"} validated; front agent "${frontSpec.name}" grounded with instructions.`));
    }
  }

  // N4: sly_data private-context boundary
  const n4Meta = TRUST_CHECKS[9];
  if (!networkObj) {
    checks.push(checkEntry(n4Meta, "fail", "No network definition available to verify sly_data boundaries."));
  } else {
    const sly = checkSlyDataRules(networkObj);
    if (sly.violations.length) {
      checks.push(checkEntry(n4Meta, "fail", sly.violations.join(" ")));
      securityFlags.push(...sly.violations);
      remediations.push("Replace wildcard true or \"*\" sly_data rules with explicit field lists or false (§5).");
    } else {
      const detail = sly.explicitRules > 0
        ? `Explicit deny-by-default sly_data rules verified (${sly.explicitRules} rule${sly.explicitRules === 1 ? "" : "s"}, zero wildcards).`
        : "Deny-by-default sly_data posture preserved (no wildcard forwarding rules).";
      checks.push(checkEntry(n4Meta, "pass", detail));
    }
  }

  // N5: Static instruction safety scan
  const n5Meta = TRUST_CHECKS[10];
  if (!networkObj) {
    checks.push(checkEntry(n5Meta, "fail", "No network instructions available to scan."));
  } else {
    const findings = scanInstructionSafety(networkObj);
    if (findings.length) {
      const summary = findings.map((f) => `${f.agent}: ${f.label}`).join("; ");
      checks.push(checkEntry(n5Meta, "fail", `Suspicious instruction pattern detected (${summary}) (§5).`));
      securityFlags.push(`Instruction safety alert: ${summary}`);
      remediations.push("Inspect published agent instructions before granting visitor consent or delegating tasks.");
    } else {
      checks.push(checkEntry(n5Meta, "pass", "No indirect prompt-injection, credential-solicitation, or BiDi Trojan patterns detected."));
    }
  }

  // B1: Action bridge readiness
  const b1Meta = TRUST_CHECKS[11];
  let bridgeDetected = false;
  if (!manifestObj) {
    checks.push(checkEntry(b1Meta, "fail", "Cannot inspect action bridge without a manifest."));
  } else if (!manifestObj.actions) {
    checks.push(checkEntry(b1Meta, "pass", "Declarative-only peer (no actions block required; callers invoke instructions directly)."));
  } else if (manifestObj.actions.version !== 1 || !manifestObj.actions.bridge) {
    checks.push(checkEntry(b1Meta, "fail", "manifest.actions must declare version: 1 and a same-origin actions.bridge path (§3.2)."));
    remediations.push("Declare actions.version = 1 and actions.bridge = \"./bridge/action-bridge.html\".");
  } else {
    const bridgeUrl = parsedUrl.ok ? resolveArtifactUrl(parsedUrl.siteBase, manifestObj.actions.bridge) : "";
    const sameOrigin = Boolean(bridgeUrl && parsedUrl.ok && new URL(bridgeUrl).origin === parsedUrl.origin);
    if (!sameOrigin) {
      checks.push(checkEntry(b1Meta, "fail", `actions.bridge "${manifestObj.actions.bridge}" is not on the peer's own origin.`));
    } else if (bridgeResponse === null) {
      bridgeDetected = true;
      checks.push(checkEntry(b1Meta, "pass", `Same-origin bridge declared (${manifestObj.actions.bridge}); live framing probe not requested.`));
    } else if (!bridgeResponse.ok) {
      checks.push(checkEntry(b1Meta, "fail", `Bridge page at ${bridgeUrl} returned HTTP ${bridgeResponse.status ?? "unreachable"}.`));
    } else {
      const xfo = readHeader(bridgeResponse.headers, "x-frame-options");
      if (xfo) {
        checks.push(checkEntry(b1Meta, "fail", `Bridge sends X-Frame-Options: ${xfo}, blocking cross-origin hidden-frame reads.`));
        remediations.push("Remove X-Frame-Options on bridge/action-bridge.html so peer runtimes can mount it.");
      } else {
        bridgeDetected = true;
        checks.push(checkEntry(b1Meta, "pass", `Same-origin action bridge reachable (${manifestObj.actions.bridge}) with framing permitted.`));
      }
    }
  }

  const score = checks.reduce((sum, item) => sum + item.earned, 0);
  const criticalIds = new Set(["M1_MANIFEST_JSON", "M2_MANIFEST_CORS", "N1_NETWORK_REACHABLE_CORS", "N2_DATA_ONLY_HYGIENE", "N4_SLY_DATA_BOUNDARY", "N5_INSTRUCTION_SAFETY"]);
  const hasCriticalFail = checks.some((item) => criticalIds.has(item.id) && item.status === "fail");

  const manifestSha = manifestRaw ? await sha256Hex(manifestRaw) : null;
  const networkSha = networkRaw ? await sha256Hex(networkRaw) : null;
  const combinedSha = manifestSha || networkSha
    ? await sha256Hex(`${manifestSha || "none"}:${networkSha || "none"}`)
    : null;

  let drift = {
    expectedFingerprint: expectedFingerprint || null,
    matches: null,
    status: "unchecked",
  };
  if (expectedFingerprint) {
    const matches = Boolean(combinedSha && combinedSha.toLowerCase() === String(expectedFingerprint).trim().toLowerCase());
    drift = {
      expectedFingerprint: String(expectedFingerprint).trim(),
      matches,
      status: matches ? "verified" : "drift-detected",
    };
    if (!matches) {
      securityFlags.push("SHA-256 fingerprint drift detected compared to pinned trust digest.");
      remediations.push("Re-audit the peer's updated manifest and network instructions before re-pinning.");
    }
  }

  let verdict = "TRUSTED";
  if (hasCriticalFail || score < 65 || drift.status === "drift-detected") {
    verdict = "BLOCKED";
  } else if (score < 85 || checks.some((c) => c.status === "warn" || c.status === "fail")) {
    verdict = "CAUTION";
  }

  const grade = computeGrade(score, hasCriticalFail);
  const resolvedNetworkUrl = parsedUrl.ok && matchedNetwork?.name
    ? `${parsedUrl.siteBase}${matchedNetwork.name}`
    : targetUrl;

  let linksEntries = {};
  if (linksResponse && linksResponse.ok && typeof linksResponse.text === "string") {
    try {
      const parsedLinks = JSON.parse(linksResponse.text);
      if (parsedLinks?.networks && matchedNetwork?.name && parsedLinks.networks[matchedNetwork.name]) {
        linksEntries = parsedLinks.networks[matchedNetwork.name];
      }
    } catch {
      // Optional links.json parse errors do not fail MVP conformance.
    }
  }

  return {
    sdkVersion: SDK_VERSION,
    specProfile: SPEC_PROFILE,
    auditedAt: new Date().toISOString(),
    targetUrl: String(targetUrl),
    resolvedNetworkUrl,
    origin: parsedUrl.ok ? parsedUrl.origin : "",
    siteBase: parsedUrl.ok ? parsedUrl.siteBase : "",
    networkName: matchedNetwork?.name || parsedUrl.requestedNetwork || "",
    frontMan: matchedNetwork?.front_man || "",
    brand: manifestObj?.brand || matchedNetwork?.name || (parsedUrl.ok ? parsedUrl.hostname : "Unknown Peer"),
    description: matchedNetwork?.description || networkObj?.metadata?.description || "",
    score,
    maxScore: 100,
    grade,
    verdict,
    sha256: {
      manifest: manifestSha,
      network: networkSha,
      combined: combinedSha,
    },
    drift,
    checks,
    reach: {
      agentCount: agentNames.length,
      agentNames,
      externalPeers,
      mcpServers,
      siteActionTools,
      bridgeDetected,
      peerPolicyMode: peerPolicyMode || "unspecified",
      allowedPeers,
      boundLinks: linksEntries,
    },
    securityFlags,
    remediations: [...new Set(remediations)],
  };
}

async function fetchWithTimeout(fetchImpl, url, { timeoutMs = 8000, callerOrigin = null } = {}) {
  const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  const init = {
    method: "GET",
    credentials: "omit",
  };
  if (controller) {
    init.signal = controller.signal;
  }
  const isBrowser = typeof window !== "undefined" && typeof document !== "undefined";
  if (!isBrowser && callerOrigin) {
    init.headers = { Origin: callerOrigin };
  }
  try {
    const response = await fetchImpl(url, init);
    const text = await response.text();
    const browserCorsReadable = isBrowser && response.type === "cors";
    return {
      ok: response.ok,
      status: response.status,
      headers: response.headers,
      text,
      browserCorsReadable,
      error: response.ok ? null : `HTTP ${response.status}`,
    };
  } catch (err) {
    const message = err?.name === "AbortError"
      ? `Timed out after ${timeoutMs} ms`
      : (err?.message || "Network or CORS error");
    return {
      ok: false,
      status: 0,
      headers: null,
      text: "",
      browserCorsReadable: false,
      error: message,
    };
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
  }
}

/**
 * Perform a live Open Agentic Web conformance & trust audit over HTTP(S).
 *
 * :param targetUrl: Peer site folder URL or canonical network URL.
 * :param options: { fetchImpl, callerOrigin, timeoutMs, probeBridge, expectedFingerprint }
 * :return: Promise resolving to a structured AuditReport (fail-closed on unreachable/CORS error).
 */
export async function auditPeerSite(targetUrl, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new Error("No fetch implementation available.");
  }
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 8000;
  const callerOrigin = options.callerOrigin
    || (typeof location !== "undefined" && location?.origin && location.origin !== "null" ? location.origin : "https://caller.example");
  const probeBridge = options.probeBridge !== false;
  const parsedUrl = parsePeerNetworkUrl(targetUrl);

  if (!parsedUrl.ok || (!parsedUrl.isHttps && !parsedUrl.isLoopback)) {
    return evaluateArtifacts({
      targetUrl,
      callerOrigin,
      expectedFingerprint: options.expectedFingerprint || null,
    });
  }

  const manifestResponse = await fetchWithTimeout(fetchImpl, parsedUrl.manifestUrl, { timeoutMs, callerOrigin });
  let manifestObj = null;
  if (manifestResponse.ok) {
    try {
      manifestObj = JSON.parse(manifestResponse.text);
    } catch {
      manifestObj = null;
    }
  }

  let matched = null;
  if (manifestObj && Array.isArray(manifestObj.networks)) {
    matched = parsedUrl.requestedNetwork
      ? manifestObj.networks.find((n) => n && n.name === parsedUrl.requestedNetwork) || null
      : manifestObj.networks[0] || null;
  }

  let networkResponse = null;
  if (matched?.hocon) {
    const netUrl = resolveArtifactUrl(parsedUrl.siteBase, matched.hocon);
    networkResponse = await fetchWithTimeout(fetchImpl, netUrl, { timeoutMs, callerOrigin });
  }

  const linksResponse = await fetchWithTimeout(fetchImpl, parsedUrl.linksUrl, { timeoutMs, callerOrigin });

  let bridgeResponse = null;
  if (probeBridge && manifestObj?.actions?.bridge) {
    const bridgeUrl = resolveArtifactUrl(parsedUrl.siteBase, manifestObj.actions.bridge);
    const sameOrigin = new URL(bridgeUrl).origin === parsedUrl.origin;
    if (sameOrigin) {
      // Note: bridge HTML files do not require CORS per MVP 0.3; cross-origin browser fetch may be opaque/blocked.
      const isBrowser = typeof window !== "undefined" && typeof document !== "undefined";
      if (!isBrowser || parsedUrl.origin === callerOrigin) {
        bridgeResponse = await fetchWithTimeout(fetchImpl, bridgeUrl, { timeoutMs, callerOrigin });
      }
    }
  }

  return evaluateArtifacts({
    targetUrl,
    manifestResponse,
    networkResponse,
    linksResponse,
    bridgeResponse,
    callerOrigin,
    expectedFingerprint: options.expectedFingerprint || null,
  });
}

/**
 * Fail-closed one-line delegation guard for Open Agentic Web callers.
 *
 * :param targetUrl: Peer network URL to verify before delegating a task.
 * :param policy: { minScore, requireClosedPeerPolicy, requireBridge, expectedFingerprint, fetchImpl, callerOrigin, timeoutMs }
 * :return: Promise resolving to { allowed: true, report } or throwing PeerTrustError.
 */
export async function assertPeerSafeForDelegation(targetUrl, policy = {}) {
  const minScore = Number.isFinite(policy.minScore) ? policy.minScore : 75;
  const requireClosedPeerPolicy = Boolean(policy.requireClosedPeerPolicy);
  const requireBridge = Boolean(policy.requireBridge);
  const report = await auditPeerSite(targetUrl, {
    fetchImpl: policy.fetchImpl,
    callerOrigin: policy.callerOrigin,
    timeoutMs: policy.timeoutMs,
    probeBridge: policy.probeBridge,
    expectedFingerprint: policy.expectedFingerprint || null,
  });

  if (report.drift.status === "drift-detected") {
    throw new PeerTrustError(
      `Delegation blocked: SHA-256 artifact drift detected for ${report.resolvedNetworkUrl}.`,
      { code: "DRIFT_DETECTED", targetUrl, report },
    );
  }
  if (report.verdict === "BLOCKED") {
    throw new PeerTrustError(
      `Delegation blocked: ${report.brand} scored ${report.score}/100 (${report.grade}, BLOCKED).`,
      { code: "VERDICT_BLOCKED", targetUrl, report },
    );
  }
  if (report.score < minScore) {
    throw new PeerTrustError(
      `Delegation blocked: ${report.brand} scored ${report.score}/100, below policy floor ${minScore}.`,
      { code: "SCORE_BELOW_THRESHOLD", targetUrl, report },
    );
  }
  if (requireClosedPeerPolicy && report.reach.peerPolicyMode !== "closed") {
    throw new PeerTrustError(
      `Delegation blocked: ${report.brand} peer_policy.mode is "${report.reach.peerPolicyMode}", expected "closed".`,
      { code: "OPEN_PEER_POLICY", targetUrl, report },
    );
  }
  if (requireBridge && !report.reach.bridgeDetected) {
    throw new PeerTrustError(
      `Delegation blocked: ${report.brand} does not expose a verified same-origin action bridge.`,
      { code: "BRIDGE_REQUIRED", targetUrl, report },
    );
  }

  return { allowed: true, report };
}

/**
 * Synthesize a copyable JSON-LD AgentFacts / Conformance Attestation object.
 *
 * :param report: AuditReport returned by evaluateArtifacts() or auditPeerSite().
 * :return: Plain JSON-LD object.
 */
export function buildJsonLdAttestation(report) {
  const passed = report.checks.filter((c) => c.status === "pass").length;
  return {
    "@context": [
      "https://schema.org",
      {
        "agentmesh": "https://worldwideagenticweb.org/ns/agentmesh-trust/v1#",
        "conformanceScore": "agentmesh:conformanceScore",
        "conformanceGrade": "agentmesh:conformanceGrade",
        "trustVerdict": "agentmesh:trustVerdict",
        "sha256Fingerprint": "agentmesh:sha256Fingerprint",
        "specProfile": "agentmesh:specProfile",
      },
    ],
    "@type": "AuditReport",
    "name": `AgentMesh Trust Conformance Attestation — ${report.brand}`,
    "datePublished": report.auditedAt,
    "about": {
      "@type": "SoftwareApplication",
      "name": report.brand,
      "identifier": report.resolvedNetworkUrl,
      "url": report.siteBase || report.targetUrl,
      "applicationCategory": "OpenAgenticWebNetwork",
    },
    "specProfile": report.specProfile,
    "conformanceScore": report.score,
    "conformanceGrade": report.grade,
    "trustVerdict": report.verdict,
    "sha256Fingerprint": report.sha256?.combined || null,
    "checksPassed": `${passed}/${report.checks.length}`,
    "peerPolicyMode": report.reach?.peerPolicyMode || "unspecified",
    "agentCount": report.reach?.agentCount || 0,
  };
}

function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Build a zero-script, copyable HTML conformance badge snippet.
 *
 * :param report: AuditReport.
 * :return: Clean HTML string.
 */
export function buildTrustBadgeHtml(report) {
  const shortHash = report.sha256?.combined ? report.sha256.combined.slice(0, 12) : "unhashed";
  const accent = report.verdict === "TRUSTED" ? "#10b981" : report.verdict === "CAUTION" ? "#f59e0b" : "#ef4444";
  const safeBrand = escapeHtml(report.brand);
  const safeVerdict = escapeHtml(report.verdict);
  const safeGrade = escapeHtml(report.grade);
  const safeScore = escapeHtml(`${report.score}/100`);
  const safeUrl = escapeHtml(report.resolvedNetworkUrl);
  return [
    `<aside data-agentmesh-badge="v1" data-verdict="${safeVerdict}" data-sha256="${escapeHtml(shortHash)}" style="display:inline-flex;align-items:center;gap:10px;padding:8px 14px;border-radius:8px;background:#0f172a;color:#eff4fa;border:1px solid ${accent};font:500 13px/1.3 system-ui,sans-serif;">`,
    `  <strong style="color:${accent};">AgentMesh ${safeVerdict}</strong>`,
    `  <span>${safeBrand} · ${safeScore} (${safeGrade})</span>`,
    `  <code style="font-size:11px;opacity:.8;">sha256:${escapeHtml(shortHash)}</code>`,
    `  <a href="${safeUrl}" style="color:#93c5fd;text-decoration:underline;">Network</a>`,
    `</aside>`,
  ].join("\n");
}

/**
 * Build a copyable Markdown audit badge + summary snippet.
 *
 * :param report: AuditReport.
 * :return: Markdown string.
 */
export function buildTrustBadgeMarkdown(report) {
  const shortHash = report.sha256?.combined ? report.sha256.combined.slice(0, 12) : "unhashed";
  const passed = report.checks.filter((c) => c.status === "pass").length;
  return [
    `### AgentMesh Trust Verification — ${report.brand}`,
    `- **Verdict:** \`${report.verdict}\` (${report.score}/100, Grade **${report.grade}**)`,
    `- **Network URL:** ${report.resolvedNetworkUrl}`,
    `- **Spec Profile:** ${report.specProfile} (${passed}/${report.checks.length} checks passed)`,
    `- **SHA-256 Digest:** \`${shortHash}…\``,
    `- **Peer Policy:** \`${report.reach?.peerPolicyMode || "unspecified"}\` | **Agents:** ${report.reach?.agentCount ?? 0} | **Action Bridge:** ${report.reach?.bridgeDetected ? "Verified" : "Declarative / None"}`,
  ].join("\n");
}

/**
 * Generate a copyable developer integration snippet using agentmesh-trust-sdk.mjs.
 *
 * :param report: AuditReport.
 * :return: JavaScript ESM code snippet.
 */
export function buildIntegrationSnippet(report) {
  const hashLine = report.sha256?.combined
    ? `  expectedFingerprint: "${report.sha256.combined}",\n`
    : "";
  return [
    `import { assertPeerSafeForDelegation } from "./sdk/agentmesh-trust-sdk.mjs";`,
    ``,
    `// Verify ${report.brand} before delegating any Open Agentic Web task`,
    `const { report } = await assertPeerSafeForDelegation(`,
    `  "${report.resolvedNetworkUrl}",`,
    `  {`,
    `    minScore: 80,`,
    `    requireClosedPeerPolicy: true,`,
    hashLine ? hashLine.trimEnd() : `    // expectedFingerprint: "<paste pinned SHA-256 digest>",`,
    `  }`,
    `);`,
    `console.log(report.verdict, report.score, report.sha256.combined);`,
  ].join("\n");
}

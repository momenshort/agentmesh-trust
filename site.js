// Mounts the AgentMesh Trust 4-agent browser runtime inside #agent-app.
// Uses the exact same ./js/observatory-page.js module URL as index.html and site-actions.js.
import { App } from "./js/observatory-page.js";

export class AssistantMount {
  static GREETING = "I can discover verified Open Agentic Web peers, score MVP Profile 0.3 conformance with agentmesh-trust-sdk.mjs, generate JSON-LD attestations and badges, run confirmed live probes, manage SHA-256 Trust Ledger pins, or ask Agent Customs, Pricing Beacon, and CivicMesh Relief after your consent.";

  static DIALOGS = {
    live_probe_peer: {
      title: "Run live browser probe?",
      sentence: "Your browser will send credential-free GET requests to the destination origin below to fetch its public agent-manifest.json and network file.",
      confirm: "Run live probe",
      decline: "Skip probe",
    },
    pin_verified_peer: {
      title: "Pin this peer's SHA-256 fingerprint?",
      sentence: "We will record the peer's current manifest and network SHA-256 digest in your Trust Ledger to detect future tampering.",
      confirm: "Pin SHA-256 digest",
      decline: "Keep ledger unchanged",
    },
    revoke_pinned_peer: {
      title: "Revoke this Trust Ledger pin?",
      sentence: "We will permanently remove the pinned SHA-256 entry below and any local operator note attached to it.",
      confirm: "Revoke pin",
      decline: "Keep pin",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      await App.page.readyPromise;
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;

      // Mirror runtime trace events into the Cross-Site Bridge & Trace inspector
      if (booted.engine?.trace && typeof booted.engine.trace.on === "function") {
        booted.engine.trace.on((event) => {
          const kind = event?.type || event?.event || "";
          if (kind === "tool.started" || kind === "tool.completed" || kind === "tool.failed" || kind === "agent.started") {
            const label = event.tool || event.agent || kind;
            App.page.recordTrace(kind, String(label));
          }
        });
      }

      const needsKey = AssistantMount.needsKey(booted.engine);
      if (status) {
        status.textContent = needsKey
          ? "Assistant ready — add your AI provider key in AI model settings below, or use the zero-key Observatory & live probe tools above."
          : "4-agent AgentMesh Trust network connected to this page.";
      }
      if (!needsKey) {
        AssistantMount.greet();
      }
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent = "The assistant could not load. You can still use the full zero-key Observatory above directly.";
      }
      console.error("Assistant startup failed", error);
      return null;
    }
  }

  static needsKey(engine) {
    return !engine.mockLLM
      && !engine.publisherFundedLLM
      && (!engine.byokKey || engine.byokKey === "demo");
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) {
      first.textContent = AssistantMount.GREETING;
    }
  }

  static async review(items) {
    let confirmed = false;
    const pageOrigin = new URL(document.URL).origin;
    if (items.length > 1) {
      for (const item of items) {
        if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
          throw new Error(`Nothing ran. "${AssistantMount.DIALOGS[item.action].confirm}" needs its own confirmation, so ask the assistant to do that on its own.`);
        }
      }
    }
    const own = items.length === 1 && items[0].origin === pageOrigin;
    if (own && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const content = AssistantMount.dialogContent(items[0]);
      if (content.refusal) {
        throw new Error(content.refusal);
      }
      confirmed = await new Promise(AssistantMount.openDialog.bind(null, content));
      App.page.recordTrace(
        "confirmation_gate",
        `${items[0].action}: visitor ${confirmed ? "confirmed" : "declined"}.`,
      );
    } else {
      confirmed = await AssistantMount.defaultReview(items);
    }
    AssistantMount.keepFocusInChat();
    return confirmed;
  }

  static async consent(info) {
    const answer = AssistantMount.defaultConsent(info);
    AssistantMount.focusConsentCard();
    const decision = await answer;
    App.page.recordTrace(
      "peer_consent_card",
      `${info?.peerLabel || info?.peerOrigin || "external peer"} → visitor chose "${decision}".`,
    );
    AssistantMount.keepFocusInChat();
    return decision;
  }

  static focusConsentCard() {
    const cards = document.querySelectorAll("#ns-msgs .ns-consent");
    const card = cards[cards.length - 1];
    const title = card ? card.querySelector(".ns-consent-title") : null;
    if (!title) {
      return;
    }
    card.setAttribute("role", "group");
    card.setAttribute("aria-label", title.textContent);
    const active = document.activeElement;
    if (active && active !== document.body && !active.closest("#agent-app")) {
      return;
    }
    title.tabIndex = -1;
    title.focus();
  }

  static dialogContent(item) {
    let details = {};
    try {
      details = AssistantMount.reviewDetails(item.action, item.arguments) || {};
    } catch (error) {
      console.error("Could not add details to the confirmation dialog", error);
    }
    return {
      ...AssistantMount.DIALOGS[item.action],
      details,
      refusal: details.refusal,
      exact: `${item.action} on ${item.origin} (${item.effect})\n${JSON.stringify(item.arguments, null, 2)}`,
    };
  }

  static reviewDetails(action, args) {
    if (action === "live_probe_peer") {
      const check = App.page.checkLiveProbe(args || {});
      if (!check.ok) {
        return { refusal: check.reason };
      }
      return {
        "Destination origin": check.origin,
        "Target URL": check.targetUrl,
        "Manifest endpoint": check.manifestUrl,
        "Credentials sent": "None (credentials: omit; BYOK key never leaves router)",
      };
    }

    if (action === "pin_verified_peer") {
      const check = App.page.checkPinPeer(args || {});
      if (!check.ok) {
        return { refusal: check.reason };
      }
      const details = {
        "Peer": `${check.report.brand} (${check.peer.id})`,
        "Network URL": check.report.resolvedNetworkUrl,
        "Trust tier": check.trustTier,
        "Audit score": `${check.report.score}/100 (${check.report.grade}, ${check.report.verdict})`,
        "SHA-256 digest": check.report.sha256?.combined || "unavailable",
        "Ledger version": `v${args.expectedVersion}`,
      };
      if (check.operatorNote) {
        details["Private local note"] = check.operatorNote;
      }
      return details;
    }

    if (action === "revoke_pinned_peer") {
      const check = App.page.checkRevokePin(args || {});
      if (!check.ok) {
        return { refusal: check.reason };
      }
      return {
        "Pin ID": check.pin.pinId,
        "Peer": check.pin.brand,
        "Network URL": check.pin.networkUrl,
        "Pinned tier": check.pin.trustTier,
        "Pinned SHA-256": check.pin.sha256Combined || "none",
        "Ledger version": `v${args.expectedVersion}`,
      };
    }

    return {};
  }

  static openDialog(content, resolve) {
    const dialog = document.createElement("dialog");
    dialog.className = "assistant-review";
    dialog.setAttribute("aria-labelledby", "assistant-review-title");
    const heading = document.createElement("h2");
    heading.id = "assistant-review-title";
    heading.textContent = content.title;
    heading.tabIndex = -1;
    heading.autofocus = true;
    const sentence = document.createElement("p");
    sentence.textContent = content.sentence;
    dialog.append(heading, sentence);

    const exact = document.createElement("details");
    const exactLabel = document.createElement("summary");
    exactLabel.textContent = "Technical details";
    const exactText = document.createElement("pre");
    exactText.textContent = content.exact;
    exact.append(exactLabel, exactText);

    const entries = Object.entries(content.details);
    if (entries.length) {
      const list = document.createElement("dl");
      for (const [label, value] of entries) {
        const term = document.createElement("dt");
        term.textContent = label;
        const description = document.createElement("dd");
        description.textContent = String(value);
        list.append(term, description);
      }
      dialog.append(list);
    } else {
      exact.open = true;
    }

    const confirmButton = document.createElement("button");
    confirmButton.textContent = content.confirm;
    confirmButton.addEventListener("click", dialog.close.bind(dialog, "confirm"));
    const declineButton = document.createElement("button");
    declineButton.className = "assistant-decline";
    declineButton.textContent = content.decline;
    declineButton.addEventListener("click", dialog.close.bind(dialog, "decline"));
    dialog.addEventListener("close", AssistantMount.finishDialog.bind(null, dialog, resolve));
    dialog.append(exact, confirmButton, declineButton);
    document.body.append(dialog);
    dialog.showModal();
  }

  static finishDialog(dialog, resolve) {
    const value = dialog.returnValue;
    dialog.returnValue = "";
    dialog.remove();
    resolve(value === "confirm");
  }

  static keepFocusInChat() {
    if (document.activeElement === document.body || document.activeElement === null) {
      document.querySelector("#ns-input")?.focus();
    }
  }
}

if (typeof window !== "undefined") {
  await AssistantMount.start();
}

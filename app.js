// ============================================================
// FlightMCP — WebMCP Flights Demo
// Demonstrates: session + client_id as sufficient agent identity
// Same WebMCP pattern as WebMCP-Retail; domain is flight search + booking.
// ============================================================

"use strict";

// Stable identifier for this site — sent to the Custom Agent on WS connect.
const SITE_LABEL = "flights";

// ------------------------------------------------------------
// Flight catalog — populated from /api/flights/search results.
// Cleared and repopulated on each search_flights call.
// ------------------------------------------------------------
const FLIGHTS = [];

// ------------------------------------------------------------
// Itinerary state — the single selected flight (or null).
// ------------------------------------------------------------
let selectedFlight = null; // { id, airline, origin, destination, date, price, emoji }

// ============================================================
// PingOne Protect (Signals) SDK
// ============================================================

let protectSdkReady  = false;
let protectSdkFailed = false;

function initProtectSDK() {
  const doInit = () => {
    if (!window._pingOneSignals) {
      protectSdkFailed = true;
      logToolEvent("[protect] _pingOneSignals not on window after ready event", "warn");
      return;
    }
    window._pingOneSignals.init({
      behavioralDataCollection:      true,
      universalDeviceIdentification: true,
    }).then(() => {
      protectSdkReady = true;
      logToolEvent("[protect] PingOne Protect SDK initialized — signals active", "info");
    }).catch(err => {
      protectSdkFailed = true;
      logToolEvent(`[protect] SDK init() failed: ${err?.message ?? err}`, "warn");
    });
  };

  if (window._pingOneSignalsReady) {
    doInit();
  } else {
    document.addEventListener("PingOneSignalsReadyEvent", doInit, { once: true });
  }
}

async function getProtectSignals(timeoutMs = 5000) {
  if (!protectSdkReady) {
    logToolEvent(
      protectSdkFailed
        ? "[protect] SDK failed to init — booking will proceed without signals"
        : "[protect] SDK not yet ready — booking will proceed without signals",
      "warn"
    );
    return null;
  }
  try {
    const payload = await Promise.race([
      window._pingOneSignals.getData(),
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error("getData() timed out")), timeoutMs)
      ),
    ]);
    logToolEvent(`[protect] getData() returned ${payload?.length ?? 0}-char signals payload`, "info");
    return payload ?? null;
  } catch (err) {
    logToolEvent(`[protect] getData() error: ${err?.message ?? err} — proceeding without signals`, "warn");
    return null;
  }
}

// ------------------------------------------------------------
// Verify modal helpers
// ------------------------------------------------------------

function openVerifyModal({ hint, qrUrl, webVerificationCode }) {
  const modal    = document.getElementById("modal-verify");
  const hintEl   = document.getElementById("verify-hint");
  const qrImg    = document.getElementById("verify-qr-img");
  const statusEl = document.getElementById("verify-status");
  const codeWrap = document.getElementById("verify-code-wrap");
  const codeEl   = document.getElementById("verify-code");

  if (hintEl)   hintEl.textContent = hint ?? "Scan the QR code to verify this transaction.";
  if (qrImg)  { qrImg.src = qrUrl || ""; qrImg.alt = "Transaction verification QR code"; }
  if (statusEl) statusEl.textContent = "Waiting for verification… polling every 4 seconds.";

  if (codeWrap && codeEl) {
    if (webVerificationCode) {
      codeEl.textContent = webVerificationCode;
      codeWrap.classList.remove("hidden");
    } else {
      codeWrap.classList.add("hidden");
    }
  }

  modal.classList.remove("hidden");

  return {
    close() {
      modal.classList.add("hidden");
      if (statusEl) statusEl.textContent = "";
      if (qrImg)  { qrImg.removeAttribute("src"); qrImg.alt = ""; }
      if (codeWrap) codeWrap.classList.add("hidden");
      if (codeEl)   codeEl.textContent = "";
    },
    setStatus(msg) {
      const el = document.getElementById("verify-status");
      if (el) el.textContent = msg;
    },
  };
}

async function runVerifyChallenge({ hint, qrUrl, webVerificationCode, requestBody }) {
  return new Promise((resolve) => {
    let done = false;

    const cancelBtn   = document.getElementById("verify-cancel");
    const cancelClone = cancelBtn.cloneNode(true);
    cancelBtn.replaceWith(cancelClone);
    cancelClone.addEventListener("click", () => {
      if (done) return;
      done = true;
      view.close();
      resolve({ cancelled: true, reason: "User cancelled verify transaction flow" });
    }, { once: true });

    const view = openVerifyModal({ hint, qrUrl, webVerificationCode });

    (async () => {
      const started    = Date.now();
      const maxMs      = 120_000;
      const intervalMs = 4_000;

      while (Date.now() - started < maxMs) {
        if (done) return;
        await new Promise(r => setTimeout(r, intervalMs));
        if (done) return;

        const elapsed = Math.floor((Date.now() - started) / 1000);
        view.setStatus(`Waiting for verification… ${elapsed}s elapsed (polling every 4s)`);

        let resp;
        try {
          resp = await apiRequest("POST", "/flights/book", {
            body: requestBody,
            requiresAuth: true,
          });
        } catch (err) {
          if (done) return;
          done = true;
          view.close();
          resolve({ error: err.message });
          return;
        }

        if (resp?.success && resp?.booking) {
          if (done) return;
          done = true;
          view.setStatus("Verification complete. Finalising booking…");
          view.close();
          resolve(resp);
          return;
        }
      }

      if (!done) {
        done = true;
        view.close();
        resolve({ error: "Verification timed out after 120 seconds. Please try booking again." });
      }
    })();
  });
}

// ------------------------------------------------------------
// Auth state
// ------------------------------------------------------------
let idTokenClaims = null;
let idTokenRaw = null;

// ============================================================
// OIDC helpers (PKCE)
// ============================================================

function randomBase64url(len) {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  return btoa(String.fromCharCode(...buf))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

async function sha256Base64url(plain) {
  const enc = new TextEncoder().encode(plain);
  const hash = await crypto.subtle.digest("SHA-256", enc);
  return btoa(String.fromCharCode(...new Uint8Array(hash)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function parseJwt(token) {
  try {
    const [, payload] = token.split(".");
    const json = atob(payload.replace(/-/g, "+").replace(/_/g, "/"));
    return JSON.parse(json);
  } catch {
    return null;
  }
}

async function startLogin() {
  const verifier = randomBase64url(64);
  const challenge = await sha256Base64url(verifier);

  sessionStorage.setItem("pkce_verifier", verifier);
  sessionStorage.setItem("oauth_state", randomBase64url(16));

  const params = new URLSearchParams({
    response_type: "code",
    client_id: CONFIG.PINGONE_CLIENT_ID,
    redirect_uri: CONFIG.PINGONE_REDIRECT_URI,
    scope: CONFIG.PINGONE_SCOPES,
    state: sessionStorage.getItem("oauth_state"),
    code_challenge: challenge,
    code_challenge_method: "S256",
    nonce: randomBase64url(16),
  });

  window.location.href = `${CONFIG.PINGONE_AS_BASE}/authorize?${params}`;
}

async function startSilentLogin() {
  const verifier = randomBase64url(64);
  const challenge = await sha256Base64url(verifier);

  sessionStorage.setItem("pkce_verifier", verifier);
  sessionStorage.setItem("oauth_state", randomBase64url(16));
  sessionStorage.setItem("silent_refresh", "1");

  const params = new URLSearchParams({
    response_type: "code",
    client_id: CONFIG.PINGONE_CLIENT_ID,
    redirect_uri: CONFIG.PINGONE_REDIRECT_URI,
    scope: CONFIG.PINGONE_SCOPES,
    state: sessionStorage.getItem("oauth_state"),
    code_challenge: challenge,
    code_challenge_method: "S256",
    nonce: randomBase64url(16),
    prompt: "none",
  });

  window.location.href = `${CONFIG.PINGONE_AS_BASE}/authorize?${params}`;
}

async function exchangeCode(code) {
  const verifier = sessionStorage.getItem("pkce_verifier");
  if (!verifier) throw new Error("No PKCE verifier in session");

  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: CONFIG.PINGONE_REDIRECT_URI,
    client_id: CONFIG.PINGONE_CLIENT_ID,
    code_verifier: verifier,
  });

  const resp = await fetch(`${CONFIG.PINGONE_AS_BASE}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });

  if (!resp.ok) {
    const err = await resp.text();
    throw new Error(`Token exchange failed: ${resp.status} ${err}`);
  }

  return resp.json();
}

// ============================================================
// WebMCP tool registration
// ============================================================

const toolRegistry = {};
const nativeRegisteredTools = new Set();
const nativeRegistrationFailures = new Map();

function ensureModelContextShim() {
  if (typeof navigator === "undefined") return null;

  if (!navigator.modelContext) {
    const shim = {
      __shopMcpShim: true,
      async registerTool(name, descriptor, handler) {
        toolRegistry[name] = { descriptor, handler };
      },
      unregisterTool(name) {
        delete toolRegistry[name];
      },
      listTools() {
        return Object.entries(toolRegistry).map(([name, value]) => ({
          name,
          description: value.descriptor?.description || "",
          parameters: value.descriptor?.parameters || {},
        }));
      },
      async callTool(name, args = {}) {
        const tool = toolRegistry[name];
        if (!tool) throw new Error(`Unknown tool: ${name}`);
        return tool.handler(args);
      },
    };
    navigator.modelContext = shim;
  }

  return navigator.modelContext;
}

function registerToolsWithNativeModelContext() {
  if (typeof navigator === "undefined" || !navigator.modelContext?.registerTool) return;
  if (navigator.modelContext.__shopMcpShim) return;

  Object.entries(toolRegistry).forEach(([name, value]) => {
    if (nativeRegisteredTools.has(name)) return;

    const inputSchema = value.descriptor?.parameters || { type: "object", properties: {} };
    const annotations = value.descriptor?.annotations;
    const candidates = [
      () => navigator.modelContext.registerTool({
        name,
        description: value.descriptor?.description || "",
        inputSchema,
        execute: value.handler,
        ...(annotations && { annotations }),
      }),
      () => navigator.modelContext.registerTool({
        name,
        description: value.descriptor?.description || "",
        inputSchema,
        handler: value.handler,
      }),
      () => navigator.modelContext.registerTool({
        name,
        description: value.descriptor?.description || "",
        parameters: inputSchema,
        execute: value.handler,
      }),
      () => navigator.modelContext.registerTool(name, value.descriptor, value.handler),
    ];

    let registered = false;
    let lastErrorMessage = "Unknown registerTool error";

    try {
      for (const attempt of candidates) {
        try {
          attempt();
          registered = true;
          break;
        } catch (e) {
          lastErrorMessage = e?.message || String(e);
        }
      }

      if (registered) {
        nativeRegisteredTools.add(name);
        nativeRegistrationFailures.delete(name);
        logToolEvent(`Registered tool "${name}" via navigator.modelContext`);
        return;
      }

      const prev = nativeRegistrationFailures.get(name);
      if (prev !== lastErrorMessage) {
        nativeRegistrationFailures.set(name, lastErrorMessage);
        logToolEvent(`navigator.modelContext.registerTool unavailable: ${lastErrorMessage}`, "warn");
      }
    } catch (e) {
      const msg = e?.message || String(e);
      const prev = nativeRegistrationFailures.get(name);
      if (prev !== msg) {
        nativeRegistrationFailures.set(name, msg);
        logToolEvent(`navigator.modelContext.registerTool unavailable: ${msg}`, "warn");
      }
    }
  });
}

function registerTool(name, descriptor, handler) {
  const instrumentedHandler = createInstrumentedToolHandler(name, handler);
  toolRegistry[name] = { descriptor, handler: instrumentedHandler, rawHandler: handler };

  const modelContext = ensureModelContextShim();
  if (modelContext?.__shopMcpShim && modelContext.registerTool) {
    modelContext.registerTool(name, descriptor, instrumentedHandler);
  }

  registerToolsWithNativeModelContext();
}

function unregisterTool(name) {
  delete toolRegistry[name];
  nativeRegisteredTools.delete(name);
  if (navigator.modelContext && !navigator.modelContext.__shopMcpShim) {
    try { navigator.modelContext.unregisterTool?.(name); } catch (_) { /* ignore */ }
  }
}

// ============================================================
// API client
// ============================================================

function checkTokenHealth(token) {
  const claims = parseJwt(token);
  if (!claims) {
    return { ok: false, reason: "Token is malformed — cannot decode JWT payload." };
  }

  const nowSec = Math.floor(Date.now() / 1000);

  if (claims.exp && claims.exp < nowSec) {
    const expired = new Date(claims.exp * 1000).toLocaleTimeString();
    return {
      ok: false,
      reason: `Token expired at ${expired}. ` +
              `The browser can read 'exp' without a key. ` +
              `The RS would also reject this with 401.`,
      claims,
    };
  }

  const aud       = claims.aud ? [].concat(claims.aud).join(", ") : "(not present)";
  const clientId  = claims.client_id || claims.azp || "(not present)";
  const scope     = claims.scope || "(not present)";

  return {
    ok: true,
    claims,
    rsChecks: {
      note: "RS validates these; browser logs them for transparency only.",
      aud,
      client_id: clientId,
      scope,
    },
  };
}

async function apiRequest(method, path, { body, requiresAuth = false } = {}) {
  const url = CONFIG.SHOP_API_BASE + path;
  const headers = { "Content-Type": "application/json" };

  if (requiresAuth) {
    const token = sessionStorage.getItem("access_token");

    if (!token) {
      throw new Error(
        "No access_token in sessionStorage — user must sign in before calling a protected tool."
      );
    }

    const health = checkTokenHealth(token);
    if (!health.ok) {
      logToolEvent(`[Token pre-flight] ✗ fail — ${health.reason}`, "error");
      throw new Error(`Token pre-flight failed: ${health.reason}`);
    }
    logToolEvent(
      `[Token pre-flight] ✓ exp OK — RS will also validate: ${JSON.stringify(health.rsChecks)}`,
      "info"
    );

    headers["Authorization"] = `Bearer ${token}`;
  }

  const requestMeta = { method, url, headers: { ...headers }, body: body ?? undefined };
  if (requiresAuth) {
    requestMeta["__note"] =
      "Bearer is the OIDC access_token from the PingOne session — " +
      "the agent forwards the user's credential; no separate agent OAuth required.";
  }
  logToolEvent(`[API] ${method} ${url}\n${JSON.stringify(requestMeta, null, 2)}`, "call");

  const resp = await fetch(url, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });

  if (!resp.ok) {
    if (resp.status === 401) {
      throw new Error(
        `[401 Unauthorized] Backend rejected the Bearer token. ` +
        `Likely causes: expired, wrong audience, or invalid signature.`
      );
    }
    if (resp.status === 403) {
      let detail;
      try { detail = await resp.json(); } catch { detail = null; }
      const msg = detail
        ? `[403 Forbidden] ${detail.error ?? "Denied"} — decision: ${detail.decision ?? "unknown"}` +
          (detail.advice?.length ? ` — advice: ${JSON.stringify(detail.advice)}` : "")
        : `[403 Forbidden] Backend accepted the token identity but denied the action.`;
      throw new Error(msg);
    }

    if (method === "POST") {
      logToolEvent(`[API] No backend at ${url} — returning simulated 200 (demo mode)`, "warn");
      return null;
    }

    throw new Error(`API ${method} ${url} → ${resp.status} ${resp.statusText}`);
  }

  return resp.json();
}

// ============================================================
// Session guard
// ============================================================

function requireSession() {
  if (sessionStorage.getItem("access_token")) return null;
  return {
    error: "Session required.",
    detail: "The user must sign in before any tool can be used.",
  };
}

// ============================================================
// Tools
// ============================================================

// Tool: search_flights
registerTool(
  "search_flights",
  {
    description: "Searches available flights by origin, destination, and date. Returns matching flights. Requires an active user session.",
    parameters: {
      type: "object",
      properties: {
        origin:      { type: "string",  description: "Departure airport code (e.g. SFO)" },
        destination: { type: "string",  description: "Arrival airport code (e.g. NYC)" },
        date:        { type: "string",  description: "Travel date (YYYY-MM-DD)" },
        passengers:  { type: "integer", description: "Number of passengers (default 1)", minimum: 1 },
        max_price:   { type: "number",  description: "Maximum price per ticket in USD" },
      },
    },
    annotations: { readOnlyHint: "true" },
    ui: {
      labels: [{ text: "GET" }, { text: "API", cls: "tool-label-api" }],
      desc: "GET <code>/api/flights/search</code> — search flights by origin, destination, date.",
      inputs: "search",
    },
  },
  async ({ origin, destination, date, passengers, max_price } = {}) => {
    const sessionError = requireSession();
    if (sessionError) return sessionError;

    const params = new URLSearchParams();
    if (origin)      params.set("origin",      origin);
    if (destination) params.set("destination", destination);
    if (date)        params.set("date",         date);
    if (passengers)  params.set("passengers",   String(passengers));
    if (max_price)   params.set("max_price",    String(max_price));

    const data = await apiRequest("GET", `/flights/search?${params}`);
    if (data?.flights) {
      FLIGHTS.length = 0;
      data.flights.forEach(f => FLIGHTS.push({ ...f }));
      renderFlights();
    }
    return data;
  }
);

// Tool: select_flight
registerTool(
  "select_flight",
  {
    description: "Selects a flight from search results by flight ID, placing it in the itinerary.",
    parameters: {
      type: "object",
      properties: {
        flight_id: { type: "string", description: "Flight ID from search results" },
      },
      required: ["flight_id"],
    },
    ui: {
      labels: [{ text: "MUTATE", cls: "tool-label-mutate" }],
      desc: "Selects a flight by ID and adds it to the itinerary.",
      inputs: "select",
    },
  },
  async ({ flight_id }) => {
    const sessionError = requireSession();
    if (sessionError) return sessionError;

    const flight = FLIGHTS.find(f => f.id === flight_id);
    if (!flight) {
      return { error: `Flight "${flight_id}" not found. Run search_flights first.` };
    }
    selectedFlight = { ...flight };
    renderItinerary();
    return { success: true, selected: itinerarySummary() };
  }
);

// Tool: view_itinerary
registerTool(
  "view_itinerary",
  {
    description: "Returns the currently selected flight and booking total. Requires an active user session.",
    parameters: {},
    annotations: { readOnlyHint: "true" },
    ui: {
      labels: [{ text: "GET" }],
      desc: "Returns the current itinerary (selected flight and total) as JSON.",
    },
  },
  async () => {
    const sessionError = requireSession();
    if (sessionError) return sessionError;
    return itinerarySummary();
  }
);

// Tool: clear_flight — registered dynamically via syncBookingTools() when a flight is selected
const CLEAR_FLIGHT_DESCRIPTOR = {
  description: "Removes the currently selected flight from the itinerary.",
  parameters: {},
  ui: {
    labels: [{ text: "MUTATE", cls: "tool-label-mutate" }],
    desc: "Removes the selected flight from the itinerary.",
  },
};

async function clearFlightHandler() {
  const sessionError = requireSession();
  if (sessionError) return sessionError;
  if (!selectedFlight) {
    return { error: "No flight is currently selected." };
  }
  const removed = { ...selectedFlight };
  selectedFlight = null;
  renderItinerary();
  return { success: true, removed };
}

// Tool: book_flight — registered dynamically via syncBookingTools() when a flight is selected
const BOOK_FLIGHT_DESCRIPTOR = {
  description: "Books the selected flight using the user's access_token as a Bearer credential. Requires user confirmation via elicitation before the request is sent.",
  parameters: {},
  ui: {
    labels: [
      { text: "ELICIT",  cls: "tool-label-confirm" },
      { text: "API",     cls: "tool-label-api" },
      { text: "BEARER",  cls: "tool-label-auth" },
    ],
    desc: "POST <code>/api/flights/book</code> — elicits confirmation, then calls the API with <code>Authorization: Bearer &lt;access_token&gt;</code>.",
  },
};

async function bookFlightHandler(args, client) {
  const sessionError = requireSession();
  if (sessionError) return sessionError;

  if (!selectedFlight) {
    return { error: "No flight selected. Use select_flight first." };
  }

  const signalsPromise = getProtectSignals();

  const userDecision = await (client?.requestUserInteraction
    ? client.requestUserInteraction(() => new Promise((resolve) => showBookingModal(resolve)))
    : new Promise((resolve) => showBookingModal(resolve)));

  if (userDecision.cancelled) return userDecision;

  const signalsPayload = await signalsPromise;

  const requestBody = {
    booking_id:    userDecision.booking.booking_id,
    flight:        userDecision.booking.flight,
    total:         userDecision.booking.total,
    ...(signalsPayload && { signalsPayload }),
  };

  let apiResponse;
  try {
    apiResponse = await apiRequest("POST", "/flights/book", {
      body: requestBody,
      requiresAuth: true,
    });
  } catch (err) {
    showBookingDenied(err.message);
    throw err;
  }

  if (apiResponse?.denied && apiResponse.statements?.length) {
    for (const stmt of apiResponse.statements) {
      const p = stmt.payload ?? {};

      if (stmt.code === "deny-stepup") {
        logToolEvent(`[book_flight] P1AZ: deny-stepup — eliciting OTP via WebMCP Elicitation`, "info");

        const otpResult = await (client?.requestUserInteraction
          ? client.requestUserInteraction(() => new Promise(resolve => showOtpModal(p.message, resolve)))
          : new Promise(resolve => showOtpModal(p.message, resolve)));

        if (otpResult.cancelled) return otpResult;

        let mfaResponse;
        try {
          mfaResponse = await apiRequest("POST", "/flights/book", {
            body: { ...requestBody, otpCode: otpResult.otpCode, deviceAuthenticationId: p.deviceAuthenticationId },
            requiresAuth: true,
          });
        } catch (err) { showBookingDenied(err.message); throw err; }

        showBookingSuccess(mfaResponse.booking ?? userDecision.booking);
        selectedFlight = null;
        renderItinerary();
        return mfaResponse;
      }

      if (stmt.code === "deny-verify") {
        logToolEvent(`[book_flight] P1AZ: deny-verify — displaying QR and polling every 4s`, "info");

        if (!p.verifyTransactionId || !p.qrUrl) {
          const message = "deny-verify statement is missing verifyTransactionId or qrUrl.";
          showBookingDenied(message);
          throw new Error(message);
        }

        const verifyResult = await (client?.requestUserInteraction
          ? client.requestUserInteraction(() => runVerifyChallenge({
              hint: p.message, qrUrl: p.qrUrl,
              webVerificationCode: p.webVerificationCode,
              requestBody: { ...requestBody, verifyTransactionId: p.verifyTransactionId },
            }))
          : runVerifyChallenge({
              hint: p.message, qrUrl: p.qrUrl,
              webVerificationCode: p.webVerificationCode,
              requestBody: { ...requestBody, verifyTransactionId: p.verifyTransactionId },
            }));

        if (verifyResult.cancelled) return verifyResult;
        if (verifyResult.error) { showBookingDenied(verifyResult.error); throw new Error(verifyResult.error); }

        showBookingSuccess(verifyResult.booking ?? userDecision.booking);
        selectedFlight = null;
        renderItinerary();
        return verifyResult;
      }

      logToolEvent(`[book_flight] P1AZ: unhandled statement code "${stmt.code}" — no handler registered`, "warn");
    }

    const codes = apiResponse.statements.map(s => s.code).join(", ");
    const message = `Booking denied — unhandled statement code(s): ${codes}`;
    showBookingDenied(message);
    throw new Error(message);
  }

  const finalResult = apiResponse ?? {
    success: true,
    source: "demo-simulated",
    booking: userDecision.booking,
  };

  showBookingSuccess(finalResult.booking ?? userDecision.booking);
  selectedFlight = null;
  renderItinerary();

  return finalResult;
}

// ============================================================
// Itinerary helpers
// ============================================================

function itinerarySummary() {
  if (!selectedFlight) return { selected: null, total: 0 };
  return {
    selected: {
      flight_id:   selectedFlight.id,
      airline:     selectedFlight.airline,
      origin:      selectedFlight.origin,
      destination: selectedFlight.destination,
      date:        selectedFlight.date,
      price:       selectedFlight.price,
    },
    total: selectedFlight.price,
  };
}

function renderToolCards() {
  const badge = document.getElementById("tool-count-badge");
  if (badge) badge.textContent = `${Object.keys(toolRegistry).length} tools registered`;

  const list = document.getElementById("tool-list");
  if (!list) return;

  list.innerHTML = Object.entries(toolRegistry).map(([name, value]) => {
    const ui = value.descriptor?.ui || {};
    const labels = (ui.labels || []).map(l =>
      `<span class="tool-label ${l.cls || ""}">${l.text}</span>`
    ).join("");

    let inputs = "";
    if (ui.inputs === "search") {
      inputs = `
        <div class="tool-inputs" style="grid-template-columns:1fr 1fr 1fr">
          <label>Origin<input id="tool-origin" type="text" placeholder="SFO" class="tool-input" /></label>
          <label>Destination<input id="tool-destination" type="text" placeholder="NYC" class="tool-input" /></label>
          <label>Date<input id="tool-date" type="text" placeholder="2026-05-15" class="tool-input" /></label>
        </div>`;
    } else if (ui.inputs === "select") {
      inputs = `
        <div class="tool-inputs">
          <label>Flight ID<select id="tool-flight-id"></select></label>
        </div>`;
    }

    return `
      <div class="tool-card">
        <div class="tool-header">
          <code class="tool-name">${name}</code>
          ${labels}
        </div>
        <p class="tool-desc">${ui.desc || value.descriptor?.description || ""}</p>
        ${inputs}
        <button class="btn-tool" data-tool="${name}">Call tool</button>
      </div>`;
  }).join("");

  // Populate flight select
  const sel = document.getElementById("tool-flight-id");
  if (sel && FLIGHTS.length > 0) {
    sel.innerHTML = FLIGHTS.map(f =>
      `<option value="${f.id}">${f.emoji || "✈️"} ${f.airline} ${f.origin}→${f.destination} ${f.date} $${f.price.toFixed(2)}</option>`
    ).join("");
  }
}

function syncBookingTools() {
  const hasSelection = selectedFlight !== null;
  let changed = false;

  for (const [name, descriptor, handler] of [
    ["clear_flight", CLEAR_FLIGHT_DESCRIPTOR, clearFlightHandler],
    ["book_flight",  BOOK_FLIGHT_DESCRIPTOR,  bookFlightHandler],
  ]) {
    const isRegistered = name in toolRegistry;
    if (hasSelection && !isRegistered) {
      registerTool(name, descriptor, handler);
      logToolEvent(`[tools] ${name} registered — flight selected`);
      changed = true;
    } else if (!hasSelection && isRegistered) {
      unregisterTool(name);
      logToolEvent(`[tools] ${name} unregistered — no flight selected`);
      changed = true;
    }
  }

  if (changed) {
    renderToolCards();
    if (typeof notifyToolsUpdate === "function") notifyToolsUpdate();
  }
}

document.addEventListener("DOMContentLoaded", () => {
  renderToolCards();

  const footnote = document.getElementById("login-scope");
  if (footnote) footnote.textContent = CONFIG.PINGONE_SCOPES;

  // ── Agent panel wiring ──────────────────────────────────────────
  document.getElementById("btn-agent-connect")?.addEventListener("click", () => {
    const state = (typeof getAgentConnectionState === "function")
      ? getAgentConnectionState()
      : "disconnected";
    if (state === "connected") {
      if (typeof disconnectAgent === "function") disconnectAgent();
    } else {
      const urlInput = document.getElementById("agent-url-input");
      const url = urlInput?.value.trim();
      if (!url) return;
      connectToAgent(url, SITE_LABEL, buildToolManifest, invokeToolForAgent, onAgentTextMessage);
    }
  });

  document.getElementById("btn-agent-send")?.addEventListener("click", () => {
    const input = document.getElementById("agent-chat-input");
    if (!input) return;
    const text = input.value.trim();
    if (!text) return;
    sendUserMessage(text);
    input.value = "";
  });

  document.getElementById("agent-chat-input")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      const input = e.target;
      const text = input.value.trim();
      if (!text) return;
      sendUserMessage(text);
      input.value = "";
    }
  });
});

function renderItinerary() {
  const list   = document.getElementById("cart-list");
  const footer = document.getElementById("cart-footer");
  const badge  = document.getElementById("cart-count");
  const total  = document.getElementById("cart-total");

  badge.textContent = selectedFlight ? "1" : "0";

  if (!selectedFlight) {
    list.innerHTML = '<p class="cart-empty">No flight selected.</p>';
    footer.classList.add("hidden");
    syncBookingTools();
    return;
  }

  const f = selectedFlight;
  list.innerHTML = `
    <div class="cart-item">
      <span class="cart-item-name">${f.emoji || "✈️"} ${f.airline} — ${f.origin} → ${f.destination}</span>
      <span class="cart-item-qty">${f.date}</span>
      <span class="cart-item-price">$${f.price.toFixed(2)}</span>
      <button class="cart-remove" id="btn-clear-flight" title="Remove">✕</button>
    </div>
  `;

  total.textContent = `$${f.price.toFixed(2)}`;
  footer.classList.remove("hidden");

  document.getElementById("btn-clear-flight")?.addEventListener("click", () => {
    invokeTool("clear_flight");
  });

  syncBookingTools();
}

// ============================================================
// Booking modal (elicitation)
// ============================================================

function showBookingModal(resolvePromise) {
  const modal   = document.getElementById("modal-checkout");
  const summary = itinerarySummary();
  const summaryEl = document.getElementById("modal-summary");

  if (summary.selected) {
    const s = summary.selected;
    summaryEl.textContent =
      `${s.emoji || "✈️"} ${s.airline} — ${s.origin} → ${s.destination}\n` +
      `Date: ${s.date}\nTotal: $${s.price.toFixed(2)}`;
  }
  modal.classList.remove("hidden");

  const confirm = document.getElementById("modal-confirm");
  const cancel  = document.getElementById("modal-cancel");

  function cleanup() {
    modal.classList.add("hidden");
    confirm.replaceWith(confirm.cloneNode(true));
    cancel.replaceWith(cancel.cloneNode(true));
  }

  document.getElementById("modal-confirm").addEventListener("click", () => {
    cleanup();
    const rand = Math.random().toString(36).slice(2, 8).toUpperCase();
    const result = {
      booking: {
        booking_id: `BK-${Date.now()}-${rand}`,
        flight:     itinerarySummary().selected,
        total:      selectedFlight?.price ?? 0,
      },
    };
    resolvePromise(result);
  }, { once: true });

  document.getElementById("modal-cancel").addEventListener("click", () => {
    cleanup();
    resolvePromise({ cancelled: true, reason: "User declined booking via elicitation" });
  }, { once: true });
}

function showBookingSuccess(booking) {
  document.getElementById("order-denied")?.classList.add("hidden");
  const el     = document.getElementById("order-success");
  const detail = document.getElementById("order-detail");
  detail.textContent = `Booking ${booking.booking_id} confirmed — $${(booking.total ?? 0).toFixed(2)}`;
  el.classList.remove("hidden");
}

function showBookingDenied(reason) {
  document.getElementById("order-success")?.classList.add("hidden");
  const el = document.getElementById("order-denied");
  if (!el) return;
  const detail = document.getElementById("order-denied-detail");
  if (detail) detail.textContent = reason;
  el.classList.remove("hidden");
}

// OTP elicitation modal
function showOtpModal(hint, resolvePromise) {
  const modal  = document.getElementById("modal-otp");
  const hintEl = document.getElementById("otp-hint");
  const input  = document.getElementById("otp-input");

  if (hintEl) hintEl.textContent = hint ?? "Enter the OTP sent to your registered email.";
  if (input)  input.value = "";
  modal.classList.remove("hidden");
  requestAnimationFrame(() => input?.focus());

  const submit = document.getElementById("otp-submit");
  const cancel = document.getElementById("otp-cancel");

  function cleanup() {
    modal.classList.add("hidden");
    document.getElementById("otp-submit").replaceWith(submit.cloneNode(true));
    document.getElementById("otp-cancel").replaceWith(cancel.cloneNode(true));
  }

  function trySubmit() {
    const code = document.getElementById("otp-input").value.trim();
    if (!code) return;
    cleanup();
    resolvePromise({ otpCode: code });
  }

  document.getElementById("otp-submit").addEventListener("click", trySubmit, { once: true });
  document.getElementById("otp-cancel").addEventListener("click", () => {
    cleanup();
    resolvePromise({ cancelled: true, reason: "User cancelled OTP entry" });
  }, { once: true });
  input?.addEventListener("keydown", function onKey(e) {
    if (e.key === "Enter") { input.removeEventListener("keydown", onKey); trySubmit(); }
  });
}

document.addEventListener("click", (e) => {
  if (e.target.id === "btn-continue") {
    document.getElementById("order-success").classList.add("hidden");
  }
  if (e.target.id === "btn-continue-denied") {
    document.getElementById("order-denied").classList.add("hidden");
  }
});

// ============================================================
// Tool console
// ============================================================

const _SRC_CLASS = { "ui": "ui", "custom-agent": "agent", "navigator.modelContext": "mc" };

function logToolEvent(message, level = "info", source = null) {
  const log = document.getElementById("tool-log");
  if (!log) return;
  const entry = document.createElement("div");
  const srcClass = source ? ` log-source-${_SRC_CLASS[source] ?? source}` : "";
  entry.className = `log-entry log-${level}${srcClass}`;
  entry.textContent = `[${new Date().toLocaleTimeString()}] ${message}`;
  log.appendChild(entry);
  log.scrollTop = log.scrollHeight;
}

function stringifyForLog(data) {
  try { return JSON.stringify(data, null, 2); } catch { return String(data); }
}

function sanitizeRequestForLog(rawRequest) {
  if (!rawRequest || typeof rawRequest !== "object") return rawRequest;
  if (!("__shopMcpMeta" in rawRequest)) return rawRequest;
  const copy = { ...rawRequest };
  delete copy.__shopMcpMeta;
  return copy;
}

function normalizeToolInvocation(rawRequest) {
  const request = rawRequest ?? {};
  const metaSource = request?.__shopMcpMeta?.source;
  const isWrapped = metaSource === "ui" || metaSource === "custom-agent";
  const source = isWrapped ? metaSource : "navigator.modelContext";
  const args = isWrapped ? (request.arguments ?? {}) : request;
  const requestForLog = sanitizeRequestForLog(request);
  return { source, args, requestForLog };
}

function createInstrumentedToolHandler(name, handler) {
  return async (rawRequest = {}, client) => {
    const { source, args, requestForLog } = normalizeToolInvocation(rawRequest);
    const started = Date.now();

    logToolEvent(
      `→ [${source}] ${name} request: ${stringifyForLog(requestForLog)}`,
      "call", source
    );

    if (requestForLog !== args) {
      logToolEvent(
        `→ [${source}] ${name} args: ${stringifyForLog(args)}`,
        "call", source
      );
    }

    try {
      const result = await handler(args, client);
      logToolEvent(
        `← [${source}] ${name} response (${Date.now() - started}ms): ${stringifyForLog(result)}`,
        "result", source
      );
      return { content: [{ type: "text", text: JSON.stringify(result) }] };
    } catch (err) {
      const message = err?.message || String(err);
      logToolEvent(`← [${source}] ${name} error: ${message}`, "error", source);
      return {
        content: [{ type: "text", text: JSON.stringify({ error: message }) }],
        isError: true,
      };
    }
  };
}

async function invokeTool(name, args = {}) {
  const tool = toolRegistry[name];
  if (!tool) {
    logToolEvent(`Unknown tool: ${name}`, "error");
    return;
  }

  const mockClient = {
    requestUserInteraction: async (callback) => callback(),
  };

  try {
    await tool.handler(
      { __shopMcpMeta: { source: "ui" }, arguments: args },
      mockClient
    );
  } catch (err) {
    logToolEvent(`Tool error: ${err.message}`, "error");
  }
}

// Wire up tool buttons
document.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-tool]");
  if (!btn) return;

  const toolName = btn.dataset.tool;

  if (toolName === "search_flights") {
    const origin      = document.getElementById("tool-origin")?.value.trim();
    const destination = document.getElementById("tool-destination")?.value.trim();
    const date        = document.getElementById("tool-date")?.value.trim();
    await invokeTool("search_flights", { origin, destination, date });
  } else if (toolName === "select_flight") {
    const flight_id = document.getElementById("tool-flight-id")?.value;
    await invokeTool("select_flight", { flight_id });
  } else {
    await invokeTool(toolName);
  }
});

// ============================================================
// Token inspector
// ============================================================

function renderTokenInspector(idClaims, idRaw, atClaims, atRaw) {
  const atAud      = atClaims?.aud ? [].concat(atClaims.aud).join(", ") : "(not present)";
  const atClientId = atClaims?.client_id || atClaims?.azp || "(not present)";
  document.getElementById("token-at-aud").textContent       = atAud;
  document.getElementById("token-at-client-id").textContent = atClientId;

  function buildClaimsTable(claims, tableId, highlightKeys) {
    const table = document.getElementById(tableId);
    if (!claims || !table) return;

    const priority = ["iss", "sub", "aud", "client_id", "azp", "iat", "exp", "scope", "nonce", "name", "email", "given_name", "family_name"];
    const sorted = [
      ...priority.filter(k => k in claims),
      ...Object.keys(claims).filter(k => !priority.includes(k)),
    ];

    table.innerHTML = sorted.map(key => {
      const val = claims[key];
      const isHighlighted = highlightKeys.includes(key);
      const displayVal = typeof val === "object" ? JSON.stringify(val) : String(val);

      let formatted = displayVal;
      if ((key === "iat" || key === "exp" || key === "auth_time") && typeof val === "number") {
        const d = new Date(val * 1000);
        formatted = `${displayVal} (${d.toLocaleString()})`;
      }

      return `
        <div class="claim-row ${isHighlighted ? "claim-row-highlight" : ""}">
          <span class="claim-key">${key}</span>
          <span class="claim-value ${isHighlighted ? "claim-value-highlight" : ""}">${formatted}</span>
        </div>
      `;
    }).join("");
  }

  buildClaimsTable(atClaims, "at-claims-table", ["aud", "client_id", "azp", "scope"]);
  buildClaimsTable(idClaims, "it-claims-table", ["sub", "aud", "client_id"]);

  document.querySelectorAll(".token-tab").forEach(btn => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.tab;
      document.querySelectorAll(".token-tab").forEach(b => b.classList.remove("token-tab-active"));
      btn.classList.add("token-tab-active");
      document.getElementById("tab-at").classList.toggle("hidden", tab !== "at");
      document.getElementById("tab-it").classList.toggle("hidden", tab !== "it");
    });
  });
}

// ============================================================
// Flight grid
// ============================================================

function renderFlights() {
  const grid = document.getElementById("product-grid");
  if (!grid) return;

  if (FLIGHTS.length === 0) {
    grid.innerHTML = '<p style="color:var(--ping-muted);font-size:.875rem">No flights found.</p>';
    return;
  }

  grid.innerHTML = FLIGHTS.map(f => `
    <div class="product-card">
      <div class="product-emoji">${f.emoji || "✈️"}</div>
      <div class="product-info">
        <div class="product-name">${f.airline}</div>
        <div class="product-desc">${f.origin} → ${f.destination} · ${f.date}</div>
        <div class="product-price">$${f.price.toFixed(2)}</div>
      </div>
      <button class="btn-add-to-cart" data-flight-id="${f.id}">
        Select
      </button>
    </div>
  `).join("");

  grid.querySelectorAll(".btn-add-to-cart").forEach(btn => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.flightId;
      const mockClient = { requestUserInteraction: async (cb) => cb() };
      await toolRegistry["select_flight"]?.handler(
        { __shopMcpMeta: { source: "ui" }, arguments: { flight_id: id } },
        mockClient
      );
      btn.textContent = "Selected ✓";
      setTimeout(() => { btn.textContent = "Select"; }, 1200);
    });
  });

  // Update the tool console select
  const sel = document.getElementById("tool-flight-id");
  if (sel) {
    sel.innerHTML = FLIGHTS.map(f =>
      `<option value="${f.id}">${f.emoji || "✈️"} ${f.airline} ${f.origin}→${f.destination} ${f.date} $${f.price.toFixed(2)}</option>`
    ).join("");
  }
}

// ============================================================
// Checkout button (direct, not via tool)
// ============================================================

document.addEventListener("click", async (e) => {
  if (e.target.id === "btn-checkout") {
    await invokeTool("book_flight");
  }
});

// ============================================================
// View management
// ============================================================

function showView(name) {
  document.querySelectorAll(".view").forEach(v => v.classList.add("hidden"));
  document.getElementById(`view-${name}`).classList.remove("hidden");
}

// ============================================================
// Auth flow
// ============================================================

document.getElementById("btn-login").addEventListener("click", startLogin);

(function () {
  const btn    = document.getElementById("btn-toggle-inspector");
  const layout = document.querySelector(".app-layout");
  const aside  = document.querySelector(".inspector-column");
  const hidden = sessionStorage.getItem("inspector_hidden") === "1";

  function applyState(isHidden) {
    layout.classList.toggle("inspector-hidden", isHidden);
    aside.classList.toggle("inspector-hidden", isHidden);
    btn.textContent = isHidden ? "Show Tools" : "Hide Tools";
    sessionStorage.setItem("inspector_hidden", isHidden ? "1" : "0");
  }

  applyState(hidden);
  btn.addEventListener("click", () => {
    applyState(!layout.classList.contains("inspector-hidden"));
  });
}());

document.getElementById("btn-logout").addEventListener("click", () => {
  const apiBase = sessionStorage.getItem("apiBase");
  sessionStorage.clear();
  if (apiBase) sessionStorage.setItem("apiBase", apiBase);
  idTokenClaims = null;
  idTokenRaw = null;
  selectedFlight = null;

  const endSession = `${CONFIG.PINGONE_AS_BASE}/signoff?post_logout_redirect_uri=${encodeURIComponent(CONFIG.PINGONE_REDIRECT_URI)}`;
  window.location.href = endSession;
});

async function handleCallback() {
  const params = new URLSearchParams(window.location.search);
  const code   = params.get("code");
  const state  = params.get("state");
  const error  = params.get("error");

  if (error) {
    const wasSilent = sessionStorage.getItem("silent_refresh");
    sessionStorage.removeItem("silent_refresh");
    if (wasSilent && (error === "login_required" || error === "interaction_required")) {
      sessionStorage.clear();
      showView("login");
    } else {
      logToolEvent(`Auth error: ${error} — ${params.get("error_description")}`, "error");
      showView("login");
    }
    return true;
  }

  if (!code) return false;

  const storedState = sessionStorage.getItem("oauth_state");
  if (state !== storedState) {
    console.warn("State mismatch — possible CSRF");
    showView("login");
    return true;
  }

  window.history.replaceState({}, document.title, window.location.pathname);

  try {
    const tokens = await exchangeCode(code);
    idTokenRaw    = tokens.id_token;
    idTokenClaims = parseJwt(idTokenRaw);

    sessionStorage.setItem("id_token",      idTokenRaw);
    sessionStorage.setItem("access_token",  tokens.access_token || "");
    sessionStorage.removeItem("silent_refresh");

    mountApp();
  } catch (err) {
    console.error("Token exchange failed:", err);
    const errMsg = document.createElement("p");
    errMsg.style.cssText = "color:red;text-align:center;padding:1rem";
    errMsg.textContent = `Login failed: ${err.message}`;
    document.getElementById("view-login").querySelector(".login-card").appendChild(errMsg);
    showView("login");
  }

  return true;
}

async function mountApp() {
  renderItinerary();

  const name = idTokenClaims?.name || idTokenClaims?.preferred_username || idTokenClaims?.email || idTokenClaims?.sub || "User";
  document.getElementById("nav-username").textContent = name;

  renderTokenInspector(
    idTokenClaims,
    idTokenRaw,
    parseJwt(sessionStorage.getItem("access_token")),
    sessionStorage.getItem("access_token")
  );

  showView("app");

  logToolEvent(`Session established for ${name}`);
  logToolEvent(`client_id: ${CONFIG.PINGONE_CLIENT_ID} — agent identity signal present in token`);
  logToolEvent(`Use search_flights to find available flights.`, "info");

  initProtectSDK();

  // ── AG-UI Custom Agent ──────────────────────────────────────────────────────
  const agentPanel = document.getElementById("agent-panel");
  if (agentPanel) {
    if (CONFIG.AGUI_AGENT_URL) {
      agentPanel.classList.remove("hidden");
      const urlInput = document.getElementById("agent-url-input");
      if (urlInput) urlInput.value = CONFIG.AGUI_AGENT_URL;
      connectToAgent(
        CONFIG.AGUI_AGENT_URL,
        SITE_LABEL,
        buildToolManifest,
        invokeToolForAgent,
        onAgentTextMessage
      );
    } else {
      agentPanel.classList.add("hidden");
    }
  }
}

// ============================================================
// AG-UI Custom Agent bridge
// ============================================================

function buildToolManifest() {
  return Object.entries(toolRegistry).map(([name, value]) => ({
    name,
    description: value.descriptor?.description || "",
    parameters:  value.descriptor?.parameters  || { type: "object", properties: {} },
  }));
}

async function invokeToolForAgent(toolCallId, name, argsString) {
  const tool = toolRegistry[name];
  if (!tool) return JSON.stringify({ error: `Unknown tool: ${name}` });

  const mockClient = { requestUserInteraction: async (cb) => cb() };

  let args;
  try { args = JSON.parse(argsString); } catch { args = {}; }

  const result = await tool.handler(
    { __shopMcpMeta: { source: "custom-agent" }, arguments: args },
    mockClient
  );

  return result?.content?.[0]?.text ?? JSON.stringify(result);
}

function onAgentTextMessage(delta, messageId, done) {
  const thread = document.getElementById("agent-message-thread");
  if (!thread) return;

  thread.querySelector(".agent-thread-empty")?.remove();

  let bubble = thread.querySelector(`[data-msg-id="${CSS.escape(messageId)}"]`);
  if (!bubble) {
    bubble = document.createElement("div");
    bubble.className     = "agent-bubble agent-msg-assistant";
    bubble.dataset.msgId = messageId;
    thread.appendChild(bubble);
  }

  if (delta) bubble.textContent += delta;
  if (done)  bubble.classList.add("agent-msg-done");

  thread.scrollTop = thread.scrollHeight;
}

function sendUserMessage(text) {
  const trimmed = text.trim();
  if (!trimmed) return;

  const thread = document.getElementById("agent-message-thread");
  if (thread) {
    thread.querySelector(".agent-thread-empty")?.remove();
    const bubble = document.createElement("div");
    bubble.className = "agent-bubble agent-msg-user";
    bubble.textContent = trimmed;
    thread.appendChild(bubble);
    thread.scrollTop = thread.scrollHeight;
  }

  if (typeof sendToAgent === "function") {
    sendToAgent({ type: "USER_MESSAGE", message: trimmed });
  }
}

// ============================================================
// Boot
// ============================================================

async function boot() {
  ensureModelContextShim();

  let attempts = 0;
  const registrationTimer = setInterval(() => {
    registerToolsWithNativeModelContext();
    attempts += 1;
    if (attempts >= 20 || Object.keys(toolRegistry).every(name => nativeRegisteredTools.has(name))) {
      clearInterval(registrationTimer);
    }
  }, 500);

  const isCallback = await handleCallback();
  if (isCallback) return;

  const storedIdToken     = sessionStorage.getItem("id_token");
  const storedAccessToken = sessionStorage.getItem("access_token");

  if (storedIdToken) {
    idTokenRaw    = storedIdToken;
    idTokenClaims = parseJwt(storedIdToken);
  }

  if (storedAccessToken) {
    const atClaims = parseJwt(storedAccessToken);

    if (atClaims?.exp && atClaims.exp * 1000 < Date.now()) {
      sessionStorage.clear();
      await startSilentLogin();
      return;
    }

    mountApp();
    return;
  }

  showView("login");
}

boot();

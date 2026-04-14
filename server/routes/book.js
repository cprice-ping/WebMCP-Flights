// POST /api/flights/book
//
// Full server-side trust chain — mirrors WebMCP-Retail checkout.js exactly:
//   1. Extract Bearer token from Authorization header
//   2. Validate AT signature + exp via JWKS (server-side)
//   3. Request a PingOne Authorize decision, forwarding user + booking context
//   4. PERMIT  → generate booking record, return confirmation
//      DENY    → 403 with decision detail so the agent can explain why

import { Router } from "express";
import { randomUUID } from "crypto";
import { validateAccessToken } from "../lib/token.js";
import { requestDecision, agentIdentityParameters } from "../lib/pingone-az.js";

const router = Router();

function maskSubject(sub) {
  if (!sub || typeof sub !== "string") return "(unknown)";
  return `${sub.slice(0, 8)}…(${sub.length})`;
}

function normalizeBookingRequest(body = {}) {
  const { flight, total, otpCode, deviceAuthenticationId, verifyTransactionId, signalsPayload } = body ?? {};

  if (!flight || typeof flight !== "object") {
    return { error: "flight is required and must be an object." };
  }

  if (!flight.flight_id || typeof flight.flight_id !== "string" || flight.flight_id.length > 64) {
    return { error: "flight.flight_id is required and must be a string (max 64 chars)." };
  }

  const finalTotal = total === undefined ? Number(flight.price ?? 0) : Number(total);
  if (!Number.isFinite(finalTotal) || finalTotal <= 0 || finalTotal > 100_000) {
    return { error: "total must be a positive number less than 100,000." };
  }

  const cleanOtp = otpCode == null ? undefined : String(otpCode).trim();
  if (cleanOtp !== undefined && !/^\d{4,8}$/.test(cleanOtp)) {
    return { error: "OTP code must be 4-8 digits." };
  }

  const cleanDeviceAuthId = deviceAuthenticationId == null ? undefined : String(deviceAuthenticationId).trim();
  if (cleanDeviceAuthId !== undefined && cleanDeviceAuthId.length > 128) {
    return { error: "deviceAuthenticationId is too long." };
  }

  const cleanVerifyTxId = verifyTransactionId == null ? undefined : String(verifyTransactionId).trim();
  if (cleanVerifyTxId !== undefined && cleanVerifyTxId.length > 128) {
    return { error: "verifyTransactionId is too long." };
  }

  const cleanSignals = signalsPayload == null
    ? undefined
    : String(signalsPayload).slice(0, 100_000);

  return {
    flight,
    total: finalTotal,
    otpCode: cleanOtp,
    deviceAuthenticationId: cleanDeviceAuthId,
    verifyTransactionId: cleanVerifyTxId,
    signalsPayload: cleanSignals,
  };
}

router.post("/", async (req, res) => {
  // ── 1. Bearer token ────────────────────────────────────────
  const authHeader = req.headers.authorization ?? "";
  if (!authHeader.startsWith("Bearer ")) {
    return res.status(401).json({
      error: "Missing or malformed Authorization header.",
      detail: "Expected: Authorization: Bearer <access_token>",
    });
  }
  const rawToken = authHeader.slice(7);

  // ── 2. AT validation (full JWKS signature check) ───────────
  let claims;
  try {
    claims = await validateAccessToken(rawToken);
  } catch (err) {
    console.warn(`[book] Token validation failed: ${err.message}`);
    return res.status(401).json({
      error:  "Access token is invalid.",
      detail: err.message,
      note:   "The server validates the JWT signature using PingOne's JWKS.",
    });
  }

  console.log(
    `[book] AT valid — sub: ${maskSubject(claims.sub)}, ` +
    `client_id: ${claims.client_id ?? claims.azp ?? "(none)"}, ` +
    `scope: ${claims.scope ?? "(none)"}`
  );

  // ── 3. Request body ─────────────────────────────────────────
  const normalized = normalizeBookingRequest(req.body);
  if (normalized.error) {
    return res.status(400).json({ error: normalized.error });
  }
  const { flight, total, otpCode, deviceAuthenticationId, verifyTransactionId, signalsPayload } = normalized;

  // ── 4. PingOne Authorize decision ───────────────────────────
  const clientIp = (req.headers["x-forwarded-for"] ?? "").split(",")[0].trim() || req.ip || "";
  const userAgent = req.headers["user-agent"] ?? "";

  const azParameters = {
    ...agentIdentityParameters(claims),
    "WebMCP.Request.orderTotal":                  String(total),
    "WebMCP.Request.orderItemCount":              "1",
    "WebMCP.Request.Protect.ipAddress":           clientIp,
    "WebMCP.Request.Protect.userAgent":           userAgent,
    ...(signalsPayload             && { "WebMCP.Request.Protect.signalsPayload": signalsPayload }),
    ...(otpCode                    && { "WebMCP.Request.otpCode":                otpCode }),
    ...(deviceAuthenticationId     && { "WebMCP.Request.deviceAuthenticationId": deviceAuthenticationId }),
    ...(verifyTransactionId        && { "WebMCP.Request.verifyTransactionId":    verifyTransactionId }),
  };

  let decision;
  try {
    decision = await requestDecision(claims, azParameters);
  } catch (err) {
    console.error(`[book] Decision endpoint error: ${err.message}`);
    return res.status(502).json({
      error:  "Could not reach the policy decision endpoint.",
      detail: err.message,
    });
  }

  if (decision.decision !== "PERMIT") {
    const statements = decision.statements ?? [];

    const interactive = statements
      .filter(s => s.payload)
      .map(s => {
        let payload = s.payload;
        try {
          payload = typeof s.payload === "string" ? JSON.parse(s.payload) : s.payload;
        } catch { /* not valid JSON — forward raw string */ }
        return { code: s.code, name: s.name, payload };
      });

    if (interactive.length > 0) {
      console.log(
        `[book] DENY with interactive statements — ` +
        `sub: ${maskSubject(claims.sub)}, codes: ${interactive.map(s => s.code).join(", ")}`
      );
      return res.status(202).json({ denied: true, statements: interactive });
    }

    const isDeny          = decision.decision === "DENY";
    const isIndeterminate = decision.decision === "INDETERMINATE";
    console.warn(`[book] Not permitted — sub: ${maskSubject(claims.sub)}, decision: ${decision.decision}`);
    return res.status(403).json({
      error:    isDeny          ? "Booking denied by policy."
              : isIndeterminate ? "No policy matched this request — booking cannot proceed."
              :                   `Booking not permitted (decision: ${decision.decision}).`,
      decision: decision.decision,
      user:     { sub: claims.sub, client_id: claims.client_id ?? claims.azp },
    });
  }

  // ── 5. Process booking ─────────────────────────────────────
  const booking = {
    booking_id: `BK-${Date.now()}-${randomUUID().split("-")[0]}`,
    flight,
    total,
    user: {
      sub:       claims.sub,
      client_id: claims.client_id ?? claims.azp ?? null,
    },
    decision: {
      result: decision.decision,
      source: decision.source ?? "pingone-authorize",
    },
  };

  console.log(`[book] Booking created: ${booking.booking_id} — $${booking.total} — flight: ${flight.flight_id}`);
  return res.json({ success: true, booking });
});

export default router;

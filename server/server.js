// ============================================================
// FlightMCP API Server
// Runs identically under Docker locally and in k8s.
// The only difference between environments is env vars.
//   Local dev:  docker-compose (reads .env)
//   k8s:        Deployment env sourced from a Secret
// ============================================================

import express from "express";
import cors from "cors";
import flightsRouter from "./routes/flights.js";
import bookRouter    from "./routes/book.js";

const app = express();
const PORT = process.env.PORT || 3001;

const allowedOrigins = (process.env.ALLOWED_ORIGIN || "http://localhost:8080")
  .split(",")
  .map((s) => s.trim());

app.use(
  cors({
    origin: (origin, cb) => {
      if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
      cb(new Error(`CORS: origin ${origin} not allowed`));
    },
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);

app.use(express.json());

// ── Routes ──────────────────────────────────────────────────
app.use("/api/flights", flightsRouter);
app.use("/api/flights/book", bookRouter);

// Health / readiness probe
app.get("/health", (_req, res) => res.json({ ok: true }));

// ── Start ────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`FlightMCP API listening on :${PORT}`);
  console.log(`  ALLOWED_ORIGIN: ${allowedOrigins.join(", ")}`);
  console.log(`  PingOne env:    ${process.env.PINGONE_ENVIRONMENT_ID ?? "(not set)"}`);
  console.log(`  AZ enabled:     ${process.env.AZ_DECISION_ENDPOINT_ID ? "yes" : "no — booking will auto-PERMIT"}`);
});

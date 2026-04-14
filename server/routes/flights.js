// GET /api/flights/search
//
// Query params (all optional):
//   origin      — departure airport code filter (case-insensitive)
//   destination — arrival airport code filter (case-insensitive)
//   date        — travel date filter (exact match, YYYY-MM-DD)
//   passengers  — informational (validated, not used for filtering)
//   max_price   — maximum price per ticket filter

import { Router } from "express";
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { join, dirname } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const catalog   = JSON.parse(readFileSync(join(__dirname, "../flights.json"), "utf8"));

const router = Router();

router.get("/search", (req, res) => {
  const { origin, destination, date, max_price, passengers } = req.query;

  // Validate passengers if supplied
  if (passengers !== undefined) {
    const pax = Number(passengers);
    if (!Number.isFinite(pax) || pax < 1 || pax > 9) {
      return res.status(400).json({ error: "passengers must be between 1 and 9." });
    }
  }

  // Validate max_price if supplied
  if (max_price !== undefined) {
    const mp = Number(max_price);
    if (!Number.isFinite(mp) || mp <= 0) {
      return res.status(400).json({ error: "max_price must be a positive number." });
    }
  }

  let results = catalog.flights;

  if (origin)      results = results.filter(f => f.origin.toUpperCase()      === origin.toUpperCase());
  if (destination) results = results.filter(f => f.destination.toUpperCase() === destination.toUpperCase());
  if (date)        results = results.filter(f => f.date === date);
  if (max_price)   results = results.filter(f => f.price <= Number(max_price));

  return res.json({ flights: results, count: results.length });
});

export default router;

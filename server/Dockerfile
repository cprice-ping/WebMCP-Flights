# ── Build stage ───────────────────────────────────────────────────────────────
FROM node:20-alpine AS build
WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev

# ── Runtime stage ─────────────────────────────────────────────────────────────
FROM node:20-alpine AS runtime
WORKDIR /app

# Run as non-root for security
RUN addgroup -S flightapi && adduser -S flightapi -G flightapi

COPY --from=build /app/node_modules ./node_modules
COPY package.json  ./
COPY server.js     ./
COPY routes/       ./routes/
COPY lib/          ./lib/
COPY flights.json  ./

USER flightapi

EXPOSE 3001

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://localhost:3001/health || exit 1

CMD ["node", "server.js"]

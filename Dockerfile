FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json bun.lock* package-lock.json* ./
RUN npm install --no-audit --no-fund

COPY . .
RUN npm run lint && npm run test && npm run build

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3000

RUN addgroup -S phantom && adduser -S phantom -G phantom && mkdir -p /app/data && chown -R phantom:phantom /app

COPY --from=builder --chown=phantom:phantom /app/package.json ./
COPY --from=builder --chown=phantom:phantom /app/node_modules ./node_modules
COPY --from=builder --chown=phantom:phantom /app/dist ./dist
COPY --from=builder --chown=phantom:phantom /app/assets ./assets
COPY --from=builder --chown=phantom:phantom /app/server ./server
COPY --from=builder --chown=phantom:phantom /app/server.ts ./server.ts

USER phantom
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/api/v1/health/live || exit 1

CMD ["node", "--import", "tsx", "server.ts"]

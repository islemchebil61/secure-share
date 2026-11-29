# syntax=docker/dockerfile:1

# ---------- Stage 1: install production dependencies ----------
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

# ---------- Stage 2: minimal runtime image ----------
FROM node:22-alpine AS runtime

# Latest security patches; remove npm (not needed to run the app)
RUN apk upgrade --no-cache \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

ENV NODE_ENV=production \
    PORT=3000 \
    MAX_FILE_MB=100

WORKDIR /app

COPY --from=deps --chown=node:node /app/node_modules ./node_modules
COPY --chown=node:node package.json server.js ./
COPY --chown=node:node public ./public

# Folder for the encrypted files
RUN mkdir -p /app/data && chown node:node /app/data
VOLUME ["/app/data"]

# Never run as root
USER node

# 3000 = website, 9091 = metrics (internal only)
EXPOSE 3000 9091

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
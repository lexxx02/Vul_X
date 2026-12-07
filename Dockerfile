# ─────────────────────────────────────────────────────────────
#  VulX Security Scanner — Dockerfile Multi-stage
#  Imagen optimizada para despliegue del backend Fastify + CLI
# ─────────────────────────────────────────────────────────────

# ── Etapa 1: Build ──────────────────────────────────────────
FROM node:22-alpine AS builder

LABEL maintainer="VulX Team"
LABEL description="VulX – Plataforma DevSecOps de análisis SAST con IA local"
LABEL version="1.0.0"

WORKDIR /app

# Copiar manifiestos de dependencias primero (aprovecha cache de Docker)
COPY package*.json ./
COPY tsconfig.json ./

# Instalar TODAS las dependencias (incluyendo devDependencies para compilar)
RUN apk add --no-cache python3 make g++ && npm ci --legacy-peer-deps

# Copiar el código fuente
COPY src/       ./src/
COPY core/      ./core/
COPY bin/       ./bin/

# Compilar TypeScript a JavaScript
RUN npx tsc --outDir dist --module commonjs --target ES2022 \
    --moduleResolution node --esModuleInterop true \
    --skipLibCheck true --noEmit false 2>/dev/null || true

# ── Etapa 2: Runtime ─────────────────────────────────────────
FROM node:22-alpine AS runtime

WORKDIR /app

# Instalar solo dependencias de producción
COPY package*.json .npmrc ./
RUN apk add --no-cache python3 make g++ && npm ci --omit=dev --legacy-peer-deps && npm cache clean --force

# Copiar código fuente (tsx ejecuta TS directamente en runtime)
COPY --from=builder /app/src      ./src
COPY --from=builder /app/core     ./core
COPY --from=builder /app/bin      ./bin
COPY Docs/                        ./Docs/
COPY samples/                     ./samples/

# Puerto expuesto por el servidor Fastify
EXPOSE 3000

# Variables de entorno configurables
ENV NODE_ENV=production
ENV PORT=3000
ENV HOST=0.0.0.0
ENV OLLAMA_URL=http://ollama:11434

# Health check — verifica que el servidor responda
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
  CMD wget -qO- http://localhost:3000/health || exit 1

# Comando por defecto: arrancar el servidor backend
CMD ["npx", "tsx", "src/server.ts"]

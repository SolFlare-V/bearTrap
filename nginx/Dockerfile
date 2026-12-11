# Build Stage 1: compile two strictly isolated React bundles (portal vs dashboard)
FROM node:25-alpine AS frontend-builder
WORKDIR /build
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 2: unprivileged Nginx serving the isolated bundles
FROM nginxinc/nginx-unprivileged:1.27-alpine

USER root
RUN rm -f /etc/nginx/conf.d/default.conf
COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY nginx/conf.d/ /etc/nginx/conf.d/
COPY nginx/snippets/ /etc/nginx/snippets/
COPY --from=frontend-builder /build/dist-portal /usr/share/nginx/portal
COPY --from=frontend-builder /build/dist-dashboard /usr/share/nginx/dashboard
COPY nginx/reload_watcher.sh /usr/local/bin/reload_watcher.sh
RUN chmod 0555 /usr/local/bin/reload_watcher.sh
# Back to the image's non-root nginx user (uid 101).
USER 101

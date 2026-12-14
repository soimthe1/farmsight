# syntax=docker/dockerfile:1
FROM node:20-alpine AS build
WORKDIR /app
# npm ci (not npm install) installs exactly what package-lock.json pins and
# fails loudly if the lockfile and package.json ever drift apart, instead of
# silently resolving newer transitive versions on every build. That matters
# specifically for a "build once, docker save/load it into an air-gapped
# estate" workflow - a build a month from now must produce the same
# dependency tree as the one you actually tested, not whatever npm resolves
# that day.
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY --from=build /app/dist /usr/share/nginx/html
# .template (not straight into conf.d/) so the base image's own entrypoint
# script envsubst's it into conf.d/default.conf at container start, picking
# up GRAFANA_UPSTREAM from whatever the compose file sets it to for that
# environment - see nginx.conf.template's own comment for why this is safe.
COPY nginx.conf.template /etc/nginx/templates/default.conf.template
# Matches the dev compose file's bundled `grafana` service/network alias.
# Production has no bundled Grafana container and overrides this - see
# docker-compose.prod.yaml.
ENV GRAFANA_UPSTREAM=http://grafana:3000
EXPOSE 80

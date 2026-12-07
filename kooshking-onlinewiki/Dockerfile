# OnlineWiki for Umbrel.
#
# This Dockerfile packages David's OnlineWiki app
# (https://github.com/kooshking123/OnlineWiki) for the Kooshking Umbrel
# app store. The OnlineWiki source is NOT in this folder: the build
# context is a checkout of the OnlineWiki repo with this Dockerfile,
# entrypoint.sh and .dockerignore copied into its root. See README.md
# in this folder for the exact build commands.
FROM node:22-alpine

# NODE_ENV is deliberately NOT "production" in this package: with
# NODE_ENV=production the app marks its session cookie Secure, and
# browsers will not send Secure cookies over Umbrel's plain-HTTP LAN
# access — sign-in would succeed but never stick (verified in testing).
# The value "umbrel" keeps the app's other production behaviours that
# key off exact matches (generic error pages) while leaving the cookie
# usable; the production startup guard's purpose is still met, because
# the session secret and admin password are strong device-derived
# values, never defaults (see docker-compose.yml and exports.sh).
ENV NODE_ENV=umbrel

WORKDIR /app

# su-exec lets the entrypoint fix ownership of the mounted data/log
# volumes as root and then drop to the unprivileged node user.
RUN apk add --no-cache su-exec

# Install production dependencies first (better layer caching).
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# Copy the application source (dev/test artefacts are excluded via
# .dockerignore: _*.js, test_*.js, *.cmd, .trae, logs/, .env*).
COPY . .

# All persistent state lives outside the image, in the two volumes
# declared in docker-compose.yml:
#   DATA_DIR=/data   (pages, uploads, avatars, sessions, users, settings)
#   LOG_DIR=/logs    (per-instance system + audit logs)
RUN mkdir -p /data /logs && chown -R node:node /data /logs

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 3000

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["node", "server.js"]

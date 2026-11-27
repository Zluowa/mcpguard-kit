# Ultra-lightweight zero-dependency Node.js 24 Alpine image for Apify PPE
# Pure Node.js runtime, no headless browser, no npm dependencies -> minimal RAM (128-256MB) & sub-second cold start
FROM node:24-alpine

WORKDIR /usr/src/app

# Copy only runtime files needed by the deterministic audit engines
COPY package.json ./
COPY src/ ./src/
COPY .actor/ ./.actor/

ENV NODE_ENV=production

CMD ["node", "src/apify-actor.mjs"]

FROM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4 AS legacy
WORKDIR /app
COPY --chmod=0444 code508.mjs transport.mjs ./
USER node
CMD ["node", "code508.mjs", "relay", "/devices", "0.0.0.0"]

FROM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4 AS manager
WORKDIR /app
COPY package*.json ./
RUN npm ci --ignore-scripts --omit=dev --no-audit --no-fund
COPY management.mjs registry.mjs ./
COPY public ./public
USER node
CMD ["node","management.mjs"]

FROM manager AS fixture
COPY test/issuer.mjs ./test/issuer.mjs
CMD ["node","test/issuer.mjs"]

FROM legacy AS broker
COPY broker.mjs ./
CMD ["node","broker.mjs"]

FROM legacy AS standalone

FROM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
WORKDIR /app
COPY --chmod=0444 code508.mjs transport.mjs ./
USER node
CMD ["node", "code508.mjs", "relay", "/devices", "0.0.0.0"]

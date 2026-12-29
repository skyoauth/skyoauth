# The image of the reference backend. No RUN and no network: up.sh installs
# node_modules from the lockfile first. BASE is the digest-pinned Node image
# of ../env/pins.env.
ARG BASE
FROM ${BASE}
WORKDIR /app
COPY package.json server.ts streams.ts check.ts handshake.ts ./
COPY node_modules ./node_modules
USER node
CMD ["node", "server.ts"]

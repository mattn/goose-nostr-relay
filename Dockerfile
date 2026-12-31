FROM debian:trixie-slim AS build

RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev libpq-dev libsecp256k1-dev ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

ARG GOOSE_VERSION=v2026.4
RUN curl -fsSL https://github.com/aardappel/goose/releases/download/${GOOSE_VERSION}/goose-${GOOSE_VERSION}-linux-x64.tar.gz \
  | tar xz -C /opt \
 && ln -s /opt/goose-${GOOSE_VERSION}-linux-x64/goose /usr/local/bin/goose

WORKDIR /app
COPY src src
RUN goose run src/test_crypto.goose \
 && goose run src/test_nostr.goose \
 && goose build src/main.goose \
 && mv src/main goose-nostr-relay

FROM debian:trixie-slim

LABEL org.opencontainers.image.source=https://github.com/mattn/goose-nostr-relay \
      org.opencontainers.image.description="A Nostr relay implemented in Goose" \
      org.opencontainers.image.licenses=MIT

RUN apt-get update \
 && apt-get install -y --no-install-recommends libpq5 libsecp256k1-2 ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -r -U relay

COPY --from=build /app/goose-nostr-relay /app/goose-nostr-relay
COPY public /app/public

USER relay
WORKDIR /app
ENV PORT=8080 \
    WEB_ROOT=/app/public
EXPOSE 8080

# Set DATABASE_URL (postgres://user:pass@host:port/db).
CMD ["/app/goose-nostr-relay"]

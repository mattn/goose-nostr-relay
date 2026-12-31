# goose-nostr-relay

A [Nostr](https://github.com/nostr-protocol/nostr) relay written in [Goose](https://github.com/aardappel/goose).

- HTTP/1.1 and WebSocket (RFC 6455), JSON handling, SHA-256 and SHA-1 written in Goose
- A single thread runs a `poll()` loop over every connection; new events are matched against every live subscription and written straight to the sockets
- Connection buffers and stored subscriptions live in `slice_pool`s, so an idle connection holds almost no memory
- BIP-340 Schnorr signature verification through [libsecp256k1](https://github.com/bitcoin-core/secp256k1)
- PostgreSQL storage through libpq
- The only C is `src/native.c`: thin wrappers over the socket calls, libsecp256k1 and libpq, which Goose's standard library does not cover yet

## Supported NIPs

- NIP-01: Basic protocol (including replaceable, ephemeral and addressable events)
- NIP-09: Event deletion
- NIP-11: Relay information document
- NIP-17: Private direct messages (gift wraps are only served to their authenticated recipients)
- NIP-40: Expiration timestamp
- NIP-42: Authentication of clients to relays (gift wraps, kind 1059/21059, are only served to their authenticated recipients)
- NIP-45: Event counts
- NIP-59: Gift wrap (only the recipients can read or delete them)
- NIP-70: Protected events (accepted only from their authenticated author)

## Running

```sh
docker compose up --build
```

The relay listens on port 8080. Configuration is done with environment variables:

| Variable | Default |
| --- | --- |
| `DATABASE_URL` | `postgres://postgres:postgres@localhost:5432/nostr` |
| `PORT` | `8080` |
| `WEB_ROOT` | `public` |
| `RELAY_NAME` | `goose-nostr-relay` |
| `RELAY_DESCRIPTION` | `A Nostr relay implemented in Goose` |
| `RELAY_PUBKEY` / `RELAY_CONTACT` / `RELAY_ICON` | (unset) |
| `RELAY_COUNTRIES` | `JP` (comma separated) |
| `RELAY_URL` | (unset; the AUTH `relay` tag is checked against the Host header) |

## Development

Requires the [Goose compiler](https://github.com/aardappel/goose/releases) (v2026.4), a C compiler, libpq and libsecp256k1 (e.g. `apt install gcc libpq-dev libsecp256k1-dev`).

```sh
goose run src/test_crypto.goose
goose run src/test_nostr.goose
goose build src/main.goose
./src/main
```

## License

MIT

## Author

Yasuhiro Matsumoto (a.k.a. mattn)

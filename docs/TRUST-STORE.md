# Local Trust Store

## Purpose

The v0.3 trust store persists an operator's local decision to accept a public key for VSA signature verification. It does not independently establish the identity or authorization of the key owner.

## Record format

The JSON document uses `vsa-trust-store/v1` and contains a version plus an ordered entries array. Each entry includes:

- `keyId`: SHA-256 of DER-encoded SPKI.
- `label`: operator-supplied description.
- `status`: `active` or `revoked`.
- `addedAt`: registration timestamp.
- `revokedAt`: null until revoked, then a timestamp.
- `publicKeyPem`: SPKI PEM public key.

The verifier validates the schema, parses every key, recomputes every fingerprint, rejects duplicates, and rejects inconsistent status fields.

## Commands

```sh
node src/cli.js trust-add . --public-key ./ed25519-public.pem --label "Production release key" --store "$HOME/.config/vsa/trust-store.json"
node src/cli.js trust-list . --store "$HOME/.config/vsa/trust-store.json"
node src/cli.js verify-signed . --trust-store "$HOME/.config/vsa/trust-store.json"
node src/cli.js trust-revoke . --key-id <fingerprint> --store "$HOME/.config/vsa/trust-store.json"
```

Authenticate the public-key fingerprint out of band before registering it. Do not register a key merely because it arrived beside an untrusted signed envelope.

## Lifecycle

A new key is registered as active. Revocation changes its state to revoked and records the timestamp. Revoked keys remain in the store for audit history and cannot verify signed evidence. V0.3 has no un-revoke operation; register a replacement key through a new key-generation and authentication ceremony.

## Security boundary

The store is local JSON. Temporary-file replacement reduces partial-write risk but does not protect against a privileged local attacker, malicious filesystem, rollback to an older store copy, or unauthorized backup restoration. The store is not signed or synchronized. Protect its path with operating-system permissions and controlled backups. Revocation is local to the particular store; other machines must receive an updated trust store independently.

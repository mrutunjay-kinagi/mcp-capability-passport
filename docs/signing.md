# Signing: design decision

Status: deferred to a later release. Passports today are hash-pinned
records with an approval block. They are not signed attestations, and no
output, badge or document may claim otherwise.

## Why not in v0.2

- The CLI is stdlib-only with zero runtime dependencies. Python's
  standard library has no Ed25519 or ECDSA signing. HMAC is available
  but proves nothing to a third party, because verifier and signer share
  the secret. Shipping HMAC and calling it signing would be worse than
  shipping nothing.
- The approval workflow does not need signatures yet. The approved
  passport lives in the approving team's own repository; git history and
  branch protection already answer who committed the approval. Signing
  matters when passports travel between organisations, which is the
  hosted-monitor phase, not the CLI phase.

## Chosen approach when it lands

1. Optional extra: `pip install mcp-capability-passport[sign]` pulling
   `cryptography`, keeping the base install dependency-free.
2. Ed25519 keypair per approver or per maintainer. `mcp-passport keygen`
   writes a private key file with 0600 permissions and prints the public
   key. Private keys never enter a passport.
3. Sign the canonical JSON of the passport with the `signature` block
   removed, exactly the canonicalisation already used for tool hashes.
   The signature block records algorithm, public key, signer identity
   string, signed_at, and the capability hash covered.
4. `mcp-passport verify passport.json --public-key KEY` fails on any
   tampering, including a swapped approval block.
5. Key distribution stays out of scope for the first version: public
   keys are pinned in the consuming repo, like SSH known_hosts. Sigstore
   or in-toto attestation envelopes are the upgrade path if cross-org
   verification becomes the product.

## Threat model honesty

Signing proves a passport was approved by a key holder and not altered
since. It does not prove the server behaves as declared, that the
approver reviewed carefully, or that the key was not stolen. The badge
and summary must keep saying counts and coverage, never "verified safe".

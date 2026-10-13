# ADR-011: Lessons from the M.Tech anonymous-credential scheme, and what this project uses instead

**Status:** Proposed (design for the optional anonymous-sending phase)

## Context

The author's M.Tech thesis (IIT Hyderabad, 2023) studied anonymous authentication for vehicles in V2X. A vehicle enrols once with an authority, then proves membership to roadside units without being trackable. The thesis implemented a pairing-based, re-randomisable credential (in the Pointcheval–Sanders style) with per-zone key derivation. Related work studied alongside it, notably Vehicular DAA (Hicks and Garcia, IEEE EuroS&P 2020), adds a second property: a Sybil limit of one anonymous pseudonym request per epoch, which still holds when authorities collude.

The same problem appears in this messenger. The relay currently learns **who sends to whom**. It should be able to check "this is a legitimate, rate-limited user" without learning which user.

## Lesson from reviewing the thesis scheme

A later review found that the credential, as written, does not resist collusion. The **holder** chooses the credential's base element, so a holder who knows their own secret can strip it from their credential and recover issuer-key-dependent values. Two enrolled holders who combine those values can then compute everything needed to create valid credentials for identities the issuer never enrolled. Pointcheval–Sanders signatures avoid exactly this by having the **signer** choose the random base. The written security argument restricted the adversary's queries and missed the attack.

The engineering lessons:
1. Randomness that protects the issuer must come from the issuer.
2. A proof sketch is not a proof, and a reproduction test is worth more than a claim.
3. Prefer standardised constructions with published analysis and test vectors over a custom scheme.

## Decision

Do not reuse the thesis credential. For the optional **anonymous, rate-limited sending** phase, use standardised building blocks:

- **RSA blind signatures (RFC 9474).** The issuer signs a blinded token after normal authentication, without seeing it. Redemption cannot be linked to issuance, even if the issuer and relay collude.
- **Privacy Pass architecture (RFC 9576–9578).** Separate issuer, attester and origin roles, and one-time tokens with double-spend checks at the relay.
- **A per-account, per-epoch issuance quota.** This is the standards-track version of the thesis's "one pseudonym request per epoch" Sybil limit.
- **Sealed sender.** The sender's identity moves inside the end-to-end-encrypted envelope.
- **Issuer key consistency.** Issuer public keys are published in the planned key-transparency log, so an issuer cannot hand individual users distinct keys to tag them.

## Consequences

- The relay can enforce anti-abuse quotas without learning the sender. It still sees the recipient, timing, size and IP address, so this is metadata *minimisation*, not anonymity, and a small user base gives a small anonymity set.
- No maintained Python implementation of RFC 9474 exists, so the module will be written against the RFC's test vectors and marked educational. Python big-integer arithmetic is not constant-time.
- Thesis concepts map onto the design as follows: enrolment maps to authenticated issuance, credential re-randomisation to unlinkable single-use tokens, the epoch Sybil limit to the issuance quota, and collusion resistance to blindness.

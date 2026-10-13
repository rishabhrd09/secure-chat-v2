# ADR-001: Separate the main product from the STARTTLS lab

**Status:** Accepted

The college assignment teaches STARTTLS downgrade behavior. The main secure-chat service should use HTTPS/WSS directly and must not advertise opportunistic cleartext fallback. STARTTLS remains in an isolated local lab so its attack surface is educational rather than architectural.

# ADR-009: Send the WebSocket ticket in the first frame, not the URL

**Status:** Accepted (v2)

Browsers cannot set an `Authorization` header on a WebSocket handshake, so v1 used a short-lived, single-use ticket in the query string (`/v1/ws?ticket=...`). Query strings are routinely written to reverse-proxy and access logs, monitoring tools and browser history. Anyone who can read those logs within the ticket's lifetime can open a socket as that device.

Clients now connect to `/v1/ws` with no credentials. The relay checks `Origin` (against cross-site WebSocket hijacking) and a per-IP connection limit, accepts the socket, and requires `{"type": "auth", "ticket": "..."}` as the first frame within `SECURE_CHAT_WS_AUTH_TIMEOUT` (5 s). The ticket is single-use and expires after 60 s. A foreign Origin or a ticket in the URL is refused with HTTP 403 before the socket opens. A missing or malformed auth frame, or a reused or expired ticket, closes the socket with code 1008. The socket still only carries `message_available` hints; messages are fetched over authenticated REST. The command-line client uses it through `secure-chat-client listen`, which treats every hint as nothing more than a reason to run `sync`.

The refusal alone would not protect a ticket that some client puts in the URL: Caddy or the relay may already have logged it, and it would still open a socket for up to 60 s. So the relay uses up such a ticket, and drops the line in which uvicorn logs a socket's URL.

Limits: an unauthenticated socket is held open for up to the auth timeout, which the per-IP limit bounds. After the login, frames count against the device's rate limit; pings of the WebSocket protocol itself do not, because the library answers them. TLS (WSS) is still required to protect the frame in transit.

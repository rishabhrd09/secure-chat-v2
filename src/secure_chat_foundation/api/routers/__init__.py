"""The relay's HTTP and WebSocket routes, one module per resource.

A handler is ``async`` only when it must await: the raw request body, WebSocket
I/O, or notifying sockets. Its database work then runs in a worker thread. Every
other handler is plain ``def``, which FastAPI runs in a worker thread already.
"""

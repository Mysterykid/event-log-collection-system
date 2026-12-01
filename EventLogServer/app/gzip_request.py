"""ASGI middleware: accept gzip-compressed request bodies (Content-Encoding: gzip).

Agents compress their uploads (log text compresses ~10x). The body is
decompressed with a hard size limit to block "zip bomb" requests.
"""

from __future__ import annotations

import json
import zlib


class GzipRequestMiddleware:
    def __init__(self, app, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = dict(scope.get("headers") or [])
        if headers.get(b"content-encoding", b"").lower() != b"gzip":
            return await self.app(scope, receive, send)

        # read the compressed body (bounded)
        chunks, size = [], 0
        while True:
            msg = await receive()
            body = msg.get("body", b"")
            size += len(body)
            if size > self.max_bytes:
                return await _error(send, 413, "Body too large")
            chunks.append(body)
            if not msg.get("more_body"):
                break
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            raw = d.decompress(b"".join(chunks), self.max_bytes + 1)
        except zlib.error:
            return await _error(send, 400, "Invalid gzip body")
        if len(raw) > self.max_bytes or d.unconsumed_tail:
            return await _error(send, 413, "Body too large")

        new_headers = [(k, v) for k, v in scope["headers"]
                       if k not in (b"content-encoding", b"content-length")]
        new_headers.append((b"content-length", str(len(raw)).encode()))
        scope = dict(scope, headers=new_headers)
        sent = False

        async def new_receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": raw, "more_body": False}
            return await receive()

        return await self.app(scope, new_receive, send)


async def _error(send, status: int, detail: str) -> None:
    body = json.dumps({"detail": detail}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})

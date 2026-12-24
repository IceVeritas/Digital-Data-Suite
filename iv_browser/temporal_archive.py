# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Preserve original RFC 3161 bodies when the operator explicitly enables a TSA."""
import os
from pathlib import Path



def save_new(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def recording_client(url, destination):
    from pyhanko.sign.timestamps import HTTPTimeStamper
    import requests
    from asn1crypto import tsp

    class RecordingClient(HTTPTimeStamper):
        async def async_request_tsa_response(self, req):
            # One fresh directory per attempt. Keep malformed replies as received.
            folder = Path(destination)
            folder.mkdir(mode=0o700)
            raw = req.dump()
            save_new(folder / "request.tsq", raw)
            with requests.Session() as session:
                session.trust_env = False
                reply = session.post(self.url, data=raw, headers=self.request_headers(),
                                     timeout=self.timeout, allow_redirects=False)
            save_new(folder / "response.tsr", reply.content)
            if (reply.status_code != 200 or reply.headers.get("Content-Type", "").split(";")[0]
                    .strip().lower() != "application/timestamp-reply"):
                raise ValueError("TSA_RESPONSE_TYPE_OR_STATUS")
            return tsp.TimeStampResp.load(reply.content, strict=True)

    return RecordingClient(url=url, timeout=15)


def save_text(path, text, encoding="utf-8"):
    save_new(path, text.encode(encoding))

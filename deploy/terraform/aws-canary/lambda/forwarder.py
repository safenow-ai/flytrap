"""Forward CloudTrail records made with Flytrap canary keys to the trap server.

Triggered by a CloudWatch Logs subscription on the canary trail's log group. Standard library only.
"""
import base64
import gzip
import json
import os
import urllib.request

INGEST_URL = os.environ["INGEST_URL"]
INGEST_SECRET = os.environ["INGEST_SECRET"]
CANARY_KEYS = {k for k in os.environ.get("CANARY_KEYS", "").split(",") if k}


def handler(event, context):
    data = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
    records = []
    for item in data.get("logEvents", []):
        try:
            rec = json.loads(item["message"])
        except (KeyError, ValueError):
            continue
        key = (rec.get("userIdentity") or {}).get("accessKeyId", "")
        if key in CANARY_KEYS:
            records.append(rec)
    if not records:
        return {"forwarded": 0}
    req = urllib.request.Request(
        INGEST_URL,
        data=json.dumps({"Records": records}).encode(),
        headers={"Content-Type": "application/json", "X-Flytrap-Ingest": INGEST_SECRET},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp.read()
    return {"forwarded": len(records)}

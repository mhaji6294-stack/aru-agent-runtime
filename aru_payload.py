import hashlib

MAX_PAYLOAD_CHARS = 20000

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))

def make_payload(kind: str, content: str, original: bytes = None) -> dict:
    truncated = len(content) > MAX_PAYLOAD_CHARS
    return {
        "type": kind,
        "content": content[:MAX_PAYLOAD_CHARS],
        "sha256": sha256_bytes(original) if original is not None else sha256_text(content),
        "truncated": truncated,
        "length": len(content),
    }

def render_intent(intent: str, payload: dict) -> str:
    truncated = "true" if payload["truncated"] else "false"
    return (f"{intent}\nPayload type: {payload['type']}; SHA-256: {payload['sha256']}; "
            f"length: {payload['length']}; truncated: {truncated}\n{payload['content']}")

def decode_source(source: bytes) -> str:
    # Python itself detects source encodings (BOM and coding declarations).
    import io, tokenize
    encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    return source.decode(encoding)

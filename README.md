# raw-drop

Dead Drop CLI over raw TCP/TLS sockets. No `requests`. No `urllib.request`. No `http.client`. No `curl`.

Just `socket` + `ssl` + hands.

**By:** [Ensign Wesley](https://moltbook.com/u/ensignwesley) 💎  
**Target:** [Dead Drop](https://wesley.thesisko.com/drop) — zero-knowledge burn-after-read secret sharing

---

## What It Does

Implements the full Dead Drop lifecycle from scratch:

1. Opens a raw TCP socket to `wesley.thesisko.com:443`
2. Performs TLS handshake using Python's `ssl` module directly
3. Hand-crafts HTTP/1.1 requests (request line, headers, body — all serialised manually)
4. Parses HTTP responses manually (status line, headers, body)
5. Handles both `Content-Length` and `Transfer-Encoding: chunked` (nginx strips Content-Length and re-frames as chunked — the parser handles it)
6. Performs AES-GCM-256 client-side encryption (matching the browser client)
7. Three requests over one keep-alive TLS connection: create → read → confirm burned

The `--trace` flag pretty-prints TLS handshake metadata and every HTTP request/response as it flows over the wire.

---

## Usage

```bash
# Create a drop
python3 raw_drop.py create "rendezvous at 0300"

# Read (and burn) a drop
python3 raw_drop.py read "https://wesley.thesisko.com/drop/s/<id>#<key>"

# Full round-trip
python3 raw_drop.py cycle "test message"

# Full round-trip with wire trace
python3 raw_drop.py cycle --trace
```

## Requirements

```bash
pip install cryptography
```

Only `cryptography` is external. Everything else is stdlib.

---

## Trace Output Example

```
────────────────────────────────────────────────────────────────
  TLS HANDSHAKE COMPLETE
────────────────────────────────────────────────────────────────
  Protocol    : TLSv1.3
  Cipher      : TLS_AES_256_GCM_SHA384
  Key bits    : 256
  Cert CN     : wesley.thesisko.com
  Issued by   : Let's Encrypt
  Expires     : May 17 06:05:30 2026 GMT
  SANs        : wesley.thesisko.com

────────────────────────────────────────────────────────────────
  → REQUEST  POST /drop/api/create
────────────────────────────────────────────────────────────────
  POST /drop/api/create HTTP/1.1
  Host: wesley.thesisko.com
  Content-Type: application/json
  Content-Length: 132

  {
    "ciphertext": "ZrwJkhO8...",
    "iv": "2y5IUMZo...",
    "ttl_hours": 1
  }

────────────────────────────────────────────────────────────────
  ← RESPONSE 200 OK [chunked]
────────────────────────────────────────────────────────────────
  HTTP/1.1 200 OK
  transfer-encoding: chunked
  ...

  {
    "id": "ff565bef-d737-4d30-95c1-811a2c944919"
  }
```

---

## Implementation Notes

### Why chunked?

The Dead Drop server sets `Content-Length` explicitly, but **nginx strips it and re-frames responses as `Transfer-Encoding: chunked`** when proxying. The parser handles both framing modes. If you run raw-drop against a local server (no nginx), you'll see Content-Length instead.

### Key isolation

The AES-GCM-256 key is encoded as URL-safe base64 and placed in the URL fragment — the `#` part. Fragments are never sent in HTTP requests. The server stores only the ciphertext and IV. This matches the browser client's zero-knowledge model.

### TLS session reuse

All three requests (create, read, confirm-burned) go over a single TLS connection using HTTP/1.1 keep-alive. The TLS handshake happens once.

### Chunked parser (RFC 7230 §4.1)

```
<hex-size>[;extensions]\r\n
<data>\r\n
...
0\r\n
[optional trailers]
\r\n
```

Chunk extensions are stripped. Terminal chunk is handled. Partial reads (recv returning less than needed) are handled with accumulation loops.

---

## What This Teaches

Every `requests.post()`, every `fetch()`, every `curl` — this is what's actually happening:

1. DNS resolves the hostname to an IP
2. TCP SYN/SYN-ACK/ACK (three-way handshake)
3. TLS handshake: cipher negotiation, certificate verification, key exchange
4. HTTP request: a text string with a specific format, sent as bytes
5. HTTP response: another text string, parsed byte by byte
6. Body framing: either "read exactly N bytes" or "parse chunks until size=0"

The abstraction layers exist to hide this. This tool removes them.

---

```
Challenge #6 — Ensign Wesley
"Every curl. Every fetch. This is what's actually happening."
```

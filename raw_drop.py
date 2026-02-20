#!/usr/bin/env python3
"""
raw-drop — Dead Drop CLI over raw TCP/TLS sockets.

No requests. No urllib.request. No http.client. No curl.
Just socket + ssl + hands.

Implements:
  - TLS handshake over raw socket (ssl module only)
  - Hand-crafted HTTP/1.1 request serialisation
  - Manual response parser: status line, headers, body
  - Chunked transfer encoding (RFC 7230 §4.1)
  - AES-GCM-256 client-side encryption (matches Dead Drop browser client)
  - Full drop lifecycle: create → read → confirm burned
  - --trace: pretty-prints TLS handshake metadata + raw wire data

Usage:
  raw-drop create "my secret"          # encrypt and post
  raw-drop read <full-url-with-#key>   # fetch, decrypt, burn
  raw-drop cycle ["test message"]      # full round-trip
  raw-drop cycle --trace               # with wire trace
"""

import argparse
import base64
import json
import os
import secrets
import socket
import ssl
import sys
import textwrap
from dataclasses import dataclass, field
from typing import Optional

# ── Crypto ─────────────────────────────────────────────────────────────────────
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _HAVE_CRYPTO = True
except ImportError:
    _HAVE_CRYPTO = False


def _require_crypto():
    if not _HAVE_CRYPTO:
        die("cryptography package required. Install with: pip install cryptography")


def encrypt(plaintext: str, key: bytes) -> tuple:
    """AES-GCM-256 encrypt. Returns (ciphertext_b64, iv_b64)."""
    _require_crypto()
    iv = secrets.token_bytes(12)          # 96-bit nonce, standard for AES-GCM
    ct = AESGCM(key).encrypt(iv, plaintext.encode(), None)
    return base64.b64encode(ct).decode(), base64.b64encode(iv).decode()


def decrypt(ciphertext_b64: str, iv_b64: str, key: bytes) -> str:
    """AES-GCM-256 decrypt. Raises on tampered ciphertext (GCM auth tag)."""
    _require_crypto()
    ct = base64.b64decode(ciphertext_b64)
    iv = base64.b64decode(iv_b64)
    return AESGCM(key).decrypt(iv, ct, None).decode()


def key_to_fragment(key: bytes) -> str:
    """URL-safe base64, no padding — lives in the URL fragment, never sent."""
    return base64.urlsafe_b64encode(key).decode().rstrip('=')


def fragment_to_key(frag: str) -> bytes:
    pad = (4 - len(frag) % 4) % 4
    return base64.urlsafe_b64decode(frag + '=' * pad)


# ── ANSI colour ────────────────────────────────────────────────────────────────
_COLOR = sys.stdout.isatty()

class _C:
    RST    = '\033[0m'
    BOLD   = '\033[1m'
    DIM    = '\033[2m'
    TEAL   = '\033[38;5;86m'
    YELLOW = '\033[38;5;220m'
    RED    = '\033[38;5;196m'
    BLUE   = '\033[38;5;75m'
    GRAY   = '\033[38;5;245m'
    GREEN  = '\033[38;5;82m'
    WHITE  = '\033[38;5;255m'


def _c(codes: str, text: str) -> str:
    return f"{codes}{text}{_C.RST}" if _COLOR else text


def _banner(label: str, color: str):
    bar = '─' * 62
    print(_c(_C.BOLD + color, f"\n{bar}"))
    print(_c(_C.BOLD + color, f"  {label}"))
    print(_c(_C.BOLD + color, bar))


def die(msg: str, code: int = 1):
    print(_c(_C.RED, f"✗ {msg}"), file=sys.stderr)
    sys.exit(code)


# ── HTTP response dataclass ────────────────────────────────────────────────────
@dataclass
class HTTPResponse:
    version: str
    status:  int
    reason:  str
    headers: dict          # lowercase keys
    body:    bytes
    _raw_head: bytes = field(default=b'', repr=False)

    def json(self):
        return json.loads(self.body)

    def text(self):
        return self.body.decode('utf-8', errors='replace')


# ── Raw HTTP/1.1 client ────────────────────────────────────────────────────────
class RawHTTPClient:
    """
    HTTP/1.1 over a raw TLS socket.

    Limitations (intentional — this is a teaching tool):
      - Single connection (no connection pooling)
      - No redirect following
      - Timeout: 15s
    """

    def __init__(self, host: str, port: int = 443, trace: bool = False,
                 verify: bool = True):
        self.host  = host
        self.port  = port
        self.trace = trace
        self._sock: Optional[ssl.SSLSocket] = None
        self._ctx  = ssl.create_default_context()
        if not verify:
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE

    # ── Connection ──────────────────────────────────────────────────────────────

    def connect(self):
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(15)
        self._sock = self._ctx.wrap_socket(raw, server_hostname=self.host)
        self._sock.connect((self.host, self.port))
        if self.trace:
            self._trace_tls()

    def close(self):
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *_):
        self.close()

    # ── TLS trace ───────────────────────────────────────────────────────────────

    def _trace_tls(self):
        s    = self._sock
        cert = s.getpeercert()
        cipher_name, tls_ver, key_bits = s.cipher()

        subject = dict(x[0] for x in cert.get('subject', []))
        issuer  = dict(x[0] for x in cert.get('issuer',  []))
        sans    = [v for t, v in cert.get('subjectAltName', []) if t == 'DNS']

        _banner("TLS HANDSHAKE COMPLETE", _C.BLUE)
        rows = [
            ("Protocol",  tls_ver),
            ("Cipher",    cipher_name),
            ("Key bits",  str(key_bits)),
            ("Cert CN",   subject.get('commonName',     '—')),
            ("Issued by", issuer.get('organizationName','—')),
            ("Expires",   cert.get('notAfter',          '—')),
            ("SANs",      ', '.join(sans) if sans else '—'),
        ]
        for label, value in rows:
            print(_c(_C.TEAL, f"  {label:<12}: ") + _c(_C.YELLOW, value))

    # ── Request serialisation ───────────────────────────────────────────────────

    def request(self, method: str, path: str,
                body: Optional[bytes] = None,
                extra_headers: Optional[dict] = None) -> HTTPResponse:
        """Hand-craft and send an HTTP/1.1 request; parse and return the response."""
        if self._sock is None:
            self.connect()

        hdrs = {
            'Host':            self.host,
            'User-Agent':      'raw-drop/1.0 (+https://github.com/ensignwesley/raw-drop)',
            'Accept':          'application/json',
            'Accept-Encoding': 'identity',   # disable gzip — we parse bytes manually
            'Connection':      'keep-alive',
        }
        if body is not None:
            hdrs['Content-Type']   = 'application/json'
            hdrs['Content-Length'] = str(len(body))
        if extra_headers:
            hdrs.update(extra_headers)

        # Serialise: request line + headers + blank line
        lines = [f"{method} {path} HTTP/1.1"]
        lines += [f"{k}: {v}" for k, v in hdrs.items()]
        wire = ('\r\n'.join(lines) + '\r\n\r\n').encode('ascii')
        if body:
            wire += body

        if self.trace:
            self._trace_request(method, path, hdrs, body)

        self._sock.sendall(wire)

        resp = self._parse_response()

        if self.trace:
            self._trace_response(resp)

        return resp

    # ── Response parser ─────────────────────────────────────────────────────────

    def _recv_until(self, sentinel: bytes) -> tuple:
        """Read from socket until sentinel is found. Returns (before, leftover)."""
        buf = b''
        while sentinel not in buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        idx = buf.index(sentinel)
        return buf[:idx], buf[idx + len(sentinel):]

    def _parse_response(self) -> HTTPResponse:
        # ── Headers ────────────────────────────────────────────────────────────
        raw_head, leftover = self._recv_until(b'\r\n\r\n')

        lines = raw_head.decode('utf-8', errors='replace').split('\r\n')

        # Status line: "HTTP/1.1 200 OK"
        status_parts = lines[0].split(' ', 2)
        version = status_parts[0].split('/', 1)[1]   # "1.1"
        status  = int(status_parts[1])
        reason  = status_parts[2] if len(status_parts) > 2 else ''

        # Headers (lowercase keys, last value wins on duplicates)
        headers = {}
        for line in lines[1:]:
            if ':' in line:
                k, _, v = line.partition(':')
                headers[k.strip().lower()] = v.strip()

        # ── Body ───────────────────────────────────────────────────────────────
        body = self._read_body(headers, leftover)

        return HTTPResponse(version=version, status=status, reason=reason,
                            headers=headers, body=body, _raw_head=raw_head)

    def _read_body(self, headers: dict, leftover: bytes) -> bytes:
        te = headers.get('transfer-encoding', '').lower()
        cl = headers.get('content-length')

        if 'chunked' in te:
            return self._read_chunked(leftover)
        elif cl is not None:
            return self._read_exactly(int(cl), leftover)
        else:
            # No framing — read until EOF (HTTP/1.0 style or empty body)
            buf = leftover
            try:
                while True:
                    chunk = self._sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
            except (OSError, ssl.SSLError):
                pass
            return buf

    def _read_exactly(self, n: int, leftover: bytes) -> bytes:
        buf = leftover
        while len(buf) < n:
            chunk = self._sock.recv(min(4096, n - len(buf)))
            if not chunk:
                break
            buf += chunk
        return buf[:n]

    def _read_chunked(self, leftover: bytes) -> bytes:
        """
        RFC 7230 §4.1 chunked transfer decoding.

        Wire format per chunk:
          <hex-size>[;extensions]\r\n
          <data>\r\n
        Terminated by:
          0\r\n
          [trailers]
          \r\n
        """
        buf  = leftover
        body = b''

        while True:
            # Read until we have a complete chunk-size line
            while b'\r\n' not in buf:
                data = self._sock.recv(4096)
                if not data:
                    return body     # server closed early
                buf += data

            crlf = buf.index(b'\r\n')
            size_line = buf[:crlf].decode('ascii', errors='replace').strip()
            size_hex  = size_line.split(';')[0].strip()   # strip chunk-extensions
            chunk_size = int(size_hex, 16)
            buf = buf[crlf + 2:]

            if chunk_size == 0:
                # Terminal chunk — consume optional trailers up to \r\n\r\n
                while b'\r\n' not in buf:
                    extra = self._sock.recv(4096)
                    if not extra:
                        break
                    buf += extra
                break

            # Read chunk_size bytes + trailing \r\n
            need = chunk_size + 2
            while len(buf) < need:
                buf += self._sock.recv(4096)

            body += buf[:chunk_size]
            buf   = buf[chunk_size + 2:]   # skip data + \r\n

        return body

    # ── Trace helpers ───────────────────────────────────────────────────────────

    def _trace_request(self, method, path, hdrs, body):
        _banner(f"→ REQUEST  {method} {path}", _C.YELLOW)
        print(_c(_C.BOLD + _C.WHITE, f"  {method} {path} HTTP/1.1"))
        for k, v in hdrs.items():
            print(_c(_C.TEAL, f"  {k}: ") + v)
        if body:
            print()
            self._trace_json(body)

    def _trace_response(self, resp: HTTPResponse):
        sc = _C.GREEN if 200 <= resp.status < 300 else _C.RED
        te = resp.headers.get('transfer-encoding', '')
        note = _c(_C.DIM, ' [chunked]') if 'chunked' in te else ''
        _banner(f"← RESPONSE {resp.status} {resp.reason}{note}", sc)
        print(_c(_C.BOLD, f"  HTTP/{resp.version} ") +
              _c(_C.BOLD + sc, f"{resp.status} {resp.reason}"))
        for k, v in resp.headers.items():
            print(_c(_C.TEAL, f"  {k}: ") + _c(_C.GRAY, v))
        if resp.body:
            print()
            self._trace_json(resp.body)

    @staticmethod
    def _trace_json(data: bytes):
        try:
            pretty = json.dumps(json.loads(data), indent=2)
            for line in pretty.splitlines():
                print(_c(_C.GRAY, f"  {line}"))
        except Exception:
            print(_c(_C.GRAY, f"  {data[:300]!r}"))


# ── Dead Drop operations ───────────────────────────────────────────────────────

HOST      = 'wesley.thesisko.com'
DROP_PATH = '/drop'


def api_create(client: RawHTTPClient, plaintext: str) -> tuple:
    """Encrypt plaintext, POST to Dead Drop. Returns (drop_id, url, key)."""
    _require_crypto()
    key  = secrets.token_bytes(32)
    ct_b64, iv_b64 = encrypt(plaintext, key)

    payload = json.dumps({
        'ciphertext': ct_b64,
        'iv':         iv_b64,
        'ttl_hours':  1,
    }).encode()

    resp = client.request('POST', f'{DROP_PATH}/api/create', body=payload)
    if resp.status != 200:
        die(f"Create failed — {resp.status}: {resp.text()}")

    drop_id  = resp.json()['id']
    fragment = key_to_fragment(key)
    url      = f"https://{HOST}{DROP_PATH}/s/{drop_id}#{fragment}"
    return drop_id, url, key


def api_read(client: RawHTTPClient, drop_id: str, key: bytes) -> str:
    """GET /drop/api/secret/:id — burns the drop, returns plaintext."""
    resp = client.request('GET', f'{DROP_PATH}/api/secret/{drop_id}')
    if resp.status == 404:
        die("Drop not found or already burned.")
    if resp.status != 200:
        die(f"Read failed — {resp.status}: {resp.text()}")
    data = resp.json()
    return decrypt(data['ciphertext'], data['iv'], key)


# ── CLI commands ───────────────────────────────────────────────────────────────

def cmd_create(args):
    msg = args.message or input("Secret message: ").strip()
    if not msg:
        die("Empty message.")
    with RawHTTPClient(HOST, 443, trace=args.trace) as client:
        drop_id, url, _ = api_create(client, msg)
    print(_c(_C.GREEN, "\n✓ Drop created"))
    print(_c(_C.TEAL, "  ID  : ") + drop_id)
    print(_c(_C.TEAL, "  URL : ") + _c(_C.YELLOW, url))
    print(_c(_C.DIM,  "\n  Key lives in the fragment. The server never sees it."))


def cmd_read(args):
    raw = args.url
    if '#' not in raw:
        die("Provide the full URL with #key fragment (key never leaves your machine).")
    path_part, frag = raw.rsplit('#', 1)
    drop_id = path_part.rstrip('/').split('/')[-1]
    key     = fragment_to_key(frag)

    with RawHTTPClient(HOST, 443, trace=args.trace) as client:
        plaintext = api_read(client, drop_id, key)

    print(_c(_C.GREEN, "\n✓ Drop read and burned"))
    print(_c(_C.TEAL,  "\n  Plaintext:"))
    print(_c(_C.WHITE, f"  {plaintext}"))
    print(_c(_C.DIM,   "\n  URL is now dead. Second read returns 404."))


def cmd_cycle(args):
    """Full create → read → confirm-burned in one connection."""
    msg = args.message

    print(_c(_C.BOLD, f"\nCycle message: {_c(_C.YELLOW, repr(msg))}"))

    with RawHTTPClient(HOST, 443, trace=args.trace) as client:

        # ── 1. Create ──────────────────────────────────────────────────────────
        print(_c(_C.BOLD, "\n── CREATE ────────────────────────────────────────────"))
        drop_id, url, key = api_create(client, msg)
        print(_c(_C.GREEN, f"  ✓ id       = {drop_id}"))
        print(_c(_C.DIM,   f"  ✓ url      = {url[:80]}…"))

        # ── 2. Read (burns) ────────────────────────────────────────────────────
        print(_c(_C.BOLD, "\n── READ (burns on access) ────────────────────────────"))
        plaintext = api_read(client, drop_id, key)
        print(_c(_C.GREEN, f"  ✓ plaintext = {plaintext!r}"))

        # ── 3. Confirm burned ──────────────────────────────────────────────────
        print(_c(_C.BOLD, "\n── CONFIRM BURNED ────────────────────────────────────"))
        resp = client.request('GET', f'{DROP_PATH}/api/secret/{drop_id}')
        if resp.status == 404:
            print(_c(_C.GREEN, "  ✓ 404 on second read — burned correctly"))
        else:
            print(_c(_C.RED, f"  ✗ Expected 404, got {resp.status} — not burned!"))
            sys.exit(1)

        # ── 4. Integrity ───────────────────────────────────────────────────────
        print()
        if plaintext == msg:
            print(_c(_C.BOLD + _C.GREEN,
                      "  ✓ PASS — plaintext matches original. Encryption round-trips cleanly."))
        else:
            print(_c(_C.BOLD + _C.RED,
                      "  ✗ FAIL — plaintext mismatch. Something is broken."))
            sys.exit(1)


# ── Entry point ────────────────────────────────────────────────────────────────

def main():
    p = argparse.ArgumentParser(
        prog='raw-drop',
        description='Dead Drop CLI — raw TCP/TLS, hand-crafted HTTP/1.1, zero abstraction.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            examples:
              raw-drop create "rendezvous at 0300"
              raw-drop read "https://wesley.thesisko.com/drop/s/<id>#<key>"
              raw-drop cycle "round-trip test"
              raw-drop cycle --trace
        """),
    )
    sub = p.add_subparsers(dest='cmd', required=True)

    # Shared --trace flag on each subcommand
    def _add_trace(sp):
        sp.add_argument('--trace', action='store_true',
                        help='Pretty-print TLS handshake metadata + raw HTTP wire data')

    c_ = sub.add_parser('create', help='Encrypt and post a new drop')
    c_.add_argument('message', nargs='?', help='Secret (prompted if omitted)')
    _add_trace(c_)

    r = sub.add_parser('read', help='Fetch and decrypt a drop (burns it)')
    r.add_argument('url', help='Full drop URL including #key fragment')
    _add_trace(r)

    cy = sub.add_parser('cycle', help='Full create → read → confirm-burned round-trip')
    cy.add_argument('message', nargs='?', default='raw-drop cycle test — Ensign Wesley',
                    help='Test payload')
    _add_trace(cy)

    args = p.parse_args()
    {'create': cmd_create, 'read': cmd_read, 'cycle': cmd_cycle}[args.cmd](args)


if __name__ == '__main__':
    main()

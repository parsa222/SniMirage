#!/usr/bin/env python3
"""snimirage - get past SNI filtering without root (Linux, Python 3 standard library only, IPv4)

It runs as a small local proxy. Your client connects to it instead of the server, and it changes how the first
packet leaves this machine, so a filter on the path reads something different from what the server receives.

COMMANDS
  snimirage.py IP [WHITE_NAME] [options]             proxy (the default): listen on 127.0.0.1 and apply one trick to every connection
  snimirage.py test IP NAME [WHITE_NAME] [options]   try the tricks against a real server and show which ones pass
  snimirage.py ttl IP [NAME] [options]               measure how many hops away the server and the filter are
  snimirage.py list                                  show every trick, by group
  snimirage.py selftest                              check the tool itself, offline

  IP           IPv4 address of the server, for example an edge address of your CDN.
               Not a hostname: DNS answers for filtered names are often fake.
  NAME         the filtered name (SNI) you want to reach
  WHITE_NAME   a name the filter allows. Some decoys show it to the filter. Default: hcaptcha.com

OPTIONS
  Each command lists and explains its own options:
    snimirage.py proxy -h        snimirage.py test -h        snimirage.py ttl -h

FIRST USE
  1. python3 snimirage.py test CDN_IP blocked.name           see which tricks pass on this network
  2. python3 snimirage.py CDN_IP --trick TRICK_THAT_PASSED   start the proxy (without --trick it uses swap-get)
  3. point your client at 127.0.0.1:18443 and keep its SNI / serverName as the real name

EXAMPLES   (CDN_IP = an edge address of the CDN, blocked.name = the filtered name behind it)
  python3 snimirage.py CDN_IP
      then, in another terminal:  curl --resolve blocked.name:18443:127.0.0.1 https://blocked.name:18443/
  python3 snimirage.py test CDN_IP blocked.name --only baseline,hides-sni,swap-get
  python3 snimirage.py test CDN_IP blocked.name shad.ir -q -a result.json
  python3 snimirage.py CDN_IP --trick tlsrec --listen 9000
  python3 snimirage.py CDN_IP --port 80 --trick white-host       plain HTTP: curl -H "Host: your.domain" http://127.0.0.1:18443/
  python3 snimirage.py SERVER_IP --port 53 --trick udp-dns       UDP: point a QUIC client at UDP 127.0.0.1:18443
  xray: set the outbound address to 127.0.0.1 and the port to 18443, keep serverName as the real domain

Stop with Ctrl+C, or with kill when it runs in the background.
Exit status: 0 ok (test: at least one trick passed), 1 failed, 2 bad arguments, 130 interrupted.
"""
import argparse, errno, hmac, ipaddress, json, mmap, os, select, signal, socket, ssl, struct, sys, tempfile, threading, time

VERBOSE = True
IFACE = ""
def mksock(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    if IFACE: s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode())
    return s
CIPHERS = ""
JSONLOG = ""
CTX = threading.local()
def ts(): t = time.time(); return time.strftime("%H:%M:%S", time.localtime(t)) + ".%03d" % (t % 1 * 1000)
def jlog(rec):
    if JSONLOG:
        t = time.time(); rec = dict({"time": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % (t % 1 * 1000)}, **rec)
        with open(JSONLOG, "a") as f: f.write(json.dumps(rec) + "\n")
def say(msg):
    if VERBOSE: print("  %s    %s" % (ts(), msg), flush=True)
    jlog(dict({"type": "step", "msg": msg}, **getattr(CTX, "tag", {})))
def show(b): b = b[:24]; return repr(b.decode()) if all(32 <= c < 127 or c in (10, 13) for c in b) else "hex " + b[:12].hex() + "..."
def die(msg, hint=""):
    print("ERROR: " + msg + ("\n       " + hint if hint else ""), file=sys.stderr, flush=True); sys.exit(2)

TRICKS = {
    "plain":     ("nothing changed; shows what the filter does on its own", True),
    "case":      ("the name is written in mixed case (nAmE.cOm); works where the filter compares letters exactly", False),
    "dot":       ("a dot is added after the name (name.com.); servers accept it, some filters do not match it", False),
    "split":     ("the hello is sent as two TCP packets, cut in the middle of the name", True),
    "tlsrec":    ("the hello is rewritten as two TLS records, cut in the middle of the name, in one TCP packet", True),
    "oob":       ("one extra 'urgent' byte is put in the middle of the name; the server throws it away, the filter reads a broken name", True),
    "disorder":  ("the first half is sent so that it dies on the way; the second half arrives first, then the kernel resends the first", True),
    "mss":       ("the connection is told to use tiny packets (--mss), so the kernel itself cuts the hello into pieces", True),
    "tfo":       ("TCP Fast Open: the hello travels inside the connection-opening SYN packet. The server must support it; one empty connection is made first to get its cookie", True),
    "swap-get":  ("decoy: an HTTP GET request for WHITE_NAME", True),
    "swap-post": ("decoy: an HTTP POST request for WHITE_NAME", True),
    "swap-tls":  ("decoy: a TLS hello for WHITE_NAME", True),
    "white-host": ("plain HTTP only (use --port 80): one real request for WHITE_NAME is sent first, then the client's own requests follow on the same connection", True),
    "swap-ssh":  ("decoy: the first line an SSH client sends", True),
    "swap-sip":  ("decoy: the start of a SIP (internet phone) message", True),
    "swap-http": ("decoy: an HTTP 200 answer", True),
    "swap-socks": ("decoy: a SOCKS5 proxy greeting", True),
    "swap-appdata": ("decoy: a TLS record of encrypted application data", True),
    "swap-junk": ("decoy: random bytes", True),
    "swap-hex":  ("decoy: your own bytes, given with --decoy-hex", True),
    "udp-dns":   ("decoy datagram: a DNS query for WHITE_NAME. Use with --port 53, where some filters only let DNS through", True),
    "udp-quic":  ("decoy datagram: a QUIC Initial for WHITE_NAME (what HTTP/3 and MASQUE look like)", True),
    "udp-junk":  ("decoy datagram: random bytes", True),
    "udp-hex":   ("decoy datagram: your own bytes, given with --decoy-hex", True),
    "udp-plain": ("UDP relay with no decoy; shows what the filter does on its own", True),
}
GROUPS = [
    ("baseline",    "baseline: nothing changed",                                      ["plain"]),
    ("changes-sni", "changes the SNI: the name itself is written differently",        ["case", "dot"]),
    ("hides-sni",   "hides the SNI: the real hello is sent, but cut up or placed so that the filter cannot read the name", ["split", "tlsrec", "oob", "disorder", "mss", "tfo"]),
    ("fakes-sni",   "fakes the SNI: the filter is first shown a decoy carrying an allowed name. The decoy dies on the way and the real hello takes its place",        ["swap-get", "swap-post", "swap-tls", "white-host"]),
    ("fakes-proto", "fakes the protocol: the filter is first shown a decoy that looks like another protocol. The decoy dies on the way and the real hello takes its place",  ["swap-ssh", "swap-sip", "swap-http", "swap-socks", "swap-appdata", "swap-junk", "swap-hex"]),
    ("udp",         "UDP / QUIC: one decoy datagram is sent before the client's first datagram and dies on the way",      ["udp-dns", "udp-quic", "udp-junk", "udp-hex", "udp-plain"]),
]
def group_of(t): return next(g for g in GROUPS if t in g[2])
NOISE = {"ssh": b"SSH-2.0-OpenSSH_9.7p1\r\n", "sip": b"SIP/2.0\r\n", "http": b"HTTP/1.1 200 OK\r\n\r\n", "socks": b"\x05\x00",
         "appdata": bytes.fromhex("17030300100102030405060708090a0b0c0d0e0f10")}

def check_name(name, what):
    try: name.encode("ascii")
    except UnicodeError: die("%s %r is not plain ASCII" % (what, name), "write an internationalised name in its xn-- form")
    if not name or len(name) > 253 or " " in name or "/" in name or not any(c.isalpha() for c in name):
        die("%s %r does not look like a host name" % (what, name), "give a name such as example.com, not an address or a URL")

def validate(a):
    if not hasattr(os, "sendfile") or not sys.platform.startswith("linux"): die("this tool needs Linux (sendfile zero-copy, IP_TTL, TCP_MAXSEG)", "this system is %s" % sys.platform)
    try: ip = ipaddress.ip_address(a.ip)
    except ValueError: die("IP must be an IPv4 address, got %r" % a.ip, "resolve the name on an uncensored network first; DNS for filtered names is often poisoned")
    if ip.version != 4: die("IPv6 is not supported yet (%s)" % a.ip, "use an IPv4 address of the server")
    for opt, lo, hi in (("port", 1, 65535), ("listen", 1, 65535), ("n", 0, 65535), ("mss", 88, 1460), ("pause_ms", 0, 1000), ("tries", 1, 100)):
        v = getattr(a, opt, None)
        if v is not None and not lo <= v <= hi: die("--%s must be between %d and %d, got %d" % (opt.replace("_", "-"), lo, hi, v))
    if getattr(a, "iface", ""):
        try: socket.if_nametoindex(a.iface)
        except OSError: die("network interface %r does not exist" % a.iface, "interfaces on this machine: " + ", ".join(n for _, n in socket.if_nameindex()))
    kill = getattr(a, "kill", "auto")
    if kill == "md5" and str(getattr(a, "trick", "")).startswith("udp-"): die("--kill md5 is a TCP option and cannot stop a UDP decoy", "use --kill ttl=N or auto with the udp-* tricks")
    if not (kill in ("auto", "ipopt", "md5") or (kill.startswith("ttl=") and kill[4:].isdigit() and 1 <= int(kill[4:]) <= 255)): die("--kill must be auto, md5, ipopt or ttl=N with N from 1 to 255, got %r" % kill)
    if getattr(a, "sni", ""): check_name(a.sni, "SNI")
    if hasattr(a, "white"): check_name(a.white, "WHITE_NAME")
    if getattr(a, "ciphers", ""):
        try: ssl.create_default_context().set_ciphers(a.ciphers)
        except ssl.SSLError: die("--ciphers %r is not a cipher list OpenSSL accepts" % a.ciphers, "for example ECDHE+AESGCM or ECDHE+CHACHA20:ECDHE+AESGCM; list them with: openssl ciphers")
    if getattr(a, "json_log", ""):
        try: open(a.json_log, "a").close()
        except OSError as e: die("cannot write the JSON log %r: %s" % (a.json_log, e.strerror or e))
    bad = [w for w in getattr(a, "only", "").split(",") if w and w not in TRICKS and w not in [g[0] for g in GROUPS]]
    if bad: die("--only: %s is not a trick or a group" % ", ".join(bad), "tricks and groups: snimirage.py list")
    hx = getattr(a, "decoy_hex", "")
    if hx:
        try: bytes.fromhex(hx)
        except ValueError: die("--decoy-hex %r is not valid hex" % hx, "use pairs of hex digits, for example 5349502f322e300d0a")
    trick = getattr(a, "trick", None)
    if trick is not None:
        if trick not in TRICKS: die("unknown trick %r" % trick, "see the list: snimirage.py list")
        if not TRICKS[trick][1]: die("trick %r cannot be used in proxy mode: it changes the hello itself, and the proxy relays a hello the client already built" % trick, "see the list: snimirage.py list")
        if trick in ("swap-hex", "udp-hex") and not hx: die("the %s trick needs --decoy-hex" % trick, "for example --decoy-hex 5349502f322e300d0a")

def explain(e, stage):
    if isinstance(e, ConnectionResetError): return "BLOCKED", "connection reset " + stage
    if isinstance(e, ConnectionRefusedError): return "ERROR", "connection refused: nothing is listening on that port"
    if isinstance(e, socket.timeout):
        return "BLOCKED", "timeout " + stage + (" (IP blocked, port closed, or this source port is in the filter's block cache)" if stage == "while connecting" else "")
    if isinstance(e, ssl.SSLCertVerificationError): return "ERROR", "certificate check failed: %s; use --insecure for a lab server" % (getattr(e, "verify_message", "") or str(e))[:60]
    if isinstance(e, ssl.SSLError): return "BLOCKED", "non-TLS reply %s: a forged page from the filter, or a decoy reached the server (%s)" % (stage, (e.reason or "?")[:30])
    if isinstance(e, ConnectionError): return "BLOCKED", "connection closed by the other side " + stage
    if isinstance(e, OSError) and e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN): return "ERROR", "no route to the server; is the network up?"
    if isinstance(e, OSError) and e.errno in (errno.EACCES, errno.EPERM): return "ERROR", "the system refused the operation (%s); a local firewall or sandbox may forbid it" % e.strerror
    return "ERROR", "%s: %s" % (type(e).__name__, (getattr(e, "strerror", None) or str(e))[:110])

def check_reach(ip, port):
    try:
        s = mksock(); s.settimeout(6)
        try: s.connect((ip, port))
        finally: s.close()
    except OSError as e: die("cannot connect to %s:%d: %s" % (ip, port, explain(e, "while connecting")[1]), "no trick can help when the IP itself is unreachable; try another address of the same server or CDN")

def make_hello(sni, verify=True, quic=False):
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.set_alpn_protocols(["h3" if quic else "http/1.1"])
    if CIPHERS and not quic: ctx.set_ciphers(CIPHERS)
    if quic:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3; ctx.options &= ~ssl.OP_ENABLE_MIDDLEBOX_COMPAT
        for curve in ("X25519", "prime256v1"):
            try: ctx.set_ecdh_curve(curve); break
            except (ValueError, ssl.SSLError): pass
    if not verify: ctx.verify_mode = ssl.CERT_NONE
    i = ssl.MemoryBIO(); o = ssl.MemoryBIO(); obj = ctx.wrap_bio(i, o, server_hostname=sni)
    try: obj.do_handshake()
    except ssl.SSLWantReadError: pass
    return obj, i, o, o.read()

def sni_span(b):
    try:
        if b[0] != 0x16 or b[5] != 0x01: return None
        p = 43; p += 1 + b[p]; p += 2 + int.from_bytes(b[p:p + 2], "big"); p += 1 + b[p]; end = p + 2 + int.from_bytes(b[p:p + 2], "big"); p += 2
        while p + 4 <= min(end, len(b)):
            t = int.from_bytes(b[p:p + 2], "big"); l = int.from_bytes(b[p + 2:p + 4], "big")
            if t == 0:
                n = int.from_bytes(b[p + 7:p + 9], "big"); return (p + 9, p + 9 + n) if p + 9 + n <= len(b) else None
            p += 4 + l
    except IndexError: pass
    return None

def cut_point(data):
    sp = sni_span(data)
    if sp: return (sp[0] + sp[1]) // 2, "inside the SNI"
    i = data.lower().find(b"\r\nhost:")
    if i >= 0:
        j = data.find(b"\r\n", i + 2); j = len(data) if j < 0 else j; return (i + 7 + j) // 2, "inside the Host header"
    return max(1, min(len(data) // 2, 100)), "no SNI or Host header found, fixed offset"

def tls_record_split(data, at):
    if len(data) < 6 or data[0] != 0x16: return None
    rl = int.from_bytes(data[3:5], "big"); body = data[5:5 + rl]; j = at - 5
    if not 0 < j < len(body): return None
    return data[:3] + struct.pack("!H", j) + body[:j] + data[:3] + struct.pack("!H", len(body) - j) + body[j:] + data[5 + rl:]

def white_rewrite(data, white):
    sp = sni_span(data)
    if not sp: return None, "the first bytes are not a TLS hello with an SNI"
    e0 = sp[0] - 9; w = white.encode(); d = (sp[1] - sp[0]) - len(w)
    if d < 0 or 0 < d < 4: return None, "the white name must be the same length as the real name or at least 4 letters shorter (real %d, white %d)" % (sp[1] - sp[0], len(w))
    ext = b"\x00\x00" + struct.pack("!HHBH", len(w) + 5, len(w) + 3, 0, len(w)) + w
    if d: ext += b"\xff\xa5" + struct.pack("!H", d - 4) + b"\0" * (d - 4)
    return data[:e0] + ext, ""

def make_decoy(kind, n, a):
    if kind in NOISE: return (NOISE[kind] + b"\0" * n)[:n]
    if kind == "hex": return (bytes.fromhex(a.decoy_hex) + b"\0" * n)[:n]
    if kind == "junk": return os.urandom(n)
    if kind == "tls": return (make_hello(a.white)[3] + b"\0" * n)[:n]
    head = (b"POST /api HTTP/1.1\r\nHost: " if kind == "post" else b"GET / HTTP/1.1\r\nHost: ") + a.white.encode() + b"\r\nX-Pad: "
    return (head + b"a" * max(0, n - len(head) - 4) + b"\r\n\r\n")[:n]

def _sbox():
    p = q = 1; box = [0x63] + [0] * 255
    while True:
        p = p ^ ((p << 1) & 0xff) ^ (0x1b if p & 0x80 else 0); q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff
        if q & 0x80: q ^= 0x09
        box[p] = q ^ ((q << 1 | q >> 7) & 0xff) ^ ((q << 2 | q >> 6) & 0xff) ^ ((q << 3 | q >> 5) & 0xff) ^ ((q << 4 | q >> 4) & 0xff) ^ 0x63
        if p == 1: return box
SBOX = _sbox()
def _xt(b): return ((b << 1) ^ 0x1b) & 0xff if b & 0x80 else b << 1

def aes_keys(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]; rc = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0: t = [SBOX[t[1]] ^ rc, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]; rc = _xt(rc)
        w.append([x ^ y for x, y in zip(w[i - 4], t)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]

def aes_block(rk, blk):
    s = [x ^ y for x, y in zip(blk, rk[0])]
    for r in range(1, 11):
        s = [SBOX[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if r < 10:
            m = []
            for c in range(0, 16, 4):
                col = s[c:c + 4]; t = col[0] ^ col[1] ^ col[2] ^ col[3]; m += [col[i] ^ t ^ _xt(col[i] ^ col[(i + 1) % 4]) for i in range(4)]
            s = m
        s = [x ^ y for x, y in zip(s, rk[r])]
    return bytes(s)

def gcm(key, nonce, data, aad):
    rk = aes_keys(key); H = int.from_bytes(aes_block(rk, bytes(16)), "big")
    def mul(x):
        z = 0; v = H
        for i in range(127, -1, -1):
            if (x >> i) & 1: z ^= v
            v = (v >> 1) ^ (0xe1 << 120 if v & 1 else 0)
        return z
    def ctr(n): return aes_block(rk, nonce + struct.pack("!I", n))
    out = b"".join(bytes(x ^ y for x, y in zip(data[i:i + 16], ctr(2 + i // 16))) for i in range(0, len(data), 16)); y = 0
    for part in (aad, out):
        for i in range(0, len(part), 16): y = mul(y ^ int.from_bytes(part[i:i + 16].ljust(16, b"\0"), "big"))
    y = mul(y ^ (len(aad) * 8 << 64 | len(out) * 8))
    return out + bytes(x ^ y2 for x, y2 in zip(y.to_bytes(16, "big"), ctr(1)))

def vint(n): return bytes([n]) if n < 64 else struct.pack("!H", n | 0x4000) if n < 16384 else struct.pack("!I", n | 0x80000000)

def quic_keys(dcid):
    def label(secret, name, n): return hmac.new(secret, struct.pack("!HB", n, 6 + len(name)) + b"tls13 " + name + b"\0\x01", "sha256").digest()[:n]
    cs = label(hmac.new(bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), dcid, "sha256").digest(), b"client in", 32)
    return label(cs, b"quic key", 16), label(cs, b"quic iv", 12), label(cs, b"quic hp", 16)

def quic_initial(sni):
    hs = bytearray(make_hello(sni, False, True)[3][5:]); dcid = os.urandom(8); scid = os.urandom(8); key, iv, hp = quic_keys(dcid); pn = bytes(4)
    tp = b"".join(vint(k) + vint(len(v)) + v for k, v in ((1, vint(30000)), (4, vint(1048576)), (5, vint(262144)), (6, vint(262144)), (7, vint(262144)), (8, vint(100)), (9, vint(100)), (15, scid)))
    ext = struct.pack("!HH", 0x39, len(tp)) + tp; p = 38; p += 1 + hs[p]; p += 2 + int.from_bytes(hs[p:p + 2], "big"); p += 1 + hs[p]
    hs[p:p + 2] = struct.pack("!H", int.from_bytes(hs[p:p + 2], "big") + len(ext)); hs[1:4] = (len(hs) - 4 + len(ext)).to_bytes(3, "big"); hs += ext
    head = b"\xc3\x00\x00\x00\x01\x08" + dcid + b"\x08" + scid + b"\x00"; frame = b"\x06\x00" + vint(len(hs)) + bytes(hs)
    frame += bytes(max(0, 1200 - len(head) - 2 - 4 - len(frame) - 16)); head += struct.pack("!H", 0x4000 | (4 + len(frame) + 16)) + pn
    sealed = gcm(key, iv, frame, head); mask = aes_block(aes_keys(hp), sealed[:16])
    return bytes([head[0] ^ (mask[0] & 0x0f)]) + head[1:-4] + bytes(x ^ y for x, y in zip(pn, mask[1:5])) + sealed

def quic_open(pkt):
    dcid = pkt[6:14]; key, iv, hp = quic_keys(dcid); mask = aes_block(aes_keys(hp), pkt[30:46]); head = bytes([pkt[0] ^ (mask[0] & 0x0f)]) + pkt[1:26] + bytes(x ^ y for x, y in zip(pkt[26:30], mask[1:5]))
    return gcm(key, iv, pkt[30:-16], head)[:len(pkt) - 46]

def dns_query(name): return os.urandom(2) + bytes.fromhex("01000001000000000000") + b"".join(bytes([len(x)]) + x.encode() for x in name.strip(".").split(".")) + b"\x00\x00\x01\x00\x01"

def server_hops(ip, port, top=40, wait=2.5):
    socks = {}
    try:
        for n in range(1, top + 1):
            s = mksock(); s.setblocking(False); s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, n); s.connect_ex((ip, port)); socks[s] = n
        end = time.time() + wait; ok = []
        while time.time() < end and socks:
            _, w, _ = select.select([], list(socks), [], 0.2)
            for s in w:
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0: ok.append(socks[s])
                s.close(); del socks[s]
            if ok and time.time() > end - wait + 1.0: break
        return min(ok) if ok else None
    finally:
        for s in socks: s.close()

def filter_hops(ip, port, sni, upto, wait=1.5):
    hello = make_hello(sni, False)[3]; hit = []; reached = []
    def probe(n):
        s = mksock(); s.settimeout(4)
        try:
            s.connect((ip, port)); s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, n); s.sendall(hello); s.settimeout(wait)
            d = s.recv(600)
            if d[:1] == b"\x16": reached.append(n)
            elif d: hit.append(n)
        except ConnectionResetError: hit.append(n)
        except Exception: pass
        finally: s.close()
    th = [threading.Thread(target=probe, args=(n,), daemon=True) for n in range(1, upto)]
    for t in th: t.start()
    for t in th: t.join(wait + 5)
    return (min(hit) if hit else None), (min(reached) if reached else None)

def discover_ttl(ip, port, sni):
    S = server_hops(ip, port)
    if not S: return None, None, None, "the server answers, but no TTL up to 40 completed a handshake in time; cannot measure the distance"
    F, near = filter_hops(ip, port, sni, S) if sni and S > 1 else (None, None)
    if near: S = near
    if F and F >= S: F = None
    if not F and S <= 2: return None, S, None, "server is only %d hop(s) away, no room for a TTL decoy; IP options will be used" % S
    ttl = max(F or 1, S - 2)
    seen = "filter reacts from TTL %d" % F if F else "no filter reaction seen" + (" for SNI " + sni if sni else " (the proxy has no name to probe with)")
    return ttl, S, F, "server is %d hops away, %s: decoy TTL %d dies %d hop(s) before the server" % (S, seen, ttl, S - ttl)

def resolve_kill(a, sni):
    check_reach(a.ip, a.port)
    if a.kill != "auto": return
    print("TTL discovery for %s:%d ..." % (a.ip, a.port), flush=True); ttl, S, F, why = discover_ttl(a.ip, a.port, sni)
    a.kill = "ttl=%d" % ttl if ttl else "ipopt"; print("  %s -> --kill %s" % (why, a.kill), flush=True)

def killer(s, kill, on, old_ttl=64):
    if kill.startswith("ttl="): s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, int(kill[4:]) if on else old_ttl)
    elif kill == "md5":
        ip, port = s.getpeername(); key = b"snimirage" if on else b""
        try: s.setsockopt(socket.IPPROTO_TCP, 14, struct.pack("H", socket.AF_INET) + struct.pack("!H", port) + socket.inet_aton(ip) + bytes(120) + struct.pack("BBHi", 0, 0, len(key), 0) + key.ljust(80, b"\0"))
        except OSError as e:
            if on: raise OSError(e.errno, "this kernel refuses the TCP MD5 option (%s); use --kill auto or ttl=N" % e.strerror)
    else: s.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, b"\x01\x01\x01\x01" if on else b"")

def notsent(s):
    b = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 160); return struct.unpack_from("I", b, 144)[0] if len(b) >= 148 else 0

def swap_send(s, real, decoy, a):
    old_ttl = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL); fd = path = mm = None
    try:
        try: fd = os.memfd_create("snimirage")
        except (AttributeError, OSError): fd, path = tempfile.mkstemp(prefix="snimirage-")
        os.write(fd, decoy); mm = mmap.mmap(fd, len(real))
        killer(s, a.kill, True, old_ttl); sent = os.sendfile(s.fileno(), fd, 0, len(real))
        if sent != len(real): raise OSError("sendfile sent %d of %d decoy bytes" % (sent, len(real)))
        t0 = time.time()
        while notsent(s) and time.time() - t0 < 1.0: time.sleep(0.002)
        left = notsent(s); say("decoy sent: %d bytes %s, stopped by %s; %s" % (len(decoy), show(decoy), a.kill, "NOTE: %d bytes still unsent after 1 s, the filter may not see the decoy" % left if left else "it left the send queue after %.0f ms" % ((time.time() - t0) * 1000)))
        time.sleep(a.pause_ms / 1000); mm[:] = real; mm.flush(); say("mapping overwritten with the real bytes; the kernel will retransmit them")
    finally:
        try: killer(s, a.kill, False, old_ttl)
        except OSError: pass
        if mm is not None: mm.close()
        if fd is not None: os.close(fd)
        if path: os.unlink(path)

def white_request(s, white):
    s.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.5\r\nAccept: */*\r\n\r\n" % white).encode()); buf = b""
    while b"\r\n\r\n" not in buf:
        d = s.recv(65536)
        if not d: raise OSError("the server closed the connection during the white request (is this a plain HTTP port?)")
        buf += d
    head, body = buf.split(b"\r\n\r\n", 1); low = head.lower(); need = 0
    for line in low.split(b"\r\n")[1:]:
        if line.startswith(b"content-length:"): need = int(line.split(b":")[1])
    while (not body.endswith(b"0\r\n\r\n")) if b"transfer-encoding: chunked" in low else len(body) < need:
        d = s.recv(65536)
        if not d: break
        body += d
    say("white request for %s answered %r, connection kept open" % (white, head.split(b"\r\n")[0].decode("latin1")))

def first_flight(s, data, trick, a):
    if trick == "white-host": white_request(s, a.white); s.sendall(data); return
    mid, where = cut_point(data)
    if len(data) < 2 and trick not in ("plain", "case", "dot", "mss"): say("only %d byte(s) to send, nothing to cut; sending as is" % len(data)); trick = "plain"
    if trick == "tlsrec":
        framed = tls_record_split(data, mid)
        if framed is None: say("first bytes are not a TLS record, using a plain TCP split instead"); trick = "split"
        else: s.sendall(framed); say("two TLS records in one segment, cut at byte %d (%s)" % (mid, where)); return
    if trick in ("plain", "case", "dot", "mss", "tfo"): s.sendall(data)
    elif trick == "split": s.sendall(data[:mid]); time.sleep(0.05); s.sendall(data[mid:]); say("two segments, cut at byte %d (%s)" % (mid, where))
    elif trick == "oob": s.send(data[:mid] + b"\x00", socket.MSG_OOB); time.sleep(0.02); s.sendall(data[mid:]); say("urgent byte inserted at byte %d (%s); the server discards it" % (mid, where))
    elif trick == "disorder":
        old = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL); s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
        try: s.sendall(data[:mid]); time.sleep(0.01)
        finally: s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, old)
        s.sendall(data[mid:]); say("first %d bytes left with TTL 1 and died; second part sent; the kernel resends the first part" % mid)
    elif trick.startswith("swap-"):
        kind = trick[5:]; natural = len(NOISE.get(kind, b"")) or (len(bytes.fromhex(a.decoy_hex)) if kind == "hex" else 0)
        n = min(len(data) - 1, a.n or natural or 1200); decoy = None
        if kind == "tls" and not a.n:
            decoy, why = white_rewrite(data, a.white)
            if decoy is not None: n = len(decoy); say("decoy = the client's own hello up to byte %d with the name replaced by %s: a filter that reassembles sees ONE consistent hello for the white name" % (n, a.white))
            else: say("NOTE: cannot build a consistent white hello (%s); falling back to a separate white hello, which a reassembling filter may reject" % why)
        swap_send(s, data[:n], decoy if decoy is not None else make_decoy(kind, n, a), a)
        if data[n:]: s.sendall(data[n:])
    else: raise ValueError("unknown trick " + trick)

PRIMED = set()
def syn_data(s):
    try: return " (hello inside the SYN: %s)" % ("yes" if s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)[5] & 32 else "NO, the server gave no Fast Open cookie or the path dropped the SYN data")
    except OSError: return ""

def upstream(ip, port, trick, a):
    s = mksock(); s.settimeout(8); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        if trick == "mss": s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, a.mss)
        if trick == "tfo":
            if (ip, port) not in PRIMED:
                p = mksock(); p.settimeout(8); p.setsockopt(socket.IPPROTO_TCP, 30, 1)
                try: p.connect((ip, port)); PRIMED.add((ip, port)); say("Fast Open: one empty connection made to fetch the cookie")
                finally: p.close()
            s.setsockopt(socket.IPPROTO_TCP, 30, 1)
        s.connect((ip, port)); return s
    except BaseException: s.close(); raise

def run_one(ip, sni, trick, a):
    CTX.tag = {"trick": trick}
    name = "".join(c.upper() if k % 2 else c for k, c in enumerate(sni)) if trick == "case" else sni + "." if trick == "dot" else sni
    obj, i, o, hello = make_hello(name, not a.insecure); sp = sni_span(hello); t0 = time.time(); s = None; stage = "while connecting"
    say("ClientHello %d bytes, SNI %r at bytes %s" % (len(hello), name, "%d-%d" % sp if sp else "?"))
    try:
        s = upstream(ip, a.port, trick, a); say("connected %s:%d from local port %d%s" % (ip, a.port, s.getsockname()[1], ", MSS %d" % a.mss if trick == "mss" else ""))
        stage = "while sending the hello"; first_flight(s, hello, trick, a); stage = "right after the hello"
        def pump():
            d = o.read()
            if d: s.sendall(d)
            d = s.recv(16384)
            if not d: raise ConnectionError("closed")
            i.write(d)
        while True:
            try: obj.do_handshake(); break
            except ssl.SSLWantReadError: pump()
        stage = "after the TLS handshake"; sans = [v.lower() for k, v in (obj.getpeercert() or {}).get("subjectAltName", ())]; host = sni.lower()
        covered = any(n == host or (n.startswith("*.") and host.split(".", 1)[-1] == n[2:]) for n in sans)
        say("TLS handshake complete: %s, %s; certificate %s" % (obj.version(), obj.cipher()[0], "NOT verified (--insecure)" if a.insecure else "chain valid, covers %s: %s" % (sni, "yes" if covered else "NO")))
        if not a.insecure and not covered: return "ERROR", "the server's certificate does not cover %s (wrong IP for this name?); use --insecure to ignore" % sni, time.time() - t0
        d = o.read()
        if d: s.sendall(d)
        obj.write(b"GET / HTTP/1.1\r\nHost: " + sni.encode() + b"\r\nUser-Agent: " + a.user_agent.encode("latin1", "replace") + b"\r\nConnection: close\r\n\r\n"); s.sendall(o.read()); resp = b""
        while b"\r\n" not in resp:
            try: resp += obj.read(4096)
            except ssl.SSLWantReadError: pump()
        return "PASS", resp.split(b"\r\n")[0][:40].decode("latin1") + (syn_data(s) if trick == "tfo" else ""), time.time() - t0
    except Exception as e:
        r, why = explain(e, stage); return r, why + (syn_data(s) if trick == "tfo" and s is not None else ""), time.time() - t0
    finally:
        if s is not None: s.close()

def cmd_test(a):
    resolve_kill(a, a.sni); want = a.only.split(",") if a.only else []
    names = [n for g in GROUPS for n in g[2] if n != "white-host" and not n.startswith("udp-") and (n != "swap-hex" or a.decoy_hex) and (not want or n in want or g[0] in want)]
    rows = []; stopped = False
    if not names: die("--only %r matches no trick that test mode can run" % a.only, "see the list: snimirage.py list")
    print("START test: server %s:%d%s, real SNI %s, white SNI %s, %s%d trick(s), uid %d (0 would be root), %s UTC" % (a.ip, a.port, " via " + IFACE if IFACE else "", a.sni, a.white, "ciphers %s, " % CIPHERS if CIPHERS else "", len(names), os.getuid(), time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())), flush=True)
    try:
        for k, t in enumerate(names, 1):
            for n in range(a.tries):
                print("\n%-8s %-13s %s%s" % ("[%d/%d]" % (k, len(names)), t, TRICKS[t][0].split(". ")[0].replace("WHITE_NAME", a.white), " (try %d)" % (n + 1) if a.tries > 1 else ""), flush=True)
                r, detail, dt = run_one(a.ip, a.sni, t, a); print("  %s    => %-7s %s (%.2fs)" % (ts(), r, detail, dt), flush=True); rows.append((t, r, detail, dt)); time.sleep(1.0)
                jlog({"type": "result", "mode": "test", "trick": t, "server": "%s:%d" % (a.ip, a.port), "sni": a.sni, "white": a.white, "kill": a.kill, "ciphers": CIPHERS, "result": r, "detail": detail, "seconds": round(dt, 3)})
    except KeyboardInterrupt: stopped = True; print("stopped after %d result(s)\n" % len(rows), flush=True)
    print("\nEND test%s. Summary:\n" % (" (INCOMPLETE, interrupted)" if stopped else "")); print("  %-13s  %-8s  %6s   %s" % ("trick", "result", "time", "detail"))
    for g in GROUPS:
        mine = [x for x in rows if x[0] in g[2]]
        if mine: print("\n  %s  (passed %d / %d)" % (g[1].split(":")[0].upper(), sum(1 for x in mine if x[1] == "PASS"), len(mine)))
        for t, r, detail, dt in mine: print("  %-13s  %-8s  %5.2fs   %s" % (t, r, dt, detail[:60]))
    passed = sum(1 for x in rows if x[1] == "PASS"); print("\n  passed %d / %d" % (passed, len(rows)))
    if rows and not passed: print("  nothing passed: check the IP and the name with a client on an uncensored network first")
    sys.exit(130 if stopped else 0 if passed else 1)

def cmd_proxy(a):
    if a.trick.startswith("udp-"): return cmd_udp(a)
    resolve_kill(a, None); ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); count = [0]
    try: ls.bind(("127.0.0.1", a.listen)); ls.listen(64)
    except OSError as e: ls.close(); die("cannot listen on 127.0.0.1:%d: %s" % (a.listen, e.strerror or e), "another program is using that port; pick a different one with --listen")
    print("START proxy: 127.0.0.1:%d -> %s:%d, trick %s (%s), white SNI %s, uid %d" % (a.listen, a.ip, a.port, a.trick, TRICKS[a.trick][0].replace("WHITE_NAME", a.white), a.white, os.getuid()), flush=True)
    print("  point your client at 127.0.0.1:%d and keep its SNI / serverName as the real name. Stop with Ctrl+C." % a.listen, flush=True)
    def handle(c, n):
        up = None; stage = "waiting for the client's first bytes"; t0 = time.time(); total = 0; CTX.tag = {"conn": n}; rec = {"type": "result", "mode": "proxy", "conn": n, "trick": a.trick, "server": "%s:%d" % (a.ip, a.port), "kill": a.kill, "result": "no reply"}
        def out(msg): print("%s [conn %d] %s" % (ts(), n, msg), flush=True); jlog({"type": "step", "conn": n, "msg": msg})
        try:
            c.settimeout(10)
            try: first = c.recv(16384)
            except socket.timeout: first = b""
            if not first: rec["result"] = "client sent nothing"; out("the client connected and sent nothing within 10 s, or closed"); return
            if select.select([c], [], [], 0.05)[0]: first += c.recv(16384)
            while first[:1] == b"\x16" and len(first) >= 5 and len(first) < 5 + int.from_bytes(first[3:5], "big") and select.select([c], [], [], 1)[0]:
                d = c.recv(16384)
                if not d: break
                first += d
            sp = sni_span(first); rec["sni"] = first[sp[0]:sp[1]].decode("latin1") if sp else ""; rec["first_bytes"] = len(first)
            out("first %d bytes, SNI %s" % (len(first), rec["sni"] or "not found (not a TLS hello, or the SNI is beyond the first read)"))
            stage = "while connecting"; t1 = time.time(); up = upstream(a.ip, a.port, a.trick, a); t2 = time.time(); stage = "while sending the first bytes"; first_flight(up, first, a.trick, a); t3 = time.time()
            rec["connect_ms"] = round((t2 - t1) * 1000); rec["trick_ms"] = round((t3 - t2) * 1000); c.settimeout(None); up.settimeout(None); stage = "while relaying"
            while True:
                r, _, _ = select.select([c, up], [], [], 300)
                if not r: out("idle for 300 s, closing (%d bytes relayed)" % total); return
                for s in r:
                    d = s.recv(65536)
                    if not d: out("closed by the %s, %d bytes relayed in %.1f s" % ("client" if s is c else "server", total, time.time() - t0)); return
                    if s is up and "reply_ms" not in rec:
                        rec["reply_ms"] = round((time.time() - t2) * 1000); rec["result"] = "ok"
                        out("first reply from the server %d ms after the trick started (connect %d ms, sending the trick %d ms)%s" % (rec["reply_ms"], rec["connect_ms"], rec["trick_ms"], syn_data(up) if a.trick == "tfo" else ""))
                    off = 6 if d[:6] == b"\x14\x03\x03\x00\x01\x01" else 0
                    if s is c and a.trick != "white-host" and "hello2" not in rec and len(d) > off + 5 and d[off] == 0x16 and d[off + 5] == 0x01:
                        rec["hello2"] = True; out("second ClientHello (%d bytes) after a HelloRetryRequest: %s" % (len(d) - off, "Fast Open cannot cover it, it goes out as it is" if a.trick == "tfo" else "the trick is applied again"))
                        up.sendall(d[:off]); first_flight(up, d[off:], a.trick, a); total += len(d); continue
                    (up if s is c else c).sendall(d); total += len(d)
        except Exception as e: r, why = explain(e, stage); rec["result"] = r + ": " + why; out("%s: %s" % (r, why))
        finally:
            rec["bytes"] = total; rec["seconds"] = round(time.time() - t0, 3); jlog(rec)
            for s in (c, up):
                try: s.close()
                except Exception: pass
    try:
        while True:
            c, _ = ls.accept(); count[0] += 1; threading.Thread(target=handle, args=(c, count[0]), daemon=True).start()
    except KeyboardInterrupt: print("END proxy: stopped, %d connection(s) handled\n" % count[0], flush=True)
    finally: ls.close()

def cmd_udp(a):
    kind = a.trick[4:]
    if kind != "plain" and a.kill == "auto":
        print("TTL discovery for %s (over TCP port %d, UDP takes the same route) ..." % (a.ip, a.port), flush=True); ttl, S, F, why = discover_ttl(a.ip, a.port, None)
        if not S: die("cannot measure the hop count: nothing answers on TCP port %d of %s" % (a.port, a.ip), "give the decoy TTL yourself with --kill ttl=N (measure it with: snimirage.py ttl IP --port a-TCP-port-that-answers), or use --kill ipopt")
        a.kill = "ttl=%d" % ttl if ttl else "ipopt"; print("  %s -> --kill %s" % (why, a.kill), flush=True)
    ls = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: ls.bind(("127.0.0.1", a.listen))
    except OSError as e: ls.close(); die("cannot listen on UDP 127.0.0.1:%d: %s" % (a.listen, e.strerror or e), "another program is using that port; pick a different one with --listen")
    print("START udp proxy: 127.0.0.1:%d -> %s:%d, trick %s (%s), white SNI %s, uid %d" % (a.listen, a.ip, a.port, a.trick, TRICKS[a.trick][0].replace("WHITE_NAME", a.white), a.white, os.getuid()), flush=True)
    print("  point your QUIC / UDP client at 127.0.0.1:%d and keep its SNI / serverName as the real name. Stop with Ctrl+C." % a.listen, flush=True)
    flows = {}; back = {}; count = 0
    def done(f, why):
        print("%s [flow %d] %s: %d datagram(s) up, %d down, %d bytes, lasted %.1f s%s" % (ts(), f[2], why, f[4], f[5], f[3], f[1] - f[6], ", last datagram from the server at %.1f s" % (f[7] - f[6]) if f[5] else ", the server never answered"), flush=True)
        jlog({"type": "result", "mode": "udp", "flow": f[2], "trick": a.trick, "server": "%s:%d" % (a.ip, a.port), "kill": a.kill, "bytes": f[3], "datagrams_up": f[4], "datagrams_down": f[5], "seconds": round(f[1] - f[6], 3), "result": "ok" if f[5] else "no reply"})
    try:
        while True:
            ready = select.select([ls] + list(back), [], [], 10)[0]; now = time.time()
            for s in ready:
                try:
                    if s is ls:
                        d, addr = ls.recvfrom(65535); f = flows.get(addr)
                        if f is None:
                            count += 1; up = mksock(socket.SOCK_DGRAM); up.connect((a.ip, a.port)); f = flows[addr] = [up, now, count, 0, 0, 0, now, now]; back[up] = addr
                            CTX.tag = {"flow": count}; print("%s [flow %d] new client port %d, first datagram %d bytes (%s)" % (ts(), count, addr[1], len(d), "QUIC long header, version %s" % d[1:5].hex() if len(d) > 5 and d[0] & 0x80 else "not a QUIC long header"), flush=True)
                            if kind != "plain":
                                decoy = quic_initial(a.white) if kind == "quic" else dns_query(a.white) if kind == "dns" else bytes.fromhex(a.decoy_hex) if kind == "hex" else os.urandom(len(d)); killer(up, a.kill, True)
                                try: up.send(decoy)
                                finally: killer(up, a.kill, False)
                                say("decoy datagram sent first: %d bytes (%s), stopped by %s" % (len(decoy), "QUIC Initial with SNI " + a.white if kind == "quic" else "DNS query for " + a.white if kind == "dns" else kind, a.kill))
                        f[0].send(d); f[1] = now; f[3] += len(d); f[4] += 1
                    else:
                        d = s.recv(65535); addr = back[s]; ls.sendto(d, addr); f = flows[addr]; f[1] = f[7] = now; f[3] += len(d); f[5] += 1
                except OSError as e: print("%s [udp] %s" % (ts(), explain(e, "while relaying")[1]), flush=True)
            for addr, f in list(flows.items()):
                if now - f[1] > 120: done(f, "idle for 120 s, closed"); f[0].close(); del back[f[0]]; del flows[addr]
    except KeyboardInterrupt:
        for f in flows.values(): done(f, "open at stop")
        print("END udp proxy: stopped, %d flow(s) handled\n" % count, flush=True)
    finally:
        for s in [ls] + list(back): s.close()

def cmd_ttl(a):
    print("START ttl discovery: server %s:%d, probe SNI %s, uid %d" % (a.ip, a.port, a.sni or "(none, filter distance not measured)", os.getuid()), flush=True)
    check_reach(a.ip, a.port); ttl, S, F, why = discover_ttl(a.ip, a.port, a.sni)
    print("  hops to server (first TTL that completes a handshake): %s" % (S or "unknown")); print("  filter reaction first seen at TTL: %s" % (F or "none"))
    print("  %s" % why); print("END ttl discovery: suggested option  --kill %s" % ("ttl=%d" % ttl if ttl else "ipopt"))

def cmd_selftest(a):
    global VERBOSE
    VERBOSE = False
    obj, i, o, h = make_hello("example.org"); sp = sni_span(h); assert h[sp[0]:sp[1]] == b"example.org", "SNI parser"
    mid, where = cut_point(h); assert sp[0] < mid < sp[1] and where == "inside the SNI"; r = tls_record_split(h, mid); l1 = int.from_bytes(r[3:5], "big")
    assert r[5:5 + l1] + r[10 + l1:] == h[5:], "record split keeps the handshake bytes"; assert sni_span(h[:sp[0] + 3]) is None, "truncated SNI must not parse"
    http = b"GET / HTTP/1.1\r\nHost: blocked.example\r\nAccept: */*\r\n\r\n"; m, w = cut_point(http); assert http[:m].endswith(b"blocked") or b"Host: " in http[:m] and w == "inside the Host header", "HTTP cut"
    assert tls_record_split(http, m) is None and tls_record_split(h, 2) is None and cut_point(b"x")[0] == 1, "non-TLS input is refused, tiny input is safe"
    assert server_hops("127.0.0.1", 9) is None, "closed port must give no hop count"
    a.white = "hcaptcha.com"; a.decoy_hex = "5349502f322e300d0a"
    for kind in ("get", "post", "ssh", "sip", "http", "socks", "appdata", "junk", "tls", "hex"):
        for n in (1, 9, 23, 300, 1200): assert len(make_decoy(kind, n, a)) == n, "decoy length %s %d" % (kind, n)
    assert make_decoy("ssh", 23, a) == NOISE["ssh"] and make_decoy("hex", 9, a) == b"SIP/2.0\r\n" and make_decoy("get", 300, a).startswith(b"GET / HTTP/1.1\r\nHost: hcaptcha.com")
    for real, white in (("sixteen-chars.io", "hcaptcha.com"), ("abcdefgh.com", "hcaptcha.com"), ("a-long-name.example.org", "hcaptcha.com")):
        rh = make_hello(real)[3]; dec, why = white_rewrite(rh, white); rs = sni_span(rh); assert dec is not None and len(dec) == rs[1], "white rewrite keeps the length"
        glued = dec + rh[len(dec):]; gs = sni_span(glued); assert glued[gs[0]:gs[1]] == white.encode() and len(glued) == len(rh) and glued[:5] == rh[:5], "glued hello parses as the white name"
        assert make_hello(real)[0] is not None
    assert white_rewrite(make_hello("short.io")[3], "hcaptcha.com")[0] is None and white_rewrite(make_hello("thirteen.ch.ar")[3], "hcaptcha.com")[0] is None
    assert sni_span(make_decoy("tls", 1200, a)) is not None and sni_span(b"SSH-2.0-x") is None
    assert aes_block(aes_keys(bytes(range(16))), bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a", "AES-128 (FIPS 197 vector)"
    assert gcm(bytes(16), bytes(12), bytes(16), b"").hex() == "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf", "AES-GCM (NIST vector)"
    assert [k.hex() for k in quic_keys(bytes.fromhex("8394c8f03e515708"))] == ["1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"], "QUIC Initial keys (RFC 9001 appendix A)"
    assert dns_query("hcaptcha.com")[2:] == bytes.fromhex("01000001000000000000") + b"\x08hcaptcha\x03com\x00\x00\x01\x00\x01", "DNS query builder"
    qi = quic_initial("hcaptcha.com"); qp = quic_open(qi); assert len(qi) == 1200 and qi[0] & 0xf0 == 0xc0 and qp[:2] == b"\x06\x00" and b"hcaptcha.com" in qp and b"\x02h3" in qp, "QUIC Initial decoy decrypts to a hello for the white name"
    def refused(**kw):
        ns = argparse.Namespace(ip="192.0.2.1", port=443, kill="auto", white="hcaptcha.com"); ns.__dict__.update(kw); err = sys.stderr; sys.stderr = open(os.devnull, "w")
        try: validate(ns); return False
        except SystemExit: return True
        finally: sys.stderr.close(); sys.stderr = err
    assert not refused() and refused(ip="example.com") and refused(ip="2001:db8::1") and refused(port=0) and refused(kill="ttl=0") and refused(kill="x") and refused(white="1.2.3.4")
    assert refused(decoy_hex="zz") and refused(trick="nope") and refused(trick="case") and refused(trick="swap-hex", decoy_hex="") and refused(mss=10) and refused(sni="has space.com")
    assert explain(ConnectionResetError(), "x")[0] == "BLOCKED" and explain(ConnectionRefusedError(), "x")[0] == "ERROR" and explain(socket.timeout(), "while connecting")[0] == "BLOCKED"
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(4)
    try:
        for data in (h, http):
            for trick in ("plain", "split", "tlsrec", "oob", "disorder"):
                c = socket.create_connection(ls.getsockname()); srv, _ = ls.accept(); srv.settimeout(3); first_flight(c, data, trick, a); c.shutdown(socket.SHUT_WR); got = b""
                while True:
                    d = srv.recv(65536)
                    if not d: break
                    got += d
                c.close(); srv.close(); want = data
                if trick == "tlsrec" and data is h: n1 = int.from_bytes(got[3:5], "big"); got = got[:3] + h[3:5] + got[5:5 + n1] + got[10 + n1:]
                assert got == want, "trick %s changed the bytes the server receives" % trick
    finally: ls.close()
    print("selftest ok: SNI parser, cut points, TLS record split, decoy builders, AES / GCM / QUIC Initial vectors, input checks, error wording, 5 tricks over loopback")

def main():
    global VERBOSE, IFACE, CIPHERS, JSONLOG
    F = argparse.RawDescriptionHelpFormatter; more = "overview, first use and examples: snimirage.py -h      list of tricks: snimirage.py list"
    p = argparse.ArgumentParser(prog="snimirage.py", add_help=False); sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", description="Show every trick, by group, and where it can be used (proxy, test or both).")
    sub.add_parser("selftest", description="Check the tool itself: parsers, decoy builders, input checks and five tricks over loopback. No network needed.")
    t = sub.add_parser("test", formatter_class=F, epilog=more, usage="snimirage.py test IP NAME [WHITE_NAME] [options]",
        description="Try the tricks one by one against a real TLS server and print which ones pass.\nA trick passes when the server completes TLS with a certificate for NAME and answers an HTTP request.")
    x = sub.add_parser("proxy", formatter_class=F, epilog=more, usage="snimirage.py IP [WHITE_NAME] [options]",
        description="Listen on 127.0.0.1 and apply one trick to the first packet of every connection, then relay everything else unchanged.\nThe word 'proxy' is optional: snimirage.py IP ... means the same.")
    d = sub.add_parser("ttl", formatter_class=F, epilog=more, usage="snimirage.py ttl IP [NAME] [options]",
        description="Measure how many hops away the server is and, when NAME is given, at which hop the filter reacts.\nPrints the decoy TTL that --kill auto would choose.")
    for q in (t, x, d): q.add_argument("ip", metavar="IP", help="IPv4 address of the server, for example an edge address of your CDN (not a hostname)")
    t.add_argument("sni", metavar="NAME", help="the filtered name (SNI) to test")
    d.add_argument("sni", metavar="NAME", nargs="?", default="", help="a filtered name; when given, the filter's distance is measured too")
    for q in (t, x): q.add_argument("white", metavar="WHITE_NAME", nargs="?", default="hcaptcha.com", help="a name the filter allows; the get, post, tls, dns and quic decoys show it to the filter (default: hcaptcha.com)")
    for q in (t, x, d):
        q.add_argument("--port", metavar="N", type=int, default=443, help="server port (default: 443)")
        q.add_argument("--iface", metavar="NAME", default="", help="send through this network interface, for a machine with more than one uplink")
    x.add_argument("--trick", metavar="NAME", default="swap-get", help="which trick to apply (default: swap-get). All names: snimirage.py list. A udp-* trick makes it a UDP relay")
    x.add_argument("--listen", metavar="N", type=int, default=18443, help="local port to listen on, on 127.0.0.1 only (default: 18443)")
    t.add_argument("--only", metavar="LIST", default="", help="run only these tricks or groups, comma separated, for example --only plain,tlsrec or --only baseline,hides-sni. Groups: baseline, changes-sni, hides-sni, fakes-sni, fakes-proto")
    t.add_argument("--tries", metavar="N", type=int, default=1, help="how many times to run each trick (default: 1)")
    t.add_argument("--ciphers", metavar="LIST", default="", help="build the test hello with this OpenSSL cipher list, for example ECDHE+CHACHA20:ECDHE+AESGCM, to see whether the filter treats another hello differently (changes the TLS 1.2 suites only)")
    t.add_argument("--user-agent", metavar="TEXT", default="curl/8.5", help="User-Agent of the HTTP request sent after the handshake (default: curl/8.5)")
    t.add_argument("--insecure", action="store_true", help="do not check the server's certificate, for test servers with a self-signed certificate")
    for q in (t, x):
        g = q.add_argument_group("decoy options (for the swap-* tricks)" if q is t else "decoy options (for the swap-* and udp-* tricks)")
        g.add_argument("--kill", metavar="HOW", default="auto", help="how a decoy is stopped before it reaches the server. auto (default): measure the path once and use a TTL that dies 2 hops before the server. ttl=N: use this TTL. md5: add a TCP MD5 option, which the server drops, so nothing is measured. ipopt: add an IP option that routers drop (last resort)")
        g.add_argument("--decoy-hex", metavar="HEX", default="", help="your own decoy bytes as hex, for the swap-hex and udp-hex tricks, for example 5349502f322e300d0a")
        g.add_argument("--n", metavar="N", type=int, default=0, help="how many bytes of the hello the decoy replaces (default: the decoy's own length, or 1200). One byte is always left out")
        g.add_argument("--pause-ms", metavar="N", type=int, default=30, help="wait this many ms after the decoy has left before putting the real bytes in its place, 0 to 1000 (default: 30)")
        q.add_argument("--mss", metavar="N", type=int, default=150, help="segment size for the mss trick, 88 to 1460 (default: 150)")
        o = q.add_argument_group("output")
        o.add_argument("-q", action="store_true", help="quiet: print results only, not every step")
        o.add_argument("-a", "--json-log", metavar="FILE", dest="json_log", default="", help="also append a full debug log to FILE as JSON lines: the options used, every step, and one result line per trick or connection")
    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help", "help"): print(__doc__); sys.exit(0 if argv else 2)
    if argv[0] not in ("list", "selftest", "test", "proxy", "ttl"): argv = ["proxy"] + argv
    a = p.parse_args(argv); VERBOSE = not getattr(a, "q", False); IFACE = getattr(a, "iface", ""); CIPHERS = getattr(a, "ciphers", ""); JSONLOG = getattr(a, "json_log", "")
    jlog({"type": "start", "command": a.cmd, "options": {k: v for k, v in vars(a).items() if k != "cmd"}, "uid": os.getuid(), "python": sys.version.split()[0], "kernel": os.uname().release})
    def on_term(signum, frame): raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_term)
    try:
        if a.cmd == "list":
            print("Tricks by group. The middle column says where a trick can be used: in the proxy, in test, or both.\nWHITE_NAME is the allowed name you give on the command line (default hcaptcha.com).")
            for key, title, members in GROUPS:
                print("\n%s\n%s" % (title.split(": ")[0].upper() + (": " + title.split(": ", 1)[1] if ": " in title else ""), "  select the whole group in test with:  --only %s" % key if key != "udp" else "  proxy mode only"))
                for n in members: print("  %-13s %-10s %s" % (n, "proxy+test" if TRICKS[n][1] and n != "white-host" and not n.startswith("udp-") else "proxy only" if TRICKS[n][1] else "test only", TRICKS[n][0]))
        elif a.cmd == "selftest": cmd_selftest(a)
        else: validate(a); {"test": cmd_test, "proxy": cmd_proxy, "ttl": cmd_ttl}[a.cmd](a)
    except KeyboardInterrupt: print("stopped\n", flush=True); sys.exit(130)
    except BrokenPipeError: sys.exit(1)
    except OSError as e: die("unexpected system error: %s" % explain(e, "")[1], "run again without -q to see the last step before it")

if __name__ == "__main__": main()

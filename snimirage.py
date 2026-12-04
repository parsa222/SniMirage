#!/usr/bin/env python3
"""snimirage.py - SNI filter tricks that need NO root (plain sockets, stdlib only, Linux, IPv4).

  snimirage.py IP [WHITE_SNI]                 PROXY (default mode): listen on 127.0.0.1 and apply one trick to every client
  snimirage.py test IP SNI [WHITE_SNI]        try EVERY trick against a real TLS server, verbose, summary table
  snimirage.py ttl  IP [SNI]                  measure hops to the server and to the filter, suggest a decoy TTL
  snimirage.py list                           show every trick
  snimirage.py selftest                       offline checks (builders, input checks, tricks over loopback)

  IP         server IPv4 address (for example a CDN edge address). Not a hostname: DNS for filtered names is often poisoned
  SNI        the real, filtered name you want to reach
  WHITE_SNI  a name the filter allows; used inside the get / tls decoys (default hcaptcha.com)

options:
  --listen N        proxy: local port to listen on (default 18443). It only listens on 127.0.0.1
  --trick NAME      proxy: which trick to apply (default swap-get)
  --port N          server port (default 443)
  --iface NAME      send through this network interface (for a machine with more than one uplink)
  --kill auto | ttl=N | ipopt   how a swap decoy is stopped before the server. auto (default) measures the path once
                           and picks a TTL that passes the filter but dies before the server
  --decoy-hex HEX          bytes for the swap-hex decoy
  --n N                    bytes covered by a swap decoy (default: the noise length for ssh/sip/hex, else 1200)
  --mss N                  segment size for the mss trick, 88-1460 (default 150)
  --pause-ms N             wait between sending a decoy and overwriting it, 0-1000 (default 30)
  --tries N                attempts per trick in test mode (default 1)
  --user-agent STR         User-Agent for the HTTP request in test mode (default curl/8.5)
  --insecure               do not verify the server certificate (lab sinks, self-signed origins)
  -q                       less output

Stop with Ctrl+C (or kill, when it runs in the background). Exit status: 0 ok (test: at least one trick passed), 1 failed, 2 bad arguments, 130 interrupted.

examples (CDN_IP = an edge address of the CDN, blacklisted.domain = the filtered name behind it):
  python3 snimirage.py CDN_IP &
  curl --resolve blacklisted.domain:18443:127.0.0.1 https://blacklisted.domain:18443/
  python3 snimirage.py CDN_IP --port 8443 --listen 9000 --trick swap-sip
  python3 snimirage.py test CDN_IP blacklisted.domain
  python3 snimirage.py ttl CDN_IP blacklisted.domain
  python3 snimirage.py CDN_IP --port 80 --trick white-host        (plain HTTP: curl -H "Host: your.domain" http://127.0.0.1:18443/)
  xray: set the outbound address to 127.0.0.1 and port to 18443, keep serverName as the real domain
"""
import argparse, errno, ipaddress, mmap, os, select, signal, socket, ssl, struct, sys, tempfile, threading, time

VERBOSE = True
IFACE = ""
def mksock():
    s = socket.socket()
    if IFACE: s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode())
    return s
def say(msg):
    if VERBOSE: print("      " + msg, flush=True)

def die(msg, hint=""):
    print("ERROR: " + msg + ("\n       " + hint if hint else ""), file=sys.stderr, flush=True); sys.exit(2)

TRICKS = {
    "plain":     ("no trick (baseline)", True),
    "case":      ("mixed-case SNI, the filter compares bytes exactly", False),
    "dot":       ("trailing-dot SNI (name.)", False),
    "split":     ("TCP split in the middle of the SNI", True),
    "tlsrec":    ("TLS record split in the middle of the SNI, one TCP segment", True),
    "oob":       ("urgent (out-of-band) byte in the middle of the SNI", True),
    "disorder":  ("first half sent with TTL 1, the kernel resends it after the second half", True),
    "mss":       ("small TCP_MAXSEG, the kernel splits the hello by itself", True),
    "swap-get":  ("decoy first packet = HTTP GET, then content swap", True),
    "swap-ssh":  ("decoy first packet = SSH banner, then content swap", True),
    "swap-sip":  ("decoy first packet = SIP/2.0, then content swap", True),
    "swap-post": ("decoy first packet = HTTP POST, then content swap", True),
    "swap-http": ("decoy first packet = HTTP 200 response, then content swap", True),
    "swap-socks": ("decoy first packet = SOCKS5 greeting, then content swap", True),
    "swap-appdata": ("decoy first packet = TLS application-data record, then content swap", True),
    "swap-junk": ("decoy first packet = random bytes, then content swap", True),
    "swap-tls":  ("decoy first packet = TLS hello for WHITE_SNI (whitelist spoof), then content swap", True),
    "swap-hex":  ("decoy first packet = --decoy-hex bytes, then content swap", True),
    "white-host": ("plain HTTP only (use --port 80): one request with Host WHITE_SNI first, then the client's bytes on the same connection", True),
}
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
    if not (kill in ("auto", "ipopt") or (kill.startswith("ttl=") and kill[4:].isdigit() and 1 <= int(kill[4:]) <= 255)): die("--kill must be auto, ipopt or ttl=N with N from 1 to 255, got %r" % kill)
    if getattr(a, "sni", ""): check_name(a.sni, "SNI")
    if hasattr(a, "white"): check_name(a.white, "WHITE_SNI")
    hx = getattr(a, "decoy_hex", "")
    if hx:
        try: bytes.fromhex(hx)
        except ValueError: die("--decoy-hex %r is not valid hex" % hx, "use pairs of hex digits, for example 5349502f322e300d0a")
    trick = getattr(a, "trick", None)
    if trick is not None:
        if trick not in TRICKS: die("unknown trick %r" % trick, "see the list: snimirage.py list")
        if not TRICKS[trick][1]: die("trick %r cannot be used in proxy mode: it changes the hello itself, and the proxy relays a hello the client already built" % trick, "see the list: snimirage.py list")
        if trick == "swap-hex" and not hx: die("the swap-hex trick needs --decoy-hex", "for example --decoy-hex 5349502f322e300d0a")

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
    return "ERROR", "%s: %s" % (type(e).__name__, str(e)[:70])

def check_reach(ip, port):
    try:
        s = mksock(); s.settimeout(6)
        try: s.connect((ip, port))
        finally: s.close()
    except OSError as e: die("cannot connect to %s:%d: %s" % (ip, port, explain(e, "while connecting")[1]), "no trick can help when the IP itself is unreachable; try another address of the same server or CDN")

def make_hello(sni, verify=True):
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.set_alpn_protocols(["http/1.1"])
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
    hello = make_hello(sni, False)[3]; hit = []
    def probe(n):
        s = mksock(); s.settimeout(4)
        try:
            s.connect((ip, port)); s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, n); s.sendall(hello[:1200]); s.settimeout(wait)
            if s.recv(600): hit.append(n)
        except ConnectionResetError: hit.append(n)
        except Exception: pass
        finally: s.close()
    th = [threading.Thread(target=probe, args=(n,), daemon=True) for n in range(1, upto)]
    for t in th: t.start()
    for t in th: t.join(wait + 5)
    return min(hit) if hit else None

def discover_ttl(ip, port, sni):
    S = server_hops(ip, port)
    if not S: return None, None, None, "the server answers, but no TTL up to 40 completed a handshake in time; cannot measure the distance"
    F = filter_hops(ip, port, sni, S) if sni and S > 1 else None
    if F: return F, S, F, "filter reacts from TTL %d, server is %d hops away: decoy TTL %d reaches the filter and dies %d hop(s) before the server" % (F, S, F, S - F)
    if S <= 2: return None, S, None, "server is only %d hop(s) away, no room for a TTL decoy; IP options will be used" % S
    mid = max(2, S // 2)
    return mid, S, None, "no filter reaction seen%s; server is %d hops away, using TTL %d (half way: clear of a filter near the client, and clear of the server when the route length changes)" % (" for SNI " + sni if sni else "", S, mid)

def resolve_kill(a, sni):
    check_reach(a.ip, a.port)
    if a.kill != "auto": return
    print("TTL discovery for %s:%d ..." % (a.ip, a.port), flush=True); ttl, S, F, why = discover_ttl(a.ip, a.port, sni)
    a.kill = "ttl=%d" % ttl if ttl else "ipopt"; print("  %s -> --kill %s" % (why, a.kill), flush=True)

def killer(s, kill, on, old_ttl=64):
    if kill.startswith("ttl="): s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, int(kill[4:]) if on else old_ttl)
    else: s.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, b"\x01\x01\x01\x01" if on else b"")

def swap_send(s, real, decoy, a):
    old_ttl = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL); fd = path = mm = None
    try:
        fd, path = tempfile.mkstemp(prefix="snimirage-"); os.write(fd, decoy); mm = mmap.mmap(fd, len(real))
        killer(s, a.kill, True, old_ttl); sent = os.sendfile(s.fileno(), fd, 0, len(real))
        if sent != len(real): raise OSError("sendfile sent %d of %d decoy bytes" % (sent, len(real)))
        say("decoy sent: %d bytes %r, stopped by %s" % (len(decoy), decoy[:28], a.kill)); time.sleep(a.pause_ms / 1000)
        mm[:] = real; mm.flush(); say("mapping overwritten with the real bytes; the kernel will retransmit them (about 200 ms)")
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
    if trick in ("plain", "case", "dot", "mss"): s.sendall(data)
    elif trick == "split": s.sendall(data[:mid]); time.sleep(0.05); s.sendall(data[mid:]); say("two segments, cut at byte %d (%s)" % (mid, where))
    elif trick == "oob": s.send(data[:mid] + b"\x00", socket.MSG_OOB); time.sleep(0.02); s.sendall(data[mid:]); say("urgent byte inserted at byte %d (%s); the server discards it" % (mid, where))
    elif trick == "disorder":
        old = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL); s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
        try: s.sendall(data[:mid]); time.sleep(0.01)
        finally: s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, old)
        s.sendall(data[mid:]); say("first %d bytes left with TTL 1 and died; second part sent; the kernel resends the first part" % mid)
    elif trick.startswith("swap-"):
        kind = trick[5:]; natural = len(NOISE.get(kind, b"")) or (len(bytes.fromhex(a.decoy_hex)) if kind == "hex" else 0)
        n = min(len(data), a.n or natural or 1200); decoy = None; sp = sni_span(data)
        if kind == "tls" and not a.n:
            decoy, why = white_rewrite(data, a.white)
            if decoy is not None: n = len(decoy); say("decoy = the client's own hello up to byte %d with the name replaced by %s: a filter that reassembles sees ONE consistent hello for the white name" % (n, a.white))
            else: say("NOTE: cannot build a consistent white hello (%s); falling back to a separate white hello, which a reassembling filter may reject" % why)
        swap_send(s, data[:n], decoy if decoy is not None else make_decoy(kind, n, a), a)
        if data[n:]: s.sendall(data[n:])
    else: raise ValueError("unknown trick " + trick)

def upstream(ip, port, trick, a):
    s = mksock(); s.settimeout(8); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        if trick == "mss": s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, a.mss)
        s.connect((ip, port)); return s
    except BaseException: s.close(); raise

def run_one(ip, sni, trick, a):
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
        return "PASS", resp.split(b"\r\n")[0][:40].decode("latin1"), time.time() - t0
    except Exception as e:
        r, why = explain(e, stage); return r, why, time.time() - t0
    finally:
        if s is not None: s.close()

def cmd_test(a):
    resolve_kill(a, a.sni); names = [n for n in TRICKS if n != "white-host" and (n != "swap-hex" or a.decoy_hex)]; rows = []; stopped = False
    print("START test: server %s:%d%s, real SNI %s, white SNI %s, %d trick(s), uid %d (0 would be root), %s UTC" % (a.ip, a.port, " via " + IFACE if IFACE else "", a.sni, a.white, len(names), os.getuid(), time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())), flush=True)
    try:
        for k, t in enumerate(names, 1):
            for n in range(a.tries):
                print("[%d/%d] %s - %s%s" % (k, len(names), t, TRICKS[t][0], " (try %d)" % (n + 1) if a.tries > 1 else ""), flush=True)
                r, detail, dt = run_one(a.ip, a.sni, t, a); print("      RESULT %s: %s (%.2fs)" % (r, detail, dt), flush=True); rows.append((t, r, detail, dt)); time.sleep(1.0)
    except KeyboardInterrupt: stopped = True; print("stopped after %d result(s)\n" % len(rows), flush=True)
    print("END test%s. Summary:" % (" (INCOMPLETE, interrupted)" if stopped else "")); print("  %-12s %-8s %-6s %s" % ("trick", "result", "time", "detail"))
    for t, r, detail, dt in rows: print("  %-12s %-8s %5.2fs %s" % (t, r, dt, detail[:90]))
    passed = sum(1 for x in rows if x[1] == "PASS"); print("  passed %d of %d" % (passed, len(rows)))
    if rows and not passed: print("  nothing passed: check the IP and the name with a client on an uncensored network first")
    sys.exit(130 if stopped else 0 if passed else 1)

def cmd_proxy(a):
    resolve_kill(a, None); ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); count = [0]
    try: ls.bind(("127.0.0.1", a.listen)); ls.listen(64)
    except OSError as e: ls.close(); die("cannot listen on 127.0.0.1:%d: %s" % (a.listen, e.strerror or e), "another program is using that port; pick a different one with --listen")
    print("START proxy: 127.0.0.1:%d -> %s:%d, trick %s (%s), white SNI %s, uid %d" % (a.listen, a.ip, a.port, a.trick, TRICKS[a.trick][0], a.white, os.getuid()), flush=True)
    print("  point your client at 127.0.0.1:%d and keep its SNI / serverName as the real name. Stop with Ctrl+C." % a.listen, flush=True)
    def handle(c, n):
        up = None; stage = "while connecting"
        try:
            up = upstream(a.ip, a.port, a.trick, a); stage = "waiting for the client's first bytes"; c.settimeout(10); first = c.recv(16384)
            if not first: print("[conn %d] the client connected and closed without sending anything" % n, flush=True); return
            if select.select([c], [], [], 0.05)[0]: first += c.recv(16384)
            sp = sni_span(first); print("[conn %d] first %d bytes, SNI %s" % (n, len(first), first[sp[0]:sp[1]].decode("latin1") if sp else "not found (not a TLS hello, or the SNI is beyond the first read)"), flush=True)
            stage = "while sending the first bytes"; first_flight(up, first, a.trick, a); c.settimeout(None); up.settimeout(None); total = 0; stage = "while relaying"
            while True:
                r, _, _ = select.select([c, up], [], [], 300)
                if not r: print("[conn %d] idle for 300 s, closing (%d bytes relayed)" % (n, total), flush=True); return
                for s in r:
                    d = s.recv(65536)
                    if not d: print("[conn %d] closed by the %s, %d bytes relayed" % (n, "client" if s is c else "server", total), flush=True); return
                    (up if s is c else c).sendall(d); total += len(d)
        except Exception as e: print("[conn %d] %s: %s" % ((n,) + explain(e, stage)), flush=True)
        finally:
            for s in (c, up):
                try: s.close()
                except Exception: pass
    try:
        while True:
            c, _ = ls.accept(); count[0] += 1; threading.Thread(target=handle, args=(c, count[0]), daemon=True).start()
    except KeyboardInterrupt: print("END proxy: stopped, %d connection(s) handled\n" % count[0], flush=True)
    finally: ls.close()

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
    print("selftest ok: SNI parser, cut points, TLS record split, decoy builders, input checks, error wording, 5 tricks over loopback")

def main():
    global VERBOSE, IFACE
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); sub = p.add_subparsers(dest="cmd", required=True); more = "full help with every option explained: snimirage.py -h"
    sub.add_parser("list", epilog=more); sub.add_parser("selftest", epilog=more); t = sub.add_parser("test", epilog=more); t.add_argument("ip"); t.add_argument("sni"); x = sub.add_parser("proxy", epilog=more); x.add_argument("ip")
    for q in (t, x): q.add_argument("white", nargs="?", default="hcaptcha.com")
    d = sub.add_parser("ttl", epilog=more); d.add_argument("ip"); d.add_argument("sni", nargs="?", default=""); d.add_argument("--port", type=int, default=443)
    for q in (t, x, d): q.add_argument("--iface", default="")
    for q in (t, x):
        q.add_argument("--port", type=int, default=443); q.add_argument("--kill", default="auto"); q.add_argument("--insecure", action="store_true"); q.add_argument("--user-agent", default="curl/8.5")
        q.add_argument("--decoy-hex", default=""); q.add_argument("--n", type=int, default=0); q.add_argument("--mss", type=int, default=150); q.add_argument("--pause-ms", type=int, default=30); q.add_argument("--tries", type=int, default=1); q.add_argument("-q", action="store_true")
    x.add_argument("--trick", default="swap-get"); x.add_argument("--listen", type=int, default=18443)
    argv = sys.argv[1:]
    if not argv: print(__doc__); sys.exit(2)
    if argv[0] not in ("list", "selftest", "test", "proxy", "ttl", "-h", "--help"): argv = ["proxy"] + argv
    a = p.parse_args(argv); VERBOSE = not getattr(a, "q", False); IFACE = getattr(a, "iface", "")
    def on_term(signum, frame): raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_term)
    try:
        if a.cmd == "list":
            print("%-12s %-6s %s" % ("trick", "proxy", "what it does"))
            for n, (desc, px) in TRICKS.items(): print("%-12s %-6s %s" % (n, "yes" if px else "no", desc))
        elif a.cmd == "selftest": cmd_selftest(a)
        else: validate(a); {"test": cmd_test, "proxy": cmd_proxy, "ttl": cmd_ttl}[a.cmd](a)
    except KeyboardInterrupt: print("stopped\n", flush=True); sys.exit(130)
    except BrokenPipeError: sys.exit(1)
    except OSError as e: die("unexpected system error: %s" % explain(e, "")[1], "run again without -q to see the last step before it")

if __name__ == "__main__": main()

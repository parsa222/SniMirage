#!/usr/bin/env python3
"""snimirage - get a TLS connection past name (SNI) censorship, without root.

Linux, Python 3 standard library only, IPv4. Run it with "help" for the usage text.

How this file is laid out:
  1. arguments   one table (ARGUMENTS) that the parser, the checks and the help text all read
  2. parts       ClientHello parsing and rewriting, decoys, QUIC, hop counting
  3. the swap    swap_send: how a decoy is shown to the middlebox and then replaced by the real bytes
  4. methods     one small send function per method, and one table (METHODS) that lists them all
  5. commands    test, proxy, UDP proxy, hops, selftest, and main
"""
import codecs, errno, hmac, ipaddress, json, mmap, os, re, select, shlex, signal, socket, ssl, struct, subprocess, sys, tempfile, threading, time, types

VERBOSE = True
IFACE = ""
CIPHERS = ""
JSONLOG = ""
CTX = threading.local()

def mksock(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    if IFACE:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode())
    return s

def ts():
    t = time.time()
    return time.strftime('%H:%M:%S', time.localtime(t)) + f".{int(t % 1 * 1000):03d}"

def jlog(rec):
    if JSONLOG:
        t = time.time()
        rec = dict({'time': time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t)) + f".{int(t % 1 * 1000):03d}Z"}, **rec)
        with open(JSONLOG, 'a') as f:
            f.write(json.dumps(rec) + '\n')

def say(msg):
    if VERBOSE:
        print(f"  {ts()}    {msg}", flush=True)
    jlog(dict({'type': 'step', 'msg': msg}, **getattr(CTX, 'tag', {})))

def show(b):
    b = b[:24]
    return repr(b.decode()) if all((32 <= c < 127 or c in (10, 13) for c in b)) else 'hex ' + b[:12].hex() + '...'

def droparg(k):
    return {'md5': 'drop=md5', 'noop': 'drop=noop', 'auto': 'drop=ttl'}.get(k, 'drop=ttl ' + k)

def die(msg, hint=''):
    print('ERROR: ' + msg + ('\n       ' + hint if hint else ''), file=sys.stderr, flush=True)
    sys.exit(2)


def argument(name, shown, kind, default, modes, text, low=None, high=None):
    """One command-line argument. kind: str, int, flag (takes only "yes") or special (read by hand in parse).
    modes: the commands it belongs to, p proxy, t test / auto / check, h hops. text is its help; {default}, {low} and {high} are filled in."""
    return types.SimpleNamespace(name=name, shown=shown, kind=kind, default=default, modes=modes, text=text, low=low, high=high)

ARGUMENTS = (
    ("the basics", (
        argument("ip", "IP", "str", None, "pth", "IPv4 address of the server, for example an edge address of your CDN. Not a hostname:\nDNS answers for restricted names are often fake"),
        argument("test", "NAME", "special", "", "th", "the real name: the one you want to reach and the firewall blocks. Switches to test mode"),
        argument("auto", "NAME", "special", "", "t", "like test=NAME, then starts the proxy with the first method that passed"),
        argument("check", "NAME", "special", "", "t", "like test=NAME, but one method, once"),
        argument("sni", "NAME", "str", "hcaptcha.com", "pt", "the whitelisted name: one the firewall lets through. Decoys show it to the middlebox ({default})"),
        argument("method", "NAME", "str", "spoof-get", "p", "which method to use; see snimirage.py list ({default})\n"
                 "  hide-*   the real ClientHello is sent, but cut up or placed so the middlebox cannot read the name\n"
                 "  spoof-*  the middlebox is first shown a decoy that dies on the way; the real bytes take its place\n"
                 "  name-*   the name itself is spelled differently (test only)\n"
                 "  host-*   plain HTTP on port 80: the Host header is rewritten\n"
                 "  udp-*    UDP relay (QUIC) with one decoy datagram first"),
        argument("noise", "KIND", "special", "", "pt", "a spoof whose decoy is another protocol; this alone selects the method, no method= needed\n"
                 "  ssh, sip, http, socks, appdata, junk, or your own bytes: noise='SIP/2.0\\r\\n' or noise=0x5349502f"),
    )),
    ("the connection", (
        argument("port", "N", "int", 443, "pth", "server port ({default})", 1, 65535),
        argument("lport", "N", "int", 18443, "pt", "local port the proxy listens on, on 127.0.0.1 only ({default})", 1, 65535),
        argument("iface", "NAME", "str", "", "pth", "send through this network interface (the default route)"),
    )),
    ("decoys (spoof-*, noise= and udp-* only)", (
        argument("drop", "HOW", "special", "ttl", "pt", "how the decoy is stopped before it reaches the server ({default})\n"
                 "  ttl   a TTL too low to reach the server; measured at start\n"
                 "  md5   a TCP MD5 option, which the server drops; needs kernel support\n"
                 "  noop  an IP option; many networks drop such packets before the middlebox, so try it last"),
        argument("ttl", "N", "special", "", "pt", "set the decoy TTL yourself, 1 to 255 (measured: dies 2 hops before the server)"),
        argument("bytes", "N", "int", 0, "pt", "how many bytes of the ClientHello the decoy stands in for (the decoy's own length, or 1200)", 0, 65535),
        argument("pause", "N", "int", 30, "pt", "ms between the decoy leaving and the real bytes taking its place, {low} to {high} ({default})", 0, 1000),
    )),
    ("hide-* tuning", (
        argument("cut", "LIST", "str", "", "pt", "where hide-split, hide-record, hide-urgent and hide-disorder cut (the middle of the name)\n"
                 "  a byte number, or name, mid, end, sld, midsld, ext, each optionally with +N or -N;\n"
                 "  hide-split and hide-record take several: cut=name+1,midsld,end-1"),
        argument("lead", "N", "int", 3, "pt", "how many urgent-byte packets hide-urgent-lead sends first, {low} to {high} ({default})", 1, 20),
        argument("mss", "N", "int", 150, "pt", "segment size for hide-mss, {low} to {high} ({default})", 88, 1460),
    )),
    ("output", (
        argument("quiet", "yes", "flag", False, "pt", "print results only, not every step (off)"),
        argument("log", "FILE", "str", "", "pt", "also append a full debug log to FILE, as JSON lines (off)"),
    )),
    ("test=, auto= and check= only", (
        argument("only", "LIST", "str", "", "t", "run only these methods or groups, comma separated: only=plain,hide-record or only=hide,spoof (all)"),
        argument("tries", "N", "int", 1, "t", "how many times to run each method, {low} to {high} ({default})", 1, 100),
        argument("path", "PATH", "str", "/", "t", "path of the HTTP request sent after the handshake; point it at something large to see a cut ({default})"),
        argument("upload", "N", "int", 0, "t", "send a POST with N KB of random data instead of a GET, {low} to {high} ({default})", 0, 10240),
        argument("useragent", "'TEXT'", "str", "curl/8.5", "t", "User-Agent of that request ({default})"),
        argument("ciphers", "LIST", "str", "", "t", "OpenSSL cipher list for the test ClientHello, for example ECDHE+CHACHA20:ECDHE+AESGCM (OpenSSL default)"),
        argument("httpport", "N", "int", 80, "t", "plain HTTP port for the host-* methods ({default})", 1, 65535),
        argument("insecure", "yes", "flag", False, "t", "do not check the server's certificate, for test servers (off)"),
    )),
)
ALL_ARGUMENTS = [arg for title, args in ARGUMENTS for arg in args]
DEFAULT = {arg.name: arg.default for arg in ALL_ARGUMENTS}
MODE_NAME = {"proxy": "the proxy (no test=, auto= or check=)", "test": "test=, auto= and check=", "hops": "hops"}
OLD_NAMES = {"case": "name-case", "dot": "name-dot", "abs-host": "host-abs", "white-host": "host-white", "udp-hex": "udp-custom", "changes-sni": "name", "plain-http": "host"}

SHORT = """snimirage: a local relay that gets a TLS connection past name (SNI) censorship, without root. Linux, Python 3.
  easiest:    python3 snimirage.py ip=CDN_IP auto=your.domain     tests the methods, then starts the proxy with one that works
  then:       point your client (xray, sing-box, curl) at 127.0.0.1:{lport} and keep its serverName as your.domain
  CDN_IP:     an IPv4 address of the CDN or server that answers for your.domain (on an open network: dig +short your.domain)
  whitelist:  if only whitelisted names work well on your network, add  sni=A_WHITELISTED_NAME  and try method=spoof-hello
  everything: python3 snimirage.py help            methods:  python3 snimirage.py list""".format(**DEFAULT)

HELP_HEAD = """snimirage - get a TLS connection past name (SNI) censorship, without root

Linux, Python 3 standard library only, IPv4. It runs as a small local proxy: your client connects to it instead of
the server, and it changes how the first bytes leave this machine, so a middlebox on the path reads something
different from what the server receives.

QUICK START   (CDN_IP = an IPv4 address of your CDN or server, your.domain = the name the firewall blocks)
  1. python3 snimirage.py ip=CDN_IP test=your.domain          which methods get through?
  2. python3 snimirage.py ip=CDN_IP method=ONE_THAT_PASSED    start the proxy with one of them
  3. point your client (xray, sing-box, curl) at 127.0.0.1:{lport} and keep its SNI / serverName as your.domain
  Steps 1 and 2 in one go:   python3 snimirage.py ip=CDN_IP auto=your.domain

WHICH METHOD   (what worked on the lines this was tried on; yours may differ, so test)
  the firewall blocks your name (a blocklist)         hide-record first, then the other hide-* methods
  only whitelisted names work well (a whitelist)    spoof-hello sni=A_WHITELISTED_NAME, then spoof-get, spoof-post
  the same, and your server answers on plain HTTP   host-white port=80 sni=A_WHITELISTED_NAME: one real request for that
                                                    name goes first on each connection; no decoy, nothing has to die on the way
  test= proves only that the handshake and one small request get through. Whether the connection is also treated
  as whitelisted (full speed, not cut after a while) shows only in a real download through the proxy.

COMMANDS
  snimirage.py ip=IP                    proxy: listen on 127.0.0.1 and apply one method to every connection
  snimirage.py ip=IP test=NAME          try the methods against the real server and show which ones pass
  snimirage.py ip=IP auto=NAME          test, stop at the first method that passes, start the proxy with it
  snimirage.py ip=IP check=NAME         run one method once (method= or noise=); exit status 0 passed, 1 not
  snimirage.py hops ip=IP               count the hops to the server (with test=NAME: where the middlebox sits too)
  snimirage.py list                     every method, by group, with what it does
  snimirage.py help                     this text

ARGUMENTS   each one is name=value, in any order, no dashes, no spaces around the = sign. Default in brackets."""

HELP_TAIL = """
EXAMPLES   (CDN_IP and your.domain as above)
  python3 snimirage.py ip=CDN_IP test=your.domain only=baseline,hide,spoof-get
  python3 snimirage.py ip=CDN_IP test=your.domain sni=shad.ir quiet=yes log=result.json
  python3 snimirage.py ip=CDN_IP check=your.domain method=spoof-hello sni=shad.ir
  python3 snimirage.py ip=CDN_IP method=hide-record lport=9000
  python3 snimirage.py ip=CDN_IP method=spoof-hello sni=shad.ir ttl=9
  python3 snimirage.py ip=CDN_IP noise=ssh
      try the running proxy:  curl --resolve your.domain:{lport}:127.0.0.1 https://your.domain:{lport}/
  python3 snimirage.py ip=CDN_IP port=80 method=host-abs         plain HTTP: curl -H "Host: your.domain" http://127.0.0.1:{lport}/
  python3 snimirage.py ip=CDN_IP test=your.domain path=/big.bin upload=512     also look for a cut after the first packets
  python3 snimirage.py ip=SERVER_IP port=53 method=udp-dns       UDP: point a QUIC client at UDP 127.0.0.1:{lport}
  xray: set the outbound address to 127.0.0.1 and the port to {lport}, keep serverName as your.domain

Stop with Ctrl+C, or with kill when it runs in the background.
Exit status: 0 ok (test: at least one method passed), 1 failed, 2 bad arguments, 130 interrupted."""

def help_text():
    """The usage text. The ARGUMENTS part is written out from the table, so it cannot disagree with the parser."""
    lines = [HELP_HEAD.format(**DEFAULT)]
    for title, args in ARGUMENTS:
        lines.append(" " + title)
        for arg in args:
            text = arg.text.format(default=arg.default, low=arg.low, high=arg.high).split("\n")
            lines.append(f"  {f'{arg.name}={arg.shown}'!s:<17} {text[0]}")
            lines += [" " * 20 + more for more in text[1:]]
    return "\n".join(lines) + "\n" + HELP_TAIL.format(**DEFAULT)

def read_pairs(words):
    """Turn name=value words into a dict; stop with an error on anything else."""
    known = [arg.name for arg in ALL_ARGUMENTS]
    given = {}
    for word in words:
        key, equals, value = word.partition("=")
        if not equals:
            die(f"{word!r} is not in the form name=value", f"did you mean {word}=VALUE ? There is no space around the = sign" if word in known else "commands (first word only): list, hops, help. Arguments: " + ", ".join(known))
        if key not in known:
            die(f"unknown argument {key!r} in {word!r}", "arguments: " + ", ".join(known))
        if key in given:
            die(f"{key}= is given twice")
        if not value:
            die(f"{key}= has no value")
        given[key] = ",".join(OLD_NAMES.get(x, x) for x in value.split(",")) if key in ("method", "only") else value
    return given

def convert(arg, value):
    """The value of a str, int or flag argument as the program uses it; the default when it was not given."""
    if value is None:
        return arg.default
    if arg.kind == "int":
        if not (value.isascii() and value.isdigit()):
            die(f"{arg.name}= must be a whole number, got {value!r}")
        return int(value)
    if arg.kind == "flag":
        if value != "yes":
            die(f"{arg.name}= only takes yes, got {value!r}", f"leave {arg.name}= out to keep it off")
        return True
    return value

def read_noise(a, noise):
    """noise=KIND or noise=bytes. Returns the kind (ssh, ..., junk, or custom) and stores your own bytes in a.decoy_hex."""
    kinds = sorted(NOISE) + ["junk"]
    own = "your own bytes as noise='text' or noise=0x5349502f322e300d0a"
    a.noise_raw = noise
    if noise in kinds:
        return noise
    is_hex = noise[:2].lower() == "0x"
    try:
        raw = bytes.fromhex(noise[2:]) if is_hex else codecs.escape_decode(noise.encode("utf-8"))[0]
    except ValueError as e:
        die("noise=%r cannot be used: %s" % (noise, "not valid hex after 0x" if is_hex else f"bad backslash escape ({e}); write a real backslash as two"), f"kinds: {', '.join(kinds)}. Or {own}")
    if not raw:
        die("noise= holds no bytes", f"kinds: {', '.join(kinds)}. Or {own}")
    a.decoy_hex = raw.hex()
    return "custom"

def parse(argv):
    """Read the command line into one namespace. Every argument of the table becomes an attribute, given or not."""
    hint = "every argument and its default: python3 snimirage.py help"
    own = "your own bytes as noise='text' or noise=0x5349502f322e300d0a"
    words = list(argv)
    command = words.pop(0) if words[0] in ("list", "hops") else "proxy"
    given = read_pairs(words)
    if command == "list":
        if given:
            die(f"{command} takes no arguments, got {' '.join(words)}")
        return types.SimpleNamespace(cmd=command)
    targets = [key for key in ("test", "auto", "check") if key in given]
    if len(targets) > 1:
        die("more than one of test=, auto= and check= is given", "use one: test=NAME tries every method, auto=NAME tests and then starts the proxy, check=NAME runs one method once")
    if targets and command == "proxy":
        command = "test"
    a = types.SimpleNamespace(cmd=command, auto="auto" in given, check="check" in given, decoy_hex="", noise_raw="", drop_measured=False)
    a.test = given[targets[0]] if targets else ""
    chosen = given.pop("method", None) if a.check else None
    for arg in ALL_ARGUMENTS:
        if arg.name in given and {"proxy": "p", "test": "t", "hops": "h"}[command] not in arg.modes:
            die(f"{arg.name}= is not used by {MODE_NAME[command]}", "to measure the middlebox's distance too: snimirage.py hops ip=SERVER_IP test=NAME" if command == "hops" and arg.name in ("auto", "check") else hint)
        if arg.kind != "special":
            setattr(a, arg.name, convert(arg, given.get(arg.name)))
    kind = read_noise(a, given["noise"]) if "noise" in given else None
    method = "spoof-noise" if given.get("method") == "noise" else given.get("method")
    if command == "proxy":
        if kind and method in (None, "spoof-noise"):
            a.method = "noise=" + kind
        elif kind and not (method == "udp-custom" and kind == "custom"):
            die(f"noise= is given together with method={method}", "noise= selects the noise method by itself; leave method= out" if method != "udp-custom" else "udp-custom needs " + own)
        elif not kind and method in ("spoof-noise", "udp-custom"):
            die(f"method={method} needs noise=", (f"one of {', '.join(sorted(NOISE) + ['junk'])}, or " if method == "spoof-noise" else "") + own)
    if command == "test" and not a.check and kind not in (None, "custom"):
        die(f"noise={given['noise']} is a built-in kind, and test mode tries those anyway", f"to run only that one: only=noise={given['noise']}. noise= in test mode is for {own}")
    if a.check:
        if "only" in given or "tries" in given:
            die("only= and tries= are not used by check=", "check= runs one method once: give it with method= or noise= (default spoof-get)")
        if kind and chosen not in (None, "noise", "spoof-noise"):
            die(f"noise= is given together with method={chosen}", "noise= selects the noise method by itself; leave method= out")
        a.only = "noise=" + kind if kind else chosen or DEFAULT["method"]
        if a.only not in METHODS or not METHODS[a.only].test:
            die(f"check= cannot run method {a.only!r}", "see the list: snimirage.py list")
    if a.ip is None:
        die("ip= is missing: give the IPv4 address of the server", "for example ip=203.0.113.10")
    drop = given.get("drop", DEFAULT["drop"])
    if drop not in ("ttl", "noop", "md5"):
        die(f"drop= must be ttl, noop or md5, got {drop!r}")
    a.drop = "auto" if drop == "ttl" else drop
    if "ttl" in given:
        if drop != "ttl":
            die(f"ttl= is given together with drop={drop}", "ttl= only goes with drop=ttl")
        if not (given["ttl"].isascii() and given["ttl"].isdigit()) or not 1 <= int(given["ttl"]) <= 255:
            die(f"ttl= must be a whole number from 1 to 255, got {given['ttl']!r}")
        a.drop = "ttl=" + given["ttl"]
    return a

def check_name(name, what):
    try:
        name.encode('ascii')
    except UnicodeError:
        die(f"{what} ({name!r}) is not plain ASCII", 'write an internationalised name in its xn-- form')
    if len(name) > 253 or not re.fullmatch('([A-Za-z0-9_-]{1,63}\\.)*[A-Za-z0-9_-]{1,63}', name) or (not any((c.isalpha() for c in name))):
        die(f"{what} ({name!r}) does not look like a host name", 'give a name such as example.com: letters, digits and hyphens in parts of 1 to 63 characters, no address, no URL, no dot at the end')

def validate(a):
    """Check the values parse() read against this machine and against each other. Stops with an error and a hint."""
    if not hasattr(os, "sendfile") or not sys.platform.startswith("linux"):
        die("this tool needs Linux (sendfile zero-copy, IP_TTL, TCP_MAXSEG)", f"this system is {sys.platform}")
    try:
        ip = ipaddress.ip_address(a.ip)
    except ValueError:
        die(f"ip= must be an IPv4 address, got {a.ip!r}", "resolve the name on an uncensored network first; DNS for restricted names is often poisoned")
    if ip.version != 4:
        die(f"IPv6 is not supported yet ({a.ip})", "use an IPv4 address of the server")
    for arg in ALL_ARGUMENTS:
        if arg.low is not None and not arg.low <= getattr(a, arg.name) <= arg.high:
            die(f"{arg.name}= must be between {arg.low} and {arg.high}, got {getattr(a, arg.name)}")
    if a.iface:
        try:
            socket.if_nametoindex(a.iface)
        except OSError:
            die(f"network interface {a.iface!r} does not exist", "interfaces on this machine: " + ", ".join(n for _, n in socket.if_nameindex() if not n.startswith(("veth", "br-", "docker", "lo"))))
    if a.test:
        check_name(a.test, "the name in test=")
    check_name(a.sni, "the name in sni=")
    if not a.path.startswith("/") or " " in a.path:
        die(f"path= must start with / and contain no spaces, got {a.path!r}")
    if a.ciphers:
        try:
            ssl.create_default_context().set_ciphers(a.ciphers)
        except ssl.SSLError:
            die(f"ciphers={a.ciphers!r} is not a cipher list OpenSSL accepts", "for example ECDHE+AESGCM or ECDHE+CHACHA20:ECDHE+AESGCM; list them with: openssl ciphers")
    if a.log:
        try:
            open(a.log, "a").close()
        except OSError as e:
            die(f"cannot write the JSON log {a.log!r}: {e.strerror or e}")
    groups = [key for key, title in GROUPS] + ["spoof-noise", "noise"]
    bad = [word for word in a.only.split(",") if word and word not in METHODS and word not in groups]
    if bad:
        die(f"only=: {', '.join(bad)} is not a method or a group", "methods and groups: snimirage.py list")
    bad = [word for word in a.cut.split(",") if word and not re.fullmatch(CUT_WORD, word)]
    if bad:
        die(f"cut=: {', '.join((repr(word) for word in bad))} is not a cut position", "a position is a byte number or one of name, mid, end, sld, midsld, ext, each optionally with +N or -N; several are separated by commas, for example cut=name+1,midsld")
    if a.cmd != "proxy":
        return
    if a.method not in METHODS:
        die(f"unknown method {a.method!r}", "see the list: snimirage.py list")
    method = METHODS[a.method]
    if not method.proxy:
        die(f"method {a.method!r} cannot be used in proxy mode: it changes the ClientHello itself, and the proxy relays a ClientHello the client already built", "see the list: snimirage.py list")
    if method.group == "host" and a.port == 443:
        die(f"the {a.method} method speaks plain HTTP, but port= is 443", "add port=80, or another plain HTTP port of the server such as 8080")
    if method.group == "udp" and a.drop == "md5":
        die("drop=md5 is a TCP option and cannot stop a UDP decoy", "use drop=ttl with the udp-* methods")
    if a.method in ("noise=custom", "udp-custom") and not a.decoy_hex:
        die(f"{a.method} needs your own bytes in noise=", "for example noise='SIP/2.0\\r\\n' or noise=0x5349502f322e300d0a")

def explain(e, stage):
    if isinstance(e, DecoyReached):
        return ('ERROR', str(e))
    if isinstance(e, ConnectionResetError):
        return ('BLOCKED', 'connection reset ' + stage)
    if isinstance(e, ConnectionRefusedError):
        return ('ERROR', 'connection refused: nothing is listening on that port')
    if isinstance(e, socket.timeout):
        return ('BLOCKED', 'timeout ' + stage + (f" (IP blocked, port closed, or this source port is in the firewall's block cache{f'; or {IFACE} is not the interface that reaches this address' if IFACE else ''})" if stage == 'while connecting' else ''))
    if isinstance(e, ssl.SSLCertVerificationError):
        return ('ERROR', f"certificate check failed: {(getattr(e, 'verify_message', '') or str(e))[:60]}; use insecure=yes for a lab server")
    if isinstance(e, ssl.SSLError):
        return ('BLOCKED', f"non-TLS reply {stage}: a forged page from the firewall, or a decoy reached the server ({(e.reason or '?')[:30]})")
    if isinstance(e, ConnectionError):
        return ('BLOCKED', 'connection closed by the other side ' + stage)
    if isinstance(e, OSError) and e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN):
        return ('ERROR', 'no route to the server; is the network up?')
    if isinstance(e, OSError) and e.errno in (errno.EACCES, errno.EPERM):
        return ('ERROR', f"the system refused the operation ({e.strerror}); a local firewall or sandbox may forbid it")
    return ('ERROR', f"{type(e).__name__}: {(getattr(e, 'strerror', None) or str(e))[:160]}")

def check_reach(ip, port):
    try:
        s = mksock()
        s.settimeout(6)
        try:
            s.connect((ip, port))
        finally:
            s.close()
    except OSError as e:
        die(f"cannot connect to {ip}:{port}: {explain(e, 'while connecting')[1]}", 'no method can help when the IP itself is unreachable; try another address of the same server or CDN')


NOISE = {"ssh": b"SSH-2.0-OpenSSH_9.7p1\r\n", "sip": b"SIP/2.0\r\n", "http": b"HTTP/1.1 200 OK\r\n\r\n", "socks": b"\x05\x00",
         "appdata": bytes.fromhex("17030300100102030405060708090a0b0c0d0e0f10")}

def client_hello(ctx, name):
    """Let OpenSSL build a ClientHello for name. Returns (ssl object, incoming BIO, outgoing BIO, the ClientHello bytes)."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(incoming, outgoing, server_hostname=name)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return obj, incoming, outgoing, outgoing.read()

def make_hello(sni, verify=True, quic=False):
    """The ClientHello the test client sends (and the QUIC decoy carries), with the handshake state to finish it."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.set_alpn_protocols(["h3" if quic else "http/1.1"])
    if CIPHERS and not quic:
        ctx.set_ciphers(CIPHERS)
    if quic:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.options &= ~ssl.OP_ENABLE_MIDDLEBOX_COMPAT
        for curve in ("X25519", "prime256v1"):
            try:
                ctx.set_ecdh_curve(curve)
                break
            except (ValueError, ssl.SSLError):
                pass
    if not verify:
        ctx.verify_mode = ssl.CERT_NONE
    return client_hello(ctx, sni)

def small_hello(name, pad=True):
    """A complete ClientHello that fits one packet: 517 bytes, or about 320 without the padding extension."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if not pad:
        ctx.options &= ~0x10
    try:
        ctx.set_ecdh_curve("X25519")
    except (ValueError, ssl.SSLError):
        pass
    return client_hello(ctx, name)[3]

def extensions(hello, start=43):
    """Where the extensions of a ClientHello are: (offset of their 2-byte length, offset just past the last extension).
    start is the offset of the session id length: 43 inside a TLS record, 38 in a bare handshake message (QUIC)."""
    p = start
    p += 1 + hello[p]
    p += 2 + int.from_bytes(hello[p:p + 2], "big")
    p += 1 + hello[p]
    return p, p + 2 + int.from_bytes(hello[p:p + 2], "big")

def extension_types(hello, p, end):
    """The extension types present between p (the length field) and end, and where the walk over them stopped."""
    seen = set()
    q = p + 2
    while q + 4 <= min(end, len(hello)):
        seen.add(bytes(hello[q:q + 2]))
        q += 4 + int.from_bytes(hello[q + 2:q + 4], "big")
    return seen, q

def spare_type(seen):
    """An extension type of the GREASE family (0x0a0a, 0x1a1a, ...) that this ClientHello does not use yet. Servers ignore these."""
    return next(bytes([v, v]) for v in range(0x0a, 0x100, 0x10) if bytes([v, v]) not in seen)

def sni_span(b):
    """(start, end) of the server name inside the ClientHello that b begins with, or None."""
    try:
        if b[0] != 0x16 or b[5] != 0x01:
            return None
        limit = min(len(b), 5 + int.from_bytes(b[3:5], "big"))
        p, end = extensions(b)
        if p + 2 > limit:
            return None
        p += 2
        while p + 4 <= min(end, limit):
            kind = int.from_bytes(b[p:p + 2], "big")
            size = int.from_bytes(b[p + 2:p + 4], "big")
            if kind == 0:
                n = int.from_bytes(b[p + 7:p + 9], "big")
                return (p + 9, p + 9 + n) if p + 9 + n <= limit else None
            p += 4 + size
    except IndexError:
        pass
    return None

def cut_point(data):
    sp = sni_span(data)
    if sp:
        return ((sp[0] + sp[1]) // 2, 'inside the SNI')
    i = data.lower().find(b'\r\nhost:')
    if i >= 0:
        j = data.find(b'\r\n', i + 2)
        j = len(data) if j < 0 else j
        return ((i + 7 + j) // 2, 'inside the Host header')
    return (max(1, min(len(data) // 2, 100)), 'no SNI or Host header found, fixed offset')

def tls_record_split(data, at):
    if len(data) < 6 or data[0] != 22:
        return None
    rl = int.from_bytes(data[3:5], 'big')
    if 5 + rl > len(data):
        return None
    body = data[5:5 + rl]
    cuts = sorted(set((x - 5 for x in ([at] if isinstance(at, int) else at))))
    if not cuts or not all((0 < j < len(body) for j in cuts)):
        return None
    return b''.join((data[:3] + struct.pack('!H', e - b) + body[b:e] for b, e in zip([0] + cuts, cuts + [len(body)]))) + data[5 + rl:]

CUT_WORD = r"(name|mid|end|sld|midsld|ext|\d+)([+-]\d+)?"

def cut_list(data, spec):
    sp = sni_span(data)
    out = []
    for tok in spec.split(','):
        m = re.fullmatch(CUT_WORD, tok)
        word, off = (m.group(1), int(m.group(2) or 0))
        if word.isdigit():
            at = int(word)
        elif not sp:
            continue
        else:
            labels = data[sp[0]:sp[1]].split(b'.')
            sld = sp[0] + (len(b'.'.join(labels[:-2])) + 1 if len(labels) > 2 else 0)
            slen = len(labels[-2]) if len(labels) > 1 else sp[1] - sp[0]
            at = {'name': sp[0], 'mid': (sp[0] + sp[1]) // 2, 'end': sp[1], 'sld': sld, 'midsld': sld + slen // 2, 'ext': sp[0] - 9}[word]
        if 0 < at + off < len(data):
            out.append(at + off)
    return sorted(set(out))

def grow_hello(hello, at, n):
    """Insert an n-byte filler extension at offset at of a one-record ClientHello and correct its three length fields. None when it cannot be done."""
    try:
        if n < 4 or hello[0] != 0x16 or len(hello) != 5 + int.from_bytes(hello[3:5], "big"):
            return None
        p, end = extensions(hello)
        seen, stopped = extension_types(hello, p, end)
        if stopped != end or not p + 2 <= at <= end:
            return None
        b = bytearray(hello[:at] + spare_type(seen) + struct.pack("!H", n - 4) + bytes(n - 4) + hello[at:])
        b[3:5] = struct.pack("!H", len(b) - 5)
        b[6:9] = (len(b) - 9).to_bytes(3, "big")
        b[p:p + 2] = struct.pack("!H", int.from_bytes(hello[p:p + 2], "big") + n)
        return bytes(b)
    except (IndexError, StopIteration, struct.error):
        return None

def fake_sni_decoy(hello, span, name):
    """The first bytes of hello, up to the end of its server name, rebuilt for another name with the same total length.
    A shorter name is made up for by a filler extension, a longer one by a shorter session id. Returns (bytes or None, how)."""
    white = name.encode()
    shrink = (span[1] - span[0]) - len(white)
    session_id_at = 43
    session_id_length = hello[session_id_at]
    extensions_length_at, end = extensions(hello)
    extension_at = span[0] - 9
    filler = b""
    cut_from_session_id = 0
    if shrink < 0:
        cut_from_session_id = -shrink
    elif shrink > 0:
        cut_from_session_id = max(0, 4 - shrink)
        filler = spare_type(extension_types(hello, extensions_length_at, end)[0]) + struct.pack("!H", max(0, shrink - 4)) + bytes(max(0, shrink - 4))
    if cut_from_session_id > session_id_length:
        return None, f"the session id has {session_id_length} bytes, {cut_from_session_id} would have to be removed"
    decoy = bytearray(hello[:span[0]])

    def add(at, delta):
        decoy[at:at + 2] = struct.pack("!H", int.from_bytes(decoy[at:at + 2], "big") + delta)

    add(extensions_length_at, cut_from_session_id)
    add(extension_at + 2, -shrink)
    add(extension_at + 4, -shrink)
    add(extension_at + 7, -shrink)
    decoy += white + filler
    decoy[session_id_at] = session_id_length - cut_from_session_id
    del decoy[session_id_at + 1 + session_id_length - cut_from_session_id:session_id_at + 1 + session_id_length]
    how = f"server_name lengths changed by {-shrink:+d}"
    if filler:
        how += f", an extension of type 0x{filler[:2].hex()} with zero-filled content ({len(filler)} bytes in all) added after it"
    if cut_from_session_id:
        how += f", session id shortened from {session_id_length} to {session_id_length - cut_from_session_id} bytes"
    return bytes(decoy), how if shrink else "same length, only the name bytes differ"

def host_decoy(n, white):
    d = n - len(white)
    if d == 0:
        return white.encode()
    if 2 <= d <= 64:
        return bytes((97 + c % 26 for c in os.urandom(d - 1))) + b'.' + white.encode()
    r = bytes((97 + c % 26 for c in os.urandom(n)))
    return r[:n - 4] + b'.com' if n >= 6 else r

def make_decoy(kind, n, a):
    if kind in NOISE:
        return (NOISE[kind] + b'\x00' * n)[:n]
    if kind == 'custom':
        return (bytes.fromhex(a.decoy_hex) + b'\x00' * n)[:n]
    if kind == 'junk':
        return os.urandom(n)
    if kind == 'tls':
        return (make_hello(a.sni)[3] + b'\x00' * n)[:n]
    head = (b'POST /api HTTP/1.1\r\nHost: ' if kind == 'post' else b'GET / HTTP/1.1\r\nHost: ') + a.sni.encode() + b'\r\nX-Pad: '
    return (head + b'a' * max(0, n - len(head) - 4) + b'\r\n\r\n')[:n]

def _sbox():
    p = q = 1
    box = [99] + [0] * 255
    while True:
        p = p ^ p << 1 & 255 ^ (27 if p & 128 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 255
        if q & 128:
            q ^= 9
        box[p] = q ^ (q << 1 | q >> 7) & 255 ^ (q << 2 | q >> 6) & 255 ^ (q << 3 | q >> 5) & 255 ^ (q << 4 | q >> 4) & 255 ^ 99
        if p == 1:
            return box
SBOX = _sbox()
def _xt(b):
    return (b << 1 ^ 27) & 255 if b & 128 else b << 1

def aes_keys(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rc = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [SBOX[t[1]] ^ rc, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]
            rc = _xt(rc)
        w.append([x ^ y for x, y in zip(w[i - 4], t)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]

def aes_block(rk, blk):
    s = [x ^ y for x, y in zip(blk, rk[0])]
    for r in range(1, 11):
        s = [SBOX[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if r < 10:
            m = []
            for c in range(0, 16, 4):
                col = s[c:c + 4]
                t = col[0] ^ col[1] ^ col[2] ^ col[3]
                m += [col[i] ^ t ^ _xt(col[i] ^ col[(i + 1) % 4]) for i in range(4)]
            s = m
        s = [x ^ y for x, y in zip(s, rk[r])]
    return bytes(s)

def gcm(key, nonce, data, aad):
    rk = aes_keys(key)
    H = int.from_bytes(aes_block(rk, bytes(16)), 'big')

    def mul(x):
        z = 0
        v = H
        for i in range(127, -1, -1):
            if x >> i & 1:
                z ^= v
            v = v >> 1 ^ (225 << 120 if v & 1 else 0)
        return z

    def ctr(n):
        return aes_block(rk, nonce + struct.pack('!I', n))
    out = b''.join((bytes((x ^ y for x, y in zip(data[i:i + 16], ctr(2 + i // 16)))) for i in range(0, len(data), 16)))
    y = 0
    for part in (aad, out):
        for i in range(0, len(part), 16):
            y = mul(y ^ int.from_bytes(part[i:i + 16].ljust(16, b'\x00'), 'big'))
    y = mul(y ^ (len(aad) * 8 << 64 | len(out) * 8))
    return out + bytes((x ^ y2 for x, y2 in zip(y.to_bytes(16, 'big'), ctr(1))))

def vint(n):
    return bytes([n]) if n < 64 else struct.pack('!H', n | 16384) if n < 16384 else struct.pack('!I', n | 2147483648)

def quic_keys(dcid):

    def label(secret, name, n):
        return hmac.new(secret, struct.pack('!HB', n, 6 + len(name)) + b'tls13 ' + name + b'\x00\x01', 'sha256').digest()[:n]
    cs = label(hmac.new(bytes.fromhex('38762cf7f55934b34d179ae6a4c80cadccbb7f0a'), dcid, 'sha256').digest(), b'client in', 32)
    return (label(cs, b'quic key', 16), label(cs, b'quic iv', 12), label(cs, b'quic hp', 16))

def quic_initial(sni):
    hs = bytearray(make_hello(sni, False, True)[3][5:])
    dcid = os.urandom(8)
    scid = os.urandom(8)
    key, iv, hp = quic_keys(dcid)
    pn = bytes(4)
    tp = b''.join((vint(k) + vint(len(v)) + v for k, v in ((1, vint(30000)), (4, vint(1048576)), (5, vint(262144)), (6, vint(262144)), (7, vint(262144)), (8, vint(100)), (9, vint(100)), (15, scid))))
    ext = struct.pack('!HH', 57, len(tp)) + tp
    p = extensions(hs, 38)[0]
    hs[p:p + 2] = struct.pack('!H', int.from_bytes(hs[p:p + 2], 'big') + len(ext))
    hs[1:4] = (len(hs) - 4 + len(ext)).to_bytes(3, 'big')
    hs += ext
    head = b'\xc3\x00\x00\x00\x01\x08' + dcid + b'\x08' + scid + b'\x00'
    frame = b'\x06\x00' + vint(len(hs)) + bytes(hs)
    frame += bytes(max(0, 1200 - len(head) - 2 - 4 - len(frame) - 16))
    head += struct.pack('!H', 16384 | 4 + len(frame) + 16) + pn
    sealed = gcm(key, iv, frame, head)
    mask = aes_block(aes_keys(hp), sealed[:16])
    return bytes([head[0] ^ mask[0] & 15]) + head[1:-4] + bytes((x ^ y for x, y in zip(pn, mask[1:5]))) + sealed

def dns_query(name):
    return os.urandom(2) + bytes.fromhex('01000001000000000000') + b''.join((bytes([len(x)]) + x.encode() for x in name.strip('.').split('.'))) + b'\x00\x00\x01\x00\x01'

def server_hops(ip, port, top=40, wait=2.5):
    socks = {}
    try:
        for n in range(1, top + 1):
            s = mksock()
            s.setblocking(False)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, n)
            s.connect_ex((ip, port))
            socks[s] = n
        end = time.time() + wait
        ok = []
        while time.time() < end and socks:
            _, w, _ = select.select([], list(socks), [], 0.2)
            for s in w:
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                    ok.append(socks[s])
                s.close()
                del socks[s]
            if ok and time.time() > end - wait + 1.0:
                break
        return min(ok) if ok else None
    finally:
        for s in socks:
            s.close()

def firewall_hops(ip, port, sni, upto, wait=1.5):
    hello = make_hello(sni, False)[3]
    hit = []
    reached = []

    def probe(n):
        s = mksock()
        s.settimeout(4)
        try:
            s.connect((ip, port))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, n)
            s.sendall(hello)
            s.settimeout(wait)
            d = s.recv(600)
            if d[:1] == b'\x16':
                reached.append(n)
            elif d:
                hit.append(n)
        except ConnectionResetError:
            hit.append(n)
        except Exception:
            pass
        finally:
            s.close()
    th = [threading.Thread(target=probe, args=(n,), daemon=True) for n in range(1, upto)]
    for t in th:
        t.start()
    for t in th:
        t.join(wait + 5)
    return (min(hit) if hit else None, min(reached) if reached else None)

def discover_ttl(ip, port, sni):
    S = server_hops(ip, port)
    if not S:
        return (None, None, None, 'the server answers, but no TTL up to 40 completed a handshake in time; cannot measure the distance')
    F, near = firewall_hops(ip, port, sni, S) if sni and S > 1 else (None, None)
    if near:
        S = near
    if F and F >= S:
        F = None
    if not F and S <= 2:
        return (None, S, None, f"server is only {S} hop(s) away, no room for a TTL decoy; another drop method is used")
    ttl = max(F or 1, S - 2)
    if S > 30:
        return (ttl, S, F, f"server looks {S} hops away, which is unusually far: something on the path may be dropping packets with a low TTL. If the spoof methods fail with this TTL, use drop=noop (test mode tries it by itself). Decoy TTL {ttl}")
    seen = f"firewall reacts from TTL {F}" if F else 'no firewall reaction seen' + (' for SNI ' + sni if sni else ' (the proxy has no name to probe with)')
    return (ttl, S, F, f"server is {S} hops away, {seen}: decoy TTL {ttl} dies {S - ttl} hop(s) before the server")

def no_ttl():
    t = socket.socket()
    try:
        t.setsockopt(socket.IPPROTO_TCP, 14, struct.pack('H', socket.AF_INET) + bytes(2) + socket.inet_aton('127.0.0.1') + bytes(120) + struct.pack('BBHi', 0, 0, 1, 0) + b'x'.ljust(80, b'\x00'))
        return 'md5'
    except OSError:
        return 'noop'
    finally:
        t.close()

def resolve_drop(a, name, udp=False):
    """drop=ttl without ttl=N: measure the hops and pick the decoy TTL, or another drop method when no TTL can work."""
    if a.drop != "auto":
        return
    a.drop_measured = True
    print(f"Measuring the hops to {a.ip}:{a.port}{' (over TCP; UDP takes the same route)' if udp else ''} ...", flush=True)
    ttl, hops, firewall_at, why = discover_ttl(a.ip, a.port, name)
    if udp and not hops:
        die(f"cannot measure the hop count: nothing answers on TCP port {a.port} of {a.ip}", "give the decoy TTL yourself with ttl=N (measure it with: snimirage.py hops ip=IP port=a-TCP-port-that-answers), or use drop=noop")
    a.drop = f"ttl={ttl}" if ttl else "noop" if udp else no_ttl()
    print(f"  {why} -> {droparg(a.drop)}", flush=True)

def dropper(s, drop, on, old_ttl=64):
    if drop.startswith('ttl='):
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, int(drop[4:]) if on else old_ttl)
    elif drop == 'md5':
        ip, port = s.getpeername()
        key = b'snimirage' if on else b''
        try:
            s.setsockopt(socket.IPPROTO_TCP, 14, struct.pack('H', socket.AF_INET) + struct.pack('!H', port) + socket.inet_aton(ip) + bytes(120) + struct.pack('BBHi', 0, 0, len(key), 0) + key.ljust(80, b'\x00'))
        except OSError as e:
            if on:
                raise OSError(e.errno, f"this kernel refuses the TCP MD5 option ({e.strerror}); use drop=ttl")
    else:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, b'\x01\x01\x01\x01' if on else b'')


UNACKED, RETRANS, NOTSENT = 24, 100, 144

def tcp_info(s, offset, missing=0):
    """One counter of this socket's TCP state, straight from the kernel."""
    b = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 160)
    return struct.unpack_from("I", b, offset)[0] if len(b) >= offset + 4 else missing

class DecoyReached(OSError):
    pass

def tx_stamps(s):
    try:
        s.setsockopt(socket.SOL_SOCKET, 37, 2 | 16 | 128 | 2048)
        return True
    except OSError:
        return False

def tx_events(s, wait):
    end = time.time() + wait
    n = 0
    old = s.gettimeout()
    s.settimeout(0)
    try:
        while True:
            try:
                for lvl, typ, data in s.recvmsg(64, 512, socket.MSG_ERRQUEUE)[1]:
                    if lvl == 0 and typ == 11 and (len(data) >= 12) and (data[4] == 4) and (data[8:12] == bytes(4)):
                        n += 1
            except OSError:
                if n or time.time() >= end:
                    return n
                time.sleep(0.002)
    finally:
        s.settimeout(old)

def swap_send(s, real, decoy, a, tail=b''):
    old_ttl = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
    fd = path = mm = None
    try:
        try:
            fd = os.memfd_create('snimirage')
        except (AttributeError, OSError):
            fd, path = tempfile.mkstemp(prefix='snimirage-')
        if len(decoy) != len(real):
            raise OSError(f"internal error: the decoy has {len(decoy)} bytes and the bytes it stands for {len(real)}")
        os.write(fd, decoy)
        mm = mmap.mmap(fd, len(real))
        dropper(s, a.drop, True, old_ttl)
        stamped = tx_stamps(s)
        s.setsockopt(socket.IPPROTO_IP, 11, 1)
        sent = os.sendfile(s.fileno(), fd, 0, len(real))
        if sent != len(real):
            raise OSError(f"sendfile sent {sent} of {len(real)} decoy bytes")
        t0 = time.time()
        seen = tx_events(s, 1.0) if stamped else 0
        while not seen and tcp_info(s, NOTSENT) and (time.time() - t0 < 1.0):
            time.sleep(0.002)
        left = tcp_info(s, NOTSENT)
        say('decoy sent: %d bytes %s, stopped by %s; %s' % (len(decoy), show(decoy), droparg(a.drop), f"NOTE: {left} bytes still unsent after 1 s, the middlebox may not see the decoy" if left else '%s after %.0f ms' % ('the kernel reports it handed to the network driver' if seen else 'it left the send queue (this kernel gives no driver report)', (time.time() - t0) * 1000)))
        if stamped:
            s.setsockopt(socket.SOL_SOCKET, 37, 0)
        time.sleep(a.pause / 1000)
        early = not left and (not tcp_info(s, UNACKED))
        mm[:] = real
        mm.flush()
        dropper(s, a.drop, False, old_ttl)
        r0 = tcp_info(s, RETRANS, -1)
        say('mapping overwritten with the real bytes; the kernel will retransmit them')
        tx_events(s, 0)
        s.setsockopt(socket.IPPROTO_IP, 11, 0)
        e = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if e and e not in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EPROTO, errno.ENOPROTOOPT):
            raise OSError(e, os.strerror(e))
        if e:
            say(f"a router on the way reported that it dropped the decoy ({'ICMP time exceeded' if e == errno.EHOSTUNREACH else os.strerror(e)}): the decoy did not reach the server")
        t1 = time.time()
        if tail:
            s.sendall(tail)
        while tcp_info(s, UNACKED) and time.time() - t1 < 4.0:
            time.sleep(0.005)
        tx_events(s, 0)
        e = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if e and e != errno.EHOSTUNREACH:
            raise OSError(e, os.strerror(e))
        if tcp_info(s, UNACKED):
            raise socket.timeout('the ClientHello was not acknowledged within 4 s')
        if not left and (early or (r0 >= 0 and tcp_info(s, RETRANS, -1) == r0)):
            raise DecoyReached(f"the decoy was NOT stopped on the way ({droparg(a.drop)}): the server acknowledged it, so it received the decoy and not the real ClientHello")
        say(f"the server acknowledged the whole ClientHello {(time.time() - t1) * 1000:.0f} ms after the swap")
    finally:
        try:
            dropper(s, a.drop, False, old_ttl)
        except OSError:
            pass
        if mm is not None:
            mm.close()
        if fd is not None:
            os.close(fd)
        if path:
            os.unlink(path)


def http_complete(response, until_close=False):
    """True once response holds a whole HTTP answer: the headers, then the body that Content-Length or chunked encoding announces.
    An answer that announces neither ends when the server closes; until_close says whether to wait for that."""
    head, separator, body = response.partition(b"\r\n\r\n")
    if not separator:
        return False
    lines = head.lower().split(b"\r\n")
    if any(line.startswith(b"transfer-encoding:") and b"chunked" in line for line in lines):
        return body.endswith(b"0\r\n\r\n")
    length = next((line.split(b":", 1)[1].strip() for line in lines if line.startswith(b"content-length:")), b"")
    if not length.isdigit():
        return not until_close
    return len(body) >= int(length)

def white_request(s, white):
    """Send one real request for the whitelisted name and read its whole answer, leaving the connection open."""
    s.sendall((f"GET / HTTP/1.1\r\nHost: {white}\r\nUser-Agent: curl/8.5\r\nAccept: */*\r\n\r\n").encode())
    answer = b""
    while not http_complete(answer):
        d = s.recv(65536)
        if not d:
            if b"\r\n\r\n" in answer:
                break
            raise OSError("the server closed the connection during the request for the whitelisted name (is this a plain HTTP port?)")
        answer += d
    say("request for the whitelisted name %s answered %r, connection kept open" % (white, answer.split(b"\r\n")[0].decode("latin1")))

def abs_feed(white, port=0):
    st = {'buf': b'', 'left': 0, 'raw': False}

    def feed(d):
        if st['raw']:
            return d
        out = b''
        buf = st['buf'] + d
        while buf:
            if not st['left'] and buf[:2] == b'\r\n':
                out += buf[:2]
                buf = buf[2:]
                continue
            if not st['left'] and buf == b'\r':
                break
            if st['left']:
                n = min(st['left'], len(buf))
                out += buf[:n]
                buf = buf[n:]
                st['left'] -= n
                continue
            bare = buf.find(b'\n\n')
            crlf = buf.find(b'\r\n\r\n')
            if not 65 <= buf[0] <= 90 or (crlf < 0 and len(buf) > 65536) or (bare >= 0 and (crlf < 0 or bare < crlf)):
                st['raw'] = True
                out += buf
                buf = b''
                break
            if b'\r\n\r\n' not in buf:
                break
            head, buf = buf.split(b'\r\n\r\n', 1)
            lines = head.split(b'\r\n')
            parts = lines[0].split(b' ')
            low = head.lower()
            host = next((l.split(b':', 1)[1].strip() for l in lines[1:] if l.lower().startswith(b'host:')), b'')
            if port and host and (b':' not in host):
                lines = [lines[0]] + [b'Host: ' + host + b':%d' % port if l.lower().startswith(b'host:') else l for l in lines[1:]]
            elif not port and len(parts) == 3 and parts[1].startswith(b'/') and host:
                lines = [parts[0] + b' http://' + host + parts[1] + b' ' + parts[2]] + [b'Host: ' + white.encode() if l.lower().startswith(b'host:') else l for l in lines[1:]]
            out += b'\r\n'.join(lines) + b'\r\n\r\n'
            hl = low.split(b'\r\n')
            cl = next((l.split(b':', 1)[1].strip() for l in hl if l.startswith(b'content-length:')), b'0')
            if any((l.startswith(b'transfer-encoding:') and b'chunked' in l for l in hl)) or not cl.isdigit():
                st['raw'] = True
                out += buf
                buf = b''
            else:
                st['left'] = int(cl)
        st['buf'] = buf
        return out

    def rest(take=False):
        b = st['buf']
        if take:
            st['buf'] = b''
        return b
    feed.rest = rest
    return feed

def http_once(ip, port, req):
    s = mksock()
    s.settimeout(8)
    try:
        s.connect((ip, port))
        s.sendall(req)
        buf = b''
        while b'\r\n\r\n' not in buf and len(buf) < 65536:
            d = s.recv(65536)
            if not d:
                break
            buf += d
    finally:
        s.close()
    if not buf.startswith(b'HTTP/'):
        raise ConnectionError('closed' if not buf else 'the reply is not HTTP')
    lines = buf.split(b'\r\n\r\n')[0].decode('latin1').split('\r\n')
    return (lines[0][:40], next((l.split(':', 1)[1].strip() for l in lines[1:] if l.lower().startswith('location:')), ''))

def forged(location):
    try:
        return ipaddress.ip_address(re.sub('^\\w+://', '', location).split('/')[0].split(':')[0]).is_private
    except ValueError:
        return False

def run_http(ip, name, method, a):
    CTX.tag = {'method': method}
    t0 = time.time()
    tail = f"\r\nUser-Agent: {a.useragent}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    port = a.httpport
    err = {}

    def ask(what, line, host):
        try:
            r = http_once(ip, port, (f"GET {line} HTTP/1.1\r\nHost: {host}{tail}").encode('latin1', 'replace'))
            say(f"{what} -> {r[0]}{', Location ' + r[1] if r[1] else ''}")
        except Exception as e:
            err[what] = explain(e, 'right after the request')
            say('%s -> %s: %s' % ((what,) + err[what]))
            return None
        if forged(r[1]):
            err[what] = ('BLOCKED', f"the answer is the firewall's own page: {r[0]} redirects to the private address {r[1]}")
            say("  that is a forged answer, not the server's")
            return None
        return r
    plain = ask(f"ordinary request, Host: {name}", a.path, name)
    white = ask(f"ordinary request, Host: {a.sni}", a.path, a.sni)
    what = f"method request, GET http://{name}{a.path} with Host: {a.sni}"
    if method == 'host-port':
        what = f"method request, Host: {name}:{port}"
    methodr = ask(what, a.path, f"{name}:{port}") if method == 'host-port' else ask(what, f"http://{name}{a.path}", a.sni)
    note = '; the ordinary request for %s %s' % (name, f"also passes, so this name is not restricted on port {port}" if plain else 'is blocked')
    if not methodr:
        return (err[what][0], f"{err[what][1]} (plain HTTP, port {port})", time.time() - t0)
    if method == 'host-abs' and methodr == white and (methodr != plain):
        return ('FAIL', f"the server answered as it does for {a.sni}: it routes by the Host header, not by the request line", time.time() - t0)
    if methodr[0].split(' ')[1:2] and methodr[0].split(' ')[1][:1] in '45' and (methodr != plain):
        return ('FAIL', f"the server refused the method request: {methodr[0]}", time.time() - t0)
    if method == 'host-abs' and methodr == white == plain:
        note = '; all three requests got the same answer, so this does not show which name was served'
    return ('PASS', methodr[0] + (' -> ' + methodr[1] if methodr[1] else '') + note, time.time() - t0)


def where_to_cut(data, a):
    """The cut positions for the hide methods: cut= when given, else the middle of the name. Returns (positions, a word about where)."""
    cuts = cut_list(data, a.cut) if a.cut else []
    if cuts:
        return cuts, f"cut={a.cut}"
    middle, where = cut_point(data)
    return [middle], where

def send_whole(s, data, a, name):
    """Nothing changes in the bytes. These methods do their work elsewhere: in the name (test), in how the connection is opened (upstream), or in the Host rewriter."""
    s.sendall(data)

def send_split(s, data, a, name):
    cuts, where = where_to_cut(data, a)
    for begin, end in zip([0] + cuts, cuts + [len(data)]):
        s.sendall(data[begin:end])
        time.sleep(0.05 if end < len(data) else 0)
    say(f"{len(cuts) + 1} segments, cut at byte {' and '.join(map(str, cuts))} ({where})")

def send_records(s, data, a, name):
    cuts, where = where_to_cut(data, a)
    span = sni_span(data)
    if name != "hide-record":
        by_name = {"hide-record-first": [span[0] + 1], "hide-record-last": [span[1] - 1], "hide-record3": [span[0] + 1, span[1] - 1]} if span and span[1] - span[0] >= 3 else {}
        cuts = by_name.get(name, cuts[:1])
    framed = tls_record_split(data, cuts)
    if framed is None:
        say("first bytes are not a TLS record, using a plain TCP split instead")
        return send_split(s, data, a, name)
    s.sendall(framed)
    say(f"{len(cuts) + 1} TLS records in one segment, cut at byte {' and '.join(map(str, cuts))} ({where})")

def send_urgent(s, data, a, name):
    cuts, where = where_to_cut(data, a)
    s.send(data[:cuts[0]] + b"\x00", socket.MSG_OOB)
    time.sleep(0.02)
    s.sendall(data[cuts[0]:])
    say(f"urgent byte inserted at byte {cuts[0]} ({where}); the server discards it")

def send_urgent_white(s, data, a, name):
    span = sni_span(data)
    if not span:
        say("no SNI found in the first bytes, nothing to add; sending as is")
        return s.sendall(data)
    white = a.sni.encode()
    entry = b"\x00\x00" + struct.pack("!HHBH", len(white) + 5, len(white) + 3, 0, len(white)) + white
    at = span[0] - 9
    s.send(data[:at] + entry[:1], socket.MSG_OOB)
    time.sleep(0.03)
    for byte in entry[1:]:
        s.send(bytes([byte]), socket.MSG_OOB)
        time.sleep(0.03)
    s.sendall(data[at:])
    say(f"{len(entry)} urgent bytes (a server_name entry for {a.sni}) inserted at byte {at}, one packet each, then the rest of the ClientHello; the server discards the urgent bytes")

def send_urgent_lead(s, data, a, name):
    for k in range(a.lead):
        s.send(b"\x00", socket.MSG_OOB)
        time.sleep(0.03)
    s.sendall(data)
    say(f"{a.lead} urgent-byte packets sent first, then the whole ClientHello in one piece; the server discards the urgent bytes")

def send_disorder(s, data, a, name):
    cut = where_to_cut(data, a)[0][0]
    old = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
    try:
        s.sendall(data[:cut])
        time.sleep(0.01)
    finally:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, old)
    s.sendall(data[cut:])
    say(f"first {cut} bytes left with TTL 1 and died; second part sent; the kernel resends the first part")

def send_decoy(s, data, a, name):
    """spoof-get, spoof-post, spoof-tls and every noise= kind: a decoy of another shape stands in for the first bytes."""
    kind = name.split("=", 1)[1] if name.startswith("noise=") else name[len("spoof-"):]
    natural = len(bytes.fromhex(a.decoy_hex)) if kind == "custom" else len(NOISE.get(kind, b""))
    n = min(len(data) - 1, a.bytes or natural or 1200)
    swap_send(s, data[:n], make_decoy(kind, n, a), a, data[n:])

def send_sni(s, data, a, name):
    """spoof-sni and spoof-sni-record: the decoy is the client's own ClientHello with only the name replaced."""
    span = sni_span(data)
    if not span:
        say("no SNI found in the first bytes, nothing to swap; sending as is")
        return s.sendall(data)
    decoy, how = fake_sni_decoy(data, span, a.sni)
    if name == "spoof-sni-record" and swap_sni_record(s, data, a, span, decoy, how):
        return
    if decoy is None:
        say(f"NOTE: cannot rebuild this ClientHello for {a.sni} with the same length ({how}); the decoy is a separate ClientHello for it")
        decoy = make_decoy("tls", span[1], a)
    else:
        say(f"decoy: the first {span[1]} bytes rebuilt as this ClientHello with server name {a.sni} ({how})")
    swap_send(s, data[:span[1]], decoy, a, data[span[1]:])

def swap_sni_record(s, data, a, span, decoy, how):
    """The spoof-sni-record swap: the decoy is the whole ClientHello as one record, the real one is framed as two. False when that cannot be built."""
    record = int.from_bytes(data[3:5], "big")
    whole = len(data) >= 5 + record and record >= 4 + int.from_bytes(data[6:9], "big")
    cut = span[1] + 16 if span[1] + 16 < 5 + record else (span[0] + span[1]) // 2
    framed = tls_record_split(data, cut) if whole else None
    one_record = grow_hello(decoy + data[span[1]:5 + record], span[1], 5) if decoy is not None and framed is not None else None
    if one_record is None or len(one_record) != 10 + record:
        say("NOTE: cannot build the one-record decoy for this ClientHello (%s); continuing as spoof-sni" % ("it does not sit whole in one TLS record" if not whole else how if decoy is None else "its structure could not be extended"))
        return False
    say(f"decoy: this whole ClientHello as ONE record with server name {a.sni} ({how}, and a 5-byte filler extension so the length matches), {len(one_record)} bytes")
    say(f"the real ClientHello is framed as two TLS records, cut at byte {cut} ({'16 bytes after the name' if cut > span[1] else 'inside the name'}); it takes the decoy's place")
    swap_send(s, framed[:len(one_record)], one_record, a, framed[len(one_record):])
    return True

def send_hello(s, data, a, name):
    """spoof-hello: a complete small ClientHello as the decoy; the real one is framed so that its first record is exactly as long."""
    decoy = small_hello(a.sni)
    framed = tls_record_split(data, len(decoy))
    if framed is None and data[:1] == b"\x16":
        decoy = small_hello(a.sni, False)
        framed = tls_record_split(data, len(decoy))
    if framed is None:
        raise OSError(f"spoof-hello needs the client's whole ClientHello in the first bytes, longer than the {len(decoy)}-byte decoy")
    say(f"decoy: a complete ClientHello for {a.sni}, {len(decoy)} bytes; the real ClientHello is framed as two TLS records of {len(decoy) - 5} and {len(framed) - len(decoy) - 5} bytes")
    swap_send(s, framed[:len(decoy)], decoy, a, framed[len(decoy):])

def send_name(s, data, a, name):
    span = sni_span(data)
    if not span:
        say("no SNI found in the first bytes, nothing to swap; sending as is")
        return s.sendall(data)
    decoy = host_decoy(span[1] - span[0], a.sni)
    s.sendall(data[:span[0]])
    say(f"piece 1 sent: {span[0]} bytes up to the name; piece 2 is the name, with decoy name {decoy.decode()}")
    swap_send(s, data[span[0]:span[1]], decoy, a, data[span[1]:])
    say(f"piece 3 sent: {len(data) - span[1]} bytes after the name")

def send_host_white(s, data, a, name):
    white_request(s, a.sni)
    s.sendall(data)

GROUPS = (
    ("baseline", "baseline: nothing changed"),
    ("name", "name: the name itself is spelled differently"),
    ("hide", "hide: the real ClientHello is sent, but cut up or placed so that the middlebox cannot read the name"),
    ("spoof", "spoof: the middlebox is first shown a decoy, a whitelisted name or another protocol. The decoy dies on the way and the real ClientHello takes its place"),
    ("host", "host: plain HTTP (port 80, no TLS), the Host header is rewritten or sent differently"),
    ("udp", "UDP / QUIC: one decoy datagram is sent before the client's first datagram and dies on the way"),
)
METHODS = {}

def add_method(name, group, where, send, text, decoy=False):
    """where: "both" (proxy and test), "proxy" or "test". decoy: the method shows the middlebox a decoy, so it needs a drop method."""
    METHODS[name] = types.SimpleNamespace(name=name, group=group, proxy=where != "test", test=where != "proxy", send=send, text=text, decoy=decoy)

add_method("plain", "baseline", "both", send_whole,
           "nothing changed; shows what the firewall does on its own")
add_method("plain-white", "baseline", "test", send_whole,
           "a plain ClientHello for WHITELISTED_NAME itself; shows whether the firewall really allows that name on this address. If this is blocked, no decoy that shows WHITELISTED_NAME can work")
add_method("name-case", "name", "test", send_whole,
           "the name is written in mixed case (nAmE.cOm); works where the middlebox compares letters exactly")
add_method("name-dot", "name", "test", send_whole,
           "a dot is added after the name (name.com.); servers accept it, some middleboxes do not match it")
add_method("hide-split", "hide", "both", send_split,
           "the ClientHello is sent as two TCP packets, cut in the middle of the name")
add_method("hide-record", "hide", "both", send_records,
           "the ClientHello is rewritten as two TLS records, cut in the middle of the name, in one TCP packet")
add_method("hide-record-first", "hide", "both", send_records,
           "like hide-record, but cut just after the first byte of the name")
add_method("hide-record-last", "hide", "both", send_records,
           "like hide-record, but cut one byte before the end of the name")
add_method("hide-record3", "hide", "both", send_records,
           "the ClientHello is rewritten as three TLS records, cut after the first byte of the name and one byte before its end, in one TCP packet")
add_method("hide-urgent", "hide", "both", send_urgent,
           "one extra 'urgent' byte is put in the middle of the name; the server throws it away, the middlebox reads a broken name")
add_method("hide-urgent-lead", "hide", "both", send_urgent_lead,
           "a few packets holding one 'urgent' byte each (lead=, default 3) are sent before the ClientHello; the server throws them away. The ClientHello itself is not changed or cut. Works where the middlebox only looks at the first few packets of a connection")
add_method("hide-urgent-white", "hide", "both", send_urgent_white,
           "experimental: a complete server_name entry for WHITELISTED_NAME is inserted before the real one as urgent bytes, one packet per byte. The server throws them away and reads the untouched ClientHello; a middlebox that keeps urgent bytes reads a ClientHello that also names WHITELISTED_NAME. It does not hide the real name")
add_method("hide-disorder", "hide", "both", send_disorder,
           "the first half is sent so that it dies on the way; the second half arrives first, then the kernel resends the first")
add_method("hide-mss", "hide", "both", send_whole,
           "the connection is told to use tiny packets (mss=), so the kernel itself cuts the ClientHello into pieces")
add_method("hide-syn", "hide", "both", send_whole,
           "TCP Fast Open: the ClientHello travels inside the connection-opening SYN packet. The server must support it; one empty connection is made first to get its cookie")
add_method("spoof-get", "spoof", "both", send_decoy,
           "decoy: an HTTP GET request for WHITELISTED_NAME", decoy=True)
add_method("spoof-post", "spoof", "both", send_decoy,
           "decoy: an HTTP POST request for WHITELISTED_NAME", decoy=True)
add_method("spoof-tls", "spoof", "both", send_decoy,
           "decoy: the start of a separate TLS ClientHello for WHITELISTED_NAME", decoy=True)
add_method("spoof-sni", "spoof", "both", send_sni,
           "decoy: the client's own ClientHello with only the name replaced by WHITELISTED_NAME. The length fields are corrected and the total length is kept (a filler extension when the name is shorter, a shorter session id when it is longer), so the middlebox sees a ClientHello that differs from the real one in the name alone", decoy=True)
add_method("spoof-sni-record", "spoof", "both", send_sni,
           "spoof-sni and hide-record together: the decoy is the client's own ClientHello with the name replaced by WHITELISTED_NAME, and the real bytes that follow it are framed as two TLS records, so a middlebox that also reads the retransmission cannot parse the real name there", decoy=True)
add_method("spoof-hello", "spoof", "both", send_hello,
           "decoy: a small but complete ClientHello for WHITELISTED_NAME, whole in one packet. The real ClientHello that takes its place is framed as two TLS records, the first exactly as long as the decoy, so the bytes that follow the decoy start with a TLS record header. Made for a middlebox that holds a partial ClientHello and replays its own copy", decoy=True)
add_method("spoof-name", "spoof", "both", send_name,
           "the ClientHello is sent in three pieces and only the name piece gets a decoy: a decoy name of the same length (WHITELISTED_NAME, or a random subdomain of it, when it fits). The middlebox sees one whole ClientHello for that name", decoy=True)
add_method("spoof-port", "spoof", "both", send_whole,
           "a real connection carrying a ClientHello for WHITELISTED_NAME is opened and closed with a reset first; the real ClientHello then goes out on a new connection from the same local port. Works where the middlebox remembers its verdict for that address and port pair")
add_method("noise=ssh", "spoof", "both", send_decoy,
           "decoy: the first line an SSH client sends", decoy=True)
add_method("noise=sip", "spoof", "both", send_decoy,
           "decoy: the start of a SIP (internet phone) message", decoy=True)
add_method("noise=http", "spoof", "both", send_decoy,
           "decoy: an HTTP 200 answer", decoy=True)
add_method("noise=socks", "spoof", "both", send_decoy,
           "decoy: a SOCKS5 proxy greeting", decoy=True)
add_method("noise=appdata", "spoof", "both", send_decoy,
           "decoy: a TLS record of encrypted application data", decoy=True)
add_method("noise=junk", "spoof", "both", send_decoy,
           "decoy: random bytes", decoy=True)
add_method("noise=custom", "spoof", "both", send_decoy,
           "decoy: your own bytes, given as noise='text' or noise=0xHEX", decoy=True)
add_method("host-abs", "host", "both", send_whole,
           "the real name is moved from the Host header into the request line (GET http://name/path) and the Host header shows WHITELISTED_NAME. Plain HTTP only (use port=80). A CDN that routes by the request line serves the real name; a middlebox that reads the Host header sees WHITELISTED_NAME. No decoy, nothing is cut")
add_method("host-port", "host", "both", send_whole,
           "the port is written after the name in the Host header (Host: name:80), which is valid HTTP. Plain HTTP only (use port=80). Works where the middlebox compares the whole Host value with its list")
add_method("host-white", "host", "proxy", send_host_white,
           "plain HTTP only (use port=80): one real request for WHITELISTED_NAME is sent first, then the client's own requests follow on the same connection")
add_method("udp-dns", "udp", "proxy", None,
           "decoy datagram: a DNS query for WHITELISTED_NAME. Use with port=53, where some firewalls only let DNS through")
add_method("udp-quic", "udp", "proxy", None,
           "decoy datagram: a QUIC Initial for WHITELISTED_NAME (what HTTP/3 and MASQUE look like)")
add_method("udp-junk", "udp", "proxy", None,
           "decoy datagram: random bytes")
add_method("udp-custom", "udp", "proxy", None,
           "decoy datagram: your own bytes, given as noise='text' or noise=0xHEX")
add_method("udp-plain", "udp", "proxy", None,
           "UDP relay with no decoy; shows what the firewall does on its own")

AUTO_ORDER = ["spoof-get", "hide-record", "hide-urgent", "hide-urgent-lead", "spoof-post", "noise=ssh", "spoof-tls", "spoof-sni", "spoof-sni-record", "spoof-hello", "spoof-name",
              "hide-split", "hide-mss", "hide-disorder", "hide-syn", "hide-record3", "hide-record-first", "hide-record-last",
              "noise=sip", "noise=http", "noise=socks", "noise=appdata", "noise=junk", "noise=custom", "spoof-port", "hide-urgent-white", "host-abs", "host-port"]

def marg(method, a):
    """A method as it is written on the command line."""
    return "noise=" + a.noise_raw if method == "noise=custom" else method if method.startswith("noise=") else "method=" + method

def first_sentence(method, a):
    return METHODS[method].text.split(". ")[0].split("; ")[0].replace("WHITELISTED_NAME", a.sni)

def first_flight(s, data, method, a):
    """Send the client's first bytes to the server the way the method says."""
    send = METHODS[method].send
    if len(data) < 2 and send not in (send_whole, send_host_white):
        say(f"only {len(data)} byte(s) to send, nothing to cut; sending as is")
        send = send_whole
    send(s, data, a, method)

PRIMED = set()

def syn_data(s):
    try:
        return ' (ClientHello inside the SYN: %s)' % ('yes' if s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)[5] & 32 else 'NO, the server gave no Fast Open cookie or the path dropped the SYN data')
    except OSError:
        return ''

def upstream(ip, port, method, a):
    s = mksock()
    s.settimeout(8)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        if method == 'hide-mss':
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, a.mss)
        if method == 'hide-syn':
            if (ip, port) not in PRIMED:
                p = mksock()
                p.settimeout(8)
                p.setsockopt(socket.IPPROTO_TCP, 30, 1)
                try:
                    p.connect((ip, port))
                    PRIMED.add((ip, port))
                    say('Fast Open: one empty connection made to fetch the cookie')
                finally:
                    p.close()
            s.setsockopt(socket.IPPROTO_TCP, 30, 1)
        if method == 'spoof-port':
            p = mksock()
            p.settimeout(4)
            p.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            p.bind(('', 0))
            lp = p.getsockname()[1]
            got = 0
            try:
                p.connect((ip, port))
                p.sendall(make_hello(a.sni, False)[3])
                try:
                    got = len(p.recv(4096))
                except OSError:
                    pass
                p.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            finally:
                p.close()
            say(f"first connection from local port {lp}: ClientHello for {a.sni} sent, server answered {got} bytes, closed with a reset")
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('', lp))
        s.connect((ip, port))
        return s
    except BaseException:
        s.close()
        raise


def run_one(ip, sni, method, a):
    CTX.tag = {'method': method}
    wp = method == 'plain-white'
    host = a.sni if wp else sni
    name = ''.join((c.upper() if k % 2 else c for k, c in enumerate(sni.lower()))) if method == 'name-case' else sni + '.' if method == 'name-dot' else host
    obj, i, o, hello = make_hello(name, not a.insecure and (not wp))
    sp = sni_span(hello)
    t0 = time.time()
    s = None
    stage = 'while connecting'
    say(f"ClientHello {len(hello)} bytes, SNI {name!r} at bytes {'%d-%d' % sp if sp else '?'}")
    try:
        s = upstream(ip, a.port, method, a)
        say(f"connected {ip}:{a.port} from local port {s.getsockname()[1]}{f', MSS {a.mss}' if method == 'hide-mss' else ''}")
        stage = 'while sending the ClientHello'
        first_flight(s, hello, method, a)
        stage = 'right after the ClientHello'

        def pump():
            d = o.read()
            if d:
                s.sendall(d)
            d = s.recv(16384)
            if not d:
                raise ConnectionError('closed')
            i.write(d)
        while True:
            try:
                obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                pump()
        stage = 'after the TLS handshake'
        sans = [v.lower() for k, v in (obj.getpeercert() or {}).get('subjectAltName', ())]
        low = host.lower()
        covered = any((n == low or (n.startswith('*.') and low.split('.', 1)[-1] == n[2:]) for n in sans))
        say('TLS handshake complete: %s, %s; certificate %s' % (obj.version(), obj.cipher()[0], 'not checked (this probe only asks whether the firewall lets the name through)' if wp else 'NOT verified (insecure=yes)' if a.insecure else f"chain valid, covers {sni}: {'yes' if covered else 'NO'}"))
        if not a.insecure and (not wp) and (not covered):
            return ('ERROR', f"the server's certificate does not cover {sni} (wrong IP for this name?); use insecure=yes to ignore", time.time() - t0)
        d = o.read()
        if d:
            s.sendall(d)
        body = os.urandom(a.upload * 1024)
        common = b' HTTP/1.1\r\nHost: ' + host.encode() + b'\r\nUser-Agent: ' + a.useragent.encode('latin1', 'replace') + b'\r\nConnection: close\r\n'
        if body:
            stage = f"while uploading {a.upload} KB (the handshake passed; a stall here looks like an upload throttle)"
            t1 = time.time()
            obj.write(b'POST ' + a.path.encode() + common + b'Content-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n' % len(body))
            s.sendall(o.read())
            for k in range(0, len(body), 16384):
                obj.write(body[k:k + 16384])
                s.sendall(o.read())
            say(f"uploaded {a.upload} KB in {time.time() - t1:.2f} s")
        else:
            obj.write(b'GET ' + a.path.encode() + common + b'\r\n')
            s.sendall(o.read())
        resp = b''
        stage = 'after the TLS handshake, before any answer'
        t1 = time.time()
        why = ''
        try:
            while len(resp) < 2000000:
                try:
                    d = obj.read(65536)
                except ssl.SSLWantReadError:
                    pump()
                    continue
                if not d:
                    break
                resp += d
                if b'\r\n' in resp:
                    stage = f"after {len(resp)} bytes of the answer"
                if http_complete(resp, until_close=True):
                    break
        except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
            pass
        except ConnectionError as e:
            if str(e) != 'closed' or b'\r\n' not in resp:
                raise
        except socket.timeout:
            if b'\r\n' not in resp:
                raise
            why = f"then nothing more for {int(s.gettimeout())} s"
        first = resp.split(b'\r\n')[0][:40].decode('latin1')
        if b'\r\n' not in resp:
            raise ConnectionError('closed')
        if why:
            return ('BLOCKED', f"{first} and {len(resp)} bytes of the answer arrived, {why}: looks like a throttle after the first packets", time.time() - t0)
        note = f"the firewall lets {a.sni} through on this address; the server said " if wp else ''
        return ('PASS', note + first + f", {len(resp)} bytes in {time.time() - t1:.2f} s" + (f", after a {a.upload} KB upload" if body else '') + (syn_data(s) if method == 'hide-syn' else ''), time.time() - t0)
    except Exception as e:
        r, why = explain(e, stage)
        return (r, why + (syn_data(s) if method == 'hide-syn' and s is not None else ''), time.time() - t0)
    finally:
        if s is not None:
            s.close()

def methods_to_test(a):
    """The methods a test run covers, in the order it runs them."""
    wanted = a.only.split(",") if a.only else []
    if "spoof-noise" in wanted or "noise" in wanted:
        wanted += [name for name in METHODS if name.startswith("noise=")]
    names = [m.name for key, title in GROUPS for m in METHODS.values()
             if m.group == key and m.test and (m.name != "noise=custom" or a.decoy_hex) and (not wanted or m.name in wanted or key in wanted)]
    if a.auto:
        names = [name for name in AUTO_ORDER if name in names] + (["plain"] if "plain" in names else [])
    return names

def print_result(result, detail, seconds):
    print(f"  {ts()}    => {result!s:<7} {detail} ({seconds:.2f}s)", flush=True)

def test_once(method, a):
    """Run one method once against the real server. Returns (PASS / BLOCKED / FAIL / ERROR, detail, seconds)."""
    run = run_http if METHODS[method].group == "host" else run_one
    outcome = run(a.ip, a.test, method, a)
    print_result(*outcome)
    time.sleep(1.0)
    return outcome

def try_other_drops(method, a, memo):
    """A spoof method failed: run it again with each other drop method. Returns ((result, detail, seconds, drop) of the first pass or None, the drops tried)."""
    first = a.drop
    tried = [first]
    if not first.startswith("ttl=") and "ttl" not in memo:
        print(f"  failed with {droparg(first)}; measuring the path to try a TTL as well", flush=True)
        ttl = discover_ttl(a.ip, a.port, a.test)[0]
        memo["ttl"] = f"ttl={ttl}" if ttl else ""
    for other in (memo.get("ttl", ""), "noop", "md5"):
        if not other or other in tried or other in memo["dead"]:
            continue
        print(f"  failed with {droparg(first)}, trying the same method with {droparg(other)}", flush=True)
        a.drop = other
        tried.append(other)
        try:
            result, detail, seconds = run_one(a.ip, a.test, method, a)
        finally:
            a.drop = first
        print_result(result, detail, seconds)
        time.sleep(1.0)
        if "refuses the TCP MD5" in detail:
            memo["dead"].add(other)
            print("  this kernel has no TCP MD5 support, drop=md5 is skipped from here on", flush=True)
        if result == "PASS":
            return (result, f"only with {droparg(other)} (not {droparg(first)}): {detail}", seconds, other), tried
    return None, tried

def proxy_arguments(method, drop, a):
    """The command-line arguments that start the proxy with a method that passed the test, keeping what the test was run with."""
    host = METHODS[method].group == "host"
    args = ["ip=" + a.ip]
    if a.sni != DEFAULT["sni"]:
        args.append("sni=" + a.sni)
    if host:
        args.append(f"port={a.httpport}")
    elif a.port != DEFAULT["port"]:
        args.append(f"port={a.port}")
    args.append(marg(method, a))
    if drop and not host:
        args += droparg(drop).split()
    args += [f"{name}={getattr(a, name)}" for name in ("iface", "bytes", "pause", "lead", "mss", "cut", "log") if getattr(a, name) != DEFAULT[name]]
    if a.quiet:
        args.append("quiet=yes")
    if a.lport != DEFAULT["lport"]:
        args.append(f"lport={a.lport}")
    return args

def print_summary(rows, a, stopped):
    """The table at the end of a test. Returns the methods that passed every try."""
    print()
    print(f"END test{' (INCOMPLETE, interrupted)' if stopped else ''}. Summary:\n")
    print(f"  {'method'!s:<17}  {'result'!s:<8}  {'time'!s:>6}   {'detail'}")
    for key, title in GROUPS:
        mine = [row for row in rows if METHODS[row.method].group == key]
        if mine:
            print()
            print(f"  {title.split(':')[0].upper()}  (passed {sum((row.result == 'PASS' for row in mine))} / {len(mine)})")
        for row in mine:
            print(f"  {row.method!s:<17}  {row.result!s:<8}  {row.seconds:5.2f}s   {row.detail[:90]}")
    print()
    print(f"  passed {sum((row.result == 'PASS' for row in rows))} / {len(rows)}")
    good = [method for method in dict.fromkeys(row.method for row in rows) if all(row.result == "PASS" for row in rows if row.method == method)]
    if any(row.method == "plain-white" for row in rows) and "plain-white" not in good:
        print(f"  NOTE: {a.sni} itself did not get through on this address (plain-white). Decoys that show it cannot be trusted here; try another WHITELISTED_NAME")
    return good

def cmd_test(a):
    """test=, auto= and check=: run methods against the real server, print what passed, and (auto=) start the proxy."""
    names = methods_to_test(a)
    if not names:
        die("only=%r matches no method that %s" % (a.only, "auto= can use: it needs one that works in the proxy" if a.auto else "test mode can run"), "see the list: snimirage.py list")
    if any(METHODS[name].group != "host" for name in names):
        check_reach(a.ip, a.port)
    if any(METHODS[name].decoy for name in names):
        resolve_drop(a, a.test)
    elif a.drop == "auto":
        a.drop = "not used"
    print(f"START test: server {a.ip}:{a.port}{' via ' + IFACE if IFACE else ''}, real name {a.test}, whitelisted name {a.sni}, {f'ciphers {CIPHERS}, ' if CIPHERS else ''}{len(names)} method(s), uid {os.getuid()} (0 would be root), {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())} UTC", flush=True)
    rows = []
    memo = {"dead": set()}
    stopped = False
    try:
        for number, name in enumerate(names, 1):
            for attempt in range(a.tries):
                print()
                print(f"{f'[{number}/{len(names)}]'!s:<8} {name!s:<17} {first_sentence(name, a)}{f' (try {attempt + 1})' if a.tries > 1 else ''}", flush=True)
                result, detail, seconds = test_once(name, a)
                drop = a.drop if METHODS[name].decoy else ""
                if result != "PASS" and METHODS[name].decoy and not a.check:
                    better, tried = try_other_drops(name, a, memo)
                    if better:
                        result, detail, seconds, drop = better
                    else:
                        detail = f"with every drop method ({', '.join((droparg(x) for x in tried))}): {detail}"
                rows.append(types.SimpleNamespace(method=name, result=result, detail=detail, seconds=seconds, drop=drop))
                jlog({"type": "result", "mode": "test", "method": name, "server": f"{a.ip}:{a.httpport if METHODS[name].group == 'host' else a.port}", "name": a.test, "whitelisted": a.sni, "drop": drop, "ciphers": CIPHERS, "result": result, "detail": detail, "seconds": round(seconds, 3)})
            if a.auto and all(row.result == "PASS" for row in rows if row.method == name):
                break
    except KeyboardInterrupt:
        stopped = True
        print(f"stopped after {len(rows)} result(s)\n", flush=True)
    if a.check and rows:
        row = rows[0]
        port = a.httpport if METHODS[row.method].group == "host" else a.port
        print(f"CHECK {'ok' if row.result == 'PASS' else 'FAILED'}: {marg(row.method, a)} for {a.test} on {a.ip}:{port}{' with ' + droparg(row.drop) if row.drop else ''}: {row.detail}", flush=True)
        sys.exit(0 if row.result == "PASS" else 1)
    good = print_summary(rows, a, stopped)
    passed = sum(row.result == "PASS" for row in rows)
    if "plain" in good and not a.auto:
        print(f"  the unchanged ClientHello passes: {a.test} is not restricted on this address from here, so no method is needed")
    else:
        if "plain" in good:
            print(f"  the unchanged ClientHello passes: {a.test} is not restricted on this address from here; the proxy is started with method=plain so your client setup stays the same")
        usable = sorted((m for m in good if METHODS[m].proxy and (m != "plain" or a.auto)), key=lambda m: AUTO_ORDER.index(m) if m in AUTO_ORDER else len(AUTO_ORDER))
        if usable:
            best = usable[0]
            args = proxy_arguments(best, next((row.drop for row in rows if row.method == best and row.drop), ""), a)
            line = "python3 snimirage.py " + " ".join(shlex.quote(x) for x in args)
            if a.auto and not stopped:
                print()
                print(f"{best} passed. Starting the proxy now. Point your client at 127.0.0.1:{a.lport} and keep its SNI / serverName as {a.test}.\nTo start it directly next time:  {line}\n", flush=True)
                os.execv(sys.executable, [sys.executable, os.path.abspath(sys.argv[0])] + args)
            print(f"  next step, start the proxy with a method that passed:\n      {line}")
            if len(usable) > 1:
                print(f"  others that passed and work in the proxy: {', '.join(usable[1:])}")
        elif good:
            print(f"  only test-only methods passed ({', '.join(good)}): they change the name itself, so set that spelling as the SNI in your client")
    if passed:
        print("  a pass means the handshake and one small request got through. If your network only treats whitelisted names well, also compare a real download through the proxy; spoof-hello, spoof-get and spoof-post are the methods that show the middlebox a whitelisted name")
    if rows and not passed:
        print("  nothing passed: check the IP and the name with a client on an uncensored network first")
    sys.exit(130 if stopped else 0 if passed else 1)

def adjust_drop(a, shared, out):
    """A TTL decoy reached the server. Measure the hops again; after three in a row assume the network rewrites TTL and leave TTL for good."""
    if not shared.lock.acquire(False):
        return
    try:
        shared.reached += 1
        if shared.reached >= 3 and a.drop.startswith("ttl="):
            new = no_ttl()
            a.drop_measured = False
            out(f"a TTL-limited decoy got through {shared.reached} times in a row even after measuring again: this network may rewrite TTL. Switching to {droparg(new)} (was {droparg(a.drop)})")
        else:
            out("measuring the path again, because the decoy got through")
            ttl, hops, firewall_at, why = discover_ttl(a.ip, a.port, None)
            new = f"ttl={ttl}" if ttl else no_ttl()
            if new == a.drop and ttl and ttl > 2:
                new = f"ttl={ttl - 2}"
            out(f"{why} -> {droparg(new)} (was {droparg(a.drop)})")
        a.drop = new
    finally:
        shared.lock.release()

class Relay:
    """One client connection of the proxy: read the client's first bytes, send them to the server with the method, then copy bytes both ways."""

    def __init__(self, a, shared, client, number):
        self.a, self.shared, self.client, self.number = a, shared, client, number
        self.server = None
        self.rewrite = None
        self.stage = "waiting for the client's first bytes"
        self.started = time.time()
        self.total = 0
        self.record = {"type": "result", "mode": "proxy", "conn": number, "method": a.method, "server": f"{a.ip}:{a.port}", "drop": a.drop, "result": "no reply"}

    def out(self, msg):
        print(f"{ts()} [conn {self.number}] {msg}", flush=True)
        jlog({"type": "step", "conn": self.number, "msg": msg})

    def run(self):
        CTX.tag = {"conn": self.number}
        try:
            first = self.first_bytes()
            if first:
                self.open_server(first)
                self.copy()
        except Exception as e:
            self.failed(e)
        finally:
            self.record["bytes"] = self.total
            self.record["seconds"] = round(time.time() - self.started, 3)
            jlog(self.record)
            for s in (self.client, self.server):
                try:
                    s.close()
                except Exception:
                    pass

    def first_bytes(self):
        """What the client sends first: a whole TLS record when it starts one. Empty when it sends nothing."""
        c = self.client
        c.settimeout(10)
        try:
            first = c.recv(16384)
        except socket.timeout:
            first = b""
        if not first:
            self.record["result"] = "client sent nothing"
            self.out("the client connected and sent nothing within 10 s, or closed")
            return b""
        if select.select([c], [], [], 0.05)[0]:
            first += c.recv(16384)
        while first[:1] == b"\x16" and 5 <= len(first) < 5 + int.from_bytes(first[3:5], "big") and select.select([c], [], [], 1)[0]:
            more = c.recv(16384)
            if not more:
                break
            first += more
        return first

    def open_server(self, first):
        """Connect to the server and send the first bytes with the method."""
        a = self.a
        if a.method in ("host-abs", "host-port"):
            self.rewrite = abs_feed(a.sni, a.port if a.method == "host-port" else 0)
            self.out("first request line: %s" % first.split(b"\r\n", 1)[0].decode("latin1")[:90])
            first = self.rewrite(first)
            shown = first.split(b"\r\n", 1)[0] if a.method == "host-abs" else next((line for line in first.split(b"\r\n") if line.lower().startswith(b"host:")), b"")
            self.out(f"sent as:            {shown.decode('latin1')[:90]}")
        span = sni_span(first)
        self.record["name"] = first[span[0]:span[1]].decode("latin1") if span else ""
        self.record["first_bytes"] = len(first)
        if METHODS[a.method].group != "host":
            self.out("first %d bytes, SNI %s" % (len(first), self.record["name"] or "not found (not a TLS ClientHello, or the SNI is beyond the first read)"))
        self.stage = "while connecting"
        t1 = time.time()
        self.server = upstream(a.ip, a.port, a.method, a)
        self.connected = time.time()
        self.stage = "while sending the first bytes"
        first_flight(self.server, first, a.method, a)
        self.record["connect_ms"] = round((self.connected - t1) * 1000)
        self.record["method_ms"] = round((time.time() - self.connected) * 1000)
        for s in (self.client, self.server):
            s.settimeout(300)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            for option, value in ((socket.TCP_KEEPIDLE, 60), (socket.TCP_KEEPINTVL, 10), (socket.TCP_KEEPCNT, 3)):
                s.setsockopt(socket.IPPROTO_TCP, option, value)

    def copy(self):
        """Copy bytes both ways until both sides have closed."""
        live = [self.client, self.server]
        self.stage = "while relaying"
        while live:
            ready = select.select(live, [], [], 60 if len(live) == 1 else None)[0]
            if not ready:
                self.out(f"one side finished {60} s ago and the other is silent, closing ({self.total} bytes relayed)")
                return
            for s in ready:
                self.forward(s, live)
        self.out(f"closed by both sides, {self.total} bytes relayed in {time.time() - self.started:.1f} s")

    def forward(self, s, live):
        """Move what one side sent to the other side."""
        a, c, up = self.a, self.client, self.server
        who, other, other_name = ("client", up, "server") if s is c else ("server", c, "client")
        self.stage = f"while relaying (the {who} side of the proxy)"
        d = s.recv(65536)
        if not d:
            live.remove(s)
            if s is c and self.rewrite and self.rewrite.rest():
                self.stage = "while relaying (the server side of the proxy)"
                up.sendall(self.rewrite.rest(True))
            if live:
                self.out(f"the {who} sent FIN after {self.total} bytes; still relaying what the {other_name} sends")
                self.stage = f"while relaying (the {other_name} side of the proxy)"
                other.shutdown(socket.SHUT_WR)
            return
        if s is up and "reply_ms" not in self.record:
            self.shared.reached = 0
            self.record["reply_ms"] = round((time.time() - self.connected) * 1000)
            self.record["result"] = "ok"
            self.out(f"first reply from the server {self.record['reply_ms']} ms after the method started (connect {self.record['connect_ms']} ms, sending the method {self.record['method_ms']} ms){syn_data(up) if a.method == 'hide-syn' else ''}")
        self.total += len(d)
        self.stage = f"while relaying (the {other_name} side of the proxy)"
        skip = 6 if d[:6] == b"\x14\x03\x03\x00\x01\x01" else 0
        second_hello = s is c and a.method != "host-white" and "hello2" not in self.record and "reply_ms" in self.record and len(d) > skip + 5 and d[skip] == 0x16 and d[skip + 5] == 0x01
        if second_hello:
            self.record["hello2"] = True
            self.out("second ClientHello (%d bytes) after a HelloRetryRequest: %s" % (len(d) - skip, "Fast Open cannot cover it, it goes out as it is" if a.method == "hide-syn" else "the method is applied again"))
            up.sendall(d[:skip])
            first_flight(up, d[skip:], a.method, a)
            return
        other.sendall(self.rewrite(d) if s is c and self.rewrite else d)

    def failed(self, e):
        if isinstance(e, DecoyReached) and self.a.drop_measured:
            adjust_drop(self.a, self.shared, self.out)
        if isinstance(e, (ConnectionResetError, BrokenPipeError)) and "client side" in self.stage:
            self.record["result"] = "client reset"
            self.out(f"the client closed with a reset, {self.total} bytes relayed")
        else:
            result, why = explain(e, self.stage)
            self.record["result"] = result + ": " + why
            self.out(f"{result}: {why}")

def cmd_proxy(a):
    """The proxy: listen on 127.0.0.1 and hand every connection to a Relay."""
    if METHODS[a.method].group == "udp":
        return cmd_udp(a)
    check_reach(a.ip, a.port)
    if METHODS[a.method].decoy:
        resolve_drop(a, None)
    else:
        a.drop = "not used"
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind(("127.0.0.1", a.lport))
        listener.listen(64)
    except OSError as e:
        listener.close()
        die(f"cannot listen on 127.0.0.1:{a.lport}: {e.strerror or e}", "ports below 1024 need root; pick one above 1023 with lport=" if e.errno == errno.EACCES else "another program is using that port; pick a different one with lport=")
    host = METHODS[a.method].group == "host"
    print(f"START proxy: 127.0.0.1:{a.lport} -> {a.ip}:{a.port}, method {a.method} ({first_sentence(a.method, a)}), whitelisted name {a.sni}, uid {os.getuid()}", flush=True)
    print(f"  point your client at 127.0.0.1:{a.lport} and keep its {'Host header' if host else 'SNI / serverName'} as the real name. Stop with Ctrl+C.", flush=True)
    if a.method == "host-abs":
        print("  xray with xhttp over plain HTTP: set  xhttpSettings.extra.xmux.cMaxReuseTimes = 1  in the client, or an upload that starts right after another connection ends can stall", flush=True)
    shared = types.SimpleNamespace(lock=threading.Lock(), reached=0)
    count = 0
    try:
        while True:
            client, peer = listener.accept()
            count += 1
            threading.Thread(target=Relay(a, shared, client, count).run, daemon=True).start()
    except KeyboardInterrupt:
        print(f"END proxy: stopped, {count} connection(s) handled\n", flush=True)
        sys.exit(130)
    finally:
        listener.close()

def cmd_udp(a):
    kind = a.method[4:]
    if kind != 'plain':
        resolve_drop(a, None, udp=True)
    ls = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ls.bind(('127.0.0.1', a.lport))
    except OSError as e:
        ls.close()
        die(f"cannot listen on UDP 127.0.0.1:{a.lport}: {e.strerror or e}", 'another program is using that port; pick a different one with lport=')
    print(f"START udp proxy: 127.0.0.1:{a.lport} -> {a.ip}:{a.port}, method {a.method} ({first_sentence(a.method, a)}), whitelisted name {a.sni}, uid {os.getuid()}", flush=True)
    print(f"  point your QUIC / UDP client at 127.0.0.1:{a.lport} and keep its SNI / serverName as the real name. Stop with Ctrl+C.", flush=True)
    flows = {}
    back = {}
    count = 0

    def done(f, why):
        print('%s [flow %d] %s: %d datagram(s) up, %d down, %d bytes, lasted %.1f s%s' % (ts(), f[2], why, f[4], f[5], f[3], f[1] - f[6], f", last datagram from the server at {f[7] - f[6]:.1f} s" if f[5] else ', the server never answered'), flush=True)
        jlog({'type': 'result', 'mode': 'udp', 'flow': f[2], 'method': a.method, 'server': f"{a.ip}:{a.port}", 'drop': a.drop, 'bytes': f[3], 'datagrams_up': f[4], 'datagrams_down': f[5], 'seconds': round(f[1] - f[6], 3), 'result': 'ok' if f[5] else 'no reply'})
    try:
        while True:
            ready = select.select([ls] + list(back), [], [], 10)[0]
            now = time.time()
            for s in ready:
                try:
                    if s is ls:
                        d, addr = ls.recvfrom(65535)
                        f = flows.get(addr)
                        if f is None:
                            count += 1
                            up = mksock(socket.SOCK_DGRAM)
                            try:
                                up.connect((a.ip, a.port))
                            except OSError:
                                up.close()
                                count -= 1
                                raise
                            f = flows[addr] = [up, now, count, 0, 0, 0, now, now]
                            back[up] = addr
                            CTX.tag = {'flow': count}
                            print('%s [flow %d] new client port %d, first datagram %d bytes (%s)' % (ts(), count, addr[1], len(d), f"QUIC long header, version {d[1:5].hex()}" if len(d) > 5 and d[0] & 128 else 'not a QUIC long header'), flush=True)
                            if kind != 'plain':
                                decoy = quic_initial(a.sni) if kind == 'quic' else dns_query(a.sni) if kind == 'dns' else bytes.fromhex(a.decoy_hex) if kind == 'custom' else os.urandom(len(d))
                                old = up.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
                                dropper(up, a.drop, True, old)
                                try:
                                    up.send(decoy)
                                finally:
                                    dropper(up, a.drop, False, old)
                                say('decoy datagram sent first: %d bytes (%s), stopped by %s' % (len(decoy), 'QUIC Initial with SNI ' + a.sni if kind == 'quic' else 'DNS query for ' + a.sni if kind == 'dns' else kind, droparg(a.drop)))
                        f[0].send(d)
                        f[1] = now
                        f[3] += len(d)
                        f[4] += 1
                    else:
                        d = s.recv(65535)
                        addr = back[s]
                        ls.sendto(d, addr)
                        f = flows[addr]
                        f[1] = f[7] = now
                        f[3] += len(d)
                        f[5] += 1
                except OSError as e:
                    print(f"{ts()} [udp] {explain(e, 'while relaying')[1]}", flush=True)
            for addr, f in list(flows.items()):
                if now - f[1] > 120:
                    done(f, 'idle for 120 s, closed')
                    f[0].close()
                    del back[f[0]]
                    del flows[addr]
    except KeyboardInterrupt:
        for f in flows.values():
            done(f, 'open at stop')
        print(f"END udp proxy: stopped, {count} flow(s) handled\n", flush=True)
        sys.exit(130)
    finally:
        for s in [ls] + list(back):
            s.close()

def cmd_hops(a):
    print(f"START hops: server {a.ip}:{a.port}, probe SNI {a.test or '(none, middlebox distance not measured)'}, uid {os.getuid()}", flush=True)
    check_reach(a.ip, a.port)
    ttl, S, F, why = discover_ttl(a.ip, a.port, a.test)
    print(f"  hops to server (first TTL that completes a handshake): {S or 'unknown'}")
    print(f"  firewall reaction first seen at TTL: {F or 'none'}")
    print(f"  {why}")
    print(f"END hops: suggested option  {droparg(f'ttl={ttl}' if ttl else no_ttl())}")

def print_list():
    print(f"Methods by group. The middle column says where a method can be used: in the proxy, in test, or both.\nWHITELISTED_NAME is the name you give with sni= (default {DEFAULT['sni']}): one the firewall lets through.")
    for key, title in GROUPS:
        print()
        print("%s\n%s" % (title.split(": ")[0].upper() + ": " + title.split(": ", 1)[1], "  proxy mode only" if key == "udp" else f"  select the whole group in test with:  only={key}"))
        for m in METHODS.values():
            if m.group == key:
                print(f"  {m.name!s:<17} {'proxy+test' if m.proxy and m.test else 'proxy only' if m.proxy else 'test only'!s:<10} {m.text}")

def main():
    global VERBOSE, IFACE, CIPHERS, JSONLOG
    argv = sys.argv[1:]
    if argv and argv[0] in ("-h", "--help", "help", "h", "?"):
        print(help_text())
        sys.exit(0)
    if not argv:
        print(SHORT)
        sys.exit(2)
    a = parse(argv)
    if a.cmd == "list":
        return print_list()
    VERBOSE, IFACE, CIPHERS, JSONLOG = not a.quiet, a.iface, a.ciphers, a.log
    validate(a)
    jlog({"type": "start", "command": a.cmd, "options": {k: v for k, v in vars(a).items() if k != "cmd"}, "uid": os.getuid(), "python": sys.version.split()[0], "kernel": os.uname().release})

    def on_term(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_term)
    try:
        {"test": cmd_test, "proxy": cmd_proxy, "hops": cmd_hops}[a.cmd](a)
    except KeyboardInterrupt:
        print("stopped\n", flush=True)
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(1)
    except OSError as e:
        die(f"unexpected system error: {explain(e, '')[1]}", "run again without quiet=yes to see the last step before it")

main()

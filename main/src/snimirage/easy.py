import base64, binascii, ipaddress, json, os, re, shutil, signal, socket, ssl, subprocess, sys, time
from urllib.parse import parse_qsl, quote, unquote, urlsplit
from .args import DEFAULT
from .log import DIM, EXIT_BAD_USE, EXIT_FAILED, EXIT_INTERRUPTED, EXIT_OK, GREEN, die, jlog, paint, settings
from .proxy import LISTEN_ADDRESS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAVED = os.path.join(os.path.expanduser("~"), ".easy-mirage-link")
DECOY = "chatgpt.com"
SPOOF_METHODS = ("spoof-ClientHello", "spoof-get")
HIDE_METHODS = ("hide-record", "hide-split", "hide-urgent")
HOLD_SECONDS = 3
HOLD_TIMEOUT = 6
SPEED_HOST = "speed.cloudflare.com"
SPEED_BYTES = 1000000
SPEED_TIMEOUT = 10
SPEED_CHUNK = 65536
HOST_HEADER_TRANSPORTS = ("ws", "httpupgrade", "xhttp", "splithttp", "h2", "http")
TLS_KINDS = ("tls", "reality")
LISTENING, CONNECTION, PROBLEM = "LISTEN", "CONN", "ERROR"
MARK = "(mirage)"
LOG = "snimirage-log"
RED = "31"
NAME_SHAPE = r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?"
PASTE_HINT = "copy the whole link from your app (vless://, trojan:// or vmess://)"
USE_IP = "put the server or CDN IP in the link and keep the sni"
NO_TLS = ("this link has no TLS, so there is nothing to hide", "use a TLS or REALITY link")
USAGE = """easy-mirage - paste your config link, get a link that works

usage: python3 easy-mirage           asks for the link
       python3 easy-mirage 'LINK'    uses this link"""

def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False

def is_name(text):
    return bool(re.fullmatch(NAME_SHAPE, text)) and "." in text and not is_ip(text)

class Link:
    address, port, name, ip = "", 443, "", ""

    def __init__(self, text):
        self.text = text
        self.read()
        if not self.name:
            die("this link has no server name (sni)", "use a link with sni set")
        if ":" in self.address:
            die("the server address is IPv6", "use a link with an IPv4 address or a domain")
        self.ip = self.address if is_ip(self.address) else self.resolved()

    def resolved(self):
        try:
            ip = socket.gethostbyname(self.address)
        except OSError as e:
            die(f"can't find {self.address}: {e.strerror or e}", USE_IP)
        if not ipaddress.ip_address(ip).is_global:
            die(f"{self.address} gives a fake address here ({ip})", USE_IP)
        return ip

    def own_name(self):
        return "" if is_ip(self.address) else self.address

class UrlLink(Link):
    def read(self):
        try:
            self.parts = urlsplit(self.text)
            self.address, self.port = self.parts.hostname or "", self.parts.port or 443
        except ValueError:
            die("can't read this link", PASTE_HINT)
        if not self.address or "@" not in self.parts.netloc:
            die("this link has no server address", PASTE_HINT)
        self.query = dict(parse_qsl(self.parts.query, keep_blank_values=True))
        if self.query.get("security", "tls" if self.parts.scheme == "trojan" else "none") not in TLS_KINDS:
            die(*NO_TLS)
        self.name = self.query.get("sni") or self.query.get("host") or self.own_name()

    def local(self, port):
        parts, query, name = self.parts, self.parts.query, quote(self.name)
        for key, wanted in (("sni", True), ("host", self.query.get("type") in HOST_HEADER_TRANSPORTS)):
            if wanted and key not in self.query:
                query += f"{'&' if query else ''}{key}={name}"
            elif wanted and not self.query[key]:
                query = re.sub(rf"(^|&){key}=(&|$)", lambda m: f"{m.group(1)}{key}={name}{m.group(2)}", query, count=1)
        label = quote(f"{unquote(parts.fragment) or 'config'} {MARK}")
        return f"{parts.scheme}://{parts.netloc.rsplit('@', 1)[0]}@{LISTEN_ADDRESS}:{port}{parts.path}?{query}#{label}"

class VmessLink(Link):
    def read(self):
        try:
            raw = self.text.split("://", 1)[1].split("#")[0].strip()
            self.fields = json.loads(base64.b64decode(raw + "=" * (-len(raw) % 4)))
            self.address, self.port = str(self.fields["add"]), int(self.fields["port"])
        except (binascii.Error, ValueError, KeyError, TypeError, IndexError):
            die("can't read this vmess link", PASTE_HINT)
        if self.fields.get("tls") not in TLS_KINDS:
            die(*NO_TLS)
        self.name = self.fields.get("sni") or self.fields.get("host") or self.own_name()

    def local(self, port):
        new = dict(self.fields, add=LISTEN_ADDRESS, port=str(port), sni=self.name, ps=f"{self.fields.get('ps') or 'config'} {MARK}")
        if not new.get("host") and new.get("net") in HOST_HEADER_TRANSPORTS:
            new["host"] = self.name
        return "vmess://" + base64.b64encode(json.dumps(new, separators=(",", ":")).encode()).decode()

LINK_KINDS = {"vless": UrlLink, "trojan": UrlLink, "vmess": VmessLink}

def read_link(text):
    kind = LINK_KINDS.get(text.strip().split("://")[0].lower())
    if not kind:
        die("that's not a config link", PASTE_HINT)
    return kind(text.strip())

class Easy:
    def __init__(self, words):
        self.words = words
        self.port = DEFAULT["lport"]
        self.proc = None
        self.log = None

    def run(self):
        words = self.words
        if len(words) > 1 or words and words[0] in ("help", "-h", "--help"):
            print(USAGE)
            sys.exit(EXIT_OK if len(words) == 1 else EXIT_BAD_USE)
        link = read_link(words[0]) if words else self.ask()
        with open(os.open(SAVED, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(link.text)
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGHUP, self.stop)
        port = ["--port", str(link.port)] if link.port != DEFAULT["port"] else []
        while True:
            print(f"\n{link.name} ({link.ip}:{link.port})")
            ip, decoy = link.ip, self.white()
            if self.log is None:
                self.log = self.debug()
                settings.jsonlog = self.log
                jlog({"type": "easy", "python": sys.version.split()[0], "platform": sys.platform, "link": link.text.split("://")[0], "name": link.name, "server": f"{link.ip}:{link.port}"})
            print()
            for method in SPOOF_METHODS + HIDE_METHODS:
                print(f"trying {method}")
                jlog({"type": "easy", "trying": method, "sni": decoy})
                started, errors = self.attempt(["auto", link.name, "--only", method, "--ip", ip, "--sni", decoy, "--quiet"] + (["--log", self.log] if self.log else []) + port, link)
                if started:
                    print("\n" + "".join(errors) + paint(RED, "the tunnel stopped."))
                    sys.exit(EXIT_FAILED)
                if errors:
                    print(paint(RED, "not ok") + paint(DIM, f"  ({errors[0].split(': ', 1)[-1].split(' (')[0].strip()})"))
                    break
            every = f"./snimirage auto {link.name} --ip {ip} --sni {decoy}" + (f" --port {link.port}" if port else "")
            print(f"\nnothing worked with {ip} and {decoy}. try another sni, or every method yourself:\n  {every}")

    def white(self):
        while True:
            try:
                text = input(f"enter a white sni ({DECOY}): ").strip() or DECOY
            except EOFError:
                die("no sni given", "run it again and type a whitelisted sni")
            if is_name(text):
                return text
            print("that's a domain like chatgpt.com, not an ip. try again")

    def debug(self):
        while True:
            try:
                text = input("debug logging? no = 0, yes = 1 (default = 0): ").strip() or "0"
            except EOFError:
                text = "0"
            if text in ("0", "1"):
                if text == "1":
                    print(f"logging to {os.path.abspath(LOG)}")
                return os.path.abspath(LOG) if text == "1" else ""
            print("0 or 1")

    def ask(self):
        last = ""
        if os.path.exists(SAVED):
            with open(SAVED) as f:
                last = f.read().strip()
        while True:
            try:
                text = input("paste cloudflare fronted config here (vless://): ").strip() or last
            except EOFError:
                die("no link given", "run it again and paste your link")
            if text:
                try:
                    return read_link(text)
                except SystemExit:
                    pass
            print("\nthat didn't work, try again\n")

    def stop(self, signum, frame):
        raise KeyboardInterrupt

    def attempt(self, words, link):
        env = dict(os.environ, PYTHONPATH=ROOT, PYTHONUNBUFFERED="1")
        self.proc = subprocess.Popen([sys.executable, "-m", "snimirage"] + words, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        started, count, problem, errors, self.own = False, 0, False, [], 0
        self.step("testing it against the server")
        try:
            for line in self.proc.stdout:
                problem = line.startswith(PROBLEM) or problem and line.startswith(" ")
                if problem:
                    errors.append(line)
                elif started and line.startswith(CONNECTION):
                    count += 1
                    if count > self.own:
                        print(paint(DIM, f"\rconnections: {count - self.own}"), end="", flush=True)
                elif not started and line.startswith(LISTENING):
                    self.done("got through")
                    if not (self.holds(link.name) and self.speed()):
                        self.proc.terminate()
                        self.proc.wait()
                        print(paint(RED, "not ok"))
                        return False, []
                    started = True
                    print(paint(GREEN, "ok"))
                    self.ready(link.local(self.port))
            self.proc.wait()
            if not started:
                self.done("failed" if errors else "didn't get through")
                if not errors:
                    print(paint(RED, "not ok"))
        except KeyboardInterrupt:
            self.proc.terminate()
            self.proc.wait()
            print()
            sys.exit(EXIT_OK if started else EXIT_INTERRUPTED)
        return started, errors

    def step(self, text):
        self.at = text
        print(f"  {text} ... ", end="", flush=True)

    def done(self, result, color=""):
        print(paint(color, result) if color else result)
        jlog({"type": "easy", "step": self.at, "result": result})

    def bad(self, reason):
        self.done(reason, RED)
        return False

    def context(self):
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        context.set_alpn_protocols(["http/1.1"])
        return context

    def speed(self):
        head = f"Host: {SPEED_HOST}\r\nUser-Agent: curl/8.5\r\nConnection: close\r\n"
        upload = f"POST /__up HTTP/1.1\r\n{head}Content-Type: application/octet-stream\r\nContent-Length: {SPEED_BYTES}\r\n\r\n".encode() + bytes(SPEED_BYTES)
        for label, request in (("downloading", f"GET /__down?bytes={SPEED_BYTES} HTTP/1.1\r\n{head}\r\n".encode()), ("uploading", upload)):
            self.step(f"{label} 1 MB")
            answer, start = b"", time.monotonic()
            try:
                with socket.create_connection((LISTEN_ADDRESS, self.port), SPEED_TIMEOUT) as plain:
                    self.own += 1
                    with self.context().wrap_socket(plain, server_hostname=SPEED_HOST) as s:
                        for at in range(0, len(request), SPEED_CHUNK):
                            s.sendall(request[at:at + SPEED_CHUNK])
                            if time.monotonic() - start > SPEED_TIMEOUT:
                                raise TimeoutError
                        while chunk := s.recv(SPEED_CHUNK):
                            answer += chunk
                            if time.monotonic() - start > SPEED_TIMEOUT:
                                raise TimeoutError
            except ConnectionResetError:
                return self.bad("got a reset")
            except TimeoutError:
                return self.bad(f"stuck, gave up after {SPEED_TIMEOUT} s")
            except OSError:
                pass
            seconds = time.monotonic() - start
            if not (answer.startswith(b"HTTP/1.1 200") and len(answer) + len(request) > SPEED_BYTES):
                self.done("can't measure on this ip, skipping")
                return True
            self.done(f"{seconds:.1f} s = {SPEED_BYTES / 1e6 / seconds:.2f} MB/s")
        return True

    def holds(self, name):
        self.step(f"holding one connection for {HOLD_SECONDS} s")
        request = f"GET / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: curl/8.5\r\n\r\n".encode()
        try:
            with socket.create_connection((LISTEN_ADDRESS, self.port), HOLD_TIMEOUT) as plain, self.context().wrap_socket(plain, server_hostname=name) as s:
                self.own += 1
                try:
                    s.sendall(request)
                    first = s.recv(4096)
                except (TimeoutError, ConnectionResetError):
                    raise
                except OSError:
                    first = b""
                if first:
                    time.sleep(HOLD_SECONDS)
                    s.sendall(request)
                    if not s.recv(4096):
                        return self.bad("it got closed")
        except ConnectionResetError:
            return self.bad("got a reset")
        except TimeoutError:
            return self.bad("no answer")
        except OSError:
            return self.bad("dropped")
        self.done("still up")
        return True

    def ready(self, link):
        print(f"use this:\n{link}")
        if shutil.which("termux-clipboard-set"):
            try:
                if subprocess.run(["termux-clipboard-set"], input=link.encode(), timeout=5).returncode == 0:
                    print("copied to your clipboard")
            except (OSError, subprocess.SubprocessError):
                pass
        print(f"listening on {LISTEN_ADDRESS}:{self.port}")
        if sys.platform == "android" or "com.termux" in os.environ.get("PREFIX", ""):
            print("android: take termux out of your vpn app or it won't connect")
        print("ctrl+c to stop\n", flush=True)

def main():
    try:
        Easy(sys.argv[1:]).run()
    except KeyboardInterrupt:
        print()
        sys.exit(EXIT_INTERRUPTED)

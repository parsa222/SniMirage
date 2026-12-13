import base64, binascii, ipaddress, json, os, re, shutil, signal, socket, ssl, subprocess, sys, time
from urllib.parse import parse_qsl, quote, unquote, urlsplit
from .args import DEFAULT
from .log import BOLD_CYAN, BOLD_GREEN, BOLD_RED, DIM, EXIT_BAD_USE, EXIT_FAILED, EXIT_INTERRUPTED, EXIT_OK, die, paint
from .proxy import LISTEN_ADDRESS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAVED = os.path.join(os.path.expanduser("~"), ".easy-mirage-link")
DECOYS = ("chatgpt.com", "chat.openai.com", "hcaptcha.com")
SPARE_IPS = ("104.18.32.47", "172.64.155.209")
SPOOF_METHODS = ("spoof-ClientHello", "spoof-get")
HIDE_METHODS = ("hide-record", "hide-split", "hide-urgent")
HOLD_SECONDS = 3
HOLD_TIMEOUT = 6
HOST_HEADER_TRANSPORTS = ("ws", "httpupgrade", "xhttp", "splithttp", "h2", "http")
TLS_KINDS = ("tls", "reality")
LISTENING, CONNECTION, PROBLEM = "LISTEN", "CONN", "ERROR"
MARK = "(mirage)"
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

    def run(self):
        words = self.words
        if len(words) > 1 or words and words[0] in ("help", "-h", "--help"):
            print(USAGE)
            sys.exit(EXIT_OK if len(words) == 1 else EXIT_BAD_USE)
        link = read_link(words[0]) if words else self.ask()
        with open(os.open(SAVED, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(link.text)
        print(f"\n{link.name} ({link.ip}:{link.port})\n", flush=True)
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGHUP, self.stop)
        port = ["--port", str(link.port)] if link.port != DEFAULT["port"] else []
        for ip in dict.fromkeys((link.ip,) + SPARE_IPS):
            plans = [(method, decoy) for decoy in DECOYS for method in SPOOF_METHODS] + [(method, "") for method in HIDE_METHODS]
            for method, decoy in plans:
                shown = " ".join(x for x in (method, decoy, f"via {ip}" if ip != link.ip else "") if x)
                print(f"trying {shown} ", end="", flush=True)
                words = ["auto", link.name, "--only", method, "--ip", ip, "--sni", decoy or DECOYS[0], "--quiet"] + port
                started, errors = self.attempt(words, link)
                if started:
                    print("\n" + "".join(errors) + paint(BOLD_RED, "The tunnel stopped."))
                    sys.exit(EXIT_FAILED)
                if errors:
                    print(paint(BOLD_RED, "no") + paint(DIM, f"  ({errors[0].split(': ', 1)[-1].split(' (')[0].strip()})"))
                    break
        every = f"./snimirage auto {link.name} --ip {link.ip}" + (f" --port {link.port}" if port else "")
        print(f"\n{paint(BOLD_RED, 'Nothing worked here.')} To try every method:\n  {every}")
        sys.exit(EXIT_FAILED)

    def ask(self):
        last = ""
        if os.path.exists(SAVED):
            with open(SAVED) as f:
                last = f.read().strip()
        while True:
            print(paint(BOLD_CYAN, "Paste your config link and press Enter.") + ("\nOr just press Enter to reuse the last one." if last else ""))
            try:
                text = input("> ").strip() or last
            except EOFError:
                die("no link given", "run it again and paste your link")
            if text:
                try:
                    return read_link(text)
                except SystemExit:
                    pass
            print("\nTry again.\n")

    def stop(self, signum, frame):
        raise KeyboardInterrupt

    def attempt(self, words, link):
        env = dict(os.environ, PYTHONPATH=ROOT, PYTHONUNBUFFERED="1")
        self.proc = subprocess.Popen([sys.executable, "-m", "snimirage"] + words, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        started, count, problem, errors = False, 0, False, []
        try:
            for line in self.proc.stdout:
                problem = line.startswith(PROBLEM) or problem and line.startswith(" ")
                if problem:
                    errors.append(line)
                elif started and line.startswith(CONNECTION):
                    count += 1
                    print(paint(DIM, f"\rconnections: {count}"), end="", flush=True)
                elif not started and line.startswith(LISTENING):
                    if not self.holds(link.name):
                        self.proc.terminate()
                        self.proc.wait()
                        print(paint(BOLD_RED, "drops"))
                        return False, []
                    started = True
                    print(paint(BOLD_GREEN, "works"))
                    self.ready(link.local(self.port))
            self.proc.wait()
            if not started and not errors:
                print(paint(BOLD_RED, "no"))
        except KeyboardInterrupt:
            self.proc.terminate()
            self.proc.wait()
            print()
            sys.exit(EXIT_OK if started else EXIT_INTERRUPTED)
        return started, errors

    def holds(self, name):
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        context.set_alpn_protocols(["http/1.1"])
        request = f"GET / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: curl/8.5\r\n\r\n".encode()
        try:
            with socket.create_connection((LISTEN_ADDRESS, self.port), HOLD_TIMEOUT) as plain, context.wrap_socket(plain, server_hostname=name) as s:
                try:
                    s.sendall(request)
                    if not s.recv(4096):
                        return True
                except TimeoutError:
                    return False
                except OSError:
                    return True
                time.sleep(HOLD_SECONDS)
                s.sendall(request)
                return bool(s.recv(4096))
        except OSError:
            return False

    def ready(self, link):
        print(f"\n{paint(BOLD_GREEN, 'READY.')} Add this link to your app and connect:\n\n{paint('1', link)}\n")
        if shutil.which("termux-clipboard-set"):
            try:
                if subprocess.run(["termux-clipboard-set"], input=link.encode(), timeout=5).returncode == 0:
                    print("Copied to your clipboard.")
            except (OSError, subprocess.SubprocessError):
                pass
        print("Keep this open. Ctrl+C to stop.")
        if sys.platform == "android" or "com.termux" in os.environ.get("PREFIX", ""):
            print(paint(BOLD_CYAN, "Android:") + " exclude Termux from your VPN app, or it won't connect.")
        print(flush=True)

def main():
    Easy(sys.argv[1:]).run()

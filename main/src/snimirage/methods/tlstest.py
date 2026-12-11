import os, socket, ssl, time
from ..log import BLOCKED, ERROR, PASS, clock, gap, say, start_clock
from ..net import CLOSED, CONNECTING, explain
from ..tls import make_hello, records_summary, sni_span
from ..drop import show_kernel, show_last_send

RECV_BYTES = 16384
ANSWER_READ_BYTES = 65536
ANSWER_LIMIT = 2000000
UPLOAD_PIECE = 16384
SHOWN_STATUS = 40
LINE_END = b"\r\n"
HEAD_END = b"\r\n\r\n"

def http_complete(response, until_close=False):
    head, separator, body = response.partition(HEAD_END)
    if not separator:
        return False
    lines = head.lower().split(LINE_END)
    if any(line.startswith(b"transfer-encoding:") and b"chunked" in line for line in lines):
        return body.endswith(b"0" + HEAD_END)
    length = next((line.split(b":", 1)[1].strip() for line in lines if line.startswith(b"content-length:")), b"")
    if not length.isdigit():
        return not until_close
    return len(body) >= int(length)

class TlsTest:
    def __init__(self, method, a):
        self.method, self.a = method, a
        self.host = a.sni if method.white else a.test
        self.verify = not a.insecure and not method.white
        self.sock = None
        self.stage = CONNECTING

    def run(self):
        m, a = self.method, self.a
        start_clock(method=m.name)
        name = m.real_name(a.test, a)
        self.tls, self.incoming, self.outgoing, hello = make_hello(name, self.verify)
        span = sni_span(hello)
        started = time.time()
        say("BUILD", f"hello sni={name} len={len(hello)} sni_at={f'{span[0] + 1}..{span[1]}' if span else '?'}")
        try:
            result, detail = self.exchange(hello)
        except Exception as e:
            result, detail = explain(e, self.stage)
            if self.sock is not None:
                show_kernel(self.sock)
                detail += m.result_note(self.sock)
        finally:
            if self.sock is not None:
                self.sock.close()
        return (result, detail, time.time() - started)

    def exchange(self, hello):
        m, a = self.method, self.a
        gap()
        self.sock = m.connect(a.ip, a.port, a)
        start_clock()
        m.show_connected(self.sock, a.ip, a.port, a, 0.0)
        gap()
        self.stage = "while sending the ClientHello"
        m.send_first(self.sock, hello, a)
        self.stage = "right after the ClientHello"
        gap()
        self.handshake()
        self.stage = "after the TLS handshake"
        if not self.certificate_ok():
            return (ERROR, f"the server's certificate does not cover {a.test} (wrong IP for this name?); use --insecure to ignore")
        self.flush()
        gap()
        self.request()
        return self.answer()

    def flush(self):
        data = self.outgoing.read()
        if data:
            at = clock()
            self.sock.sendall(data)
            show_last_send(self.sock, at, len(data), records_summary(data))

    def pump(self):
        self.flush()
        data = self.sock.recv(RECV_BYTES)
        if not data:
            raise ConnectionError(CLOSED)
        self.incoming.write(data)

    def handshake(self):
        while True:
            try:
                self.tls.do_handshake()
                return
            except ssl.SSLWantReadError:
                self.pump()

    def certificate_ok(self):
        m, a, tls = self.method, self.a, self.tls
        cert_names = [value.lower() for kind, value in (tls.getpeercert() or {}).get("subjectAltName", ())]
        low = self.host.lower()
        covered = any(n == low or (n.startswith("*.") and low.split(".", 1)[-1] == n[2:]) for n in cert_names)
        certificate = "not checked" if m.white else "not verified (--insecure)" if a.insecure else f"ok, covers {a.test}" if covered else f"chain valid, does NOT cover {a.test}"
        say("TLS", f"{tls.version()} {tls.cipher()[0]} cert={certificate}", at=clock())
        show_kernel(self.sock)
        return covered or not self.verify

    def write(self, data, shown=True):
        self.tls.write(data)
        sealed = self.outgoing.read()
        at = clock()
        self.sock.sendall(sealed)
        if shown:
            show_last_send(self.sock, at, len(sealed), records_summary(sealed))
        return len(sealed)

    def request(self):
        a = self.a
        body = os.urandom(a.upload * 1024)
        common = b" HTTP/1.1\r\nHost: " + self.host.encode() + b"\r\nUser-Agent: " + a.useragent.encode("latin1", "replace") + b"\r\nConnection: close\r\n"
        if not body:
            head = b"GET " + a.path.encode() + common + LINE_END
            say("HTTP", f"GET {a.path} HTTP/1.1, Host {self.host}, {len(head)} bytes before encryption", at=clock())
            self.write(head)
            return
        self.stage = f"while uploading {a.upload} KB (the handshake passed; a stall here looks like an upload throttle)"
        sent_at = time.time()
        head = b"POST " + a.path.encode() + common + f"Content-Type: application/octet-stream\r\nContent-Length: {len(body)}\r\n\r\n".encode()
        say("HTTP", f"POST {a.path} HTTP/1.1, Host {self.host}, Content-Length {len(body)}, {len(head)} bytes before encryption", at=clock())
        self.write(head)
        body_at = clock()
        pieces = range(0, len(body), UPLOAD_PIECE)
        sealed = sum(self.write(body[k:k + UPLOAD_PIECE], False) for k in pieces)
        show_last_send(self.sock, body_at, sealed, "TLS application data, the POST body", call=f"{len(pieces)} x send(fd {self.sock.fileno()}) = {sealed} in all")
        say("HTTP", f"POST body {a.upload} KB sent in {time.time() - sent_at:.2f} s", at=clock())

    def answer(self):
        m, a = self.method, self.a
        answer = b""
        self.stage = "after the TLS handshake, before any answer"
        asked_at = time.time()
        stalled = ""
        try:
            while len(answer) < ANSWER_LIMIT:
                try:
                    data = self.tls.read(ANSWER_READ_BYTES)
                except ssl.SSLWantReadError:
                    self.pump()
                    continue
                if not data:
                    break
                answer += data
                if LINE_END in answer:
                    self.stage = f"after {len(answer)} bytes of the answer"
                if http_complete(answer, until_close=True):
                    break
        except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
            pass
        except ConnectionError as e:
            if str(e) != CLOSED or LINE_END not in answer:
                raise
        except socket.timeout:
            if LINE_END not in answer:
                raise
            stalled = f"then nothing more for {int(self.sock.gettimeout())} s"
        if LINE_END not in answer:
            raise ConnectionError(CLOSED)
        status = answer.split(LINE_END)[0][:SHOWN_STATUS].decode("latin1")
        say("HTTP", f"{status}, {len(answer)} bytes{f', {stalled}' if stalled else ''}", at=clock())
        if stalled:
            return (BLOCKED, f"{status} and {len(answer)} bytes of the answer arrived, {stalled}: looks like a throttle after the first packets")
        note = f"{a.sni} passes on this address: " if m.white else ""
        uploaded = f", after a {a.upload} KB upload" if a.upload else ""
        return (PASS, f"{note}{status}, {len(answer)} bytes in {time.time() - asked_at:.2f} s{uploaded}{m.result_note(self.sock)}")

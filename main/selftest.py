#!/usr/bin/env python3
"""Offline checks for snimirage. Run: python3 selftest.py   (not needed to use the tool; it reads the modules in src/)"""
import importlib, os, signal, socket, struct, subprocess, sys, time

source = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'src')
sys.path.insert(0, source)
for module in ('log', 'net', 'tls', 'quic', 'drop', 'methods.shapes', 'methods.tlstest', 'methods.base', 'methods.plain', 'methods.hide', 'methods.spoof', 'methods.host', 'methods.udp', 'methods', 'args', 'test', 'proxy', 'cli'):
    globals().update({k: v for k, v in vars(importlib.import_module('snimirage.' + module)).items() if not k.startswith('__')})

def quic_open(pkt):
    dcid = pkt[6:14]
    key, iv, hp = quic_keys(dcid)
    mask = aes_block(aes_keys(hp), pkt[30:46])
    head = bytes([pkt[0] ^ mask[0] & 15]) + pkt[1:26] + bytes((x ^ y for x, y in zip(pkt[26:30], mask[1:5])))
    return gcm(key, iv, pkt[30:-16], head)[:len(pkt) - 46]

def cmd_selftest(a):
    if not __debug__:
        die('selftest checks nothing under python -O, because -O removes every assert', 'run it without -O')
    settings.verbose = False
    obj, i, o, h = make_hello('example.org')
    sp = sni_span(h)
    assert h[sp[0]:sp[1]] == b'example.org', 'SNI parser'
    mid, where = cut_point(h)
    assert sp[0] < mid < sp[1] and where == 'inside the SNI'
    lc = cut_list(h, 'labels')
    assert len(lc) == 1 and sp[0] < lc[0] < sp[0] + len('example') and cut_list(make_hello('localhost')[3], 'labels') == [], 'labels cut'
    r = tls_record_split(h, mid)
    l1 = int.from_bytes(r[3:5], 'big')
    assert r[5:5 + l1] + r[10 + l1:] == h[5:], 'record split keeps the handshake bytes'
    for cuts in ([mid], [sp[0] + 1, sp[1] - 1]):
        framed, ends, p = tls_record_split(h, cuts), [], 0
        while p < len(framed):
            p += 5 + int.from_bytes(framed[p + 3:p + 5], 'big')
            ends.append(p)
        assert record_ends(h, cuts) == ends, 'record ends %s, the framed records end at %s' % (record_ends(h, cuts), ends)
    assert sni_span(h[:sp[0] + 3]) is None, 'truncated SNI must not parse'
    http = b'GET / HTTP/1.1\r\nHost: blocked.example\r\nAccept: */*\r\n\r\n'
    m, w = cut_point(http)
    assert w == 'inside the Host header' and http.index(b'blocked') < m < http.index(b'\r\nAccept'), 'HTTP cut'
    assert tls_record_split(http, m) is None and tls_record_split(h, 2) is None and (cut_point(b'x')[0] == 1), 'non-TLS input is refused, tiny input is safe'
    assert server_hops('127.0.0.1', 9) is None, 'closed port must give no hop count'
    a.decoy_hex = '5349502f322e300d0a'
    shapes = {m.name: m.shape for m in METHODS.values() if isinstance(m, ShapeDecoy)}
    assert len(shapes) == 13, 'every shape decoy is checked'
    assert b'\r\nUpgrade: websocket\r\n' in shapes['spoof-ws'].build(300, a) and shapes['spoof-ws'].build(300, a).startswith(b'GET / HTTP/1.1\r\nHost: hcaptcha.com\r\n'), 'WebSocket decoy'
    assert shapes['noise-h2'].build(33, a) == b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + bytes.fromhex('000000040000000000') and b'\r\nUpgrade: connect-udp\r\n' in shapes['spoof-masque'].build(300, a) and shapes['spoof-masque'].build(300, a).endswith(b'\r\n\r\n'), 'HTTP/2 and MASQUE decoys'
    assert h2_status(bytes([0x4e, 0x82, 0x64, 0x02])) == '302' and h2_status(bytes([0x88])) == '200' and h2_answer(h2_frame(1, 4, 1, bytes([0x88])) + h2_frame(0, 1, 1, b'hello')) == ('200', 5, True, '') and h2_answer(h2_frame(7, 0, 0, bytes(7) + b'\x0b')) == ('', 0, False, 'GOAWAY error 11'), 'HTTP/2 answer parser'
    base = ['test', 'a.example', '--ip', '192.0.2.1']
    quick, everything, tried = (methods_to_test(parse(base + more)) for more in ([], ['--all'], ['--only', 'noise-ssh']))
    assert [m.name for m in quick] == [name for name in METHODS if name in QUICK] and len(everything) > len(quick) and [m.name for m in tried] == ['noise-ssh'], 'the quick list is the default, --all and --only widen it'
    order = [m.name for m in methods_to_test(parse(['auto'] + base[1:]))]
    assert order[-1] == 'plain' and set(order[:len(QUICK) - 2]) <= set(QUICK) and not set(order[len(QUICK) - 2:-1]) & set(QUICK), 'auto tries the quick list first, plain last'
    band = parse(base + ['--drop', 'postttlbreak_method2', '--ttl', '9']).drop
    assert band.ttl == 9 and band.band == 13 and band.option == '--drop PostTTLBreak_Method2 --ttl 9' and parse(base + ['--drop', 'PostTTLBreak_Method1']).drop.ramp, 'the two PostTTLBreak drops'
    assert max(len(line) for line in help_text().split('\n')) <= 75 and max(len(line) for line in SHORT.split('\n')) <= 75, 'the manual and the short usage fit 75 columns'
    head = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
    assert http_complete(head + b'2\r\nok\r\n0\r\nX-Trailer: 1\r\n\r\n') and http_complete(head + b'0;x=1\r\n\r\n') and not http_complete(head + b'2\r\nok\r\n'), 'chunked end with trailers and extensions'
    assert http_complete(b'HTTP/1.1 304 Not Modified\r\nContent-Length: 500\r\n\r\n') and not http_complete(b'HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort') and LowBandTtl(253).band == 255, 'answers with no body, a cut answer, the band limit'
    assert h2_answer(h2_frame(7, 0, 0, bytes(8))) == ('', 0, False, '') and parse(base + ['--only', 'Spoof-ClientHello,HIDE-RECORD']).only == 'spoof-ClientHello,hide-record', 'graceful GOAWAY, method names in any case'
    assert STUN().build(20, a)[:8] == bytes.fromhex('000100002112a442') and STUN().data != STUN().data and len(STUN().build(300, a)) == 300, 'STUN decoy'
    for name, shape in shapes.items():
        for n in (1, 9, 23, 300, 1200):
            assert len(shape.build(n, a)) == n, 'decoy length %s %d' % (name, n)
    assert shapes['noise-ssh'].build(23, a) == SSH.data and shapes['noise-custom'].build(9, a) == b'SIP/2.0\r\n' and shapes['spoof-get'].build(300, a).startswith(b'GET / HTTP/1.1\r\nHost: hcaptcha.com')
    assert shapes['spoof-post'].build(300, a).startswith(b'POST /api HTTP/1.1\r\nHost: hcaptcha.com') and shapes['spoof-get'].build(300, a).endswith(b'aaaa\r\n\r\n')
    assert sni_span(shapes['spoof-tls'].build(1200, a)) is not None and sni_span(b'SSH-2.0-x') is None
    assert [m.name for m in selected_by('noise')] == [name for name in METHODS if name.startswith('noise-')] and not selected_by('') and [m.name for m in selected_by('plain')] == ['plain'], 'the words --only takes'
    for n in (1, 5, 6, 12, 13, 14, 40, 90):
        dn = host_decoy(n, 'hcaptcha.com')
        assert len(dn) == n and dn.endswith(b'hcaptcha.com') == (n == 12 or 14 <= n <= 76) and all((c == 46 or 97 <= c <= 122 for c in dn)), 'decoy name for length %d' % n
    hs = sni_span(h)
    gl = h[:hs[0]] + host_decoy(hs[1] - hs[0], 'a.io') + h[hs[1]:]
    assert len(gl) == len(h) and sni_span(gl) == hs and gl[hs[0]:hs[1]].endswith(b'.a.io'), 'ClientHello with the decoy name still parses'
    assert aes_block(aes_keys(bytes(range(16))), bytes.fromhex('00112233445566778899aabbccddeeff')).hex() == '69c4e0d86a7b0430d8cdb78070b4c55a', 'AES-128 (FIPS 197 vector)'
    assert gcm(bytes(16), bytes(12), bytes(16), b'').hex() == '0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf', 'AES-GCM (NIST vector)'
    assert [k.hex() for k in quic_keys(bytes.fromhex('8394c8f03e515708'))] == ['1f369613dd76d5467730efcbe3b1a22d', 'fa044b2f42a3fd3b46fb255c', '9f50449e04a0e810283a1e9933adedd2'], 'QUIC Initial keys (RFC 9001 appendix A)'
    assert dns_query('hcaptcha.com')[2:] == bytes.fromhex('01000001000000000000') + b'\x08hcaptcha\x03com\x00\x00\x01\x00\x01', 'DNS query builder'
    qi = quic_initial('hcaptcha.com')
    qp = quic_open(qi)
    assert len(qi) == 1200 and qi[0] & 240 == 192 and (qp[:2] == b'\x06\x00') and (b'hcaptcha.com' in qp) and (b'\x02h3' in qp), 'QUIC Initial decoy decrypts to a ClientHello for the whitelisted name'

    def refused_args(*words):
        err = sys.stderr
        sys.stderr = open(os.devnull, 'w')
        try:
            validate(parse(list(words)))
            return False
        except SystemExit:
            return True
        finally:
            sys.stderr.close()
            sys.stderr = err
    p = parse(['proxy', '--ip', '192.0.2.1', '--method', 'noise-ssh', '--drop', 'md5', '--lport=9'])
    assert (p.cmd, p.method, p.drop.key, p.drop.option, p.lport) == ('proxy', 'noise-ssh', 'md5', '--drop md5', 9), 'argument parser, proxy'
    p = parse(['auto', 'a.example', '--ip', '192.0.2.1', '--ttl', '7', '--noise', '0x414243'])
    assert (p.cmd, p.auto, p.test, p.drop.key, p.drop.option, p.drop.ttl, p.decoy_hex) == ('test', True, 'a.example', 'ttl=7', '--drop ttl --ttl 7', 7, '414243'), 'argument parser, auto'
    p = parse(['proxy', '--ip', '192.0.2.1', '--noise', 'A\\r\\n'])
    assert (p.method, p.decoy_hex, p.drop.auto, str(p.drop)) == ('noise-custom', '410d0a', True, 'auto'), 'argument parser, text noise'
    assert TtlDrop(7) == TtlDrop(7) and TtlDrop(7) != TtlDrop(8) and Md5Drop() in [NoopDrop(), Md5Drop()] and Md5Drop().tcp_only and not NoopDrop().tcp_only, 'drop methods compare by what they do'
    assert parse(['hops', '--ip', '192.0.2.1']).cmd == 'hops' and parse(['hops', 'a.example', '--ip', '192.0.2.1']).test == 'a.example', 'argument parser, hops'
    assert parse(['proxy', '--ip', '192.0.2.1', '--method', 'abs-host', '--port', '80']).method == 'host-abs' and parse(['test', 'a.example', '--ip', '192.0.2.1', '--quiet']).quiet, 'argument parser, old method name and a flag'
    ip = ['--ip', '192.0.2.1']
    for bad in (['192.0.2.1'], ['ip=192.0.2.1'], ['proxy', '192.0.2.1'], ['proxy'] + ip + ['--x', '1'], ['proxy'] + ip + ip, ['proxy'] + ip + ['--port'], ['proxy'] + ip + ['--port='], ['proxy', '--sni', 'a.com'],
                ['proxy'] + ip + ['--port', '²'], ['proxy'] + ip + ['--drop', 'noop', '--ttl', '5'], ['proxy'] + ip + ['--only', 'plain'], ['test', 'a.com'] + ip + ['--method', 'hide-split'], ['test'] + ip,
                ['proxy'] + ip + ['--noise', 'x', '--method', 'spoof-get'], ['proxy'] + ip + ['--method', 'noise-custom'], ['proxy'] + ip + ['--method', 'swap-get'], ['proxy'] + ip + ['--quiet=yes'],
                ['hops'] + ip + ['--lport', '5'], ['check', 'a.com'] + ip + ['--lport', '5']):
        assert refused_args(*bad), 'bad arguments accepted: %s' % ' '.join(bad)
    base = make_hello('blocked-name.example')[3]
    sp0 = sni_span(base)
    empty_sid = base[:43] + b'\x00' + base[44 + base[43]:]
    empty_sid = empty_sid[:3] + struct.pack('!H', len(empty_sid) - 5) + b'\x01' + (len(empty_sid) - 9).to_bytes(3, 'big') + empty_sid[9:]
    assert sni_span(empty_sid) and fake_sni_decoy(empty_sid, sni_span(empty_sid), 'a-longer-allowed-name.example')[0] is None and (fake_sni_decoy(empty_sid, sni_span(empty_sid), 'x.io')[0] is not None), 'spoof-sni decoy with an empty session id'
    assert sni_span(tls_record_split(base, (sp0[0] + sp0[1]) // 2)) is None and tls_record_split(base[:200], 100) is None, 'a ClientHello spread over records has no single name; a truncated record is not split'
    for w in ('blocked-name.exampl', 'blocked-name.examp', 'blocked-name.exam', 'a.io', 'hcaptcha.com', 'a-much-longer-allowed-name.example.org'):
        h = make_hello('blocked-name.example')[3]
        sp = sni_span(h)
        d, how = fake_sni_decoy(h, sp, w)
        full = d + h[sp[1]:]
        sp2 = sni_span(full)
        assert len(d) == sp[1] and sp2 and (full[sp2[0]:sp2[1]] == w.encode()) and (int.from_bytes(full[3:5], 'big') == len(full) - 5), 'spoof-sni decoy for %s: %s' % (w, how)

    assert elapsed(0.030442) == '0.030442 s' and elapsed(0) == '0.000000 s' and elapsed(12.5) == '12.500000 s', 'elapsed-time helper'
    line = packet_line(packet(('192.0.2.7', 22696), ('104.18.37.228', 443), 0, 1200, 17, 'HTTP GET, Host WHITELISTED_DOMAIN'))
    assert line == 'IP 192.0.2.7:22696 > 104.18.37.228:443: Flags [P.], seq 1:1201, ack 1, length 1200, ttl 17: HTTP GET, Host WHITELISTED_DOMAIN', 'packet line: %s' % line
    line = packet_line(packet(('192.0.2.7', 1), ('104.18.37.228', 443), 161, 163, 64, 'urgent byte', 2454, 'P.U', 2, 'options [md5]', 'note'))
    assert line == 'IP 192.0.2.7:1 > 104.18.37.228:443: Flags [P.U], seq 162:164, ack 2454, urg 2, length 2, ttl 64, options [md5]: urgent byte; note', 'packet line with urg and options: %s' % line
    line = packet_line(datagram(('192.0.2.7', 5), ('104.18.37.228', 443), 1200, 11, 'decoy, QUIC Initial'))
    assert line == 'IP 192.0.2.7:5 > 104.18.37.228:443: UDP, length 1200, ttl 11: decoy, QUIC Initial', 'datagram line: %s' % line
    assert seen_as(h) == 'ClientHello, SNI blocked-name.example' and seen_as(http) == 'HTTP GET, Host blocked.example' and seen_as(b'\r\n' + http).startswith('empty line, HTTP GET') and kind(h) == 'ClientHello', 'payload names'
    assert records_summary(tls_record_split(h, 100)) == 'TLS records: handshake 95, handshake %d' % (len(h) - 100) and records_summary(b'xyz') == '3 bytes', 'TLS record list'
    assert forged('http://10.10.34.35:80') and forged('http://192.168.1.1/x') and (not forged('https://example.com/')) and (not forged('')) and (not forged('http://104.18.32.47/')), 'forged block page'
    assert explain(ConnectionResetError(), 'x')[0] == 'BLOCKED' and explain(ConnectionRefusedError(), 'x')[0] == 'ERROR' and (explain(socket.timeout(), 'while connecting')[0] == 'BLOCKED')
    ok = ['proxy', '--ip', '192.0.2.1']
    assert not refused_args(*ok) and not refused_args(*ok, '--method', 'host-abs', '--port', '80') and not refused_args('test', 'xn--a-b.example_1.com', *ip), 'good arguments refused'
    assert not refused_args('proxy', '--ip', '192.0.2.1', '--method', 'hide-split', '--cut', 'labels'), 'the labels cut word is refused'
    for bad in (['proxy', '--ip', 'example.com'], ['proxy', '--ip', '2001:db8::1'], ok + ['--port', '0'], ok + ['--ttl', '0'], ok + ['--drop', 'x'], ok + ['--sni', '1.2.3.4'],
                ['test', 'a..b.com'] + ip, ['test', 'a.com.'] + ip, ['test', 'x' * 64 + '.com'] + ip, ['test', 'has space.com'] + ip, ok + ['--noise', '0xzz'], ok + ['--method', 'nope'],
                ok + ['--method', 'name-case'], ok + ['--method', 'udp-custom'], ok + ['--mss', '10'], ok + ['--lead', '0'], ok + ['--method', 'host-abs'], ok + ['--method', 'host-white'],
                ['test', 'a.com'] + ip + ['--path', 'x'], ok + ['--method', 'udp-dns', '--drop', 'md5'], ['test', 'a.com'] + ip + ['--only', 'nope'], ok + ['--cut', 'wrong'], ok + ['--cut', 'labels+1'],
                ['test', ''] + ip, ['hops', ''] + ip, ok + ['--port', '9' * 5000], ok + ['--ttl', '9' * 5000], ok + ['--cut', '9' * 5000], ok + ['--noise', '--x'], ['test', '-x'] + ip, ['test', 'help'] + ip,
                ok + ['--sni', '-x'], ok + ['--sni=--x'], ['check', 'a.com'] + ip + ['--method', 'noise-custom'], ok + ['--cut', '١٢'], ok + ['--cut', 'name+٣'], ['test', 'a.com'] + ip + ['--only', 'plain,'],
                ['test', 'a.com'] + ip + ['--only', ',plain'], ok + ['--noise', '\\q'], ok + ['--noise', '\\777'], ok + ['--noise', 'a\\'], ok + ['--noise', '0x41 42'], ok + ['--noise', 'a\udcffb'],
                ['test', 'a.com'] + ip + ['--path', '/a\tb'], ['test', 'a.com'] + ip + ['--path', '/a\r\nX: y'], ['test', 'a.com'] + ip + ['--noise', 'abc', '--only', 'hide-record'], ['list', 'x'], ['list', '--ip'],
                ['check', 'a.com'] + ip + ['--method', 'host-abs', '--port', '8080', '--httpport', '81'], ['hops'] + ip + ['name'], ['test', 'a.com'] + ip + ['b'], ok + ['-port', '9'], ok + ['--tries', '2'],
                ['test', 'a.com'] + ip + ['--repeat', '2'], ['check', 'a.com'] + ip + ['--tries', '2']):
        assert refused_args(*bad), 'bad arguments accepted: %s' % ' '.join(bad)
    assert parse(ok + ['--noise=--x']).decoy_hex == '2d2d78' and parse(ok + ['--noise', 'é\\r\\0\\x41\\101\\\\']).decoy_hex == 'c3a90d0041415c', 'noise text: dashes, UTF-8 and escapes'
    p = parse(['test', 'a.example'] + ip + ['--noise=--x', '--log=--y', '--cut', 'name+1,99999'])
    again = proxy_arguments(METHODS['noise-custom'], None, p)
    assert '--noise=--x' in again and '--log=--y' in again and parse(again).decoy_hex == '2d2d78', 'the next-step command must be one the parser accepts: %s' % again
    assert not refused_args('test', 'a.example', *ip, '--noise', 'abc', '--only', 'plain,noise') and not refused_args('test', 'a.example', *ip, '--only', 'plain,hide-record'), 'good --only refused'
    p = parse(['check', 'a.example'] + ip + ['--method', 'host-abs', '--port', '8080'])
    assert (p.port, p.httpport) == (8080, 8080) and parse(['check', 'a.example'] + ip + ['--method', 'host-abs']).httpport == 80 and parse(['check', 'a.example'] + ip + ['--method', 'host-port', '--httpport', '81']).port == 81, 'check tests a host-* method on --port'
    assert parse(['test', 'a.example'] + ip + ['--port', '8443']).httpport == 80 and parse(['check', 'a.example'] + ip + ['--port', '8443']).httpport == 80, '--httpport is untouched for test and for a TLS check'
    assert [used_by(arg) for arg in ALL_ARGUMENTS if arg.name in ('method', 'only', 'repeat')] == [['proxy', 'check'], ['proxy'], ['test', 'auto']], 'which command uses which option'
    assert 'sing-box' not in help_text() + SHORT and 'point your client' not in SHORT and 'curl --resolve' in help_text(), 'help wording'
    assert all(m.name in AUTO_ORDER for m in METHODS.values() if m.proxy and m.test and m.name not in ('plain', 'hide-window')), 'a method is missing from AUTO_ORDER'
    assert http_complete(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi') and not http_complete(b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi') and http_complete(b'HTTP/1.1 204 x\r\n\r\n') and not http_complete(b'HTTP/1.1 200 x\r\n\r\n', True), 'HTTP answer end'
    assert '--lport N' in help_text() and 'Default: 18443' in help_text(), 'help text is written from the argument table'
    f = NameToRequestLine('white.example').feed
    o = f(b'POST /a?x=1 HTTP/1.1\r\nHost: real.example\r\nContent-Length: 5\r\n\r\nhel') + f(b'loGET /b HTTP/1.1\r\nhost: real.example\r\n\r') + f(b'\n')
    assert o == b'POST http://real.example/a?x=1 HTTP/1.1\r\nHost: white.example\r\nContent-Length: 5\r\n\r\nhelloGET http://real.example/b HTTP/1.1\r\nHost: white.example\r\n\r\n', o
    f = NameToRequestLine('w.example').feed
    o = f(b'POST /u HTTP/1.1\r\nHost: r.example\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello') + f(b'\r\n0\r\n\r\n')
    assert o == b'POST http://r.example/u HTTP/1.1\r\nHost: w.example\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n', o
    try:
        NameToRequestLine('w.example').feed(b'\x16\x03\x01abc')
        assert False, 'non-HTTP bytes must be refused by a host method'
    except CannotFollow:
        pass
    f = PortInHost(80).feed
    assert f(b'GET /a HTTP/1.1\r\nHost: r.example\r\n\r\nGET /b HTTP/1.1\r\nHost: r.example:8080\r\n\r\n') == b'GET /a HTTP/1.1\r\nHost: r.example:80\r\n\r\nGET /b HTTP/1.1\r\nHost: r.example:8080\r\n\r\n', 'host-port rewriter'
    odd = b'GET / HTTP/1.1\r\nHOST:   R.example:8080 \r\nX-Forwarded-Host: keep.example\r\n\r\n'
    assert MixedCaseName().feed(odd) == odd.replace(b'R.example:8080', b'r.eXaMpLe:8080'), 'host-case changes the name only, spacing and header name stay'
    assert SpelledHeaderName().feed(odd) == odd.replace(b'HOST:', b'hOsT:'), 'host-spell changes the header name only'
    assert LfLineEnds().feed(b'POST / HTTP/1.1\r\nHost: r.example\r\nContent-Length: 4\r\n\r\na\r\nb') == b'POST / HTTP/1.1\nHost: r.example\nContent-Length: 4\n\na\r\nb', 'host-lf leaves the body alone'
    f = MixedCaseName().feed
    began = time.time()
    o = b''.join(f(bytes([c])) for c in b'GET / HTTP/1.1\r\nHost: r.example\r\nX-Pad: ' + b'a' * 60000 + b'\r\n\r\n')
    assert o.startswith(b'GET / HTTP/1.1\r\nHost: r.eXaMpLe\r\n') and len(o) == 60044 and time.time() - began < 5, 'a head fed one byte at a time is parsed in linear time'
    try:
        f2 = MixedCaseName().feed
        f2(b'GET / HTTP/1.1\r\nHost: r.example\r')
        f2(b'X')
        assert False, 'a bare CR split over two reads must still be refused'
    except CannotFollow:
        pass
    ls = socket.socket()
    ls.bind(('127.0.0.1', 0))
    ls.listen(4)
    try:
        for data in (h, http):
            for method in ('plain', 'hide-split', 'hide-record', 'hide-record-split', 'hide-record-first', 'hide-record-last', 'hide-record3', 'hide-urgent', 'hide-urgent-lead', 'hide-disorder'):
                c = socket.create_connection(ls.getsockname())
                srv, _ = ls.accept()
                srv.settimeout(3)
                METHODS[method].send_first(c, data, a)
                assert method != 'plain' or (stream_position(counters(c)) == len(data) and counters(c)['mss'] > 0), 'TCP_INFO counters do not give the stream position'
                c.shutdown(socket.SHUT_WR)
                got = b''
                while True:
                    d = srv.recv(65536)
                    if not d:
                        break
                    got += d
                c.close()
                srv.close()
                want = data
                if method.startswith('hide-record') and data is h:
                    body, p, count = (b'', 0, 0)
                    while p < len(got):
                        n1 = int.from_bytes(got[p + 3:p + 5], 'big')
                        body += got[p + 5:p + 5 + n1]
                        p += 5 + n1
                        count += 1
                    assert count == (3 if method == 'hide-record3' else 2), 'method %s made %d TLS records' % (method, count)
                    got = h[:5] + body
                assert got == want, 'method %s changed the bytes the server receives' % method
    finally:
        ls.close()
    proxied = 'skipped: this kernel has no TCP MD5 option'
    srv = socket.socket()
    srv.bind(('127.0.0.1', 0))
    srv.listen(8)
    srv.settimeout(5)
    pick = socket.socket()
    pick.bind(('127.0.0.1', 0))
    lport = pick.getsockname()[1]
    pick.close()
    try:
        probe = socket.socket()
        probe.connect(srv.getsockname())
        md5 = True
        try:
            Md5Drop().start(probe)
        except OSError:
            md5 = False
        probe.close()
        srv.accept()[0].close()
        if md5:
            child = subprocess.Popen([sys.executable, '-m', 'snimirage', 'proxy', '--ip', '127.0.0.1', '--port', str(srv.getsockname()[1]), '--lport', str(lport), '--method', 'noise-ssh', '--drop', 'md5', '--quiet'], cwd=source, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                c = None
                for k in range(60):
                    try:
                        c = socket.create_connection(('127.0.0.1', lport), timeout=5)
                        break
                    except OSError:
                        time.sleep(0.1)
                assert c, 'the proxy did not start listening'
                c.sendall(h)
                got = b''
                while len(got) < len(h):
                    s2 = srv.accept()[0]
                    s2.settimeout(5)
                    try:
                        while len(got) < len(h):
                            d = s2.recv(65536)
                            if not d:
                                break
                            got += d
                    except socket.timeout:
                        pass
                assert got == h, 'the proxy changed the ClientHello the server receives (method noise-ssh, --drop md5)'
                s2.sendall(b'answer')
                assert c.recv(100) == b'answer', "the proxy did not relay the server's answer after a spoof"
                c.sendall(b'more')
                assert s2.recv(100) == b'more', 'the proxy did not relay client data after a spoof'
                c.shutdown(socket.SHUT_WR)
                assert s2.recv(100) == b'', 'half-close from the client did not reach the server'
                s2.sendall(b'late')
                assert c.recv(100) == b'late', "the server's answer after a client half-close was lost"
                c.close()
                s2.close()
                proxied = 'one spoof relayed through the proxy, with half-close'
            finally:
                child.terminate()
                try:
                    child.wait(5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
    finally:
        srv.close()
    built = os.path.join(os.path.dirname(source), 'snimirage')
    if os.path.exists(built):
        listed = subprocess.run([sys.executable, built, 'list'], capture_output=True, text=True)
        assert listed.returncode == 0 and all(name in listed.stdout for name in METHODS), 'the built snimirage file is broken or older than src/: run ./build.sh'
        proxied += ', the built snimirage file lists every method'
        for words in (['proxy', '-h'], ['test', '--help'], ['check', 'a.example', '--ip', '192.0.2.1', '-h']):
            helped = subprocess.run([sys.executable, built] + words, capture_output=True, text=True)
            assert helped.returncode == 0 and helped.stdout.startswith('NAME\n       snimirage - ') and 'EXIT STATUS' in helped.stdout and not helped.stderr, '-h or --help anywhere must print the help: %s' % ' '.join(words)
        for words in (['list'], ['help'], []):
            with open('/dev/full', 'w') as full:
                lost = subprocess.run([sys.executable, built] + words, stdout=full, stderr=subprocess.PIPE, text=True)
            assert lost.returncode == 1 and not lost.stderr, 'output that cannot be written must end quietly with status 1: %s' % ' '.join(words)
        unwritable = subprocess.run([sys.executable, built, 'proxy', '--ip', '127.0.0.1', '--port', '9', '--log', '/dev/full'], capture_output=True, text=True)
        assert unwritable.returncode == 2 and 'cannot write the JSON log' in unwritable.stderr and 'Traceback' not in unwritable.stderr, 'a log that cannot be written must be an ERROR line'
    import base64, json
    easy = importlib.import_module('snimirage.easy')
    link = easy.read_link('vless://u@192.0.2.7:8443?security=tls&type=ws&sni=&host=a.example&path=%2Fw#my%20cfg')
    assert (link.ip, link.port, link.name) == ('192.0.2.7', 8443, 'a.example') and link.local(18443) == 'vless://u@127.0.0.1:18443?security=tls&type=ws&sni=a.example&host=a.example&path=%2Fw#my%20cfg%20%28mirage%29', 'easy vless link: ' + link.local(18443)
    link = easy.read_link('trojan://p%40ss@192.0.2.7:443?sni=b.example')
    assert link.name == 'b.example' and link.local(18443) == 'trojan://p%40ss@127.0.0.1:18443?sni=b.example#config%20%28mirage%29', 'easy trojan link: ' + link.local(18443)
    link = easy.read_link('vless://u@192.0.2.7:443?security=reality&sni=c.example&pbk=K&sid=ab&type=tcp')
    assert 'host=' not in link.local(18443) and 'pbk=K&sid=ab&type=tcp#' in link.local(18443), 'easy reality link: ' + link.local(18443)
    vmess = {'ps': 'home', 'add': '192.0.2.7', 'port': '443', 'id': 'u', 'net': 'ws', 'tls': 'tls', 'sni': 'd.example', 'host': ''}
    out = json.loads(base64.b64decode(easy.read_link('vmess://' + base64.b64encode(json.dumps(vmess).encode()).decode()).local(18443)[len('vmess://'):]))
    assert (out['add'], out['port'], out['sni'], out['host'], out['id']) == ('127.0.0.1', '18443', 'd.example', 'd.example', 'u'), 'easy vmess link'
    for bad in ('ss://x@192.0.2.7:443', 'vless://u@192.0.2.7:443?security=none', 'vless://u@192.0.2.7:443?security=tls', 'vless://u@[2001:db8::1]:443?security=tls&sni=e.example', 'vmess://!!'):
        refused = subprocess.run([sys.executable, '-m', 'snimirage', 'easy', bad], capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=source))
        assert refused.returncode == 2 and refused.stderr.startswith('ERROR') and 'Traceback' not in refused.stderr, 'easy must refuse ' + bad
    print('selftest ok: SNI parser, cut points, TLS record split, decoy builders, AES / GCM / QUIC Initial vectors, input checks, argument parser, error wording, elapsed-time and packet-line helpers, request-line rewriter, 10 methods over loopback, %s' % proxied)

def on_term(signum, frame):
    raise KeyboardInterrupt  # so the finally blocks run and the test proxy is stopped

if __name__ == '__main__':
    signal.signal(signal.SIGTERM, on_term)
    cmd_selftest(parse(['proxy', '--ip', '192.0.2.1']))

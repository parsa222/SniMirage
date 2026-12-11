import os, shlex, sys, time, types
from .log import BLOCKED, ERROR, EXIT_FAILED, EXIT_INTERRUPTED, EXIT_OK, FAIL, PASS, die, gap, jlog, paint_result, result_line, say, settings, start_clock
from .net import check_reach
from .drop import MD5_REFUSED, Md5Drop, NoopDrop, NotUsed, TtlDrop, discover_ttl, drop_without_ttl, resolve_drop
from .methods import AUTO_ORDER, GROUPS, METHODS, NAME_WIDTH, PLAIN, in_group
from .args import DEFAULT

PAUSE_BETWEEN_TESTS = 1.0
RESULT_WIDTH = 8
SHOWN_DETAIL = 90
COPIED_OPTIONS = ("iface", "bytes", "pause", "lead", "mss", "cut", "log")

RESULT_MEANING = {
    BLOCKED: "the connection was reset, closed, timed out, stalled, or answered with something that is not the server's: what a firewall does",
    FAIL: "host-* only: the server answered the changed request, but refused it or served the whitelisted name instead",
    ERROR: "the method could not be judged, the detail says why: the certificate, the port, the route, or a decoy that reached the server",
}

def methods_to_test(a):
    wanted = a.only.split(",") if a.only else []
    methods = [m for key, title in GROUPS for m in in_group(key)
               if m.test and (a.decoy_hex or not m.takes_noise) and (not wanted or any(m.selected_by(word) for word in wanted))]
    if a.auto:
        methods = [METHODS[name] for name in AUTO_ORDER if METHODS[name] in methods] + [m for m in methods if m is METHODS[PLAIN]]
    return methods

def option(name, value):
    return [f"{name}={value}"] if value.startswith("-") else [name, value]

def proxy_arguments(method, drop, a):
    args = ["proxy", "--ip", a.ip]
    if a.sni != DEFAULT["sni"]:
        args += ["--sni", a.sni]
    if method.plain_http or a.port != DEFAULT["port"]:
        args += ["--port", str(method.test_port(a))]
    own = method.arguments(a)
    for name, value in zip(own[::2], own[1::2]):
        args += option(name, value)
    if drop:
        args += drop.option.split()
    for name in COPIED_OPTIONS:
        if getattr(a, name) != DEFAULT[name]:
            args += option("--" + name, str(getattr(a, name)))
    if a.quiet:
        args.append("--quiet")
    if a.lport != DEFAULT["lport"]:
        args += ["--lport", str(a.lport)]
    return args

def start_proxy(args):
    from_source = os.path.basename(sys.argv[0]) == "__main__.py"
    program = ["-m", "snimirage"] if from_source else [os.path.abspath(sys.argv[0])]
    os.execv(sys.executable, [sys.executable] + program + args)

def passed(rows):
    return sum(row.result == PASS for row in rows)

class TestRun:
    def __init__(self, a):
        self.a = a
        self.methods = methods_to_test(a)
        self.rows = []
        self.path_measured = False
        self.measured_ttl = None
        self.dead_drops = set()
        self.stopped = False

    def run(self):
        a = self.a
        if not self.methods:
            die(f"--only {a.only!r} matches no method that {'auto can use: it needs one that works in the proxy' if a.auto else 'test mode can run'}", "see the list: ./snimirage list")
        if any(not m.plain_http for m in self.methods):
            check_reach(a.ip, a.port)
        if any(m.decoy for m in self.methods):
            resolve_drop(a, a.test)
        elif a.drop.auto:
            a.drop = NotUsed()
        say('START', f"test server={a.ip}:{a.port}{' iface=' + settings.iface if settings.iface else ''} name={a.test} sni={a.sni}{f' ciphers={settings.ciphers}' if settings.ciphers else ''} methods={len(self.methods)} uid={os.getuid()} {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())} UTC", always=True, tag={})
        try:
            for number, m in enumerate(self.methods, 1):
                for attempt in range(a.tries):
                    print()
                    print(f"{f'[{number}/{len(self.methods)}]':<8} {m.name:<{NAME_WIDTH}} {m.summary(a)}{f' (try {attempt + 1})' if a.tries > 1 else ''}", flush=True)
                    self.record(m)
                if a.auto and all(row.result == PASS for row in self.rows if row.method is m):
                    break
        except KeyboardInterrupt:
            self.stopped = True
            say('END', f"stopped after {len(self.rows)} result(s)", always=True, tag={})
            print(flush=True)
        if a.check and self.rows:
            self.finish_check(self.rows[0])
        good = self.print_summary()
        self.advise(good)
        sys.exit(EXIT_INTERRUPTED if self.stopped else EXIT_OK if self.passed_for_real_name() else EXIT_FAILED)

    def record(self, m):
        a = self.a
        result, detail, seconds = self.test_once(m)
        drop = a.drop if m.decoy else None
        if result != PASS and m.decoy and not a.check:
            better, tried = self.try_other_drops(m)
            if better:
                result, detail, seconds, drop = better
            else:
                detail = f"with every drop method ({', '.join(x.option for x in tried)}): {detail}"
        self.rows.append(types.SimpleNamespace(method=m, result=result, detail=detail, seconds=seconds, drop=drop))
        jlog({"type": "result", "mode": "test", "method": m.name, "server": f"{a.ip}:{m.test_port(a)}", "name": a.test, "whitelisted": a.sni, "drop": drop or "", "ciphers": settings.ciphers, "result": result, "detail": detail, "seconds": round(seconds, 3)})

    def test_once(self, m):
        result, detail, seconds = outcome = m.run_test(self.a)
        result_line(result, detail, seconds)
        time.sleep(PAUSE_BETWEEN_TESTS)
        return outcome

    def try_other_drops(self, m):
        a = self.a
        first = a.drop
        tried = [first]
        if not first.ttl and not self.path_measured:
            gap()
            start_clock()
            say('HOPS', f"failed with {first.option}: measuring the path to {a.ip}:{a.port} for an IP TTL decoy", always=True, tag={})
            ttl = discover_ttl(a.ip, a.port, a.test, a.sni)[0]
            self.path_measured = True
            self.measured_ttl = TtlDrop(ttl) if ttl else None
        for other in (self.measured_ttl, NoopDrop(), Md5Drop()):
            if other is None or other in tried or other in self.dead_drops:
                continue
            gap()
            say('RETRY', f"failed with {first.option}: the same method with {other.option}", always=True, tag={})
            a.drop = other
            tried.append(other)
            try:
                result, detail, seconds = self.test_once(m)
            finally:
                a.drop = first
            if MD5_REFUSED in detail:
                self.dead_drops.add(other)
                say('NOTE', f"setsockopt(TCP_MD5SIG) refused by this kernel: {other.option} is skipped from here on", always=True, tag={})
            if result == PASS:
                return (result, f"only with {other.option} (not {first.option}): {detail}", seconds, other), tried
        return None, tried

    def finish_check(self, row):
        a = self.a
        print(f"CHECK {'ok' if row.result == PASS else 'FAILED'}: {' '.join(row.method.arguments(a))} for {a.test} on {a.ip}:{row.method.test_port(a)}{' with ' + row.drop.option if row.drop else ''}: {row.result}, {row.detail}", flush=True)
        sys.exit(EXIT_OK if row.result == PASS else EXIT_FAILED)

    def passed_for_real_name(self):
        return passed(row for row in self.rows if not row.method.white)

    def print_summary(self):
        a, rows = self.a, self.rows
        print()
        say('END', f"test{' (INCOMPLETE, interrupted)' if self.stopped else ''}, summary:", always=True, tag={})
        print()
        print(f"  {'method':<{NAME_WIDTH}}  {'result':<{RESULT_WIDTH}}  {'time':>6}   detail")
        for key, title in GROUPS:
            mine = [row for row in rows if row.method.group == key]
            if mine:
                print()
                print(f"  {title.split(':')[0].upper()}  (passed {passed(mine)} / {len(mine)})")
            for row in mine:
                print(f"  {row.method.name:<{NAME_WIDTH}}  {paint_result(row.result, f'{row.result:<{RESULT_WIDTH}}')}  {row.seconds:5.2f}s   {row.detail[:SHOWN_DETAIL]}")
        print()
        print(f"  passed {passed(rows)} / {len(rows)}")
        for result, meaning in RESULT_MEANING.items():
            if any(row.result == result for row in rows):
                print(f"  {result} means: {meaning}")
        good = [m for m in dict.fromkeys(row.method for row in rows) if all(row.result == PASS for row in rows if row.method is m)]
        for m in dict.fromkeys(row.method for row in rows):
            if m.white and m not in good:
                print(f"  NOTE: {a.sni} itself did not get through on this address ({m.name}). Decoys that show it cannot be trusted here; try another WHITELISTED_DOMAIN with --sni")
        return good

    def advise(self, good):
        a = self.a
        plain_passed = METHODS[PLAIN] in good
        if plain_passed and not a.auto:
            print(f"  the unchanged ClientHello passes: {a.test} is not restricted on this address from here, so no method is needed")
        else:
            if plain_passed:
                print(f"  the unchanged ClientHello passes: {a.test} is not restricted on this address from here; the proxy is started with --method {PLAIN} so your client setup stays the same")
            usable = sorted((m for m in good if m.proxy), key=lambda m: AUTO_ORDER.index(m.name) if m.name in AUTO_ORDER else len(AUTO_ORDER))
            renamed = [m.name for m in good if m.spell]
            if usable:
                self.next_step(usable)
            elif renamed:
                print(f"  only test-only methods passed ({', '.join(renamed)}): they spell the name differently, which the proxy cannot do. Set that spelling as the SNI in your client instead")
        whites = [m.name for m in good if m.white]
        if self.passed_for_real_name():
            print("  PASS = the TLS handshake and one small request got through; compare a real download through the proxy as well. spoof-hello, spoof-get and spoof-post show the middlebox a whitelisted name")
        elif whites:
            print(f"  only the whitelisted name itself got through ({whites[0]}): no method passed for {a.test}")
        elif self.rows:
            print("  nothing passed: check the IP and the name with a client on an uncensored network first")

    def next_step(self, usable):
        a = self.a
        best = usable[0]
        args = proxy_arguments(best, next((row.drop for row in self.rows if row.method is best and row.drop), None), a)
        line = "./snimirage " + " ".join(shlex.quote(x) for x in args)
        if a.auto and not self.stopped:
            print()
            print(f"{best.name} passed. Starting the proxy with it: listening on 127.0.0.1:{a.lport}\nTo start it directly next time:  {line}\n", flush=True)
            start_proxy(args)
        print(f"  next step, start the proxy with a method that passed:\n      {line}")
        if len(usable) > 1:
            print(f"  others that passed and work in the proxy: {', '.join(m.name for m in usable[1:])}")

def cmd_test(a):
    TestRun(a).run()

def cmd_hops(a):
    say('START', f"hops server={a.ip}:{a.port} probe_sni={a.test or 'none'} decoy_sni={a.sni} uid={os.getuid()}", always=True)
    check_reach(a.ip, a.port)
    start_clock()
    ttl, hops, firewall_at, why = discover_ttl(a.ip, a.port, a.test, a.sni)
    say('HOPS', f"server at IP_TTL {hops or 'unknown'} (the lowest whose connect() completed)", always=True)
    say('HOPS', f"firewall reaction first at IP_TTL {(firewall_at or 'none') if a.test else 'not measured, give the domain: hops DOMAIN'}", always=True)
    say('DROP', why, always=True)
    say('END', f"hops, suggested option: {(TtlDrop(ttl) if ttl else drop_without_ttl()).option}", always=True)

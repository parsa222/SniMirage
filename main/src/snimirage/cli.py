import os, signal, sys
from . import VERSION
from .log import EXIT_BAD_USE, EXIT_FAILED, EXIT_INTERRUPTED, EXIT_OK, die, jlog, settings
from .net import explain
from .methods import GROUPS, NAME_WIDTH, in_group
from .args import DEFAULT, SHORT, help_text, parse, validate
from .test import cmd_hops, cmd_test
from .proxy import cmd_proxy

def print_list():
    print(f"Methods by group, with where each one works. WHITELISTED_DOMAIN is the --sni name (default {DEFAULT['sni']}).")
    for key, title in GROUPS:
        name, what = title.split(": ", 1)
        print(f"\n{name.upper()}: {what}")
        if any(m.test for m in in_group(key)):
            print(f"  select the whole group in test with:  --only {key}")
        for m in in_group(key):
            where = "proxy+test" if m.proxy and m.test else "proxy only" if m.proxy else "test only"
            print(f"  {m.name:<{NAME_WIDTH}} {where:<10} {m.text}")

def on_term(signum, frame):
    raise KeyboardInterrupt

def output_lost():
    try:
        print(end="", flush=True)
    except OSError:
        return True
    return False

def run(argv):
    if not argv:
        print(SHORT)
        sys.exit(EXIT_BAD_USE)
    if argv[0] in ("help", "h", "?") or "-h" in argv or "--help" in argv:
        print(help_text())
        return
    if argv[0] in ("version", "--version", "-V"):
        print(f"snimirage {VERSION}")
        return
    a = parse(argv)
    if a.cmd == "list":
        print_list()
        return
    settings.verbose, settings.iface, settings.ciphers, settings.jsonlog, settings.decoy, settings.real = not a.quiet, a.iface, a.ciphers, a.log, a.sni, getattr(a, "test", "") or ""
    validate(a)
    jlog({"type": "start", "command": a.cmd, "options": {k: v for k, v in vars(a).items() if k != "cmd"}, "uid": os.getuid(), "python": sys.version.split()[0], "kernel": os.uname().release})
    signal.signal(signal.SIGTERM, on_term)
    {"test": cmd_test, "proxy": cmd_proxy, "hops": cmd_hops}[a.cmd](a)

def main():
    status, last = EXIT_OK, ""
    try:
        run(sys.argv[1:])
    except KeyboardInterrupt:
        status, last = EXIT_INTERRUPTED, "stopped\n\n"
    except SystemExit as e:
        status = e.code or EXIT_OK
    except OSError as e:
        if not isinstance(e, BrokenPipeError) and not output_lost():
            die(f"unexpected system error: {explain(e, '')[1]}", "" if settings.verbose else "run again without --quiet to see the last step before it")
        status = EXIT_INTERRUPTED if isinstance(e.__context__, KeyboardInterrupt) else EXIT_FAILED
    try:
        print(last, end="", flush=True)
    except OSError:
        status = status if status == EXIT_INTERRUPTED else EXIT_FAILED
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    sys.exit(status)

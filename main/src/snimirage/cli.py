import os, signal, sys
from . import VERSION
from .log import BOLD_CYAN, paint, EXIT_BAD_USE, EXIT_FAILED, EXIT_INTERRUPTED, EXIT_OK, MANUAL_WIDTH, die, jlog, settings, wrapped
from .net import explain
from .methods import GROUPS, NAME_WIDTH, in_group

WHERE_WIDTH = 5
from .args import DEFAULT, SHORT, help_text, parse, validate
from .test import cmd_hops, cmd_test
from .proxy import cmd_proxy
from .easy import Easy

def print_list():
    print(f"Methods by group. Runs in: test, proxy or both.\nWHITELISTED_DOMAIN is the --sni name (default {DEFAULT['sni']}).")
    for key, title in GROUPS:
        name, what = title.split(": ", 1)
        print("\n" + "\n".join(paint(BOLD_CYAN, line) for line in wrapped(f"{name.upper()}{f' (--only {key})' if any(m.test for m in in_group(key)) else ''}: {what}", MANUAL_WIDTH, "  ")))
        for m in in_group(key):
            where = "both" if m.proxy and m.test else "proxy" if m.proxy else "test"
            print("\n".join(wrapped(f"  {m.name:<{NAME_WIDTH}} {where:<{WHERE_WIDTH}} {m.text}", MANUAL_WIDTH, " " * (NAME_WIDTH + WHERE_WIDTH + 4))))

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
    asks_help = any(word in ("-h", "--help") and not (k and argv[k - 1].startswith("--") and "=" not in argv[k - 1]) for k, word in enumerate(argv))
    if argv[0] in ("help", "h", "?") or asks_help:
        print(help_text())
        return
    if argv[0] in ("version", "--version", "-V"):
        print(f"snimirage {VERSION}")
        return
    if argv[0] == "easy":
        return Easy(argv[1:]).run()
    a = parse(argv)
    if a.cmd == "list":
        print_list()
        return
    settings.verbose, settings.iface, settings.ciphers, settings.alpn, settings.jsonlog, settings.decoy, settings.real = not a.quiet, a.iface, a.ciphers, a.alpn, a.log, a.sni, getattr(a, "test", "") or ""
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

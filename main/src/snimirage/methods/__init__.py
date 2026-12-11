from . import hide, host, plain, spoof, udp

GROUPS = (
    ("baseline", "baseline: nothing changed"),
    ("name", "name: writes the name differently"),
    ("hide", "hide: sends the real ClientHello cut up or placed so the middlebox cannot read the name"),
    ("spoof", "spoof: sends a decoy first that --drop stops before the server, then the real bytes in its place"),
    ("host", "host: plain HTTP only (--port 80); a request it cannot rewrite closes the connection"),
    ("udp", "UDP / QUIC: sends one decoy datagram before the client's first datagram"),
)

METHODS = {m.name: m for module in (plain, hide, spoof, host, udp) for m in module.METHODS}

PLAIN = "plain"
NAME_WIDTH = 17
OWN_NOISE = "noise-custom"

AUTO_ORDER = ["spoof-get", "hide-record", "hide-record-split", "hide-urgent", "hide-urgent-lead", "spoof-post", "noise-ssh", "spoof-tls", "spoof-sni", "spoof-sni-record", "spoof-hello", "spoof-name",
              "hide-split", "hide-mss", "hide-disorder", "hide-syn", "hide-record3", "hide-record-first", "hide-record-last",
              "noise-sip", "noise-http", "noise-socks", "noise-appdata", "noise-stun", "noise-junk", "noise-custom", "spoof-port", "hide-urgent-white", "host-abs", "host-port", "host-eol", "host-case", "host-spell", "host-lf"]

def in_group(key):
    return [m for m in METHODS.values() if m.group == key]

def selected_by(word):
    return [m for m in METHODS.values() if m.selected_by(word)]

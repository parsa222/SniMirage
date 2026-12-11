# snimirage

A no-root local proxy that gets TLS, plain HTTP and UDP connections past SNI and Host filtering. It changes how the first bytes leave your machine, so a middlebox on the path reads something different from what the server receives. One file, Python standard library only.

## Requirements

- Linux, Python 3, IPv4. No root, no extra packages.
- `--iface` needs kernel 5.7 or newer, `--drop md5` a kernel with TCP MD5, `hide-syn` a server with TCP Fast Open.

## Quick start

`CDN_IP` is an IPv4 address that answers for `your.domain`. `WHITELISTED_DOMAIN` is a domain the firewall lets through (`--sni`).

```
./snimirage auto your.domain --ip CDN_IP
curl --resolve your.domain:18443:127.0.0.1 https://your.domain:18443/
```

`auto` tests the methods and starts the proxy on `127.0.0.1:18443` with the first that passes. Point your client at that address and keep `your.domain` as its SNI and Host.

| Your line | Start with |
|---|---|
| Blocklist: your name is reset or dropped | `--method hide-record` |
| Whitelist: only listed names work well | `--method spoof-hello --sni WHITELISTED_DOMAIN` |
| Whitelist, server answers on plain HTTP | `--method host-white --port 80 --sni WHITELISTED_DOMAIN` |

## Commands

| Command | What it does |
|---|---|
| `proxy --ip IP [--method M]` | listens on 127.0.0.1 and applies one method to every connection |
| `test DOMAIN --ip IP` | tries the methods against the server and shows which pass |
| `auto DOMAIN --ip IP` | tests, then starts the proxy with the first method that passes |
| `check DOMAIN --ip IP [--method M]` | runs one method once; exit status 0 if it passes, 1 if not |
| `hops [DOMAIN] --ip IP` | counts the hops to the server (with DOMAIN, also to the middlebox) and finds the decoy TTL |
| `list` | shows every method by group |
| `help` | shows every option and its default |

`DOMAIN` is the real domain, the one the firewall blocks. Exit status: 0 ok, 1 failed, 2 bad arguments or unreachable, 130 interrupted.

## Options

As `--name VALUE` or `--name=VALUE`. `./snimirage help` prints the manual with ranges and defaults.

- Basics: `--ip` server IPv4 address, `--sni` whitelisted name, `--method` method for `proxy` and `check`, `--noise` your own decoy bytes (text or `0xHEX`)
- Connection and output: `--port` server port (443), `--lport` local proxy port (18443), `--iface` network interface, `--quiet`, `--log FILE` (JSON lines)
- Decoys: `--drop ttl|md5|noop` how a decoy is stopped, `--ttl` decoy TTL, `--bytes` how many ClientHello bytes a decoy covers, `--pause` ms before the swap, `--repeat` UDP decoy count
- Hide tuning: `--cut` cut positions, `--lead` urgent bytes for `hide-urgent-lead`, `--mss` segment size for `hide-mss`
- Test, auto and check: `--only` methods or groups, `--tries`, `--path`, `--upload` KB to POST, `--useragent`, `--ciphers`, `--httpport` port for `host-*` (80), `--insecure`

## Methods

A method name starts with its group. `--only` takes method and group names.

### Baseline (`baseline`): nothing changed

| Method | Where | What it does |
|---|---|---|
| `plain` | proxy, test | Sends the ClientHello unchanged in one send |
| `plain-white` | test | Sends an unchanged ClientHello for WHITELISTED_DOMAIN, to see whether that name passes here |

### Name (`name`): writes the name differently

| Method | Where | What it does |
|---|---|---|
| `name-case` | test | Writes the name in the SNI in mixed case (nAmE.cOm) |
| `name-dot` | test | Adds a trailing dot to the name in the SNI (name.com.) |

### Hide (`hide`): sends the real ClientHello cut up or placed so the middlebox cannot read the name

| Method | Where | What it does |
|---|---|---|
| `hide-split` | proxy, test | Sends the ClientHello as two TCP segments 50 ms apart, cut in the middle of the SNI |
| `hide-record` | proxy, test | Sends the ClientHello as two TLS records, cut in the middle of the SNI, in one send |
| `hide-record-split` | proxy, test | Sends the two TLS records of hide-record one by one, each after the ACK of the one before (at most 1000 ms) |
| `hide-record-first` | proxy, test | Cuts the ClientHello into two TLS records after the first byte of the SNI |
| `hide-record-last` | proxy, test | Cuts the ClientHello into two TLS records one byte before the end of the SNI |
| `hide-record3` | proxy, test | Cuts the ClientHello into three TLS records, after the first byte of the SNI and one byte before its end |
| `hide-urgent` | proxy, test | Inserts one urgent byte (MSG_OOB) in the middle of the SNI |
| `hide-urgent-lead` | proxy, test | Sends --lead urgent bytes (MSG_OOB) 30 ms apart, then the unchanged ClientHello |
| `hide-urgent-white` | proxy, test | Sends an SNI extension for WHITELISTED_DOMAIN as urgent bytes (MSG_OOB), one per TCP segment, before the real one; experimental |
| `hide-disorder` | proxy, test | Sends the ClientHello up to the middle of the SNI with IP TTL 1, then the rest; the kernel resends the first part |
| `hide-mss` | proxy, test | Sets TCP_MAXSEG to --mss before connect, so the ClientHello leaves in small TCP segments; for the whole connection |
| `hide-window` | proxy, test | Sets the smallest TCP_WINDOW_CLAMP before connect; caps downloads at 64 KB per round trip, auto skips it |
| `hide-syn` | proxy, test | Sends the first bytes of the ClientHello inside the SYN (TCP Fast Open), after one empty connection for a cookie if needed |

### Spoof (`spoof`): sends a decoy first that --drop stops before the server, then the real bytes in its place

| Method | Where | What it does |
|---|---|---|
| `spoof-get` | proxy, test | Sends a decoy HTTP GET for WHITELISTED_DOMAIN over the first 1200 bytes (--bytes) |
| `spoof-post` | proxy, test | Sends a decoy HTTP POST for WHITELISTED_DOMAIN over the first 1200 bytes (--bytes) |
| `spoof-tls` | proxy, test | Sends the first 1200 bytes (--bytes) of a ClientHello for WHITELISTED_DOMAIN as a decoy |
| `spoof-sni` | proxy, test | Sends the client's ClientHello up to the end of the SNI, renamed to WHITELISTED_DOMAIN, as a decoy |
| `spoof-sni-record` | proxy, test | Sends the whole ClientHello renamed to WHITELISTED_DOMAIN as a decoy, the real one as two TLS records cut 16 bytes after the SNI |
| `spoof-hello` | proxy, test | Sends a small whole ClientHello for WHITELISTED_DOMAIN as a decoy, the real one as two TLS records, the first as long as the decoy |
| `spoof-name` | proxy, test | Sends a decoy for the SNI name bytes only, same length: WHITELISTED_DOMAIN, a random subdomain of it, or random letters |
| `spoof-port` | proxy, test | Sends a ClientHello for WHITELISTED_DOMAIN on a first connection, resets it, then reconnects from the same local port |
| `noise-ssh` | proxy, test | Sends the decoy SSH line SSH-2.0-OpenSSH_9.7p1 |
| `noise-sip` | proxy, test | Sends the decoy SIP response line SIP/2.0 |
| `noise-http` | proxy, test | Sends the decoy HTTP response HTTP/1.1 200 OK with no headers |
| `noise-socks` | proxy, test | Sends the decoy SOCKS5 method reply 05 00 |
| `noise-appdata` | proxy, test | Sends a decoy TLS application data record of 21 bytes |
| `noise-stun` | proxy, test | Sends a decoy STUN Binding Request with a new random transaction id |
| `noise-junk` | proxy, test | Sends 1200 decoy random bytes (--bytes) |
| `noise-custom` | proxy, test | Sends your --noise bytes as a decoy (--bytes cuts or zero-pads them) |

### Host (`host`): plain HTTP only (--port 80); a request it cannot rewrite closes the connection

| Method | Where | What it does |
|---|---|---|
| `host-abs` | proxy, test | Puts the real name in the request line (GET http://name/path) and WHITELISTED_DOMAIN in the Host header |
| `host-port` | proxy, test | Adds the server port to the Host header (Host: name:PORT) unless it has one |
| `host-eol` | proxy, test | Sends an empty line (CRLF) before every request head |
| `host-case` | proxy, test | Writes the name in the Host header in mixed case (NaMe.CoM) |
| `host-spell` | proxy, test | Spells the Host header name hOsT |
| `host-lf` | proxy, test | Ends every line of the request head in LF instead of CRLF |
| `host-white` | proxy | Sends GET / for WHITELISTED_DOMAIN first on each connection and drops its answer, then the client's requests |

### UDP / QUIC (`udp`): sends one decoy datagram before the client's first datagram

| Method | Where | What it does |
|---|---|---|
| `udp-dns` | proxy | Sends a DNS query (type A) for WHITELISTED_DOMAIN; use with --port 53 |
| `udp-quic` | proxy | Sends a QUIC v1 Initial carrying a ClientHello for WHITELISTED_DOMAIN |
| `udp-stun` | proxy | Sends a STUN Binding Request with a random transaction id |
| `udp-junk` | proxy | Sends as many random bytes as the client's first datagram has |
| `udp-custom` | proxy | Sends your --noise bytes |
| `udp-pad` | proxy | Pads client datagrams with random bytes to 1500 bytes until the server answers, so they leave as IP fragments; no decoy |
| `udp-plain` | proxy | Relays the datagrams unchanged, no decoy |

## Build and self-test

```
./build.sh                            packs src/snimirage into the one file snimirage
python3 selftest.py                   offline checks over loopback
cd src && python3 -m snimirage help   runs from source
```

## Source layout

| File in `src/snimirage/` | Holds |
|---|---|
| `cli.py`, `args.py` | entry point, options, manual |
| `log.py`, `net.py` | output lines, sockets |
| `tls.py`, `quic.py` | ClientHello, cut points, TLS records, QUIC and DNS decoys |
| `drop.py` | hop counting, decoy TTL, the content swap |
| `test.py`, `proxy.py` | `test`, `auto`, `check`, `hops`; TCP and UDP relays |
| `methods/` | one file per group, one line per method |

## Limits

- Tested on a few lines only: run `test` on yours.
- `test` sends one small request. A whitelist that cuts later shows only in a real download.
- `test` does not cover `udp-*` or `host-white`.
- A spoofed connection starts about one round trip later.
- It does not help when the server address is blocked, and it is not encryption.

## Disclaimer

For research and for reaching services you are entitled to use. You are responsible for how you use it.

## Related projects and acknowledgements

- https://github.com/bol-van/zapret2
- https://github.com/patterniha/SNI-Spoofing
- https://github.com/nfqws/nfqws2-keenetic
- https://github.com/xtls/xray-core
- https://github.com/GFW-knocker/gfw_resist_tls_proxy

// extra methods that actually need root access  
// build: g++ -O2 prived_poc.cpp -o prived_poc -lssl -lcrypto -Wall -Wextra
// run:   sudo ./prived_poc test DOMAIN --ip SERVER_IP
//        sudo ./prived_poc proxy --ip SERVER_IP --method METHOD
//        ./prived_poc help

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <linux/tcp.h>
#include <net/ethernet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

static const int kDefaultServerPort = 443;
static const int kDefaultLocalPort = 18443;
static const int kDefaultTestRequests = 15;
static const char *kDefaultWhitelistedName = "hcaptcha.com";
static const int kFullTtl = 64;
static const int kHopProbes = 40;
static const int kHopWaitMilliseconds = 2000;
static const int kTtlBelowServer = 2;
static const int kMaxPort = 65535;
static const size_t kRelayBufferBytes = 65536;
static const int kWaitingConnections = 128;
static const char *kNeedTheClientHello = "tworec,ipfrag,ipfragrev,segrev,rstlate";
static const char *kNotTestedAlone = "tsup,rstx3";
static const int kWaitMilliseconds = 5000;
static const char kTlsHandshakeRecord = 0x16;
static const uint32_t kOlderTimestamp = uint32_t(-600000);
static const uint32_t kFutureTimestamp = 0x30000000;
static const uint8_t kFinAckFlags = 0x11;
static const uint8_t kAckFlags = 0x10;
static const uint8_t kSynFlags = 0x02;
static const char kPoisonSynOptions[] = "\x02\x04\x02\x18\x01\x03\x03\x0e";
static const int kRouterReportMicroseconds = 500000;
static const uint8_t kResetAckFlags = 0x14;
static const uint8_t kResetFlags = 0x04;
static const uint32_t kOlderSequence = uint32_t(-10000);
static const uint32_t kFutureSequence = 0x40000000;
static const uint32_t kOlderAcknowledgement = uint32_t(-66000);
static const int kResetCopies = 3;
static const std::string kMd5Option = std::string("\x01\x01\x13\x12", 4) + std::string(16, '\x5a');
static const long kMaxRequests = 1000000;
static const long kMaxTtl = 255;
static const size_t kMaxNameBytes = 255;
static const char *kResetsTheServerIgnores = "rstbadseq,rstfutseq,rstbadsum,rstmd5";
static const char *kTestedMixes[] = {"ttl,rst", "badsum,ttl", "badsum,md5", "badsum,badseq", "badsum,badack", "badsum,noack", "badsum,oldts", "badsum,futseq", "badsum,noflags",
                                      "badsum,rst", "badsum,ttl,rst", "badsum,md5,rst", "badsum,ttl,md5,badseq", "rstbadsum,rstmd5", "rstbadsum,rstnoack", "rstbadsum,rstx3"};
static const uint16_t kFragmentId = 0x5151;
static const uint16_t kMoreFragments = 0x2000;
static const char *kLargeHelloGroups = "X25519MLKEM768:X25519";
static const char *kLabelColor = "1;36";
static const char *kHeadingColor = "1";
static const char *kDecoyColor = "33";
static const char *kRealColor = "32";
static const char *kGoodColor = "1;32";
static const char *kBadColor = "1;31";

enum Group { kDecoyKind, kDecoyOther, kReset, kSinglePacket, kPlacement };

static const char *kGroupHeadings[] = {
    "decoy kinds (the decoy is a ClientHello for WHITELISTED_DOMAIN, sent after the TCP handshake):",
    "",
    "resets (each word sends a reset, ttl DECOY_TTL, else 64. Words combine, for example rstnoack,rstx3):",
    "other single packets (after the TCP handshake, before the ClientHello):",
    "placements:",
};

struct MethodWord {
    const char *word;
    Group group;
    const char *text;
};

static const MethodWord kMethodWords[] = {
    {"badsum", kDecoyKind, "sends the decoy with a wrong TCP checksum"},
    {"badseq", kDecoyKind, "sends the decoy with sequence 10000 below the real one"},
    {"badack", kDecoyKind, "sends the decoy with acknowledgement 66000 below the real one"},
    {"noack", kDecoyKind, "sends the decoy without the ACK flag"},
    {"oldts", kDecoyKind, "sends the decoy with TSval 600000 below the real one (needs TCP timestamps)"},
    {"md5", kDecoyKind, "sends the decoy with a TCP MD5 option"},
    {"ttl", kDecoyKind, "sends the decoy with ttl DECOY_TTL"},
    {"oldseq", kDecoyKind, "sends the decoy so that it ends where the real data starts"},
    {"futseq", kDecoyKind, "sends the decoy with sequence 0x40000000 ahead"},
    {"seqovl", kDecoyKind, "sends the decoy plus the first real byte (0x16), ending 1 byte past where the real data starts"},
    {"futack", kDecoyKind, "sends the decoy with acknowledgement 0x10000000 ahead"},
    {"noflags", kDecoyKind, "sends the decoy with no TCP flags"},
    {"ao", kDecoyKind, "sends the decoy with a TCP-AO option"},
    {"dataofs", kDecoyKind, "sends the decoy with the TCP data offset set to 15"},
    {"frag", kDecoyKind, "sends the decoy as the first IP fragment of a packet that is never completed"},
    {"tsup", kDecoyOther, "moves the TCP timestamp option in front of the decoy's other options"},
    {"none", kDecoyOther, "sends no decoy"},
    {"rst", kReset, "sends a reset after the TCP handshake, or after the decoy when there is one"},
    {"rstnoack", kReset, "sends the reset without the ACK flag"},
    {"rstbadseq", kReset, "sends the reset with sequence 10000 below the real one"},
    {"rstfutseq", kReset, "sends the reset with sequence 0x40000000 ahead"},
    {"rstbadack", kReset, "sends the reset with acknowledgement 66000 below the real one"},
    {"rstbadsum", kReset, "sends the reset with a wrong TCP checksum"},
    {"rstmd5", kReset, "sends the reset with a TCP MD5 option"},
    {"rstx3", kReset, "sends the reset three times"},
    {"rstlate", kReset, "sends the reset after the TLS handshake instead of before the ClientHello"},
    {"fin", kSinglePacket, "sends a FIN+ACK with ttl DECOY_TTL"},
    {"zerowin", kSinglePacket, "sends the handshake ACK again with ttl DECOY_TTL and window 0"},
    {"futts", kSinglePacket, "sends the handshake ACK again with ttl DECOY_TTL and TSval + 0x30000000"},
    {"nineacks", kSinglePacket, "sends the handshake ACK nine more times"},
    {"syndata", kPlacement, "sends the decoy as data in a SYN, before the kernel's SYN"},
    {"presyn", kPlacement, "sends the decoy without the ACK flag right after the SYN, before the SYN-ACK"},
    {"synack", kPlacement, "sends a SYN-ACK with ttl DECOY_TTL before the SYN"},
    {"twofins", kPlacement, "sends two FINs with ttl DECOY_TTL before the SYN"},
    {"rstfirst", kPlacement, "sends a reset with ttl DECOY_TTL before the SYN"},
    {"wscale", kPlacement, "sends a SYN with ttl DECOY_TTL, MSS 536 and window scale 14 before the real SYN"},
    {"tworec", kPlacement, "sends the decoy (ttl DECOY_TTL), then record 2 of the real ClientHello. The kernel resends record 1"},
    {"ipfrag", kPlacement, "sends the real ClientHello as two IP fragments cut inside the name"},
    {"ipfragrev", kPlacement, "sends the real ClientHello as two IP fragments cut inside the name, second first"},
    {"segrev", kPlacement, "sends the real ClientHello as two TCP segments cut inside the name, second first"},
};


struct Options {
    std::string command;
    std::string serverIp;
    std::string realName;
    std::string whitelistedName = kDefaultWhitelistedName;
    std::string method;
    std::string only;
    std::string logFile;
    int requests = 0;
    int decoyTtl = 0;
    int port = kDefaultServerPort;
    int localPort = kDefaultLocalPort;
    bool quiet = false;
};


static std::string tracePrefix;


struct Flow {
    uint32_t serverAddress = 0;
    uint16_t clientPort = 0;
    uint16_t serverPort = 0;
    uint32_t clientFirstSequence = 0;
    uint32_t serverFirstSequence = 0;
};


struct Packet {
    std::string bytes;
    bool fromClient = false;
    size_t ipHeaderLength = 0;
    size_t tcpHeaderLength = 0;
    uint32_t sequence = 0;
    uint32_t acknowledgement = 0;
    uint8_t flags = 0;
    uint8_t ttl = 0;
    size_t dataLength = 0;
};


static std::string paint(const char *color, const std::string &text) {
    if (!isatty(STDOUT_FILENO)) return text;
    return std::string("\033[") + color + "m" + text + "\033[0m";
}


static std::string label(const std::string &name) {
    return tracePrefix + paint(kLabelColor, name) + std::string(8 - name.size(), ' ');
}


static void fail(const char *what) {
    std::cerr << what << ": " << std::strerror(errno) << "\n";
    exit(1);
}


static double secondsSinceStart() {
    static const auto start = std::chrono::steady_clock::now();
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
}


static uint32_t numberAt(const std::string &bytes, size_t at, size_t count) {
    uint32_t value = 0;
    for (size_t index = 0; index < count; index++) value = value * 256 + (unsigned char)bytes[at + index];
    return value;
}


static void putNumber(std::string &bytes, size_t at, size_t count, uint32_t value) {
    for (size_t index = 0; index < count; index++) bytes[at + index] = char(value >> (8 * (count - 1 - index)));
}


static uint32_t sumWords(const std::string &bytes, size_t from, size_t length) {
    uint32_t sum = 0;
    for (size_t at = 0; at + 1 < length; at += 2) sum += numberAt(bytes, from + at, 2);
    if (length % 2 == 1) sum += (unsigned char)bytes[from + length - 1] << 8;
    return sum;
}


static uint16_t tcpChecksum(const std::string &packet, size_t ipHeaderLength) {
    size_t tcpLength = packet.size() - ipHeaderLength;
    uint32_t sum = sumWords(packet, 12, 8) + IPPROTO_TCP + tcpLength + sumWords(packet, ipHeaderLength, tcpLength);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return ~sum;
}


static long wholeNumber(const char *text, long lowest, long highest) {
    char *end = nullptr;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (*text == '\0' || *end != '\0' || errno != 0 || value < lowest || value > highest) return -1;
    return value;
}


static bool has(const std::string &methods, const std::string &name) {
    return ("," + methods + ",").find("," + name + ",") != std::string::npos;
}


static bool isMethodWord(const std::string &word) {
    for (const MethodWord &entry : kMethodWords) {
        if (word == entry.word) return true;
    }
    return false;
}


static std::string wordsIn(Group group) {
    std::string words;
    for (const MethodWord &entry : kMethodWords) {
        if (entry.group != group) continue;
        if (!words.empty()) words += ",";
        words += entry.word;
    }
    return words;
}


static void printMethods() {
    std::cout << "METHOD is a comma separated list of these words:\n";
    int lastGroup = -1;
    for (const MethodWord &entry : kMethodWords) {
        if (entry.group != lastGroup && kGroupHeadings[entry.group][0] != '\0') std::cout << kGroupHeadings[entry.group] << "\n";
        lastGroup = entry.group;
        std::cout << "  " << std::left << std::setw(10) << entry.word << entry.text << "\n";
    }
    std::cout << "rules:\n";
    std::cout << "  DECOY_TTL is --ttl, or the hop count to the server minus " << kTtlBelowServer << ". Without it a reset has ttl " << kFullTtl << "\n";
    std::cout << "  not together: md5 with ao, or two of tworec, ipfrag, ipfragrev, segrev. tsup needs a decoy kind, not tworec\n";
    std::cout << "  not together: two of badseq, oldseq, futseq, seqovl. badack with futack. noack with noflags. dataofs with md5 or ao. none with a decoy kind\n";
    std::cout << "  not in proxy: tworec, ipfrag, ipfragrev, segrev, rstlate (they need the ClientHello or the TLS state)\n";
}


static void printShort() {
    std::cout << "prived_poc - root tests and a local proxy that keep a TLS connection alive on a line with a name whitelist\n\n";
    std::cout << "usage: sudo ./prived_poc test DOMAIN --ip IP                          runs every method once, shows which ones pass\n";
    std::cout << "       sudo ./prived_poc check DOMAIN --ip IP --method METHOD         runs one method with the full packet trace\n";
    std::cout << "       sudo ./prived_poc proxy --ip IP --method METHOD                starts the proxy with one method\n";
    std::cout << "       sudo ./prived_poc hops --ip IP\n";
    std::cout << "       ./prived_poc list                                              the METHOD words\n";
    std::cout << "       ./prived_poc help                                              the full manual\n\n";
    std::cout << "DOMAIN is the domain the firewall restricts, IP an IPv4 address of its server or CDN.\n";
}


static std::string heading(const std::string &title) {
    return paint(kHeadingColor, title) + "\n";
}


static void printHelp() {
    std::cout << heading("NAME");
    std::cout << "       prived_poc - root tests and a local proxy that keep a TLS connection alive on a line with a name whitelist\n\n";
    std::cout << heading("SYNOPSIS");
    std::cout << "       sudo prived_poc test DOMAIN --ip IP [OPTIONS]\n";
    std::cout << "       sudo prived_poc check DOMAIN --ip IP --method METHOD [OPTIONS]\n";
    std::cout << "       sudo prived_poc proxy --ip IP --method METHOD [OPTIONS]\n";
    std::cout << "       sudo prived_poc hops --ip IP\n";
    std::cout << "       prived_poc list | help\n\n";
    std::cout << heading("DESCRIPTION");
    std::cout << "       Opens a real TCP connection to IP and injects crafted packets around its start from a raw socket:\n";
    std::cout << "       decoy ClientHellos the server must not accept, resets the server never honours, and other single\n";
    std::cout << "       packets. A middlebox that reads them treats the connection differently. The server does not.\n";
    std::cout << "       Needs root for the raw socket, the packet socket and TCP_REPAIR. Linux, IPv4.\n\n";
    std::cout << "       DOMAIN is the real domain, the one the firewall restricts. IP is an IPv4 address of its server or CDN.\n\n";
    std::cout << heading("COMMANDS");
    std::cout << "       test DOMAIN    runs every method and some combinations: REQUESTS HEAD requests on one connection each. PASS = all answered\n";
    std::cout << "       check DOMAIN   runs one method and prints every packet of the connection\n";
    std::cout << "       proxy          listens on 127.0.0.1, applies the method to every connection, then relays it\n";
    std::cout << "       hops           counts the hops to the server and prints the decoy ttl\n";
    std::cout << "       list           the METHOD words with what each one sends\n";
    std::cout << "       help           this manual\n\n";
    std::cout << heading("OPTIONS");
    std::cout << "       As --name VALUE or --name=VALUE, in any order. The default is in brackets.\n\n";
    std::cout << "       --ip IP        IPv4 address of the server\n";
    std::cout << "       --method M     METHOD words joined by commas, for example rstmd5 or ttl,rst (check, proxy)\n";
    std::cout << "       --sni DOMAIN   whitelisted domain the decoys carry (" << kDefaultWhitelistedName << ")\n";
    std::cout << "       --ttl N        decoy ttl, 1-" << kMaxTtl << " (hop count to the server minus " << kTtlBelowServer << ")\n";
    std::cout << "       --requests N   HEAD requests on the connection, 1-" << kMaxRequests << " (test " << kDefaultTestRequests << ", check 1)\n";
    std::cout << "       --only LIST    test: only these methods. Join the words of one method with +: rst,ttl+rst (all)\n";
    std::cout << "       --log FILE     test: appends the full trace of every run to FILE (off)\n";
    std::cout << "       --port N       server port (" << kDefaultServerPort << ")\n";
    std::cout << "       --lport N      proxy: local port (" << kDefaultLocalPort << ")\n";
    std::cout << "       --quiet        proxy: prints one line per connection (off)\n\n";
    std::cout << heading("METHODS");
    std::cout << "       The full table is printed by: prived_poc list\n";
    std::cout << "       decoy kinds    a ClientHello for the whitelisted name that the server drops: badsum, ttl, md5, badseq ...\n";
    std::cout << "       resets         a reset the server never honours: rst (low ttl), rstmd5, rstnoack, rstbadack, rstlate ...\n";
    std::cout << "       single packets fin, zerowin, futts, nineacks\n";
    std::cout << "       placements     where the decoy or the real ClientHello goes: syndata, tworec, ipfrag, segrev ...\n";
    std::cout << "       The proxy cannot do tworec, ipfrag, ipfragrev, segrev and rstlate.\n\n";
    std::cout << heading("EXAMPLES");
    std::cout << "       sudo prived_poc test your.domain --ip CDN_IP --sni WHITELISTED_DOMAIN\n";
    std::cout << "       sudo prived_poc test your.domain --ip CDN_IP --only none,rst,rstmd5,ttl+rst --requests 30\n";
    std::cout << "       sudo prived_poc check your.domain --ip CDN_IP --method rstmd5 --requests 30\n";
    std::cout << "       sudo prived_poc proxy --ip CDN_IP --method rstmd5\n";
    std::cout << "       sudo prived_poc proxy --ip CDN_IP --method rst --ttl 16 --lport 9000 --quiet\n\n";
    std::cout << "       Try a running proxy:\n";
    std::cout << "              curl --resolve your.domain:" << kDefaultLocalPort << ":127.0.0.1 https://your.domain:" << kDefaultLocalPort << "/\n";
    std::cout << "       xray: outbound address 127.0.0.1, port " << kDefaultLocalPort << ", serverName stays your.domain.\n\n";
    std::cout << heading("EXIT STATUS");
    std::cout << "       0      passed (test: at least one method passed)\n";
    std::cout << "       1      not passed\n";
    std::cout << "       2      bad arguments\n";
}


static int badArguments(const std::string &problem) {
    std::cerr << problem << "\nrun with help for the commands, list for the methods\n";
    return 2;
}


static bool readPacket(int sniffer, const Flow &flow, Packet &packet, int timeoutMilliseconds) {
    double deadline = secondsSinceStart() + timeoutMilliseconds / 1000.0;
    while (secondsSinceStart() < deadline) {
        pollfd waiting{sniffer, POLLIN, 0};
        if (poll(&waiting, 1, 10) <= 0) continue;
        char buffer[65536];
        sockaddr_ll from{};
        socklen_t fromLength = sizeof from;
        ssize_t length = recvfrom(sniffer, buffer, sizeof buffer, 0, (sockaddr *)&from, &fromLength);
        if (length < 40 || from.sll_protocol != htons(ETH_P_IP)) continue;
        packet.bytes.assign(buffer, length);
        packet.ipHeaderLength = (buffer[0] & 15) * 4;
        if (buffer[9] == IPPROTO_ICMP && buffer[packet.ipHeaderLength] == 11 && (size_t)length >= packet.ipHeaderLength + 28 && numberAt(packet.bytes, packet.ipHeaderLength + 24, 4) == flow.serverAddress) {
            in_addr router{};
            router.s_addr = htonl(numberAt(packet.bytes, 12, 4));
            std::cout << label("ICMP") << secondsSinceStart() << " s time exceeded from router " << inet_ntoa(router) << std::endl;
            continue;
        }
        if (buffer[9] != IPPROTO_TCP || (size_t)length < packet.ipHeaderLength + 20) continue;
        uint32_t source = numberAt(packet.bytes, 12, 4);
        uint32_t destination = numberAt(packet.bytes, 16, 4);
        uint16_t sourcePort = numberAt(packet.bytes, packet.ipHeaderLength, 2);
        uint16_t destinationPort = numberAt(packet.bytes, packet.ipHeaderLength + 2, 2);
        packet.fromClient = destination == flow.serverAddress && destinationPort == flow.serverPort && sourcePort == flow.clientPort;
        bool fromServer = source == flow.serverAddress && sourcePort == flow.serverPort && destinationPort == flow.clientPort;
        if (!packet.fromClient && !fromServer) continue;
        if (packet.fromClient != (from.sll_pkttype == PACKET_OUTGOING)) continue;
        packet.tcpHeaderLength = ((unsigned char)buffer[packet.ipHeaderLength + 12] >> 4) * 4;
        packet.sequence = numberAt(packet.bytes, packet.ipHeaderLength + 4, 4);
        packet.acknowledgement = numberAt(packet.bytes, packet.ipHeaderLength + 8, 4);
        packet.flags = buffer[packet.ipHeaderLength + 13];
        packet.ttl = buffer[8];
        packet.dataLength = numberAt(packet.bytes, 2, 2) - packet.ipHeaderLength - packet.tcpHeaderLength;
        return true;
    }
    return false;
}


static std::string flagText(uint8_t flags) {
    std::string text;
    if (flags & 0x02) text += "S";
    if (flags & 0x01) text += "F";
    if (flags & 0x04) text += "R";
    if (flags & 0x08) text += "P";
    if (flags & 0x10) text += ".";
    if (text.empty()) text = "none";
    return text;
}


static void printPacket(const Packet &packet, const Flow &flow, const std::string &note) {
    uint32_t sequenceBase = flow.serverFirstSequence;
    uint32_t acknowledgementBase = flow.clientFirstSequence;
    std::string direction = "IN ";
    if (packet.fromClient) {
        sequenceBase = flow.clientFirstSequence;
        acknowledgementBase = flow.serverFirstSequence;
        direction = "OUT";
    }
    std::cout << label("PACKET") << secondsSinceStart() << " s " << direction << " Flags [" << flagText(packet.flags) << "], seq " << (int32_t)(packet.sequence - sequenceBase);
    if (packet.flags & 0x10) std::cout << ", ack " << (int32_t)(packet.acknowledgement - acknowledgementBase);
    std::cout << ", length " << packet.dataLength << ", ttl " << (int)packet.ttl << note << std::endl;
}


static SSL *startClientHello(SSL_CTX *context, const char *name, bool padded, std::string &clientHello, const char *groups = "X25519") {
    SSL *tls = SSL_new(context);
    SSL_set_tlsext_host_name(tls, name);
    SSL_set1_host(tls, name);
    SSL_set1_groups_list(tls, groups);
    if (padded) SSL_set_options(tls, SSL_OP_TLSEXT_PADDING);
    SSL_set_bio(tls, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_connect(tls);
    char *bytes = nullptr;
    long length = BIO_get_mem_data(SSL_get_wbio(tls), &bytes);
    clientHello.assign(bytes, length);
    return tls;
}


static std::string splitIntoTwoRecords(const std::string &clientHello, size_t firstRecordLength) {
    std::string start = clientHello.substr(0, 3);
    std::string body = clientHello.substr(5);
    size_t firstPart = firstRecordLength - 5;
    size_t secondPart = body.size() - firstPart;
    std::string first = start + char(firstPart >> 8) + char(firstPart & 255) + body.substr(0, firstPart);
    std::string second = start + char(secondPart >> 8) + char(secondPart & 255) + body.substr(firstPart);
    return first + second;
}


static std::string buildPacket(uint32_t source, const Flow &flow, uint32_t sequence, uint32_t acknowledgement, uint8_t flags, int ttl, const std::string &options, const std::string &payload) {
    std::string packet(40, '\0');
    packet[0] = 0x45;
    packet[6] = 0x40;
    packet[8] = char(ttl);
    packet[9] = IPPROTO_TCP;
    putNumber(packet, 12, 4, source);
    putNumber(packet, 16, 4, flow.serverAddress);
    putNumber(packet, 20, 2, flow.clientPort);
    putNumber(packet, 22, 2, flow.serverPort);
    putNumber(packet, 24, 4, sequence);
    putNumber(packet, 28, 4, acknowledgement);
    packet[32] = char(((20 + options.size()) / 4) << 4);
    packet[33] = char(flags);
    putNumber(packet, 34, 2, 64240);
    packet += options + payload;
    putNumber(packet, 2, 2, packet.size());
    putNumber(packet, 36, 2, tcpChecksum(packet, 20));
    return packet;
}


static bool shiftTimestamp(std::string &packet, size_t ipHeaderLength, size_t tcpHeaderLength, uint32_t shift) {
    size_t at = ipHeaderLength + 20;
    size_t end = ipHeaderLength + tcpHeaderLength;
    while (at < end) {
        unsigned char kind = packet[at];
        if (kind == 0) return false;
        if (kind == 1) {
            at += 1;
            continue;
        }
        if (kind == 8) {
            putNumber(packet, at + 2, 4, numberAt(packet, at + 2, 4) + shift);
            return true;
        }
        if ((unsigned char)packet[at + 1] < 2) return false;
        at += (unsigned char)packet[at + 1];
    }
    return false;
}


static std::string buildDecoy(const Packet &ack, const std::string &payload, const std::string &method, int decoyTtl);

static std::string changedAck(const Packet &ack, uint8_t flags, int window, uint32_t timestampShift, int ttl) {
    std::string packet = ack.bytes;
    size_t tcp = ack.ipHeaderLength;
    putNumber(packet, 4, 2, 0);
    packet[8] = char(ttl);
    packet[tcp + 13] = char(flags);
    if (window >= 0) putNumber(packet, tcp + 14, 2, uint32_t(window));
    if (timestampShift != 0) shiftTimestamp(packet, ack.ipHeaderLength, ack.tcpHeaderLength, timestampShift);
    putNumber(packet, tcp + 16, 2, 0);
    putNumber(packet, tcp + 16, 2, tcpChecksum(packet, ack.ipHeaderLength));
    return packet;
}

static bool hasAnyOf(const std::string &methods, std::string words) {
    while (!words.empty()) {
        std::string one = words.substr(0, words.find(","));
        words.erase(0, one.size() + 1);
        if (has(methods, one)) return true;
    }
    return false;
}

static std::string buildReset(const std::string &method, uint32_t source, const Flow &flow, uint32_t sequence, uint32_t acknowledgement, int ttl, std::string &text) {
    uint8_t flags = kResetAckFlags;
    std::string options;
    text = "sends a reset, ttl " + std::to_string(ttl);
    if (has(method, "rstnoack")) {
        flags = kResetFlags;
        text += ", no ACK flag";
    }
    if (has(method, "rstbadseq")) {
        sequence += kOlderSequence;
        text += ", sequence 10000 below the real one";
    }
    if (has(method, "rstfutseq")) {
        sequence += kFutureSequence;
        text += ", sequence 0x40000000 ahead";
    }
    if (has(method, "rstbadack")) {
        acknowledgement += kOlderAcknowledgement;
        text += ", acknowledgement 66000 below the real one";
    }
    if (has(method, "rstmd5")) {
        options = kMd5Option;
        text += ", TCP MD5 option";
    }
    std::string packet = buildPacket(source, flow, sequence, acknowledgement, flags, ttl, options, "");
    if (has(method, "rstbadsum")) {
        putNumber(packet, 36, 2, numberAt(packet, 36, 2) + 1);
        text += ", wrong TCP checksum";
    }
    return packet;
}

static void sendReset(int injector, const sockaddr_in &server, const std::string &method, uint32_t source, const Flow &flow, uint32_t sequence, uint32_t acknowledgement, int ttl, const std::string &when) {
    std::string text;
    std::string reset = buildReset(method, source, flow, sequence, acknowledgement, ttl, text);
    int copies = has(method, "rstx3") ? kResetCopies : 1;
    for (int number = 0; number < copies; number++) {
        if (sendto(injector, reset.data(), reset.size(), 0, (const sockaddr *)&server, sizeof server) != (ssize_t)reset.size()) fail("sendto (raw)");
    }
    std::cout << label("INJECT") << secondsSinceStart() << " s " << text << (copies > 1 ? ", " + std::to_string(copies) + " times" : "") << ", " << when << "\n";
}

static std::string buildData(const Packet &ack, const std::string &payload, uint32_t offset) {
    std::string packet = buildDecoy(ack, payload, "", 64);
    size_t tcp = ack.ipHeaderLength;
    putNumber(packet, tcp + 4, 4, ack.sequence + offset);
    putNumber(packet, tcp + 16, 2, 0);
    putNumber(packet, tcp + 16, 2, tcpChecksum(packet, ack.ipHeaderLength));
    return packet;
}

static void splitIntoFragments(const std::string &packet, size_t ipHeaderLength, size_t cut, std::string &first, std::string &second) {
    first = packet.substr(0, ipHeaderLength + cut);
    second = packet.substr(0, ipHeaderLength) + packet.substr(ipHeaderLength + cut);
    putNumber(first, 2, 2, first.size());
    putNumber(first, 4, 2, kFragmentId);
    putNumber(first, 6, 2, kMoreFragments);
    putNumber(second, 2, 2, second.size());
    putNumber(second, 4, 2, kFragmentId);
    putNumber(second, 6, 2, cut / 8);
}

static void moveTimestampFirst(std::string &packet, size_t tcp, size_t tcpHeaderLength) {
    size_t at = tcp + 20;
    size_t end = tcp + tcpHeaderLength;
    while (at + 1 < end) {
        unsigned char kind = packet[at];
        if (kind == 0) return;
        if (kind == 1) {
            at += 1;
            continue;
        }
        size_t length = (unsigned char)packet[at + 1];
        if (length < 2) return;
        if (kind == 8) {
            std::string timestamp = packet.substr(at, length);
            packet.erase(at, length);
            packet.insert(tcp + 20, timestamp);
            return;
        }
        at += length;
    }
}

static std::string buildDecoy(const Packet &ack, const std::string &payload, const std::string &method, int decoyTtl) {
    std::string packet = ack.bytes.substr(0, ack.ipHeaderLength + ack.tcpHeaderLength);
    size_t tcp = ack.ipHeaderLength;
    size_t tcpHeaderLength = ack.tcpHeaderLength;
    packet[tcp + 13] = 0x18;
    if (has(method, "badseq")) putNumber(packet, tcp + 4, 4, ack.sequence + kOlderSequence);
    if (has(method, "badack")) putNumber(packet, tcp + 8, 4, ack.acknowledgement + kOlderAcknowledgement);
    if (has(method, "noack")) packet[tcp + 13] = 0x08;
    if (has(method, "oldseq")) putNumber(packet, tcp + 4, 4, ack.sequence - payload.size());
    if (has(method, "futseq")) putNumber(packet, tcp + 4, 4, ack.sequence + kFutureSequence);
    if (has(method, "seqovl")) putNumber(packet, tcp + 4, 4, ack.sequence - (payload.size() - 1));
    if (has(method, "futack")) putNumber(packet, tcp + 8, 4, ack.acknowledgement + 0x10000000);
    if (has(method, "noflags")) packet[tcp + 13] = 0x00;
    if (has(method, "frag")) packet[6] = 0x20;
    if (has(method, "ttl")) packet[8] = char(decoyTtl);
    if (has(method, "oldts") && !shiftTimestamp(packet, tcp, tcpHeaderLength, kOlderTimestamp)) {
        std::cerr << "oldts: this connection has no TCP timestamp option\n";
        exit(1);
    }
    if (has(method, "tsup")) moveTimestampFirst(packet, tcp, tcpHeaderLength);
    if (has(method, "md5")) {
        packet += kMd5Option;
        tcpHeaderLength += 20;
        packet[tcp + 12] = char((tcpHeaderLength / 4) << 4);
    }
    if (has(method, "ao")) {
        packet += std::string("\x1d\x10\x01\x01", 4) + std::string(12, '\x5a');
        tcpHeaderLength += 16;
        packet[tcp + 12] = char((tcpHeaderLength / 4) << 4);
    }
    if (has(method, "dataofs")) packet[tcp + 12] = char(0xf0);
    packet += payload;
    putNumber(packet, 2, 2, packet.size());
    putNumber(packet, 4, 2, 0);
    if (has(method, "frag")) putNumber(packet, 4, 2, 0x4242);
    putNumber(packet, tcp + 16, 2, 0);
    uint16_t checksum = tcpChecksum(packet, ack.ipHeaderLength);
    if (has(method, "badsum")) checksum += 1;
    putNumber(packet, tcp + 16, 2, checksum);
    return packet;
}


static std::string readResponseHead(SSL *tls) {
    std::string response;
    char buffer[4096];
    while (response.find("\r\n\r\n") == std::string::npos) {
        int received = SSL_read(tls, buffer, sizeof buffer);
        if (received <= 0) return "";
        response.append(buffer, received);
    }
    return response.substr(0, response.find("\r\n"));
}

static bool hasDecoy(const std::string &method) {
    return hasAnyOf(method, wordsIn(kDecoyKind));
}


static bool needsTtl(const std::string &method) {
    bool resetNeedsIt = hasAnyOf(method, wordsIn(kReset)) && !hasAnyOf(method, kResetsTheServerIgnores);
    return resetNeedsIt || hasAnyOf(method, "ttl,tworec,synack,rstfirst,twofins,wscale,fin,zerowin,futts");
}


static std::string methodProblem(const std::string &method, bool forProxy) {
    if (method.empty()) return "--method is missing";
    std::string rest = method;
    while (!rest.empty()) {
        std::string one = rest.substr(0, rest.find(","));
        rest.erase(0, one.size() + 1);
        if (!isMethodWord(one)) return "unknown METHOD word '" + one + "'";
    }
    if (has(method, "md5") && has(method, "ao")) return "md5 and ao cannot be combined";
    if (has(method, "badseq") + has(method, "oldseq") + has(method, "futseq") + has(method, "seqovl") > 1) return "use only one of badseq, oldseq, futseq, seqovl";
    if (has(method, "badack") && has(method, "futack")) return "badack and futack cannot be combined";
    if (has(method, "noack") && has(method, "noflags")) return "noack and noflags cannot be combined";
    if (has(method, "dataofs") && (has(method, "md5") || has(method, "ao"))) return "dataofs cannot be combined with md5 or ao";
    if (has(method, "none") && hasAnyOf(method, wordsIn(kDecoyKind).c_str())) return "none sends no decoy and cannot be combined with a decoy kind";
    if (has(method, "tsup") && (!hasDecoy(method) || has(method, "tworec"))) return "tsup needs a decoy kind and cannot be used with tworec";
    if (has(method, "tworec") + has(method, "ipfrag") + has(method, "ipfragrev") + has(method, "segrev") > 1) return "use only one of tworec, ipfrag, ipfragrev, segrev";
    if (forProxy && hasAnyOf(method, kNeedTheClientHello)) return "the proxy cannot do tworec, ipfrag, ipfragrev, segrev or rstlate";
    return "";
}


static void keepOnlyPort(int sniffer, uint16_t port) {
    sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_PROTOCOL)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IP, 0, 9),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_ICMP, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP, 0, 6),
        BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0),
        BPF_STMT(BPF_LD | BPF_H | BPF_IND, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, port, 2, 0),
        BPF_STMT(BPF_LD | BPF_H | BPF_IND, 2),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, port, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0xffff),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    sock_fprog program{sizeof code / sizeof code[0], code};
    if (setsockopt(sniffer, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof program) != 0) fail("setsockopt SO_ATTACH_FILTER");
}


static int countHops(const sockaddr_in &server) {
    std::vector<pollfd> probes;
    for (int ttl = 1; ttl <= kHopProbes; ttl++) {
        int probe = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (probe < 0) fail("socket");
        if (setsockopt(probe, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) != 0) fail("setsockopt IP_TTL");
        connect(probe, (const sockaddr *)&server, sizeof server);
        probes.push_back({probe, POLLOUT, 0});
    }
    usleep(kHopWaitMilliseconds * 1000);
    poll(probes.data(), probes.size(), 0);
    int hops = 0;
    int completed = 0;
    for (int ttl = kHopProbes; ttl >= 1; ttl--) {
        int error = 1;
        socklen_t errorLength = sizeof error;
        getsockopt(probes[ttl - 1].fd, SOL_SOCKET, SO_ERROR, &error, &errorLength);
        if ((probes[ttl - 1].revents & POLLOUT) && error == 0) {
            hops = ttl;
            completed++;
        }
        close(probes[ttl - 1].fd);
    }
    std::cout << label("HOPS") << kHopProbes << " x connect() with IP_TTL 1.." << kHopProbes << ": " << completed << " completed, lowest IP_TTL " << hops << "\n";
    return hops;
}


static int relay(int client, int connection) {
    timeval noTimeout{0, 0};
    setsockopt(connection, SOL_SOCKET, SO_RCVTIMEO, &noTimeout, sizeof noTimeout);
    setsockopt(connection, SOL_SOCKET, SO_SNDTIMEO, &noTimeout, sizeof noTimeout);
    std::cout << label("RELAY") << secondsSinceStart() << " s relays client fd " << client << " <> server fd " << connection << std::endl;
    std::vector<char> buffer(kRelayBufferBytes);
    uint64_t moved[2] = {0, 0};
    pollfd sides[2] = {{client, POLLIN, 0}, {connection, POLLIN, 0}};
    int other[2] = {connection, client};
    bool broken = false;
    while (!broken && (sides[0].fd >= 0 || sides[1].fd >= 0)) {
        if (poll(sides, 2, -1) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int side = 0; side < 2 && !broken; side++) {
            if (sides[side].fd < 0 || sides[side].revents == 0) continue;
            ssize_t length = recv(sides[side].fd, buffer.data(), buffer.size(), 0);
            if (length < 0) broken = true;
            if (length <= 0) {
                shutdown(other[side], SHUT_WR);
                sides[side].fd = -1;
                continue;
            }
            ssize_t sent = 0;
            while (sent < length && !broken) {
                ssize_t more = send(other[side], buffer.data() + sent, length - sent, MSG_NOSIGNAL);
                if (more <= 0) broken = true;
                if (more > 0) sent += more;
            }
            moved[side] += sent;
        }
    }
    std::cout << label("CLOSE") << secondsSinceStart() << " s up " << moved[0] << " bytes, down " << moved[1] << " bytes\n";
    close(client);
    close(connection);
    return 0;
}


static int runOnce(const Options &options, int client, int resultPipe) {
    const std::string &method = options.method;
    const char *serverIp = options.serverIp.c_str();
    const char *realName = options.realName.c_str();
    const char *whitelistedName = options.whitelistedName.c_str();
    int requests = options.requests;
    int decoyTtl = options.decoyTtl ? options.decoyTtl : kFullTtl;
    bool hasDecoyKind = hasDecoy(method);
    bool wantsReset = hasAnyOf(method, wordsIn(kReset));

    SSL_CTX *context = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_default_verify_paths(context);
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, nullptr);
    std::string decoyHello;
    SSL_free(startClientHello(context, whitelistedName, !has(method, "tworec"), decoyHello));
    std::cout << label("BUILD") << "decoy ClientHello: SNI " << paint(kDecoyColor, whitelistedName) << ", " << decoyHello.size() << " bytes, method " << method << "\n";

    int injector = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (injector < 0) fail("raw socket (run with sudo)");
    int noDefragment = 1;
    if (setsockopt(injector, IPPROTO_IP, IP_NODEFRAG, &noDefragment, sizeof noDefragment) != 0) fail("setsockopt IP_NODEFRAG");

    sockaddr_in server{};
    server.sin_family = AF_INET;
    server.sin_port = htons(uint16_t(options.port));
    if (inet_pton(AF_INET, serverIp, &server.sin_addr) != 1) return badArguments(std::string("not an IPv4 address: ") + serverIp);
    int probe = socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in local{};
    socklen_t localLength = sizeof local;
    if (connect(probe, (sockaddr *)&server, sizeof server) != 0 || getsockname(probe, (sockaddr *)&local, &localLength) != 0) fail("finding the local address");
    close(probe);
    uint32_t localAddress = ntohl(local.sin_addr.s_addr);

    int connection = socket(AF_INET, SOCK_STREAM, 0);
    if (connection < 0) fail("socket");
    local.sin_port = 0;
    if (bind(connection, (sockaddr *)&local, sizeof local) != 0) fail("bind");
    if (getsockname(connection, (sockaddr *)&local, &localLength) != 0) fail("getsockname");
    timeval timeout{kWaitMilliseconds / 1000, 0};
    if (setsockopt(connection, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) != 0) fail("setsockopt SO_RCVTIMEO");
    if (setsockopt(connection, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout) != 0) fail("setsockopt SO_SNDTIMEO");

    Flow flow;
    flow.serverAddress = ntohl(server.sin_addr.s_addr);
    flow.serverPort = uint16_t(options.port);
    flow.clientPort = ntohs(local.sin_port);
    int sniffer = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ALL));
    if (sniffer < 0) fail("packet socket (run with sudo)");
    keepOnlyPort(sniffer, flow.clientPort);
    std::cout << label("ROOT") << "packet socket = fd " << sniffer << " (filter: tcp port " << flow.clientPort << ", icmp), raw socket = fd " << injector << "\n";

    std::cout << "\n";
    if (has(method, "syndata") || has(method, "presyn") || has(method, "synack") || has(method, "twofins") || has(method, "rstfirst") || has(method, "wscale")) {
        int on = 1;
        int sendQueue = TCP_SEND_QUEUE;
        int off = -1;
        uint32_t firstSequence = 0x10000000 + (uint32_t)getpid() * 7919;
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR, &on, sizeof on) != 0) fail("setsockopt TCP_REPAIR");
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR_QUEUE, &sendQueue, sizeof sendQueue) != 0) fail("setsockopt TCP_REPAIR_QUEUE");
        if (setsockopt(connection, IPPROTO_TCP, TCP_QUEUE_SEQ, &firstSequence, sizeof firstSequence) != 0) fail("setsockopt TCP_QUEUE_SEQ");
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR, &off, sizeof off) != 0) fail("setsockopt TCP_REPAIR off");
        std::cout << label("REPAIR") << "sets the first sequence number to " << firstSequence << "\n";
        if (has(method, "synack")) {
            std::string fake = buildPacket(localAddress, flow, firstSequence, 0, 0x12, decoyTtl, "", "");
            if (sendto(injector, fake.data(), fake.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)fake.size()) fail("sendto (raw)");
            std::cout << label("INJECT") << secondsSinceStart() << " s sends a SYN-ACK with ttl " << decoyTtl << " before the SYN\n";
            usleep(20000);
        }
        if (has(method, "rstfirst")) {
            std::string first = buildPacket(localAddress, flow, firstSequence, 0, 0x04, decoyTtl, "", "");
            if (sendto(injector, first.data(), first.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)first.size()) fail("sendto (raw)");
            std::cout << label("INJECT") << secondsSinceStart() << " s sends a reset with ttl " << decoyTtl << " before the SYN\n";
            usleep(20000);
        }
        if (has(method, "wscale")) {
            std::string poison = buildPacket(localAddress, flow, firstSequence, 0, kSynFlags, decoyTtl, std::string(kPoisonSynOptions, sizeof kPoisonSynOptions - 1), "");
            if (sendto(injector, poison.data(), poison.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)poison.size()) fail("sendto (raw)");
            std::cout << label("INJECT") << secondsSinceStart() << " s sends a SYN with ttl " << decoyTtl << " before the SYN, same sequence, MSS 536, window scale 14, no timestamp, no SACK; waits " << kRouterReportMicroseconds / 1000 << " ms\n";
            usleep(kRouterReportMicroseconds);
        }
        if (has(method, "twofins")) {
            std::string fin = buildPacket(localAddress, flow, firstSequence, 0, 0x01, decoyTtl, "", "");
            if (sendto(injector, fin.data(), fin.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)fin.size()) fail("sendto (raw)");
            if (sendto(injector, fin.data(), fin.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)fin.size()) fail("sendto (raw)");
            std::cout << label("INJECT") << secondsSinceStart() << " s sends two FINs with ttl " << decoyTtl << " before the SYN\n";
            usleep(20000);
        }
        if (has(method, "syndata")) {
            std::string options("\x02\x04\x05\xb4\x01\x01\x04\x02", 8);
            std::string syn = buildPacket(localAddress, flow, firstSequence, 0, 0x02, 64, options, decoyHello);
            if (sendto(injector, syn.data(), syn.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)syn.size()) fail("sendto (raw SYN)");
            std::cout << label("INJECT") << secondsSinceStart() << " s sends a SYN with the decoy as data, " << decoyHello.size() << " bytes, SNI " << paint(kDecoyColor, whitelistedName) << "; the kernel's SYN follows\n";
        }
        if (has(method, "presyn")) {
            int flags = fcntl(connection, F_GETFL);
            fcntl(connection, F_SETFL, flags | O_NONBLOCK);
            connect(connection, (sockaddr *)&server, sizeof server);
            std::string early = buildPacket(localAddress, flow, firstSequence + 1, 0, 0x08, 64, "", decoyHello);
            if (sendto(injector, early.data(), early.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)early.size()) fail("sendto (raw)");
            std::cout << label("INJECT") << secondsSinceStart() << " s sends the decoy after the SYN, before the SYN-ACK: " << decoyHello.size() << " bytes, no ACK flag, SNI " << paint(kDecoyColor, whitelistedName) << "\n";
            pollfd waiting{connection, POLLOUT, 0};
            poll(&waiting, 1, kWaitMilliseconds);
            fcntl(connection, F_SETFL, flags);
        }
    }
    if (connect(connection, (sockaddr *)&server, sizeof server) != 0 && errno != EISCONN) fail("connect");
    int sendImmediately = 1;
    setsockopt(connection, IPPROTO_TCP, TCP_NODELAY, &sendImmediately, sizeof sendImmediately);
    std::cout << label("TCP") << secondsSinceStart() << " s socket = fd " << connection << ", connected, local port " << flow.clientPort << " > " << serverIp << ":" << options.port << "\n";

    Packet packet;
    Packet ourAck;
    bool haveAck = false;
    while (!haveAck && readPacket(sniffer, flow, packet, 2000)) {
        if (packet.fromClient && (packet.flags & 0x02)) flow.clientFirstSequence = packet.sequence;
        if (!packet.fromClient && (packet.flags & 0x02)) flow.serverFirstSequence = packet.sequence;
        if (packet.fromClient && packet.flags == 0x10) {
            ourAck = packet;
            haveAck = true;
        }
        printPacket(packet, flow, "");
    }
    if (!haveAck) {
        std::cerr << "did not see this connection's handshake on the packet socket\n";
        return 1;
    }
    tcp_info state{};
    socklen_t stateLength = sizeof state;
    getsockopt(connection, IPPROTO_TCP, TCP_INFO, &state, &stateLength);
    int watchMilliseconds = std::max(300, (int)(state.tcpi_rtt * 3 / 1000));

    std::cout << "\n";
    if (has(method, "nineacks")) {
        std::string bare = ourAck.bytes;
        putNumber(bare, 4, 2, 0);
        putNumber(bare, ourAck.ipHeaderLength + 16, 2, 0);
        putNumber(bare, ourAck.ipHeaderLength + 16, 2, tcpChecksum(bare, ourAck.ipHeaderLength));
        for (int number = 0; number < 9; number++) {
            if (sendto(injector, bare.data(), bare.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)bare.size()) fail("sendto (raw)");
        }
        std::cout << label("INJECT") << secondsSinceStart() << " s sends the handshake ACK nine more times\n";
    }
    if (has(method, "futts")) {
        std::string future = changedAck(ourAck, kAckFlags, -1, kFutureTimestamp, decoyTtl);
        if (sendto(injector, future.data(), future.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)future.size()) fail("sendto (raw)");
        std::cout << label("INJECT") << secondsSinceStart() << " s sends the handshake ACK again with ttl " << decoyTtl << " and TSval + " << kFutureTimestamp << "\n";
        usleep(watchMilliseconds * 1000);
    }
    if (has(method, "zerowin")) {
        std::string closed = changedAck(ourAck, kAckFlags, 0, 0, decoyTtl);
        if (sendto(injector, closed.data(), closed.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)closed.size()) fail("sendto (raw)");
        std::cout << label("INJECT") << secondsSinceStart() << " s sends the handshake ACK again with ttl " << decoyTtl << " and window 0\n";
        usleep(watchMilliseconds * 1000);
    }
    if (has(method, "fin")) {
        std::string fin = changedAck(ourAck, kFinAckFlags, -1, 0, decoyTtl);
        if (sendto(injector, fin.data(), fin.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)fin.size()) fail("sendto (raw)");
        std::cout << label("INJECT") << secondsSinceStart() << " s sends a FIN+ACK with ttl " << decoyTtl << " at the next sequence number, no data\n";
        usleep(watchMilliseconds * 1000);
    }
    bool decoyAccepted = false;
    bool decoyDiscarded = false;
    double duplicateAckTime = 0;
    bool resetSeen = false;
    if (wantsReset && !has(method, "rstlate") && !hasDecoyKind) {
        sendReset(injector, server, method, localAddress, flow, ourAck.sequence, ourAck.acknowledgement, decoyTtl, "after the TCP handshake");
        usleep(watchMilliseconds * 1000);
    }
    if (hasDecoyKind || has(method, "tworec")) {
        std::string decoyMethod = method;
        if (has(method, "tworec")) decoyMethod += ",ttl";
        std::string decoyData = decoyHello;
        int32_t overlapBytes = 0;
        if (has(decoyMethod, "seqovl")) {
            decoyData += kTlsHandshakeRecord;
            overlapBytes = 1;
        }
        std::string decoy = buildDecoy(ourAck, decoyData, decoyMethod, decoyTtl);
        if (sendto(injector, decoy.data(), decoy.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)decoy.size()) fail("sendto (raw)");
        std::cout << label("INJECT") << secondsSinceStart() << " s sendto(fd " << injector << ", " << decoy.size() << " bytes): the handshake ACK with PSH and " << decoyData.size() << " bytes of decoy data, changed for " << decoyMethod << "\n";
        if (wantsReset && !has(method, "rstlate")) {
            usleep(20000);
            sendReset(injector, server, method, localAddress, flow, ourAck.sequence + decoyHello.size(), ourAck.acknowledgement, decoyTtl, "at the sequence after the decoy");
        }
        std::cout << label("WAIT") << watchMilliseconds << " ms (tcpi_rtt " << state.tcpi_rtt / 1000 << " ms), printing every packet" << std::endl;
        double deadline = secondsSinceStart() + watchMilliseconds / 1000.0;
        while (secondsSinceStart() < deadline) {
            if (!readPacket(sniffer, flow, packet, 50)) continue;
            std::string note;
            if (packet.fromClient && packet.dataLength == decoyData.size()) note = "   <- the decoy, SNI " + paint(kDecoyColor, whitelistedName);
            if (!packet.fromClient && (packet.flags & 0x04)) resetSeen = true;
            int32_t acked = (int32_t)(packet.acknowledgement - flow.clientFirstSequence) - 1;
            if (!packet.fromClient && (packet.flags & 0x10) && acked > overlapBytes) {
                decoyAccepted = true;
                note = "   <- the server acknowledged the decoy";
            }
            if (!packet.fromClient && (packet.flags & 0x10) && overlapBytes && acked == overlapBytes) note = "   <- the server acknowledged only the 1 overlapping byte";
            bool duplicateAck = !packet.fromClient && (packet.flags & 0x17) == 0x10 && packet.dataLength == 0 && packet.sequence == ourAck.acknowledgement && packet.acknowledgement == ourAck.sequence;
            if (duplicateAck) {
                decoyDiscarded = true;
                duplicateAckTime = secondsSinceStart();
                note = "   <- duplicate ACK: the server got the decoy and discarded it";
            }
            printPacket(packet, flow, note);
            if (duplicateAck && !wantsReset) break;
        }
        if (decoyAccepted) {
            std::cout << "        the server accepted the decoy\n";
            std::cout << paint(kBadColor, "FAILED") << "\n";
            return 1;
        }
        if (resetSeen) std::cout << "        a reset arrived after the decoy\n";
        if (decoyDiscarded) std::cout << "        confirmed by a duplicate ACK at " << duplicateAckTime << " s: the decoy reached the server and was discarded\n";
        if (!resetSeen && !decoyDiscarded) std::cout << "        the server did not acknowledge the decoy\n";
        if (!decoyDiscarded && hasAnyOf(decoyMethod, "badseq,oldseq,futseq")) std::cout << "        no duplicate ACK in " << watchMilliseconds << " ms: the decoy may have been dropped before the server\n";
    }

    std::cout << "\n";
    if (client >= 0) {
        close(sniffer);
        close(injector);
        SSL_CTX_free(context);
        return relay(client, connection);
    }
    SSL *tls = nullptr;
    if (has(method, "tworec")) {
        std::string realHello;
        tls = startClientHello(context, realName, true, realHello);
        if (decoyHello.size() >= realHello.size()) {
            std::cerr << "tworec: the decoy ClientHello (" << decoyHello.size() << " bytes) must be shorter than the real one (" << realHello.size() << " bytes); use a shorter WHITELISTED_DOMAIN\n";
            return 1;
        }
        std::string framed = splitIntoTwoRecords(realHello, decoyHello.size());
        int on = 1;
        int sendQueue = TCP_SEND_QUEUE;
        int off = -1;
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR, &on, sizeof on) != 0) fail("setsockopt TCP_REPAIR");
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR_QUEUE, &sendQueue, sizeof sendQueue) != 0) fail("setsockopt TCP_REPAIR_QUEUE");
        if (send(connection, framed.data(), decoyHello.size(), 0) != (ssize_t)decoyHello.size()) fail("send (repair)");
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR, &off, sizeof off) != 0) fail("setsockopt TCP_REPAIR off");
        std::cout << label("REPAIR") << "queues the first TLS record of the real ClientHello (" << decoyHello.size() << " bytes) as already sent\n";
        if (send(connection, framed.data() + decoyHello.size(), framed.size() - decoyHello.size(), 0) < 0) fail("send");
        std::cout << label("SEND") << secondsSinceStart() << " s sends the second TLS record (" << framed.size() - decoyHello.size() << " bytes); the kernel resends the first" << std::endl;
        SSL_set_fd(tls, connection);
    } else if (has(method, "ipfrag") || has(method, "ipfragrev") || has(method, "segrev")) {
        std::string realHello;
        tls = startClientHello(context, realName, false, realHello, kLargeHelloGroups);
        size_t nameLength = strlen(realName);
        std::string nameInHello = std::string(1, '\0') + char(nameLength >> 8) + char(nameLength & 255) + realName;
        size_t nameAt = realHello.find(nameInHello);
        if (nameAt == std::string::npos) {
            std::cerr << "the real name was not found in the ClientHello\n";
            return 1;
        }
        nameAt += 3;
        size_t middle = nameAt + nameLength / 2;
        size_t cut = (ourAck.tcpHeaderLength + middle) / 8 * 8;
        if (cut <= ourAck.tcpHeaderLength + nameAt) cut += 8;
        bool cutInside = has(method, "segrev") ? middle > nameAt : cut - ourAck.tcpHeaderLength < nameAt + nameLength;
        if (!cutInside) {
            std::cerr << "DOMAIN is too short to cut inside it for this placement (ipfrag needs a fragment boundary every 8 bytes)\n";
            return 1;
        }
        int on = 1;
        int sendQueue = TCP_SEND_QUEUE;
        int off = -1;
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR, &on, sizeof on) != 0) fail("setsockopt TCP_REPAIR");
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR_QUEUE, &sendQueue, sizeof sendQueue) != 0) fail("setsockopt TCP_REPAIR_QUEUE");
        if (send(connection, realHello.data(), realHello.size(), 0) != (ssize_t)realHello.size()) fail("send (repair)");
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR, &off, sizeof off) != 0) fail("setsockopt TCP_REPAIR off");
        std::cout << label("REPAIR") << "queues the real ClientHello (" << realHello.size() << " bytes, SNI " << paint(kRealColor, realName) << " at bytes " << nameAt + 1 << "-" << nameAt + nameLength << ") as already sent\n";
        std::string one;
        std::string two;
        if (has(method, "segrev")) {
            one = buildData(ourAck, realHello.substr(0, middle), 0);
            two = buildData(ourAck, realHello.substr(middle), middle);
            if (sendto(injector, two.data(), two.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)two.size()) fail("sendto (raw)");
            if (sendto(injector, one.data(), one.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)one.size()) fail("sendto (raw)");
            std::cout << label("INJECT") << secondsSinceStart() << " s sends two TCP segments cut after byte " << middle << ", second first: seq " << middle + 1 << ":" << realHello.size() + 1 << " then seq 1:" << middle + 1 << "\n";
        } else {
            std::string whole = buildData(ourAck, realHello, 0);
            splitIntoFragments(whole, ourAck.ipHeaderLength, cut, one, two);
            bool reversed = has(method, "ipfragrev");
            const std::string &sentFirst = reversed ? two : one;
            const std::string &sentSecond = reversed ? one : two;
            if (sendto(injector, sentFirst.data(), sentFirst.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)sentFirst.size()) fail("sendto (raw)");
            if (sendto(injector, sentSecond.data(), sentSecond.size(), 0, (sockaddr *)&server, sizeof server) != (ssize_t)sentSecond.size()) fail("sendto (raw)");
            std::cout << label("INJECT") << secondsSinceStart() << " s sends one TCP segment of " << realHello.size() << " bytes as two IP fragments, id " << kFragmentId << ": offset 0 with " << cut << " bytes (TCP header and ClientHello bytes 1-" << cut - ourAck.tcpHeaderLength << "), offset " << cut << " with " << whole.size() - ourAck.ipHeaderLength - cut << " bytes" << (reversed ? ", second first" : "") << "\n";
        }
        SSL_set_fd(tls, connection);
    } else {
        tls = SSL_new(context);
        SSL_set_tlsext_host_name(tls, realName);
        SSL_set1_host(tls, realName);
        SSL_set_fd(tls, connection);
    }
    ERR_clear_error();
    errno = 0;
    std::cout << label("TLS") << "SSL_connect with the real ClientHello, SNI " << paint(kRealColor, realName) << std::endl;
    int connected = SSL_connect(tls);
    int connectErrno = errno;
    unsigned long tlsError = ERR_get_error();
    int shown = 0;
    while (shown < 8 && readPacket(sniffer, flow, packet, 20)) {
        printPacket(packet, flow, "");
        shown++;
    }
    if (connected != 1) {
        std::cout << label("TLS") << "SSL_connect failed: " << ERR_error_string(tlsError, nullptr) << ", socket: " << std::strerror(connectErrno) << "\n";
        std::cout << paint(kBadColor, "FAILED") << "\n";
        return 1;
    }
    std::cout << label("TLS") << paint(kGoodColor, "SSL_connect = 1") << ": " << SSL_get_version(tls) << ", " << SSL_get_cipher(tls) << ", certificate verified for " << paint(kRealColor, realName) << "\n";

    if (has(method, "rstlate")) {
        int on = 1;
        int off = -1;
        int sendQueue = TCP_SEND_QUEUE;
        int receiveQueue = TCP_RECV_QUEUE;
        uint32_t nextSequence = 0;
        uint32_t nextAcknowledgement = 0;
        socklen_t numberLength = sizeof nextSequence;
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR, &on, sizeof on) != 0) fail("setsockopt TCP_REPAIR");
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR_QUEUE, &sendQueue, sizeof sendQueue) != 0) fail("setsockopt TCP_REPAIR_QUEUE");
        if (getsockopt(connection, IPPROTO_TCP, TCP_QUEUE_SEQ, &nextSequence, &numberLength) != 0) fail("getsockopt TCP_QUEUE_SEQ");
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR_QUEUE, &receiveQueue, sizeof receiveQueue) != 0) fail("setsockopt TCP_REPAIR_QUEUE");
        if (getsockopt(connection, IPPROTO_TCP, TCP_QUEUE_SEQ, &nextAcknowledgement, &numberLength) != 0) fail("getsockopt TCP_QUEUE_SEQ");
        if (setsockopt(connection, IPPROTO_TCP, TCP_REPAIR, &off, sizeof off) != 0) fail("setsockopt TCP_REPAIR off");
        sendReset(injector, server, method, localAddress, flow, nextSequence, nextAcknowledgement, decoyTtl, "after the TLS handshake");
        usleep(watchMilliseconds * 1000);
    }

    std::cout << "\n";
    std::string request = std::string("HEAD / HTTP/1.1\r\nHost: ") + realName + "\r\n\r\n";
    int answered = 0;
    for (int number = 1; number <= requests; number++) {
        std::string statusLine;
        if (SSL_write(tls, request.data(), request.size()) > 0) statusLine = readResponseHead(tls);
        if (statusLine.empty()) {
            std::cout << label("HTTP") << secondsSinceStart() << " s request " << number << " of " << requests << ": " << paint(kBadColor, "no answer") << " within " << kWaitMilliseconds << " ms\n";
            break;
        }
        answered++;
        if (number == 1 || number == requests) std::cout << label("HTTP") << secondsSinceStart() << " s request " << number << " of " << requests << ": " << statusLine << std::endl;
        usleep(200000);
    }
    std::string verdict = std::to_string(answered) + " of " + std::to_string(requests) + " requests answered on one connection";
    if (answered == requests) std::cout << label("RESULT") << paint(kGoodColor, verdict) << "\n";
    if (answered != requests) std::cout << label("RESULT") << paint(kBadColor, verdict) << "\n";
    SSL_shutdown(tls);
    SSL_free(tls);
    SSL_CTX_free(context);
    close(connection);
    close(sniffer);
    close(injector);
    if (resultPipe >= 0 && write(resultPipe, &answered, sizeof answered) != sizeof answered) fail("write (result)");
    if (answered != requests) return 1;
    return 0;
}


static void sendOutputTo(const std::string &file) {
    int sink = open(file.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (sink < 0) fail("open (output)");
    dup2(sink, STDOUT_FILENO);
    dup2(sink, STDERR_FILENO);
    close(sink);
}


static std::string textOf(const std::string &method) {
    for (const MethodWord &entry : kMethodWords) {
        if (method == entry.word) return entry.text;
    }
    return "combines these words (join them with + in --only)";
}


static int runTests(Options options) {
    std::vector<std::string> methods;
    std::string rest = options.only;
    while (!rest.empty()) {
        std::string one = rest.substr(0, rest.find(","));
        rest.erase(0, one.size() + 1);
        std::replace(one.begin(), one.end(), '+', ',');
        std::string problem = methodProblem(one, false);
        if (!problem.empty()) return badArguments("--only: " + problem);
        methods.push_back(one);
    }
    if (methods.empty()) {
        methods.push_back("none");
        for (const MethodWord &entry : kMethodWords) {
            if (!has(kNotTestedAlone, entry.word) && std::string(entry.word) != "none") methods.push_back(entry.word);
        }
        for (const char *mix : kTestedMixes) methods.push_back(mix);
    }
    std::cout << label("TEST") << methods.size() << " methods, " << options.requests << " requests each on one connection to " << options.serverIp << ":" << options.port << ", real name " << paint(kRealColor, options.realName) << ", decoy name " << paint(kDecoyColor, options.whitelistedName) << ", decoy ttl " << options.decoyTtl << "\n\n";
    size_t longest = 0;
    for (const std::string &method : methods) longest = std::max(longest, method.size());
    int nameWidth = static_cast<int>(longest) + 2;
    int passed = 0;
    bool unrestricted = false;
    std::string firstPassing;
    for (const std::string &method : methods) {
        int channel[2];
        if (pipe(channel) != 0) fail("pipe");
        double began = secondsSinceStart();
        std::cout << std::flush;
        pid_t child = fork();
        if (child < 0) fail("fork");
        if (child == 0) {
            close(channel[0]);
            sendOutputTo(options.logFile.empty() ? "/dev/null" : options.logFile);
            std::cout << "\n===== " << method << " =====\n";
            options.method = method;
            exit(runOnce(options, -1, channel[1]));
        }
        close(channel[1]);
        int answered = 0;
        if (read(channel[0], &answered, sizeof answered) != sizeof answered) answered = 0;
        close(channel[0]);
        int status = 0;
        waitpid(child, &status, 0);
        bool pass = answered == options.requests;
        std::string shown = method;
        std::replace(shown.begin(), shown.end(), ',', '+');
        if (pass && method == "none") unrestricted = true;
        if (pass && method != "none") {
            passed++;
            if (firstPassing.empty() && methodProblem(method, true).empty()) firstPassing = method;
        }
        std::cout << "  " << std::left << std::setw(nameWidth) << shown << (pass ? paint(kGoodColor, "PASS") : paint(kBadColor, "FAIL")) << "  " << std::right << std::setw(3) << answered << "/" << options.requests << "  " << std::setw(5) << std::setprecision(1) << secondsSinceStart() - began << std::setprecision(6) << " s  " << textOf(method) << std::endl;
    }
    std::cout << "\n" << label("RESULT") << passed << " of " << methods.size() - (methods[0] == "none") << " methods passed\n";
    if (unrestricted) std::cout << "        none passed too: this name is not restricted on this line, so the table shows only which methods do no harm\n";
    if (!firstPassing.empty() && !unrestricted) std::cout << "        start the proxy with one that passed: sudo ./prived_poc proxy --ip " << options.serverIp << " --method " << firstPassing << (needsTtl(firstPassing) ? " --ttl " + std::to_string(options.decoyTtl) : "") << "\n";
    return passed > 0 ? 0 : 1;
}


static int runProxy(const Options &options) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) fail("socket");
    int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof reuse);
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = htons(uint16_t(options.localPort));
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (sockaddr *)&local, sizeof local) != 0) fail("bind (local port)");
    if (listen(listener, kWaitingConnections) != 0) fail("listen");
    signal(SIGCHLD, SIG_IGN);
    std::cout << label("LISTEN") << "127.0.0.1:" << options.localPort << " > " << options.serverIp << ":" << options.port << ", method " << options.method << ", decoy ttl " << (options.decoyTtl ? options.decoyTtl : kFullTtl) << ", decoy name " << paint(kDecoyColor, options.whitelistedName) << "\n";
    std::cout << "        curl --resolve your.domain:" << options.localPort << ":127.0.0.1 https://your.domain:" << options.localPort << "/" << std::endl;
    for (int number = 1;; number++) {
        sockaddr_in from{};
        socklen_t fromLength = sizeof from;
        int client = accept(listener, (sockaddr *)&from, &fromLength);
        if (client < 0) {
            if (errno == EINTR) continue;
            fail("accept");
        }
        std::cout << label("CONN") << secondsSinceStart() << " s connection " << number << " from 127.0.0.1:" << ntohs(from.sin_port) << std::endl;
        pid_t child = fork();
        if (child < 0) fail("fork");
        if (child == 0) {
            close(listener);
            tracePrefix = "[" + std::to_string(number) + "] ";
            if (options.quiet) sendOutputTo("/dev/null");
            exit(runOnce(options, client, -1));
        }
        close(client);
    }
}


int main(int argc, char **argv) {
    Options options;
    if (argc >= 2) options.command = argv[1];
    if (argc == 1) {
        printShort();
        return 2;
    }
    if (options.command == "help" || options.command == "-h" || options.command == "--help") {
        printHelp();
        return 0;
    }
    if (options.command == "list") {
        printMethods();
        return 0;
    }
    if (options.command.find(',') != std::string::npos || !has("test,check,proxy,hops", options.command)) return badArguments("unknown command '" + options.command + "'");
    bool takesName = options.command == "test" || options.command == "check";
    for (int at = 2; at < argc; at++) {
        std::string word = argv[at];
        if (word.rfind("--", 0) != 0) {
            if (!takesName || !options.realName.empty()) return badArguments("unexpected word '" + word + "'");
            options.realName = word;
            continue;
        }
        if (word == "--quiet") {
            options.quiet = true;
            continue;
        }
        std::string value;
        size_t equals = word.find('=');
        if (equals != std::string::npos) {
            value = word.substr(equals + 1);
            word.erase(equals);
        } else if (at + 1 < argc) {
            value = argv[++at];
        } else {
            return badArguments(word + " needs a value");
        }
        if (word == "--ip") options.serverIp = value;
        else if (word == "--method") options.method = value;
        else if (word == "--sni") options.whitelistedName = value;
        else if (word == "--only") options.only = value;
        else if (word == "--log") options.logFile = value;
        else if (word == "--ttl") options.decoyTtl = (int)wholeNumber(value.c_str(), 1, kMaxTtl);
        else if (word == "--requests") options.requests = (int)wholeNumber(value.c_str(), 1, kMaxRequests);
        else if (word == "--port") options.port = (int)wholeNumber(value.c_str(), 1, kMaxPort);
        else if (word == "--lport") options.localPort = (int)wholeNumber(value.c_str(), 1, kMaxPort);
        else return badArguments("unknown option " + word);
        if (options.decoyTtl < 0) return badArguments("--ttl must be a whole number 1-" + std::to_string(kMaxTtl));
        if (options.requests < 0) return badArguments("--requests must be a whole number 1-" + std::to_string(kMaxRequests));
        if (options.port < 0 || options.localPort < 0) return badArguments(word + " must be a whole number 1-" + std::to_string(kMaxPort));
    }
    sockaddr_in server{};
    server.sin_family = AF_INET;
    server.sin_port = htons(uint16_t(options.port));
    if (inet_pton(AF_INET, options.serverIp.c_str(), &server.sin_addr) != 1) return badArguments("--ip needs an IPv4 address");
    if (takesName && (options.realName.empty() || options.realName.size() > kMaxNameBytes)) return badArguments("DOMAIN must be 1-" + std::to_string(kMaxNameBytes) + " bytes");
    if (options.whitelistedName.empty() || options.whitelistedName.size() > kMaxNameBytes) return badArguments("--sni must be 1-" + std::to_string(kMaxNameBytes) + " bytes");
    if (options.command == "check" || options.command == "proxy") {
        std::string problem = methodProblem(options.method, options.command == "proxy");
        if (!problem.empty()) return badArguments(problem);
    }
    if (geteuid() != 0) return badArguments("needs root: run with sudo");
    if (options.requests == 0) options.requests = options.command == "test" ? kDefaultTestRequests : 1;

    signal(SIGPIPE, SIG_IGN);
    std::cout << std::fixed << std::setprecision(6);
    bool wantsTtl = options.command == "test" || options.command == "hops" || needsTtl(options.method);
    if (options.decoyTtl == 0 && wantsTtl) {
        int hops = countHops(server);
        if (hops <= kTtlBelowServer) return badArguments("could not count the hops to the server: give --ttl");
        options.decoyTtl = hops - kTtlBelowServer;
        std::cout << label("TTL") << "decoy ttl " << options.decoyTtl << " = " << hops << " - " << kTtlBelowServer << "\n";
    }
    if (options.command == "hops") return 0;
    if (options.command == "test") return runTests(options);
    if (options.command == "proxy") return runProxy(options);
    return runOnce(options, -1, -1);
}

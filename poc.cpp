// g++ -O2 poc.cpp -o poc -lssl -lcrypto -Wall 


//  ./poc SERVER_IP BLACKLISTED_NAME WHITELISTED_NAME DECOY_TTL ver1|ver2|ver3|ver4
//      traceroute -n SERVER_IP   hop N, use DECOY_TTL = N - 2
//        ./poc x.x.x.x blacklisted.com whitelisted.com 9 ver1

//debug with sudo tcpdump -nn -v host x.x.x.x and tcp port 443

// ver1:  whole ClientHello replaced (same length)
// ver2:  real ClientHello in two TLS records, decoy replaces the first
// ver3:  long real ClientHello, decoy replaces its first bytes
// ver4:  only the name is replaced; a shorter whitelisted name gets random letters in front, like abcd.whitelisted.com // padded
// 

#include <arpa/inet.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <string>

static const int kServerPort = 443;
static const int kNormalTtl = 64;
static const useconds_t kShortestSwapDelayMicroseconds = 30000;
static const int kWaitMilliseconds = 5000;
static const char *kLabelColor = "1;36";
static const char *kDecoyColor = "33";
static const char *kRealColor = "32";
static const char *kGoodColor = "1;32";
static const char *kBadColor = "1;31";


struct Resources {
    SSL_CTX *context = nullptr;
    SSL *tls = nullptr;
    char *mapped = nullptr;
    size_t mappedLength = 0;
    int file = -1;
    int connection = -1;

    ~Resources() {
        SSL_free(tls);
        SSL_CTX_free(context);
        munmap(mapped, mappedLength);
        close(file);
        close(connection);
    }
};


static std::string paint(const char *color, const std::string &text) {
    if (!isatty(STDOUT_FILENO)) return text;
    return std::string("\033[") + color + "m" + text + "\033[0m";
}


static std::string label(const std::string &name) {
    return paint(kLabelColor, name) + std::string(8 - name.size(), ' ');
}


static void fail(const char *what) {
    std::cerr << what << ": " << std::strerror(errno) << "\n";
    exit(1);
}


static SSL *buildClientHello(SSL_CTX *context, const char *name, std::string &clientHello, bool smallKeyShare, bool padded) {
    SSL *tls = SSL_new(context);
    if (SSL_set_tlsext_host_name(tls, name) != 1) {
        std::cerr << "OpenSSL refused the server name \"" << name << "\": empty or longer than 255 bytes\n";
        exit(2);
    }
    SSL_set1_host(tls, name);
    if (smallKeyShare) SSL_set1_groups_list(tls, "X25519");
    if (padded) SSL_set_options(tls, SSL_OP_TLSEXT_PADDING);
    SSL_set_bio(tls, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_connect(tls);

    char *bytes = nullptr;
    long length = BIO_get_mem_data(SSL_get_wbio(tls), &bytes);
    clientHello.assign(bytes, length);
    if (clientHello.empty()) {
        std::cerr << "OpenSSL produced no ClientHello for " << name << "\n";
        exit(1);
    }
    return tls;
}


static char *createMappedFile(const std::string &contents, int &file) {
    file = memfd_create("clienthello", 0);
    if (file < 0) fail("memfd_create");
    if (write(file, contents.data(), contents.size()) != (ssize_t)contents.size()) fail("write");

    void *mapped = mmap(nullptr, contents.size(), PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
    if (mapped == MAP_FAILED) fail("mmap");
    return (char *)mapped;
}


static int connectToServer(const char *serverIp) {
    int connection = socket(AF_INET, SOCK_STREAM, 0);
    if (connection < 0) fail("socket");

    sockaddr_in server{};
    server.sin_family = AF_INET;
    server.sin_port = htons(kServerPort);
    if (inet_pton(AF_INET, serverIp, &server.sin_addr) != 1) {
        std::cerr << "not an IPv4 address: " << serverIp << "\n";
        exit(2);
    }
    timeval timeout{kWaitMilliseconds / 1000, 0};
    if (setsockopt(connection, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout) != 0) fail("setsockopt SO_SNDTIMEO");
    if (connect(connection, (sockaddr *)&server, sizeof server) != 0) fail("connect");
    int sendImmediately = 1;
    if (setsockopt(connection, IPPROTO_TCP, TCP_NODELAY, &sendImmediately, sizeof sendImmediately) != 0) fail("setsockopt TCP_NODELAY");
    return connection;
}


static void setTtl(int connection, int ttl) {
    if (setsockopt(connection, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) != 0) fail("setsockopt IP_TTL");
}


static int socketError(int connection) {
    int error = 0;
    socklen_t size = sizeof error;
    getsockopt(connection, SOL_SOCKET, SO_ERROR, &error, &size);
    return error;
}


static void reportIcmpErrors(int connection, int enabled) {
    if (setsockopt(connection, IPPROTO_IP, IP_RECVERR, &enabled, sizeof enabled) != 0) fail("setsockopt IP_RECVERR");
}


static void sendFromFile(int connection, int file, size_t length) {
    off_t fileStart = 0;
    if (sendfile(connection, file, &fileStart, length) != (ssize_t)length) fail("sendfile");
}


static std::string paddedName(const std::string &name, size_t wantedLength) {
    if (name.size() == wantedLength) return name;
    if (name.size() + 1 == wantedLength) return name + ".";
    if (name.size() > wantedLength || wantedLength - name.size() > 64) return "";
    std::random_device device;
    std::string letters;
    while (letters.size() + 1 + name.size() < wantedLength) letters += char('a' + device() % 26);
    return letters + "." + name;
}


static std::string sessionId(const std::string &clientHello) {
    std::ostringstream text;
    for (size_t at = 44; at < 52; at++) text << std::hex << std::setw(2) << std::setfill('0') << int((unsigned char)clientHello[at]);
    return text.str();
}


static size_t numberAt(const std::string &bytes, size_t at, size_t count) {
    size_t value = 0;
    for (size_t index = 0; index < count; index++) value = value * 256 + (unsigned char)bytes[at + index];
    return value;
}


static std::string extensionName(size_t type) {
    if (type == 0) return "server_name";
    if (type == 10) return "supported_groups";
    if (type == 11) return "ec_point_formats";
    if (type == 13) return "signature_algorithms";
    if (type == 16) return "alpn";
    if (type == 21) return "padding";
    if (type == 22) return "encrypt_then_mac";
    if (type == 23) return "extended_master_secret";
    if (type == 27) return "compress_certificate";
    if (type == 35) return "session_ticket";
    if (type == 43) return "supported_versions";
    if (type == 45) return "psk_key_exchange_modes";
    if (type == 51) return "key_share";
    if (type == 65281) return "renegotiation_info";
    return "number " + std::to_string(type);
}


static std::string fieldAt(const std::string &clientHello, size_t offset) {
    if (offset < 5) return "the TLS record header";
    if (offset < 9) return "the handshake header";
    if (offset < 11) return "the version";
    if (offset < 43) return "the random";
    size_t at = 43;
    size_t next = at + 1 + numberAt(clientHello, at, 1);
    if (offset < next) return "the session id";
    at = next;
    next = at + 2 + numberAt(clientHello, at, 2);
    if (offset < next) return "the cipher suites";
    at = next;
    next = at + 1 + numberAt(clientHello, at, 1);
    if (offset < next) return "the compression methods";
    at = next + 2;
    if (offset < at) return "the extensions length";
    while (at + 4 <= clientHello.size()) {
        next = at + 4 + numberAt(clientHello, at + 2, 2);
        if (offset < next) return "extension " + extensionName(numberAt(clientHello, at, 2));
        at = next;
    }
    return "the end";
}


static std::string withCuts(const std::string &name, size_t nameAt, size_t total, size_t firstCut, size_t secondCut) {
    std::string text;
    for (size_t at = 0; at < total; at++) {
        if (at > 0 && (at == firstCut || at == secondCut)) text += " | ";
        if (at >= nameAt && at < nameAt + name.size()) text += name[at - nameAt];
        else if (at == 0 || at == firstCut || at == secondCut || at == nameAt + name.size()) text += "..";
    }
    return text;
}


static tcp_info tcpState(int connection) {
    tcp_info state{};
    socklen_t size = sizeof state;
    if (getsockopt(connection, IPPROTO_TCP, TCP_INFO, &state, &size) != 0) fail("getsockopt TCP_INFO");
    return state;
}


static double secondsSinceStart() {
    static const auto start = std::chrono::steady_clock::now();
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
}


static std::string localAddress(int connection) {
    sockaddr_in local{};
    socklen_t size = sizeof local;
    if (getsockname(connection, (sockaddr *)&local, &size) != 0) fail("getsockname");
    return std::string(inet_ntoa(local.sin_addr)) + ":" + std::to_string(ntohs(local.sin_port));
}


static void printKernelState(const tcp_info &state) {
    std::cout << label("KERNEL") << "segments: sent " << state.tcpi_segs_out << ", received " << state.tcpi_segs_in;
    std::cout << ", unacked " << state.tcpi_unacked << ", retransmitted " << state.tcpi_total_retrans;
    std::cout << ", bytes acked " << state.tcpi_bytes_acked - 1 << ", bytes not sent yet " << state.tcpi_notsent_bytes << std::endl;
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


static void waitUntilSent(int connection) {
    double deadline = secondsSinceStart() + 1;
    while (tcpState(connection).tcpi_notsent_bytes > 0 && secondsSinceStart() < deadline) usleep(1000);
}


static bool waitForDelivery(int connection, const std::string &realPacket, size_t firstLength, size_t totalLength, size_t &retransmittedSinceSwap) {
    double deadline = secondsSinceStart() + kWaitMilliseconds / 1000.0;
    tcp_info before = tcpState(connection);
    while (secondsSinceStart() < deadline) {
        tcp_info state = tcpState(connection);
        size_t retransmittedBytes = state.tcpi_bytes_retrans - before.tcpi_bytes_retrans;
        retransmittedSinceSwap += retransmittedBytes;
        if (retransmittedBytes > 0) {
            std::cout << label("SEND") << secondsSinceStart() << " s kernel retransmission: tcpi_bytes_retrans +" << retransmittedBytes << " (" << retransmittedSinceSwap << " since the swap)" << std::endl;
        }
        if (retransmittedBytes == firstLength) {
            std::cout << "        the decoy's stream bytes again, from the file: " << realPacket << std::endl;
        }
        before = state;
        if (state.tcpi_bytes_acked > totalLength) return true;
        if (state.tcpi_unacked == 0) return false;
        usleep(1000);
    }
    return false;
}

/**
 * @brief Show a whitelisted ClientHello to the middlebox and deliver the real one to the server on retransmission (unprivileged).
 */
int main(int argc, char **argv) {
    std::string version;
    if (argc == 6) version = argv[5];
    if (version != "ver1" && version != "ver2" && version != "ver3" && version != "ver4") {
        std::cerr << "usage:   " << argv[0] << " SERVER_IP BLACKLISTED_NAME WHITELISTED_NAME DECOY_TTL ver1|ver2|ver3|ver4\n";
        std::cerr << "example: " << argv[0] << " x.x.x.x blacklisted.com whitelisted.com 9 ver1\n";
        std::cerr << "ver1: whole ClientHello replaced (same length)\n";
        std::cerr << "ver2: real ClientHello in two TLS records, decoy replaces the first\n";
        std::cerr << "ver3: long real ClientHello, decoy replaces its first bytes\n";
        std::cerr << "ver4: only the name is replaced (whitelisted name not longer than the real one)\n";
        return 2;
    }

    const char *serverIp = argv[1];
    const char *blockedName = argv[2];
    const char *whitelistedName = argv[3];
    char *ttlEnd = nullptr;
    long ttlNumber = std::strtol(argv[4], &ttlEnd, 10);
    if (*argv[4] == '\0' || *ttlEnd != '\0' || ttlNumber < 1 || ttlNumber > 255) {
        std::cerr << "DECOY_TTL must be a number from 1 to 255\n";
        return 2;
    }
    int decoyTtl = int(ttlNumber);

    std::cout << std::fixed << std::setprecision(6);
    signal(SIGPIPE, SIG_IGN);
    Resources resources;
    resources.context = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_default_verify_paths(resources.context);
    SSL_CTX_set_verify(resources.context, SSL_VERIFY_PEER, nullptr);

    std::string realHello;
    std::string decoyHello;
    resources.tls = buildClientHello(resources.context, blockedName, realHello, version != "ver3", version != "ver3");
    SSL_free(buildClientHello(resources.context, whitelistedName, decoyHello, true, version != "ver2"));
    size_t prefixLength = 0;
    std::string decoyName = whitelistedName;
    std::string content = "ClientHello, SNI ";
    // search for the whole server_name entry (type 0, 2-byte length, name): a short name alone also matches random bytes
    std::string nameEntry = std::string(2, '\0') + char(std::strlen(blockedName)) + blockedName;
    size_t nameAt = realHello.find(nameEntry);
    if (nameAt == std::string::npos) {
        std::cerr << "OpenSSL did not put " << blockedName << " into the ClientHello: not a usable server name\n";
        return 2;
    }
    nameAt += 3;
    std::cout << label("BUILD") << "real ClientHello: SNI " << paint(kRealColor, blockedName) << " at stream bytes " << nameAt + 1 << "-" << nameAt + std::strlen(blockedName) << ", " << realHello.size() << " bytes, session id " << sessionId(realHello) << "\n";
    if (version == "ver4") {
        decoyName = paddedName(whitelistedName, std::strlen(blockedName));
        if (decoyName.empty()) {
            std::cerr << "ver4: " << whitelistedName << " must be 0 to 64 characters shorter than " << blockedName << "\n";
            return 2;
        }
        prefixLength = nameAt;
        decoyHello = decoyName;
        content = "only the name, ";
        std::cout << label("BUILD") << "decoy: the name " << paint(kDecoyColor, decoyName) << ", " << decoyHello.size() << " bytes, for stream bytes " << prefixLength + 1 << "-" << prefixLength + decoyHello.size() << "\n";
    } else {
        std::cout << label("BUILD") << "decoy ClientHello: SNI " << paint(kDecoyColor, whitelistedName) << ", " << decoyHello.size() << " bytes, session id " << sessionId(decoyHello) << "\n";
    }
    size_t length = decoyHello.size();
    size_t decoyEnd = prefixLength + length;
    std::string unframedHello = realHello;
    if (version == "ver3" && realHello.size() <= length) {
        std::cerr << "ver3 needs OpenSSL 3.5 or newer: the real ClientHello is only " << realHello.size() << " bytes here\n";
        std::cout << paint(kBadColor, "FAILED") << "\n";
        return 1;
    }
    if (decoyEnd > realHello.size() || (version == "ver2" && length >= realHello.size())) {
        std::cerr << "the decoy is " << length << " bytes, the real ClientHello " << realHello.size() << ": the decoy must not be longer (ver2: must be shorter), use a shorter whitelisted name\n";
        return 2;
    }
    if (version == "ver2") {
        realHello = splitIntoTwoRecords(realHello, length);
        std::cout << label("FRAME") << "real ClientHello re-framed as two TLS records: record 1 = stream bytes 1-" << length << ", record 2 = stream bytes " << length + 1 << "-" << realHello.size() << "\n";
    }
    size_t restLength = realHello.size() - decoyEnd;
    std::string swapped = "stream bytes " + std::to_string(prefixLength + 1) + "-" + std::to_string(decoyEnd) + " of " + std::to_string(realHello.size());
    if (version == "ver1") swapped += restLength == 0 ? ", the whole ClientHello" : ", the first part of the ClientHello";
    if (version == "ver2") swapped += ", TLS record 1 of 2";
    if (version == "ver3") swapped += ", the first part of the ClientHello";
    if (version == "ver4") swapped += ", the name only";
    std::cout << label("CUTS") << "real ClientHello as it is sent, | = packet boundary: " << withCuts(blockedName, nameAt, realHello.size(), prefixLength, decoyEnd) << "\n";
    if (prefixLength > 0) std::cout << "        cut after stream byte " << prefixLength << ": the next packet starts in " << fieldAt(unframedHello, prefixLength) << "\n";
    std::string afterCut = "the next packet starts in ";
    if (version == "ver2") afterCut = "the next packet starts with a TLS record header, then ";
    if (restLength > 0) std::cout << "        cut after stream byte " << decoyEnd << ": " << afterCut << fieldAt(unframedHello, decoyEnd) << "\n";
    if (prefixLength == 0 && restLength == 0) std::cout << "        no cut: one packet\n";

    std::cout << "\n";
    resources.mapped = createMappedFile(decoyHello, resources.file);
    resources.mappedLength = length;
    std::cout << label("FILE") << "memfd_create = fd " << resources.file << "; write(fd " << resources.file << ", decoy, " << length << " bytes); mmap(fd " << resources.file << ", " << length << " bytes, shared) = " << (void *)resources.mapped << "\n";

    resources.connection = connectToServer(serverIp);
    int connection = resources.connection;
    std::string addresses = "IP " + localAddress(connection) + " > " + serverIp + ":" + std::to_string(kServerPort);
    std::string firstPacket = addresses + ": Flags [P.], seq " + std::to_string(prefixLength + 1) + ":" + std::to_string(decoyEnd + 1) + ", ack 1, length " + std::to_string(length);
    std::string decoyPacket = firstPacket + ", ttl " + std::to_string(decoyTtl) + ": " + content + paint(kDecoyColor, decoyName);
    std::string realPacket = firstPacket + ", ttl " + std::to_string(kNormalTtl) + ": " + content + paint(kRealColor, blockedName);
    std::cout << label("TCP") << secondsSinceStart() << " s socket = fd " << connection << ", connect = 0, " << addresses << ", TCP_NODELAY on\n";
    printKernelState(tcpState(connection));

    std::cout << "\n";
    if (prefixLength > 0) {
        if (send(connection, realHello.data(), prefixLength, 0) != (ssize_t)prefixLength) fail("send");
        waitUntilSent(connection);
        std::cout << label("SEND") << secondsSinceStart() << " s send(fd " << connection << ", " << prefixLength << " bytes): stream bytes 1-" << prefixLength << ", ttl " << kNormalTtl << ", real ClientHello up to the name\n";
    }
    setTtl(connection, decoyTtl);
    std::cout << label("TTL") << "setsockopt(fd " << connection << ", IP_TTL, " << decoyTtl << ")\n";
    reportIcmpErrors(connection, 1);
    std::cout << label("ICMP") << "setsockopt(fd " << connection << ", IP_RECVERR, 1): the kernel will report a router's ICMP error in SO_ERROR\n";
    sendFromFile(connection, resources.file, length);
    waitUntilSent(connection);
    std::cout << label("SEND") << secondsSinceStart() << " s sendfile(fd " << connection << " <- fd " << resources.file << ", offset 0, " << length << " bytes) = " << length << "\n";
    std::cout << "        " << decoyPacket << "\n";
    useconds_t roundTripMicroseconds = tcpState(connection).tcpi_rtt;
    useconds_t swapDelayMicroseconds = std::max(kShortestSwapDelayMicroseconds, roundTripMicroseconds * 3 / 2);
    std::cout << label("WAIT") << "usleep " << swapDelayMicroseconds / 1000 << " ms for an ACK of the decoy (tcpi_rtt " << roundTripMicroseconds / 1000 << " ms)" << std::endl;

    usleep(swapDelayMicroseconds);
    reportIcmpErrors(connection, 0);
    int decoyError = socketError(connection);
    tcp_info afterDecoy = tcpState(connection);
    printKernelState(afterDecoy);
    if (afterDecoy.tcpi_bytes_acked > decoyEnd) {
        std::cout << "        tcpi_bytes_acked covers the decoy: it reached the server, DECOY_TTL is too high\n";
        std::cout << paint(kBadColor, "FAILED") << "\n";
        return 1;
    }
    if (afterDecoy.tcpi_unacked == 0) {
        std::cout << "        tcpi_unacked is 0 but the decoy was not acked: connection closed from outside, SO_ERROR = " << std::strerror(decoyError) << "\n";
        std::cout << paint(kBadColor, "FAILED") << "\n";
        return 1;
    }
    if (decoyError == EHOSTUNREACH) std::cout << label("ICMP") << "SO_ERROR = " << std::strerror(decoyError) << ": a router reported dropping the decoy (ICMP time exceeded)\n";
    if (decoyError == 0) std::cout << label("ICMP") << "SO_ERROR = 0: no router reported the decoy (many routers send no report)\n";
    if (decoyError != 0 && decoyError != EHOSTUNREACH) std::cout << label("ICMP") << "SO_ERROR = " << std::strerror(decoyError) << "\n";
    std::cout << "        decoy not acked within " << swapDelayMicroseconds / 1000 << " ms\n";

    std::cout << "\n";
    realHello.copy(resources.mapped, length, prefixLength);
    std::cout << label("SWAP") << "memcpy(" << (void *)resources.mapped << ", " << length << " bytes): " << swapped << ": " << paint(kDecoyColor, decoyName) << " -> " << paint(kRealColor, blockedName) << "\n";
    setTtl(connection, kNormalTtl);
    std::cout << label("TTL") << "setsockopt(fd " << connection << ", IP_TTL, " << kNormalTtl << ")\n";
    if (restLength > 0) {
        if (send(connection, realHello.data() + decoyEnd, restLength, 0) != (ssize_t)restLength) fail("send");
        std::cout << label("SEND") << secondsSinceStart() << " s send(fd " << connection << ", " << restLength << " bytes): stream bytes " << decoyEnd + 1 << "-" << realHello.size() << ", ttl " << kNormalTtl << ", rest of the real ClientHello\n";
    }
    std::cout << label("WAIT") << "reading TCP_INFO every 1 ms, up to " << kWaitMilliseconds << " ms: tcpi_bytes_retrans for the retransmission, tcpi_bytes_acked for all " << realHello.size() << " bytes" << std::endl;

    size_t retransmittedSinceSwap = 0;
    bool delivered = waitForDelivery(connection, realPacket, length, realHello.size(), retransmittedSinceSwap);
    tcp_info afterWait = tcpState(connection);
    printKernelState(afterWait);
    if (!delivered && afterWait.tcpi_unacked == 0) {
        std::cout << "        tcpi_unacked is 0 but not all bytes were acked: connection closed from outside, SO_ERROR = " << std::strerror(socketError(connection)) << "\n";
        std::cout << paint(kBadColor, "FAILED") << "\n";
        return 1;
    }
    if (!delivered) {
        std::cout << "        tcpi_bytes_acked did not reach " << realHello.size() << " within " << kWaitMilliseconds << " ms\n";
        std::cout << paint(kBadColor, "FAILED") << "\n";
        return 1;
    }
    if (retransmittedSinceSwap < length) {
        std::cout << "        all bytes acked, but only " << retransmittedSinceSwap << " bytes retransmitted since the swap: the decoy itself reached the server, DECOY_TTL is too high\n";
        std::cout << paint(kBadColor, "FAILED") << "\n";
        return 1;
    }
    std::cout << "        tcpi_bytes_acked covers all " << realHello.size() << " bytes\n";
    std::cout << "\n";
    std::cout << label("TLS") << "SSL_set_fd(fd " << connection << "); SSL_connect continues the handshake of the real ClientHello" << std::endl;

    timeval timeout{kWaitMilliseconds / 1000, 0};
    if (setsockopt(connection, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) != 0) fail("setsockopt SO_RCVTIMEO");
    SSL_set_fd(resources.tls, connection);
    ERR_clear_error();
    errno = 0;
    int connected = SSL_connect(resources.tls);
    int connectErrno = errno;
    if (connected != 1) {
        std::cout << label("TLS") << "SSL_connect failed: " << ERR_error_string(ERR_get_error(), nullptr) << ", socket: " << std::strerror(connectErrno) << "\n";
        std::cout << paint(kBadColor, "FAILED") << "\n";
        return 1;
    }
    std::cout << label("TLS") << paint(kGoodColor, "SSL_connect = 1") << ": " << SSL_get_version(resources.tls) << ", " << SSL_get_cipher(resources.tls) << ", certificate verified for " << paint(kRealColor, blockedName) << "\n";
    printKernelState(tcpState(connection));

    std::cout << "\n";
    std::string request = std::string("GET / HTTP/1.1\r\nHost: ") + blockedName + "\r\nConnection: close\r\n\r\n";
    if (SSL_write(resources.tls, request.data(), int(request.size())) <= 0) {
        std::cout << label("HTTP") << "SSL_write failed\n";
        std::cout << paint(kBadColor, "FAILED") << "\n";
        return 1;
    }
    std::cout << label("HTTP") << "SSL_write(" << request.size() << " bytes): GET / HTTP/1.1, Host: " << blockedName << std::endl;

    char response[2048];
    errno = 0;
    int received = SSL_read(resources.tls, response, sizeof response);
    int readErrno = errno;
    if (received <= 0) {
        std::cout << label("HTTP") << "SSL_read = " << received << ": connection closed, or nothing within " << kWaitMilliseconds << " ms, socket: " << std::strerror(readErrno) << "\n";
        std::cout << paint(kBadColor, "FAILED") << "\n";
        return 1;
    }
    std::string statusLine(response, received);
    statusLine = statusLine.substr(0, statusLine.find("\r\n"));
    std::cout << label("HTTP") << "SSL_read = " << received << " bytes: " << paint(kGoodColor, statusLine) << "\n";

    SSL_shutdown(resources.tls);
    std::cout << label("CLOSE") << "SSL_shutdown: TLS close_notify sent\n";
    return 0;
}

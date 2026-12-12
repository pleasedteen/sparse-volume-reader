// vdarchd - single-process virtual-disk read service.
//
// Subcommands:
//   vdarchd serve  --archive FILE --listen ADDR [--stats FILE]
//   vdarchd list   --archive FILE
//   vdarchd fetch  --listen ADDR --image ID --offset N --length N --out FILE
//
// ADDR is either a filesystem path (unix socket, e.g. /tmp/vd.sock) or
// host:port for a TCP socket on a local interface.
//
// Wire protocol (little-endian), documented in README.md:
//
//   request  = "VDRQ" | u32 op | u64 image_id | u64 offset | u64 length
//              op 0 = read, op 1 = list images
//   response = u32 status | u32 msg_len | u64 data_len | msg | data
//              status 0 = ok, 1 = error.  On error data_len is 0 and msg says
//              why.  On success data carries data_len bytes of image content.
//
// The archive is scanned exactly once at startup; only extent descriptors are
// kept in memory. Requested ranges are streamed to the client from a bounded
// buffer, so memory use is independent of both image size and request size.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "catalog.hpp"
#include "format.hpp"

namespace {

constexpr uint64_t kMaxRequest = 1ull << 30;  // 1 GiB per request
constexpr size_t kIoChunk = 128 * 1024;
constexpr uint32_t kOpRead = 0;
constexpr uint32_t kOpList = 1;
constexpr uint32_t kOk = 0;
constexpr uint32_t kErr = 1;
constexpr char kReqMagic[4] = {'V', 'D', 'R', 'Q'};

volatile sig_atomic_t g_stop = 0;

void on_signal(int) { g_stop = 1; }

uint64_t peak_rss_kb() {
    FILE* f = fopen("/proc/self/status", "r");
    if (!f) return 0;
    char line[256];
    uint64_t kb = 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "VmHWM:", 6) == 0) {
            sscanf(line + 6, "%" SCNu64, &kb);
            break;
        }
    }
    fclose(f);
    return kb;
}

void write_stats(const char* path, const vd::Catalog& cat) {
    if (!path) return;
    FILE* f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "peak_rss_kb %" PRIu64 "\n", peak_rss_kb());
    fprintf(f, "records %" PRIu64 "\n", cat.records());
    fprintf(f, "damaged_records %" PRIu64 "\n", cat.damaged_records());
    fprintf(f, "lost_bytes %" PRIu64 "\n", cat.lost_bytes());
    fprintf(f, "images %zu\n", cat.images().size());
    fclose(f);
}

bool read_full(int fd, void* p, size_t n) {
    uint8_t* b = static_cast<uint8_t*>(p);
    while (n) {
        ssize_t r = ::read(fd, b, n);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        b += r;
        n -= (size_t)r;
    }
    return true;
}

bool write_full(int fd, const void* p, size_t n) {
    const uint8_t* b = static_cast<const uint8_t*>(p);
    while (n) {
        ssize_t r = ::write(fd, b, n);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        b += r;
        n -= (size_t)r;
    }
    return true;
}

bool pread_full(int fd, void* p, size_t n, uint64_t off) {
    uint8_t* b = static_cast<uint8_t*>(p);
    while (n) {
        ssize_t r = ::pread(fd, b, n, (off_t)off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        b += r;
        n -= (size_t)r;
        off += (uint64_t)r;
    }
    return true;
}

struct Response {
    uint32_t status;
    std::string msg;
    uint64_t data_len;
    bool send_data;
};

bool send_header(int cfd, const Response& r) {
    uint8_t h[16];
    vd::put_le32(h, r.status);
    vd::put_le32(h + 4, (uint32_t)r.msg.size());
    vd::put_le64(h + 8, r.data_len);
    if (!write_full(cfd, h, sizeof h)) return false;
    if (!r.msg.empty() && !write_full(cfd, r.msg.data(), r.msg.size())) return false;
    return true;
}

// Streams image bytes [off, off+len) in logical order: holes are zeroes and
// extents are read straight from the archive with pread.
bool stream_range(int cfd, int afd, const vd::Catalog::ImageInfo& im, uint64_t off, uint64_t len) {
    std::vector<uint8_t> buf(kIoChunk);
    static const uint8_t zeros[kIoChunk] = {0};
    uint64_t cur = off;
    uint64_t end = off + len;
    // First extent whose end is beyond cur, found by binary search over the
    // packed, data_off-sorted slot array (held in fixed-size chunks).
    size_t first = 0, count = (size_t)im.count;
    while (first < count) {
        size_t mid = first + (count - first) / 2;
        uint64_t d, f;
        uint32_t l;
        im.slot_at(mid, d, f, l);
        if (d + l <= cur) first = mid + 1;
        else count = mid;
    }
    size_t idx = first;
    count = (size_t)im.count;
    while (cur < end) {
        uint64_t next_off = end;
        uint64_t next_end = end;
        uint64_t next_file = 0;
        uint32_t next_len = 0;
        if (idx < count) {
            uint64_t d, f;
            uint32_t l;
            im.slot_at(idx, d, f, l);
            next_off = std::min(next_off, d);
            next_end = d + l;
            next_file = f;
            next_len = l;
        }
        if (next_off > cur) {
            uint64_t n = next_off - cur;
            while (n) {
                size_t k = (size_t)std::min<uint64_t>(n, kIoChunk);
                if (!write_full(cfd, zeros, k)) return false;
                n -= k;
            }
            cur = next_off;
            continue;
        }
        if (idx >= count) {
            uint64_t n = end - cur;
            while (n) {
                size_t k = (size_t)std::min<uint64_t>(n, kIoChunk);
                if (!write_full(cfd, zeros, k)) return false;
                n -= k;
            }
            break;
        }
        uint64_t take = std::min(end, next_end) - cur;
        uint64_t file_at = next_file + (cur - next_off);
        uint64_t n = take;
        while (n) {
            size_t k = (size_t)std::min<uint64_t>(n, kIoChunk);
            if (!pread_full(afd, buf.data(), k, file_at)) return false;
            if (!write_full(cfd, buf.data(), k)) return false;
            file_at += k;
            n -= k;
        }
        cur += take;
        if (cur >= next_end) ++idx;
        (void)next_len;
    }
    return true;
}

void set_conn_timeouts(int fd) {
    struct timeval tv{60, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

void handle_conn(int cfd, int afd, vd::Catalog& cat) {
    set_conn_timeouts(cfd);
    for (;;) {
        uint8_t req[32];
        ssize_t got = 0;
        while (got < (ssize_t)sizeof req) {
            ssize_t r = ::read(cfd, req + got, sizeof req - (size_t)got);
            if (r < 0) {
                if (errno == EINTR) continue;
                return;
            }
            if (r == 0) {
                if (got == 0) return;  // clean close between requests
                return;                // truncated request: drop connection
            }
            got += r;
        }
        if (memcmp(req, kReqMagic, 4) != 0) return;
        uint32_t op = vd::le32(req + 4);
        uint64_t image_id = vd::le64(req + 8);
        uint64_t off = vd::le64(req + 16);
        uint64_t len = vd::le64(req + 24);

        Response resp{kOk, "", 0, false};
        if (op == kOpList) {
            std::vector<uint8_t> ids;
            ids.reserve(cat.order().size() * 8);
            for (uint64_t id : cat.order()) {
                uint8_t b[8];
                vd::put_le64(b, id);
                ids.insert(ids.end(), b, b + 8);
            }
            resp.data_len = ids.size();
            if (send_header(cfd, resp) && !ids.empty()) write_full(cfd, ids.data(), ids.size());
            continue;
        }
        if (op != kOpRead) {
            resp.status = kErr;
            resp.msg = "unknown opcode";
            send_header(cfd, resp);
            continue;
        }
        const vd::Catalog::ImageInfo* im = cat.find(image_id);
        if (!im) {
            resp.status = kErr;
            resp.msg = "unknown image";
            send_header(cfd, resp);
            continue;
        }
        if (im->broken) {
            resp.status = kErr;
            resp.msg = "image failed integrity check: " + im->reason;
            send_header(cfd, resp);
            continue;
        }
        if (len > kMaxRequest) {
            resp.status = kErr;
            resp.msg = "request length exceeds limit";
            send_header(cfd, resp);
            continue;
        }
        if (off > im->size || len > im->size - off) {
            resp.status = kErr;
            resp.msg = "request range outside image";
            send_header(cfd, resp);
            continue;
        }
        resp.data_len = len;
        if (!send_header(cfd, resp)) return;
        if (len && !stream_range(cfd, afd, *im, off, len)) return;
    }
}

int open_archive(const char* path, uint64_t* size_out) {
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "vdarchd: cannot open archive %s: %s\n", path, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "vdarchd: archive %s is not a regular file\n", path);
        close(fd);
        return -1;
    }
    *size_out = (uint64_t)st.st_size;
    return fd;
}

bool scan_archive(int fd, uint64_t size, vd::Catalog& cat) {
    std::vector<uint8_t> buf(16u * 1024u);
    uint64_t off = 0;
    while (off < size) {
        size_t n = (size_t)std::min<uint64_t>(size - off, buf.size());
        if (!pread_full(fd, buf.data(), n, off)) {
            fprintf(stderr, "vdarchd: read error at offset %" PRIu64 "\n", off);
            return false;
        }
        cat.feed(off, buf.data(), n);
        off += n;
    }
    cat.finish();
    if (!cat.error().empty()) {
        fprintf(stderr, "vdarchd: archive scan failed: %s\n", cat.error().c_str());
        return false;
    }
    return true;
}

int make_listener(const std::string& addr) {
    if (!addr.empty() && addr[0] == '/') {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct sockaddr_un un;
        memset(&un, 0, sizeof un);
        un.sun_family = AF_UNIX;
        if (addr.size() >= sizeof un.sun_path) {
            fprintf(stderr, "vdarchd: socket path too long\n");
            close(fd);
            return -1;
        }
        strcpy(un.sun_path, addr.c_str());
        unlink(addr.c_str());
        if (bind(fd, (struct sockaddr*)&un, sizeof un) != 0 || listen(fd, 8) != 0) {
            fprintf(stderr, "vdarchd: bind %s: %s\n", addr.c_str(), strerror(errno));
            close(fd);
            return -1;
        }
        return fd;
    }
    size_t colon = addr.rfind(':');
    if (colon == std::string::npos) {
        fprintf(stderr, "vdarchd: listen address must be a path or host:port\n");
        return -1;
    }
    std::string host = addr.substr(0, colon);
    int port = atoi(addr.c_str() + colon + 1);
    if (host.empty()) host = "127.0.0.1";
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in in;
    memset(&in, 0, sizeof in);
    in.sin_family = AF_INET;
    in.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host.c_str(), &in.sin_addr) != 1) {
        fprintf(stderr, "vdarchd: bad bind address %s\n", host.c_str());
        close(fd);
        return -1;
    }
    if (bind(fd, (struct sockaddr*)&in, sizeof in) != 0 || listen(fd, 8) != 0) {
        fprintf(stderr, "vdarchd: bind %s: %s\n", addr.c_str(), strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

int connect_to(const std::string& addr) {
    if (!addr.empty() && addr[0] == '/') {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        struct sockaddr_un un;
        memset(&un, 0, sizeof un);
        un.sun_family = AF_UNIX;
        strncpy(un.sun_path, addr.c_str(), sizeof un.sun_path - 1);
        if (connect(fd, (struct sockaddr*)&un, sizeof un) != 0) {
            close(fd);
            return -1;
        }
        return fd;
    }
    size_t colon = addr.rfind(':');
    if (colon == std::string::npos) return -1;
    std::string host = addr.substr(0, colon);
    int port = atoi(addr.c_str() + colon + 1);
    if (host.empty()) host = "127.0.0.1";
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_in in;
    memset(&in, 0, sizeof in);
    in.sin_family = AF_INET;
    in.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host.c_str(), &in.sin_addr) != 1 ||
        connect(fd, (struct sockaddr*)&in, sizeof in) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int cmd_list(const char* archive) {
    uint64_t size = 0;
    int fd = open_archive(archive, &size);
    if (fd < 0) return 1;
    vd::Catalog cat;
    cat.set_archive_size(size);
    if (!scan_archive(fd, size, cat)) return 1;
    printf("archive %s (%" PRIu64 " bytes, %" PRIu64 " records, %" PRIu64 " damaged)\n",
           archive, size, cat.records(), cat.damaged_records());
    for (const auto& kv : cat.images()) {
        const auto& im = kv.second;
        printf("image %" PRIu64 " size %" PRIu64 " extents %" PRIu64 " stored %" PRIu64 " %s%s%s\n",
               kv.first, im.size, im.count, im.stored,
               im.broken ? "BROKEN" : "ok", im.broken ? ": " : "",
               im.broken ? im.reason.c_str() : "");
    }
    return 0;
}

int cmd_fetch(int argc, char** argv) {
    const char* listen_addr = "/tmp/vdarch.sock";
    uint64_t image = 0, off = 0, len = 0;
    const char* out = nullptr;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char*& v) {
            if (i + 1 >= argc) { fprintf(stderr, "missing value for %s\n", a.c_str()); exit(2); }
            v = argv[++i];
        };
        const char* v;
        if (a == "--listen") { next(v); listen_addr = v; }
        else if (a == "--image") { next(v); image = strtoull(v, nullptr, 0); }
        else if (a == "--offset") { next(v); off = strtoull(v, nullptr, 0); }
        else if (a == "--length") { next(v); len = strtoull(v, nullptr, 0); }
        else if (a == "--out") { next(v); out = v; }
        else { fprintf(stderr, "fetch: unknown option %s\n", a.c_str()); return 2; }
    }
    int fd = connect_to(listen_addr);
    if (fd < 0) { fprintf(stderr, "fetch: cannot connect to %s\n", listen_addr); return 1; }
    uint8_t req[32] = {0};
    memcpy(req, kReqMagic, 4);
    vd::put_le32(req + 4, kOpRead);
    vd::put_le64(req + 8, image);
    vd::put_le64(req + 16, off);
    vd::put_le64(req + 24, len);
    if (!write_full(fd, req, sizeof req)) return 1;
    uint8_t h[16];
    if (!read_full(fd, h, sizeof h)) { fprintf(stderr, "fetch: short response\n"); return 1; }
    uint32_t status = vd::le32(h);
    uint32_t mlen = vd::le32(h + 4);
    uint64_t dlen = vd::le64(h + 8);
    std::string msg(mlen, '\0');
    if (mlen && !read_full(fd, &msg[0], mlen)) return 1;
    if (status != kOk) {
        fprintf(stderr, "read error: %s\n", msg.c_str());
        return 3;
    }
    FILE* f = (out && strcmp(out, "-") != 0) ? fopen(out, "wb") : stdout;
    if (!f) { fprintf(stderr, "cannot open %s\n", out); return 1; }
    std::vector<uint8_t> buf(kIoChunk);
    uint64_t left = dlen;
    while (left) {
        size_t k = (size_t)std::min<uint64_t>(left, buf.size());
        if (!read_full(fd, buf.data(), k)) { fprintf(stderr, "fetch: short data\n"); return 1; }
        if (fwrite(buf.data(), 1, k, f) != k) { fprintf(stderr, "fetch: write failed\n"); return 1; }
        left -= k;
    }
    if (f != stdout) fclose(f);
    else fflush(stdout);
    close(fd);
    return 0;
}

void install_signal_handlers() {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);
}

int cmd_serve(int argc, char** argv) {
    const char* archive = nullptr;
    std::string listen_addr = "/tmp/vdarch.sock";
    const char* stats = nullptr;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--archive" && i + 1 < argc) archive = argv[++i];
        else if (a == "--listen" && i + 1 < argc) listen_addr = argv[++i];
        else if (a == "--stats" && i + 1 < argc) stats = argv[++i];
        else { fprintf(stderr, "serve: unknown option %s\n", a.c_str()); return 2; }
    }
    if (!archive) { fprintf(stderr, "serve: --archive is required\n"); return 2; }

    install_signal_handlers();

    uint64_t size = 0;
    int afd = open_archive(archive, &size);
    if (afd < 0) return 1;
    vd::Catalog cat;
    cat.set_archive_size(size);
    if (!scan_archive(afd, size, cat)) return 1;
    fprintf(stderr, "vdarchd: %" PRIu64 " records, %" PRIu64 " damaged, %zu images, peak %" PRIu64 " KiB\n",
            cat.records(), cat.damaged_records(), cat.images().size(), peak_rss_kb());

    int lfd = make_listener(listen_addr);
    if (lfd < 0) return 1;
    fprintf(stderr, "vdarchd: listening on %s\n", listen_addr.c_str());

    while (!g_stop) {
        // A short select() lets SIGTERM interrupt an idle accept() promptly
        // without leaving a half-served connection behind.
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(lfd, &fds);
        struct timeval tv{0, 200000};
        int r = select(lfd + 1, &fds, nullptr, nullptr, &tv);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) continue;
        if (!FD_ISSET(lfd, &fds)) continue;
        int cfd = accept(lfd, nullptr, nullptr);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        handle_conn(cfd, afd, cat);
        close(cfd);
    }
    close(lfd);
    if (!listen_addr.empty() && listen_addr[0] == '/') unlink(listen_addr.c_str());
    write_stats(stats, cat);
    fprintf(stderr, "vdarchd: exiting, peak RSS %" PRIu64 " KiB\n", peak_rss_kb());
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr,
                "usage: vdarchd serve --archive FILE --listen PATH|HOST:PORT [--stats FILE]\n"
                "       vdarchd list  --archive FILE\n"
                "       vdarchd fetch --listen PATH|HOST:PORT --image ID --offset N --length N --out FILE\n");
        return 2;
    }
    std::string cmd = argv[1];
    if (cmd == "serve") return cmd_serve(argc, argv);
    if (cmd == "list") {
        if (argc != 4 || std::string(argv[2]) != "--archive") {
            fprintf(stderr, "usage: vdarchd list --archive FILE\n");
            return 2;
        }
        return cmd_list(argv[3]);
    }
    if (cmd == "fetch") return cmd_fetch(argc, argv);
    fprintf(stderr, "vdarchd: unknown command %s\n", cmd.c_str());
    return 2;
}

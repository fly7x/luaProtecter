#include "http.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <poll.h>
#include <sys/socket.h>
#include <utility>

namespace Http {
namespace {
using Clock = std::chrono::steady_clock;

// A single total deadline per direction also bounds intermittent transfers.
bool ready(int fd, short events, Clock::time_point deadline) {
    pollfd p{fd, events, 0};
    for (;;) {
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        if (ms <= 0) return false;
        int result = poll(&p, 1, int(ms));
        if (result < 0 && errno == EINTR) continue;
        return result > 0;
    }
}

std::string_view trim(std::string_view s) {
    const size_t i = s.find_first_not_of(" \t");
    if (i == s.npos) return {};
    return s.substr(i, s.find_last_not_of(" \t") - i + 1);
}

size_t parseHeaders(std::string_view headers, Request& request) {
    auto line = [&] {
        auto pos = headers.find('\n');
        auto s = headers.substr(0, pos);
        headers.remove_prefix(pos == headers.npos ? headers.size() : pos + 1);
        if (!s.empty() && s.back() == '\r') s.remove_suffix(1);
        if (s.empty() || s.find_first_of("\r\0", 0, 2) != s.npos) throw Error(400, "Invalid header");
        return s;
    };
    auto first = line();
    auto p = first.find(' ');
    auto q = first.rfind(' ');
    if (p == 0 || p == first.npos || q <= p + 1) throw Error(400, "Invalid request");
    request.method = first.substr(0, p);
    auto target = first.substr(p + 1, q - p - 1);
    request.path = target.substr(0, target.find('?'));
    bool seen = false;
    size_t size = 0;
    while (!headers.empty()) {
        auto h = line();
        auto colon = h.find(':');
        if (colon == 0 || colon == h.npos || h.find_first_of(" \t") < colon)
            throw Error(400, "Invalid header name");
        std::string key(h.substr(0, colon));
        for (char& c : key)
            if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (key == "transfer-encoding") throw Error(400, "Unsupported transfer encoding");
        if (key != "content-length") continue;
        auto s = trim(h.substr(colon + 1));
        if (seen || s.empty()) throw Error(400, "Invalid content length");
        auto result = std::from_chars(s.data(), s.data() + s.size(), size);
        if (result.ec != std::errc{} || result.ptr != s.data() + s.size())
            throw Error(400, "Invalid content length");
        if (size > maxBody) throw Error(413, "Request body exceeds 16 MiB");
        seen = true;
    }
    if (!seen && (request.method == "POST" || request.method == "post"))
        throw Error(411, "Content-Length required");
    return size;
}

// The API accepts a flat JSON object of strings. Consume it exactly once.
// Do not search within source text for another key or accept a partial value.
class Fields {
    std::string_view s;
    [[noreturn]] static void invalid() { throw Error(400, "Expected a JSON object of string fields"); }
    char take() {
        if (s.empty()) invalid();
        char c = s.front();
        s.remove_prefix(1);
        return c;
    }
    void space() { s.remove_prefix(std::min(s.size(), s.find_first_not_of(" \r\n\t"))); }
    bool accept(char c) {
        space();
        if (s.empty() || s.front() != c) return false;
        s.remove_prefix(1);
        return true;
    }
    unsigned hex4() {
        unsigned v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = take();
            if (c >= '0' && c <= '9')
                v = 16 * v + (c - '0');
            else if (c >= 'a' && c <= 'f')
                v = 16 * v + (c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                v = 16 * v + (c - 'A' + 10);
            else
                invalid();
        }
        return v;
    }
    void unicode(std::string& result) {
        unsigned u = hex4();
        if (u >= 0xd800 && u <= 0xdbff) {
            if (take() != '\\' || take() != 'u') invalid();
            unsigned low = hex4();
            if (low < 0xdc00 || low > 0xdfff) invalid();
            u = 0x10000 + (u - 0xd800) * 1024 + low - 0xdc00;
        } else if (u >= 0xdc00 && u <= 0xdfff)
            invalid();
        if (u < 0x80) {
            result += char(u);
            return;
        }
        if (u >= 0x10000) {
            result += char(0xf0 | (u >> 18));
            result += char(0x80 | ((u >> 12) & 63));
        } else if (u >= 0x800)
            result += char(0xe0 | (u >> 12));
        if (u >= 0x800)
            result += char(0x80 | ((u >> 6) & 63));
        else
            result += char(0xc0 | (u >> 6));
        result += char(0x80 | (u & 63));
    }
    // Preserve raw UTF-8, but reject truncated, overlong and surrogate
    // encodings before forwarding source to Luau or echoing the mode.
    void utf8(std::string& result, unsigned char first) {
        if (first < 0xc2 || first > 0xf4) invalid();
        int count = first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3;
        result += char(first);
        for (int i = 0; i < count; ++i) {
            auto next = static_cast<unsigned char>(take());
            if ((next & 0xc0) != 0x80) invalid();
            if (i == 0 && ((first == 0xe0 && next < 0xa0) || (first == 0xed && next >= 0xa0) ||
                           (first == 0xf0 && next < 0x90) || (first == 0xf4 && next >= 0x90)))
                invalid();
            result += char(next);
        }
    }
    std::string value() {
        if (!accept('"')) invalid();
        std::string result;
        for (;;) {
            char c = take();
            if (c == '"') return result;
            if (static_cast<unsigned char>(c) < 32) invalid();
            if (static_cast<unsigned char>(c) >= 0x80) {
                utf8(result, c);
                continue;
            }
            if (c != '\\') {
                result += c;
                continue;
            }
            switch (c = take()) {
            case '"':
            case '\\':
            case '/':
                result += c;
                break;
            case 'n':
                result += '\n';
                break;
            case 't':
                result += '\t';
                break;
            case 'r':
                result += '\r';
                break;
            case 'f':
                result += '\f';
                break;
            case 'b':
                result += '\b';
                break;
            case 'u':
                unicode(result);
                break;
            default:
                invalid();
            }
        }
    }

  public:
    explicit Fields(std::string_view input) : s(input) {}
    Input parse() {
        if (!accept('{')) invalid();
        std::string code, source, mode;
        bool hasCode = false, hasSource = false, hasMode = false;
        auto read = [&](bool& seen, std::string& dest) {
            if (seen) throw Error(400, "Duplicate request field");
            seen = true;
            dest = value();
        };
        if (!accept('}')) {
            do {
                auto field = value();
                if (!accept(':')) invalid();
                if (field == "code")
                    read(hasCode, code);
                else if (field == "source")
                    read(hasSource, source);
                else if (field == "mode")
                    read(hasMode, mode);
                else
                    value();
            } while (accept(','));
            if (!accept('}')) invalid();
        }
        space();
        if (!s.empty()) invalid();
        if (code.empty()) code = std::move(source);
        if (code.empty()) throw Error(400, "Missing or empty 'code' field");
        if (mode.empty()) mode = "2";
        return {std::move(code), std::move(mode)};
    }
};
} // namespace

Input parseInput(std::string_view body) {
    return Fields(body).parse();
}

Request readRequest(int fd, std::chrono::milliseconds timeout) {
    const auto deadline = Clock::now() + timeout;
    auto receive = [&](std::string& dest, size_t limit) {
        char buf[8192];
        while (ready(fd, POLLIN, deadline)) {
            ssize_t n = recv(fd, buf, std::min(limit, sizeof(buf)), MSG_DONTWAIT);
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            if (n <= 0) throw Error(400, "Incomplete request");
            dest.append(buf, size_t(n));
            return;
        }
        throw Error(408, "Read timeout");
    };
    std::string headers;
    Request request;
    for (;;) {
        size_t start = headers.size() > 3 ? headers.size() - 3 : 0;
        receive(headers, 8192);
        auto crlf = headers.find("\r\n\r\n", start), lf = headers.find("\n\n", start);
        size_t end = std::min(crlf, lf);
        if (end != headers.npos) {
            if (end > maxHeaders) throw Error(431, "Headers too large");
            size_t count = parseHeaders(std::string_view(headers).substr(0, end), request);
            request.body = headers.substr(end + (end == crlf ? 4 : 2));
            if (request.body.size() > count) throw Error(400, "Unexpected body data");
            while (request.body.size() < count)
                receive(request.body, count - request.body.size());
            return request;
        }
        if (headers.size() > maxHeaders + 3) throw Error(431, "Headers too large");
    }
}

bool sendAll(int fd, std::string_view bytes, std::chrono::milliseconds timeout) {
    auto deadline = Clock::now() + timeout;
    while (!bytes.empty()) {
        if (!ready(fd, POLLOUT, deadline)) return false;
        auto n = send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n <= 0) return false;
        bytes.remove_prefix(size_t(n));
    }
    return true;
}
} // namespace Http

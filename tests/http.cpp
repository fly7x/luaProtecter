#include "http.hpp"

#include <iostream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <sys/socket.h>
#include <unistd.h>

namespace {
void check(bool ok, int line) {
    if (!ok) throw std::runtime_error("unexpected HTTP result at line " + std::to_string(line));
}
#define require(expr) check((expr), __LINE__)
template <class Test> void expect(int status, Test test) {
    try {
        test();
    } catch (const Http::Error& e) {
        if (status == e.status) return;
        throw;
    }
    throw std::runtime_error("expected HTTP error " + std::to_string(status));
}
struct Pair {
    int fds[2];
    Pair() { require(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0); }
    ~Pair() {
        close(fds[0]);
        close(fds[1]);
    }
};
Http::Request parse(const std::string& data) {
    Pair pair;
    if (!Http::sendAll(pair.fds[0], data))
        throw std::system_error(errno, std::generic_category(), "write fixture");
    shutdown(pair.fds[0], SHUT_WR);
    return Http::readRequest(pair.fds[1]);
}
} // namespace

int main() {
    try {
        std::string body = R"json({"source":"print(\"mode:\u0020\u00a3\u20ac\ud83d\udc31\")\n","mode":"1"})json";
        std::string post = "POST /api/obfuscate?test HTTP/1.1\r\n";
        auto r = parse(post + "cONtent-LenGth: " + std::to_string(body.size()) + "\r\n\r\n" + body);
        require(r.path == "/api/obfuscate" && r.method == "POST" && r.body == body);
        auto in = Http::parseInput(r.body);
        require(in.code == "print(\"mode: £€🐱\")\n" && in.mode == "1");
        require(Http::parseInput(R"({"code":"£€🐱"})").code == "£€🐱");
        for (const char* bytes : {"\xc0\x81", "\xe0\x80\x80", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xe2"}) {
            expect(400, [&] { Http::parseInput(std::string("{\"code\":\"") + bytes + "\"}"); });
        }
        require(Http::parseInput(R"({"code":"return 73"})").mode == "2");
        require(Http::parseInput(R"({"mode":"hybrid","code":"x\\a\/b\b\f\t\r"})").code == "x\\a/b\b\f\t\r");
        require(parse("GET / HTTP/1.1\n\n").path == "/");
        std::string large(16385, 'x');
        require(parse(post + "Content-Length: 16385\r\n\r\n" + large).body == large);
        for (auto bad : {"{}", "{", R"({"code":"x)", R"({"code":"x","code":"y"})", R"({"code":"x"}x)",
                         R"({"code":"\uD800"})", R"({"code":"\uDC00"})", R"({"code":"\q"})", R"({"code":false})",
                         R"({"code":"x",})", R"({"code":"x","mode":"2","mode":"1"})"})
            expect(400, [&] { Http::parseInput(bad); });
        for (auto bad : {"-1", "1x", "999999999999999999999", "1\r\nContent-Length: 1", ""})
            expect(400, [&] { parse(post + "Content-Length: " + bad + "\r\n\r\n"); });
        expect(411, [&] { parse(post + "X-Content-Length: 21\r\n\r\n"); });
        expect(400, [&] { parse(post + "Content-Length: 10\r\n\r\nfoo"); });
        expect(400, [&] { parse(post + "Transfer-Encoding: chunked\r\n\r\n"); });
        expect(413, [&] { parse(post + "Content-Length: 16777217\r\n\r\n"); });
        expect(431, [&] { parse(post + "X-Large: " + std::string(Http::maxHeaders, 'a') + "\r\n\r\n"); });
        Pair p;
        expect(408, [&] { Http::readRequest(p.fds[0], std::chrono::milliseconds(10)); });
        shutdown(p.fds[1], SHUT_RDWR);
        require(!Http::sendAll(p.fds[0], "done"));
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}

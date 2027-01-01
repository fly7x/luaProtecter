#include "http.hpp"
#include "transformer.hpp"
#include <iostream>
#include <fstream>
#include <string>
#include <cstring>
#include <cstdio>
#include <cctype>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <sstream>

constexpr int PORT = 10000;
constexpr int BACKLOG = 32;
const std::string WEB_ROOT = "web/";

std::string readFile(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open())
        return "";
    return std::string((std::istreambuf_iterator<char>(file)),
                       std::istreambuf_iterator<char>());
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += char(c);
                }
        }
    }
    return out;
}

static std::string toLower(std::string s) {
    for (char& c : s)
        c = char(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// mode: "1" | "2" | "hybrid" (also accepts aliases)
static Transformer::Options optsFromMode(const std::string& modeIn) {
    std::string mode = toLower(modeIn);
    Transformer::Options opts;
    opts.polymorphic = true;
    opts.removeComments = true;

    if (mode == "hybrid") {
        opts.virtualize = false;
        opts.wholeScriptEncrypt = true;
        opts.vmHeads = 1;
    } else if (mode == "1" || mode == "vm1" || mode == "single") {
        opts.virtualize = true;
        opts.wholeScriptEncrypt = false;
        opts.vmHeads = 1;
    } else {
        // "2", "vm2", "double", default
        opts.virtualize = true;
        opts.wholeScriptEncrypt = false;
        opts.vmHeads = 2;
    }
    return opts;
}

void handleClient(int clientFd) {
    std::string path;
    std::string response;
    int status = 200;
    std::string contentType = "text/html";

    try {
        auto request = Http::readRequest(clientFd);
        path = std::move(request.path);
        const auto& method = request.method;
        if (path == "/" || path == "/home" || path == "/index.html") {
            response = readFile(WEB_ROOT + "index.html");
            if (response.empty())
                throw std::runtime_error("index.html missing");
        } else if (path == "/docs" || path == "/docs.html") {
            response = readFile(WEB_ROOT + "docs.html");
            if (response.empty())
                throw std::runtime_error("docs.html missing");
        } else if (path == "/pricing" || path == "/pricing.html") {
            response = readFile(WEB_ROOT + "pricing.html");
            if (response.empty())
                throw std::runtime_error("pricing.html missing");
        } else if (path == "/obfuscator" || path == "/obfuscator.html") {
            response = readFile(WEB_ROOT + "obfuscator.html");
            if (response.empty())
                throw std::runtime_error("obfuscator.html missing");
        } else if (path == "/style.css") {
            response = readFile(WEB_ROOT + "style.css");
            contentType = "text/css";
        } else if (path == "/app.js") {
            response = readFile(WEB_ROOT + "app.js");
            contentType = "application/javascript";
        } else if (path == "/bg.js") {
            response = readFile(WEB_ROOT + "bg.js");
            contentType = "application/javascript";
        } else if (path == "/api/obfuscate" && (method == "POST" || method == "post")) {
            auto [code, mode] = Http::parseInput(request.body);
            Transformer transformer;
            std::string protectedCode = transformer.protect(code, optsFromMode(mode));

            response = std::string("{\"success\":true,\"mode\":\"") + jsonEscape(toLower(mode)) +
                       "\",\"code\":\"" + jsonEscape(protectedCode) + "\"}";
            contentType = "application/json";
        } else if (method == "OPTIONS" || method == "options") {
            response = "";
            contentType = "text/plain";
        } else {
            status = 404;
            response = "404";
            contentType = "text/plain";
        }
    } catch (const Http::Error& e) {
        status = e.status;
        response = std::string("{\"success\":false,\"error\":\"") + jsonEscape(e.what()) + "\"}";
        contentType = "application/json";
    } catch (const std::exception& e) {
        status = 500;
        response = std::string("{\"success\":false,\"error\":\"") + jsonEscape(e.what()) + "\"}";
        contentType = "application/json";
    }

    std::stringstream resp;
    resp << "HTTP/1.1 " << status << (status == 200 ? " OK" : " Error") << "\r\n";
    resp << "Content-Type: " << contentType << "\r\n";
    if (contentType == "application/json")
        resp << "Cache-Control: no-store\r\n";
    resp << "Content-Length: " << response.size() << "\r\n";
    resp << "Access-Control-Allow-Origin: *\r\n";
    resp << "Access-Control-Allow-Headers: Content-Type\r\n";
    resp << "Access-Control-Allow-Methods: POST, GET, OPTIONS\r\n";
    resp << "Connection: close\r\n\r\n";
    if (Http::sendAll(clientFd, resp.str())) Http::sendAll(clientFd, response);
    close(clientFd);
}

int main(int argc, char* argv[]) {
    if (argc >= 2) {
        std::string inputFile = argv[1];
        std::string outputFile = (argc >= 3) ? argv[2] : "output/protected.lua";
        std::string mode = (argc >= 4) ? argv[3] : "2";

        std::ifstream in(inputFile);
        if (!in.is_open()) {
            std::cerr << "cannot open " << inputFile << std::endl;
            return 1;
        }
        std::string source((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
        try {
            Transformer transformer;
            // Preserve the last usable output when validation rejects a build.
            std::string generated = transformer.protect(source, optsFromMode(mode));
            std::ofstream out(outputFile, std::ios::binary);
            if (!(out << generated) || !out.flush())
                throw std::runtime_error("cannot write " + outputFile);
            std::cout << "ok mode=" << toLower(mode) << " -> " << outputFile << std::endl;
        } catch (const std::exception& e) {
            std::cerr << e.what() << std::endl;
            return 1;
        }
        return 0;
    }

    std::cout << "FLY protect on :" << PORT << " modes: 1 | 2 | hybrid" << std::endl;
    int serverFd = socket(AF_INET, SOCK_STREAM, 0);
    if (serverFd < 0)
        return 1;
    int opt = 1;
    setsockopt(serverFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(serverFd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        close(serverFd);
        return 1;
    }
    if (listen(serverFd, BACKLOG) < 0) {
        close(serverFd);
        return 1;
    }
    for (;;) {
        sockaddr_in clientAddr{};
        socklen_t len = sizeof(clientAddr);
        int clientFd = accept(serverFd, reinterpret_cast<sockaddr*>(&clientAddr), &len);
        if (clientFd < 0)
            continue;
        handleClient(clientFd);
    }
}

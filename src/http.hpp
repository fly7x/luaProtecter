#pragma once

#include <chrono>
#include <stdexcept>
#include <string>
#include <string_view>

namespace Http {
constexpr size_t maxHeaders = 64 * 1024;
constexpr size_t maxBody = 16 * 1024 * 1024;

struct Error : std::runtime_error {
    int status;
    Error(int status, const char* reason) : std::runtime_error(reason), status(status) {}
};

struct Request {
    std::string method, path, body;
};

struct Input {
    std::string code, mode;
};

Request readRequest(int fd, std::chrono::milliseconds timeout = std::chrono::seconds(15));
Input parseInput(std::string_view body);
bool sendAll(int fd, std::string_view bytes, std::chrono::milliseconds timeout = std::chrono::seconds(30));
} // namespace Http

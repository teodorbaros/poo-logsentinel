#pragma once

#include <stdexcept>
#include <string>

class LogSentinelError : public std::runtime_error {
public:
    explicit LogSentinelError(const std::string& message);
};

class LogFileError : public LogSentinelError {
public:
    explicit LogFileError(const std::string& message);
};

class MalformedLineError : public LogSentinelError {
public:
    explicit MalformedLineError(const std::string& message);
};

class InvalidConfigError : public LogSentinelError {
public:
    explicit InvalidConfigError(const std::string& message);
};

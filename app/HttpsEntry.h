#pragma once

#include <iostream>
#include <string>
#include "Ipv4Address.h"
#include "LogEntry.h"
#include "Timestamp.h"

class HttpsEntry {
private:
    static constexpr int kIpColumn = 15;
    static constexpr int kMethodColumn = 6;
    static constexpr int kMinStatus = 100;
    static constexpr int kMaxStatus = 599;

    Timestamp timestamp_;
    Ipv4Address ip_;
    std::string method_;
    std::string path_;
    int statusCode_;

public:
    HttpsEntry(const std::string& month, int day, int hour, int minute, int second, const std::string& ip,
               const std::string& method, const std::string& path, int statusCode);

    bool isValid() const;
    bool isClientError() const { return statusCode_ == 401 || statusCode_ == 403 || statusCode_ == 404; }
    bool isSuspiciousPath() const;
    bool matchesIpString(const std::string& targetIp) const { return ip_.toString() == targetIp; }

    const std::string& getIpString() const { return ip_.toString(); }
    const Ipv4Address& getAddress() const { return ip_; }
    const Timestamp& getTimestamp() const { return timestamp_; }
    const std::string& getPath() const { return path_; }

    bool operator<(const HttpsEntry& other) const { return timestamp_.isBefore(other.timestamp_); }
    LogEntry toTriggerEntry() const { return {timestamp_, ip_, isClientError()}; }

    friend std::ostream& operator<<(std::ostream& os, const HttpsEntry& entry);
};

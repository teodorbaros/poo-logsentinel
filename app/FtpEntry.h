#pragma once

#include <iostream>
#include <string>
#include "Ipv4Address.h"
#include "LogEntry.h"
#include "Timestamp.h"

class FtpEntry {
private:
    static constexpr int kIpColumn = 15;
    static constexpr int kUserColumn = 12;

    Timestamp timestamp_;
    Ipv4Address ip_;
    std::string user_;
    std::string status_;  // "OK" sau "FAIL"

public:
    FtpEntry(const std::string& month, int day, int hour, int minute, int second, const std::string& ip,
             const std::string& user, const std::string& status);

    bool isValid() const;
    bool isFailed() const { return status_ == "FAIL"; }
    bool isAnonymousSuccess() const { return user_ == "anonymous" && status_ == "OK"; }
    bool matchesIpString(const std::string& targetIp) const { return ip_.toString() == targetIp; }

    const std::string& getIpString() const { return ip_.toString(); }
    const Ipv4Address& getAddress() const { return ip_; }
    const Timestamp& getTimestamp() const { return timestamp_; }

    bool operator<(const FtpEntry& other) const { return timestamp_.isBefore(other.timestamp_); }
    LogEntry toTriggerEntry() const { return {timestamp_, ip_, isFailed()}; }

    friend std::ostream& operator<<(std::ostream& os, const FtpEntry& entry);
};

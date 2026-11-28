#pragma once

#include <iostream>
#include <string>
#include "Ipv4Address.h"
#include "Timestamp.h"

class LogEntry {
private:
    static constexpr int kIpColumn = 15;

    Timestamp timestamp_;
    Ipv4Address ip_;
    bool failed_;

public:
    LogEntry(const Timestamp& timestamp, const Ipv4Address& ip, bool failed);
    LogEntry(const std::string& month, int day, int hour, int minute, int second, const std::string& ip, bool failed);

    bool isValid() const { return timestamp_.isValid() && ip_.isValid(); }
    bool isFailed() const { return failed_; }

    bool hasSameIp(const LogEntry& other) const { return ip_.sameAs(other.ip_); }
    bool matchesIpString(const std::string& targetIp) const { return ip_.toString() == targetIp; }
    const std::string& getIpString() const { return ip_.toString(); }
    const Ipv4Address& getAddress() const { return ip_; }
    const Timestamp& getTimestamp() const { return timestamp_; }

    int secondsSince(const LogEntry& start) const { return timestamp_.secondsSince(start.timestamp_); }
    bool operator<(const LogEntry& other) const { return timestamp_.isBefore(other.timestamp_); }

    void updateCounters(int& totalAttempts, int& failedAttempts) const;

    friend std::ostream& operator<<(std::ostream& os, const LogEntry& entry);
};

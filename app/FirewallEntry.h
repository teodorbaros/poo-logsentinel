#pragma once

#include <array>
#include <iostream>
#include <string>
#include <vector>
#include "Ipv4Address.h"
#include "LogEntry.h"
#include "Timestamp.h"

class FirewallEntry {
private:
    static constexpr int kMaxPort = 65535;
    static constexpr int kIpColumn = 15;
    static constexpr int kStatusColumn = 8;
    static constexpr std::array<int, 7> kCriticalPorts = {21, 22, 23, 445, 1433, 3306, 3389};

    Timestamp timestamp_;
    Ipv4Address sourceIp_;
    int destPort_;
    std::string protocol_;
    bool blocked_;

public:
    FirewallEntry(const std::string& month, int day, int hour, int minute, int second, const std::string& sourceIp,
                  int destPort, const std::string& protocol, bool blocked);

    bool isValid() const;
    bool isBlocked() const { return blocked_; }
    int getDestPort() const { return destPort_; }
    bool hasSameSourceIp(const FirewallEntry& other) const { return sourceIp_.sameAs(other.sourceIp_); }
    bool matchesIpString(const std::string& targetIp) const { return sourceIp_.toString() == targetIp; }
    const std::string& getIpString() const { return sourceIp_.toString(); }
    const Ipv4Address& getAddress() const { return sourceIp_; }
    const Timestamp& getTimestamp() const { return timestamp_; }

    int secondsSince(const FirewallEntry& start) const { return timestamp_.secondsSince(start.timestamp_); }
    bool operator<(const FirewallEntry& other) const { return timestamp_.isBefore(other.timestamp_); }

    bool targetsCriticalService() const;
    void updateScanMetrics(std::vector<int>& distinctPorts, int& blockedCount, int& criticalHits) const;
    LogEntry toTriggerEntry() const { return {timestamp_, sourceIp_, blocked_}; }

    friend std::ostream& operator<<(std::ostream& os, const FirewallEntry& fw);
};

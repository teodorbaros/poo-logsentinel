#pragma once

#include <cstddef>
#include <iostream>
#include <string>
#include "Ipv4Address.h"
#include "LogEntry.h"
#include "Timestamp.h"

class DnsEntry {
private:
    static constexpr int kIpColumn = 15;
    static constexpr int kStatusColumn = 9;
    // Un nume de domeniu obisnuit are sub 50 de caractere; datele scurse prin DNS tunneling il fac mult mai lung.
    static constexpr std::size_t kMaxNormalDomainLength = 50;

    Timestamp timestamp_;
    Ipv4Address sourceIp_;
    std::string domain_;
    std::string status_;  // "OK" sau "NXDOMAIN"

public:
    DnsEntry(const std::string& month, int day, int hour, int minute, int second, const std::string& sourceIp,
             const std::string& domain, const std::string& status);

    bool isValid() const;
    bool isNxDomain() const { return status_ == "NXDOMAIN"; }
    bool isTunnelingSuspect() const { return domain_.size() > kMaxNormalDomainLength; }
    bool matchesIpString(const std::string& targetIp) const { return sourceIp_.toString() == targetIp; }

    const std::string& getDomain() const { return domain_; }
    const std::string& getIpString() const { return sourceIp_.toString(); }
    const Ipv4Address& getAddress() const { return sourceIp_; }
    const Timestamp& getTimestamp() const { return timestamp_; }

    bool operator<(const DnsEntry& other) const { return timestamp_.isBefore(other.timestamp_); }
    LogEntry toTriggerEntry() const { return {timestamp_, sourceIp_, isNxDomain()}; }

    friend std::ostream& operator<<(std::ostream& os, const DnsEntry& entry);
};

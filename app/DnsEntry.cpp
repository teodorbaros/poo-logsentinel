#include "DnsEntry.h"

#include <iomanip>

DnsEntry::DnsEntry(const std::string& month, int day, int hour, int minute, int second, const std::string& sourceIp,
                   const std::string& domain, const std::string& status)
    : timestamp_(month, day, hour, minute, second), sourceIp_(sourceIp), domain_(domain), status_(status) {}

bool DnsEntry::isValid() const {
    const bool validStatus = (status_ == "OK" || status_ == "NXDOMAIN");
    return timestamp_.isValid() && sourceIp_.isValid() && !domain_.empty() && validStatus;
}

std::ostream& operator<<(std::ostream& os, const DnsEntry& entry) {
    return os << entry.timestamp_ << "  " << std::left << std::setw(DnsEntry::kIpColumn) << entry.sourceIp_.toString()
              << "  " << std::setw(DnsEntry::kStatusColumn) << entry.status_ << std::right << "  " << entry.domain_;
}

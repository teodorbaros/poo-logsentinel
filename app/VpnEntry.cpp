#include "VpnEntry.h"

#include <iomanip>

VpnEntry::VpnEntry(const std::string& month, int day, int hour, int minute, int second, const std::string& ip,
                   const std::string& user, const std::string& country, const std::string& status)
    : timestamp_(month, day, hour, minute, second), ip_(ip), user_(user), country_(country), status_(status) {}

bool VpnEntry::isValid() const {
    return timestamp_.isValid() && ip_.isValid() && !user_.empty() && country_.size() == kCountryCodeLength &&
           (status_ == "OK" || status_ == "FAIL");
}

std::ostream& operator<<(std::ostream& os, const VpnEntry& entry) {
    return os << entry.timestamp_ << "  " << std::left << std::setw(VpnEntry::kIpColumn) << entry.ip_.toString()
              << "  " << std::setw(VpnEntry::kUserColumn) << entry.user_ << " " << entry.country_ << "  "
              << std::right << entry.status_;
}

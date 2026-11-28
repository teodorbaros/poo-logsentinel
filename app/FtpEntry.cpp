#include "FtpEntry.h"

#include <iomanip>

FtpEntry::FtpEntry(const std::string& month, int day, int hour, int minute, int second, const std::string& ip,
                   const std::string& user, const std::string& status)
    : timestamp_(month, day, hour, minute, second), ip_(ip), user_(user), status_(status) {}

bool FtpEntry::isValid() const {
    return timestamp_.isValid() && ip_.isValid() && !user_.empty() && (status_ == "OK" || status_ == "FAIL");
}

std::ostream& operator<<(std::ostream& os, const FtpEntry& entry) {
    return os << entry.timestamp_ << "  " << std::left << std::setw(FtpEntry::kIpColumn) << entry.ip_.toString()
              << "  " << std::setw(FtpEntry::kUserColumn) << entry.user_ << std::right << "  " << entry.status_;
}

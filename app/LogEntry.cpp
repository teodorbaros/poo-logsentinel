#include "LogEntry.h"

#include <iomanip>

LogEntry::LogEntry(const Timestamp& timestamp, const Ipv4Address& ip, bool failed)
    : timestamp_(timestamp), ip_(ip), failed_(failed) {}

LogEntry::LogEntry(const std::string& month, int day, int hour, int minute, int second, const std::string& ip,
                   bool failed)
    : LogEntry(Timestamp(month, day, hour, minute, second), Ipv4Address(ip), failed) {}

void LogEntry::updateCounters(int& totalAttempts, int& failedAttempts) const {
    totalAttempts++;
    if (failed_) {
        failedAttempts++;
    }
}

std::ostream& operator<<(std::ostream& os, const LogEntry& entry) {
    return os << entry.timestamp_ << "  " << std::left << std::setw(LogEntry::kIpColumn) << entry.ip_.toString()
              << std::right << "  " << (entry.failed_ ? "parola gresita" : "logare reusita");
}

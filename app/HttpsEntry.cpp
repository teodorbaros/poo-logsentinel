#include "HttpsEntry.h"

#include <iomanip>

HttpsEntry::HttpsEntry(const std::string& month, int day, int hour, int minute, int second, const std::string& ip,
                       const std::string& method, const std::string& path, int statusCode)
    : timestamp_(month, day, hour, minute, second), ip_(ip), method_(method), path_(path), statusCode_(statusCode) {}

bool HttpsEntry::isValid() const {
    const bool validMethod =
        method_ == "GET" || method_ == "POST" || method_ == "PUT" || method_ == "DELETE" || method_ == "HEAD";
    return timestamp_.isValid() && ip_.isValid() && validMethod && !path_.empty() && statusCode_ >= kMinStatus &&
           statusCode_ <= kMaxStatus;
}

bool HttpsEntry::isSuspiciousPath() const {
    return path_.find("..") != std::string::npos || path_.find("/etc/passwd") != std::string::npos ||
           path_.find("UNION") != std::string::npos || path_.find("SELECT") != std::string::npos ||
           path_.find(".env") != std::string::npos;
}

std::ostream& operator<<(std::ostream& os, const HttpsEntry& entry) {
    return os << entry.timestamp_ << "  " << std::left << std::setw(HttpsEntry::kIpColumn) << entry.ip_.toString()
              << "  " << std::setw(HttpsEntry::kMethodColumn) << entry.method_ << " " << entry.statusCode_ << "  "
              << std::right << entry.path_;
}

#include "HttpsLogSource.h"

#include <algorithm>
#include <set>
#include <sstream>
#include "Alert.h"
#include "DetectionPolicy.h"
#include "EntryOps.h"
#include "Exceptions.h"
#include "IpList.h"

HttpsLogSource::HttpsLogSource(const std::string& sourceName) : LogSource(sourceName) {}

void HttpsLogSource::parseLine(const std::string& line) {
    std::istringstream in(line);
    std::string month;
    std::string ip;
    std::string method;
    std::string path;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    int status = 0;

    if (!(in >> month >> day >> hour >> minute >> second >> ip >> method >> path >> status)) {
        throw MalformedLineError(line);
    }
    const HttpsEntry entry(month, day, hour, minute, second, ip, method, path, status);
    if (!entry.isValid()) {
        throw MalformedLineError(line);
    }
    entries_.push_back(entry);
}

void HttpsLogSource::sortEntries() { std::stable_sort(entries_.begin(), entries_.end()); }

void HttpsLogSource::doPrint(std::ostream& os) const {
    os << "HTTPS (" << getName() << "): " << entries_.size() << " cereri";
}

std::unique_ptr<LogSource> HttpsLogSource::clone() const { return std::make_unique<HttpsLogSource>(*this); }

std::vector<Alert> HttpsLogSource::detect(const DetectionPolicy& /*policy*/, const IpList& whitelist) const {
    std::vector<Alert> alerts;
    std::map<std::string, int> errorCounts;
    std::set<std::string> alertedScan;
    std::set<std::string> alertedExploit;

    for (const HttpsEntry& entry : entries_) {
        if (whitelist.contains(entry.getAddress())) {
            continue;
        }
        if (entry.isSuspiciousPath() && alertedExploit.insert(entry.getIpString()).second) {
            alerts.emplace_back("tentativa exploatare HTTPS", "cale suspecta: " + entry.getPath(),
                                entry.toTriggerEntry(), kExploitRiskScore);
        }
        if (entry.isClientError()) {
            const int errors = ++errorCounts[entry.getIpString()];
            if (errors >= kScanErrorThreshold && alertedScan.insert(entry.getIpString()).second) {
                alerts.emplace_back("scanare directoare HTTPS", std::to_string(errors) + " raspunsuri 401/403/404",
                                    entry.toTriggerEntry(), kScanRiskScore);
            }
        }
    }
    return alerts;
}

std::vector<Alert> HttpsLogSource::findBlacklisted(const IpList& blacklist) const {
    return entry_ops::blacklistHits(entries_, blacklist, "HTTPS");
}

void HttpsLogSource::printTelemetrySummary(std::ostream& os) const {
    if (entries_.empty()) {
        return;
    }
    const int errors = static_cast<int>(
        std::count_if(entries_.begin(), entries_.end(), [](const HttpsEntry& e) { return e.isClientError(); }));
    const int suspicious = static_cast<int>(
        std::count_if(entries_.begin(), entries_.end(), [](const HttpsEntry& e) { return e.isSuspiciousPath(); }));
    entry_ops::printInterval(os, entries_);
    os << "  " << entry_ops::distinctIpCount(entries_) << " IP-uri, " << errors << " raspunsuri 401/403/404, "
       << suspicious << " cai suspecte\n";
}

int HttpsLogSource::printEntriesForIp(std::ostream& os, const std::string& targetIp) const {
    return entry_ops::printMatchingIp(os, entries_, targetIp);
}

void HttpsLogSource::printEntries(std::ostream& os, int limit) const { entry_ops::printFirst(os, entries_, limit); }

void HttpsLogSource::collectIpCounts(std::map<std::string, int>& counts) const {
    entry_ops::countPerIp(entries_, counts);
}

void HttpsLogSource::collectMinuteHistogram(std::map<int, int>& histogram) const {
    entry_ops::countPerMinute(entries_, histogram);
}

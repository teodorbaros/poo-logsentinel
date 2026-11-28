#include "FtpLogSource.h"

#include <algorithm>
#include <set>
#include <sstream>
#include "Alert.h"
#include "DetectionPolicy.h"
#include "EntryOps.h"
#include "Exceptions.h"
#include "IpList.h"
#include "IpTracker.h"

FtpLogSource::FtpLogSource(const std::string& sourceName) : LogSource(sourceName) {}

void FtpLogSource::parseLine(const std::string& line) {
    std::istringstream in(line);
    std::string month;
    std::string ip;
    std::string user;
    std::string status;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;

    if (!(in >> month >> day >> hour >> minute >> second >> ip >> user >> status)) {
        throw MalformedLineError(line);
    }
    const FtpEntry entry(month, day, hour, minute, second, ip, user, status);
    if (!entry.isValid()) {
        throw MalformedLineError(line);
    }
    entries_.push_back(entry);
}

void FtpLogSource::sortEntries() { std::stable_sort(entries_.begin(), entries_.end()); }

void FtpLogSource::doPrint(std::ostream& os) const {
    os << "FTP (" << getName() << "): " << entries_.size() << " autentificari";
}

std::unique_ptr<LogSource> FtpLogSource::clone() const { return std::make_unique<FtpLogSource>(*this); }

std::vector<Alert> FtpLogSource::detect(const DetectionPolicy& policy, const IpList& whitelist) const {
    std::vector<Alert> alerts;
    std::vector<LogEntry> attempts;
    std::set<std::string> alertedAnon;
    for (const FtpEntry& entry : entries_) {
        attempts.push_back(entry.toTriggerEntry());
        if (entry.isAnonymousSuccess() && !whitelist.contains(entry.getAddress()) &&
            alertedAnon.insert(entry.getIpString()).second) {
            alerts.emplace_back("FTP anonymous login", "autentificare anonymous reusita", entry.toTriggerEntry(),
                                kAnonymousRiskScore);
        }
    }
    const std::vector<Alert> bruteForce = IpTracker::findBruteForce(attempts, policy, whitelist, "brute-force FTP");
    alerts.insert(alerts.end(), bruteForce.begin(), bruteForce.end());
    return alerts;
}

std::vector<Alert> FtpLogSource::findBlacklisted(const IpList& blacklist) const {
    return entry_ops::blacklistHits(entries_, blacklist, "FTP");
}

void FtpLogSource::printTelemetrySummary(std::ostream& os) const {
    if (entries_.empty()) {
        return;
    }
    const int fails = static_cast<int>(
        std::count_if(entries_.begin(), entries_.end(), [](const FtpEntry& e) { return e.isFailed(); }));
    entry_ops::printInterval(os, entries_);
    os << "  " << entry_ops::distinctIpCount(entries_) << " IP-uri, " << fails << " esecuri, "
       << static_cast<int>(entries_.size()) - fails << " reusite\n";
}

int FtpLogSource::printEntriesForIp(std::ostream& os, const std::string& targetIp) const {
    return entry_ops::printMatchingIp(os, entries_, targetIp);
}

void FtpLogSource::printEntries(std::ostream& os, int limit) const { entry_ops::printFirst(os, entries_, limit); }

void FtpLogSource::collectIpCounts(std::map<std::string, int>& counts) const {
    entry_ops::countPerIp(entries_, counts);
}

void FtpLogSource::collectMinuteHistogram(std::map<int, int>& histogram) const {
    entry_ops::countPerMinute(entries_, histogram);
}

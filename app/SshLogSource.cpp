#include "SshLogSource.h"

#include <algorithm>
#include <sstream>
#include "Alert.h"
#include "DetectionPolicy.h"
#include "EntryOps.h"
#include "Exceptions.h"
#include "IpList.h"
#include "IpTracker.h"

SshLogSource::SshLogSource(const std::string& sourceName) : LogSource(sourceName) {}

void SshLogSource::parseLine(const std::string& line) {
    std::istringstream in(line);
    std::string month;
    std::string ip;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    bool failed = false;

    if (!(in >> month >> day >> hour >> minute >> second >> ip >> failed)) {
        throw MalformedLineError(line);
    }

    const LogEntry entry(month, day, hour, minute, second, ip, failed);
    if (!entry.isValid()) {
        throw MalformedLineError(line);
    }
    entries_.push_back(entry);
}

void SshLogSource::sortEntries() { std::stable_sort(entries_.begin(), entries_.end()); }

void SshLogSource::doPrint(std::ostream& os) const {
    os << "SSH (" << getName() << "): " << entries_.size() << " evenimente";
}

std::unique_ptr<LogSource> SshLogSource::clone() const { return std::make_unique<SshLogSource>(*this); }

std::vector<Alert> SshLogSource::detect(const DetectionPolicy& policy, const IpList& whitelist) const {
    return IpTracker::findBruteForce(entries_, policy, whitelist, "brute-force SSH");
}

std::vector<Alert> SshLogSource::findBlacklisted(const IpList& blacklist) const {
    return entry_ops::blacklistHits(entries_, blacklist, "SSH");
}

void SshLogSource::printTelemetrySummary(std::ostream& os) const {
    if (entries_.empty()) {
        return;
    }
    const int fails = static_cast<int>(
        std::count_if(entries_.begin(), entries_.end(), [](const LogEntry& e) { return e.isFailed(); }));
    entry_ops::printInterval(os, entries_);
    os << "  " << entry_ops::distinctIpCount(entries_) << " IP-uri, " << fails << " parole gresite, "
       << static_cast<int>(entries_.size()) - fails << " logari reusite\n";
}

int SshLogSource::printEntriesForIp(std::ostream& os, const std::string& targetIp) const {
    return entry_ops::printMatchingIp(os, entries_, targetIp);
}

void SshLogSource::printEntries(std::ostream& os, int limit) const { entry_ops::printFirst(os, entries_, limit); }

void SshLogSource::collectIpCounts(std::map<std::string, int>& counts) const {
    entry_ops::countPerIp(entries_, counts);
}

void SshLogSource::collectMinuteHistogram(std::map<int, int>& histogram) const {
    entry_ops::countPerMinute(entries_, histogram);
}

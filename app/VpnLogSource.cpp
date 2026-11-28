#include "VpnLogSource.h"

#include <algorithm>
#include <set>
#include <sstream>
#include "Alert.h"
#include "DetectionPolicy.h"
#include "EntryOps.h"
#include "Exceptions.h"
#include "IpList.h"
#include "IpTracker.h"

VpnLogSource::VpnLogSource(const std::string& sourceName) : LogSource(sourceName) {}

void VpnLogSource::parseLine(const std::string& line) {
    std::istringstream in(line);
    std::string month;
    std::string ip;
    std::string user;
    std::string country;
    std::string status;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;

    if (!(in >> month >> day >> hour >> minute >> second >> ip >> user >> country >> status)) {
        throw MalformedLineError(line);
    }
    const VpnEntry entry(month, day, hour, minute, second, ip, user, country, status);
    if (!entry.isValid()) {
        throw MalformedLineError(line);
    }
    entries_.push_back(entry);
}

void VpnLogSource::sortEntries() { std::stable_sort(entries_.begin(), entries_.end()); }

void VpnLogSource::doPrint(std::ostream& os) const {
    os << "VPN (" << getName() << "): " << entries_.size() << " conexiuni";
}

std::unique_ptr<LogSource> VpnLogSource::clone() const { return std::make_unique<VpnLogSource>(*this); }

std::vector<Alert> VpnLogSource::detect(const DetectionPolicy& policy, const IpList& whitelist) const {
    std::vector<Alert> alerts;
    std::vector<LogEntry> attempts;
    std::map<std::string, VpnEntry> lastLoginByUser;
    std::set<std::string> alertedTravel;

    for (const VpnEntry& entry : entries_) {
        attempts.push_back(entry.toTriggerEntry());
        if (!entry.isSuccess() || whitelist.contains(entry.getAddress())) {
            continue;
        }
        const auto previous = lastLoginByUser.find(entry.getUser());
        if (previous != lastLoginByUser.end() && previous->second.getCountry() != entry.getCountry() &&
            entry.secondsSince(previous->second) <= kMaxTravelSeconds &&
            alertedTravel.insert(entry.getUser()).second) {
            alerts.emplace_back("VPN impossible travel",
                                "user '" + entry.getUser() + "' conectat din " + previous->second.getCountry() +
                                    " si " + entry.getCountry() + " la " +
                                    std::to_string(entry.secondsSince(previous->second) / kSecondsPerMinute) +
                                    " minute distanta",
                                entry.toTriggerEntry(), kImpossibleTravelScore);
        }
        lastLoginByUser.insert_or_assign(entry.getUser(), entry);
    }

    const std::vector<Alert> bruteForce = IpTracker::findBruteForce(attempts, policy, whitelist, "brute-force VPN");
    alerts.insert(alerts.end(), bruteForce.begin(), bruteForce.end());
    return alerts;
}

std::vector<Alert> VpnLogSource::findBlacklisted(const IpList& blacklist) const {
    return entry_ops::blacklistHits(entries_, blacklist, "VPN");
}

void VpnLogSource::printTelemetrySummary(std::ostream& os) const {
    if (entries_.empty()) {
        return;
    }
    std::set<std::string> countries;
    for (const VpnEntry& entry : entries_) {
        countries.insert(entry.getCountry());
    }
    const int fails = static_cast<int>(
        std::count_if(entries_.begin(), entries_.end(), [](const VpnEntry& e) { return e.isFailed(); }));
    entry_ops::printInterval(os, entries_);
    os << "  " << fails << " esecuri, " << static_cast<int>(entries_.size()) - fails << " reusite, "
       << countries.size() << " tari distincte\n";
}

int VpnLogSource::printEntriesForIp(std::ostream& os, const std::string& targetIp) const {
    return entry_ops::printMatchingIp(os, entries_, targetIp);
}

void VpnLogSource::printEntries(std::ostream& os, int limit) const { entry_ops::printFirst(os, entries_, limit); }

void VpnLogSource::collectIpCounts(std::map<std::string, int>& counts) const {
    entry_ops::countPerIp(entries_, counts);
}

void VpnLogSource::collectMinuteHistogram(std::map<int, int>& histogram) const {
    entry_ops::countPerMinute(entries_, histogram);
}

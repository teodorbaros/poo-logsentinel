#include "FirewallLogSource.h"

#include <algorithm>
#include <iterator>
#include <set>
#include <sstream>
#include "Alert.h"
#include "DetectionPolicy.h"
#include "EntryOps.h"
#include "Exceptions.h"
#include "IpList.h"
#include "PortScanTracker.h"

FirewallLogSource::FirewallLogSource(const std::string& sourceName) : LogSource(sourceName) {}

void FirewallLogSource::parseLine(const std::string& line) {
    std::istringstream in(line);
    std::string month;
    std::string ip;
    std::string protocol;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    int port = 0;
    bool blocked = false;

    if (!(in >> month >> day >> hour >> minute >> second >> ip >> port >> protocol >> blocked)) {
        throw MalformedLineError(line);
    }

    const FirewallEntry entry(month, day, hour, minute, second, ip, port, protocol, blocked);
    if (!entry.isValid()) {
        throw MalformedLineError(line);
    }
    entries_.push_back(entry);
}

void FirewallLogSource::sortEntries() { std::stable_sort(entries_.begin(), entries_.end()); }

void FirewallLogSource::doPrint(std::ostream& os) const {
    os << "Firewall (" << getName() << "): " << entries_.size() << " pachete";
}

std::unique_ptr<LogSource> FirewallLogSource::clone() const { return std::make_unique<FirewallLogSource>(*this); }

std::vector<Alert> FirewallLogSource::detect(const DetectionPolicy& policy, const IpList& whitelist) const {
    std::vector<PortScanTracker> trackers;
    std::vector<Alert> alerts;
    for (const FirewallEntry& packet : entries_) {
        if (whitelist.contains(packet.getAddress())) {
            continue;
        }
        auto tracker = std::find_if(trackers.begin(), trackers.end(),
                                    [&packet](const PortScanTracker& t) { return t.tracksSameIp(packet); });
        if (tracker == trackers.end()) {
            trackers.emplace_back(packet);
            tracker = std::prev(trackers.end());
        } else {
            tracker->recordPacket(packet, policy);
        }
        if (tracker->isPortScan(policy)) {
            alerts.push_back(tracker->createScanAlert(packet));
            trackers.erase(tracker);
        }
    }
    return alerts;
}

std::vector<Alert> FirewallLogSource::findBlacklisted(const IpList& blacklist) const {
    return entry_ops::blacklistHits(entries_, blacklist, "firewall");
}

void FirewallLogSource::printTelemetrySummary(std::ostream& os) const {
    if (entries_.empty()) {
        return;
    }
    std::set<int> distinctPorts;
    int blocked = 0;
    int critical = 0;
    for (const FirewallEntry& entry : entries_) {
        distinctPorts.insert(entry.getDestPort());
        blocked += entry.isBlocked() ? 1 : 0;
        critical += entry.targetsCriticalService() ? 1 : 0;
    }
    entry_ops::printInterval(os, entries_);
    os << "  " << entry_ops::distinctIpCount(entries_) << " IP-uri, " << blocked << " blocate, "
       << static_cast<int>(entries_.size()) - blocked << " permise, " << distinctPorts.size()
       << " porturi diferite, " << critical << " pachete spre servicii critice\n";
}

int FirewallLogSource::printEntriesForIp(std::ostream& os, const std::string& targetIp) const {
    return entry_ops::printMatchingIp(os, entries_, targetIp);
}

void FirewallLogSource::printEntries(std::ostream& os, int limit) const {
    entry_ops::printFirst(os, entries_, limit);
}

void FirewallLogSource::collectIpCounts(std::map<std::string, int>& counts) const {
    entry_ops::countPerIp(entries_, counts);
}

void FirewallLogSource::collectMinuteHistogram(std::map<int, int>& histogram) const {
    entry_ops::countPerMinute(entries_, histogram);
}

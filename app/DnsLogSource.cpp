#include "DnsLogSource.h"

#include <algorithm>
#include <map>
#include <set>
#include <sstream>
#include "Alert.h"
#include "DetectionPolicy.h"
#include "EntryOps.h"
#include "Exceptions.h"
#include "IpList.h"

DnsLogSource::DnsLogSource(const std::string& sourceName) : LogSource(sourceName) {}

void DnsLogSource::parseLine(const std::string& line) {
    std::istringstream in(line);
    std::string month;
    std::string ip;
    std::string domain;
    std::string status;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;

    if (!(in >> month >> day >> hour >> minute >> second >> ip >> domain >> status)) {
        throw MalformedLineError(line);
    }

    const DnsEntry entry(month, day, hour, minute, second, ip, domain, status);
    if (!entry.isValid()) {
        throw MalformedLineError(line);
    }
    entries_.push_back(entry);
}

void DnsLogSource::sortEntries() { std::stable_sort(entries_.begin(), entries_.end()); }

void DnsLogSource::doPrint(std::ostream& os) const {
    os << "DNS (" << getName() << "): " << entries_.size() << " interogari";
}

std::unique_ptr<LogSource> DnsLogSource::clone() const { return std::make_unique<DnsLogSource>(*this); }

std::vector<Alert> DnsLogSource::detect(const DetectionPolicy& /*policy*/, const IpList& whitelist) const {
    std::vector<Alert> alerts;
    std::map<std::string, int> nxCounts;
    std::set<std::string> alertedNx;
    std::set<std::string> alertedTunnel;

    for (const DnsEntry& entry : entries_) {
        if (whitelist.contains(entry.getAddress())) {
            continue;
        }
        if (entry.isNxDomain()) {
            const int nxCount = ++nxCounts[entry.getIpString()];
            if (nxCount >= kNxDomainAlertThreshold && alertedNx.insert(entry.getIpString()).second) {
                alerts.emplace_back("DNS NXDOMAIN flood",
                                    std::to_string(nxCount) + " interogari NXDOMAIN (posibil DGA)",
                                    entry.toTriggerEntry(), kNxDomainRiskScore);
            }
        }
        if (entry.isTunnelingSuspect() && alertedTunnel.insert(entry.getIpString()).second) {
            alerts.emplace_back("posibil DNS tunneling", "domeniu suspect de lung: " + entry.getDomain(),
                                entry.toTriggerEntry(), kTunnelingRiskScore);
        }
    }
    return alerts;
}

std::vector<Alert> DnsLogSource::findBlacklisted(const IpList& blacklist) const {
    return entry_ops::blacklistHits(entries_, blacklist, "DNS");
}

void DnsLogSource::printTelemetrySummary(std::ostream& os) const {
    if (entries_.empty()) {
        return;
    }
    const int nxCount = static_cast<int>(
        std::count_if(entries_.begin(), entries_.end(), [](const DnsEntry& e) { return e.isNxDomain(); }));
    entry_ops::printInterval(os, entries_);
    os << "  " << entry_ops::distinctIpCount(entries_) << " IP-uri, " << nxCount << " NXDOMAIN, "
       << countTunnelingSuspects() << " suspecte de tunneling\n";
}

int DnsLogSource::printEntriesForIp(std::ostream& os, const std::string& targetIp) const {
    return entry_ops::printMatchingIp(os, entries_, targetIp);
}

void DnsLogSource::printEntries(std::ostream& os, int limit) const { entry_ops::printFirst(os, entries_, limit); }

void DnsLogSource::collectIpCounts(std::map<std::string, int>& counts) const {
    entry_ops::countPerIp(entries_, counts);
}

void DnsLogSource::collectMinuteHistogram(std::map<int, int>& histogram) const {
    entry_ops::countPerMinute(entries_, histogram);
}

int DnsLogSource::countTunnelingSuspects() const {
    return static_cast<int>(
        std::count_if(entries_.begin(), entries_.end(), [](const DnsEntry& e) { return e.isTunnelingSuspect(); }));
}

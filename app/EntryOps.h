#pragma once

#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>
#include "Alert.h"
#include "IpList.h"
#include "LogEntry.h"
#include "Timestamp.h"

// Operatii pe lista de intrari a unei surse, identice pentru orice tip de intrare (LogEntry, FirewallEntry,
// DnsEntry, ...). Sunt sabloane ca sa nu copiem acelasi cod in fiecare clasa derivata din LogSource.
// Intrarea trebuie sa aiba: getAddress(), getIpString(), matchesIpString(), getTimestamp() si operator<<.
namespace entry_ops {

template <class Entry>
int printMatchingIp(std::ostream& os, const std::vector<Entry>& entries, const std::string& targetIp) {
    int matched = 0;
    for (const Entry& entry : entries) {
        if (entry.matchesIpString(targetIp)) {
            os << "  " << entry << "\n";
            matched++;
        }
    }
    return matched;
}

// limit <= 0 inseamna toate intrarile
template <class Entry>
void printFirst(std::ostream& os, const std::vector<Entry>& entries, int limit) {
    const std::size_t count = (limit > 0 && static_cast<std::size_t>(limit) < entries.size())
                                  ? static_cast<std::size_t>(limit)
                                  : entries.size();
    for (std::size_t i = 0; i < count; i++) {
        os << "  " << entries[i] << "\n";
    }
}

template <class Entry>
void printInterval(std::ostream& os, const std::vector<Entry>& entries) {
    os << "  interval: " << entries.front().getTimestamp() << " - " << entries.back().getTimestamp() << "\n";
}

template <class Entry>
std::size_t distinctIpCount(const std::vector<Entry>& entries) {
    std::set<std::string> ips;
    for (const Entry& entry : entries) {
        ips.insert(entry.getIpString());
    }
    return ips.size();
}

template <class Entry>
void countPerIp(const std::vector<Entry>& entries, std::map<std::string, int>& counts) {
    for (const Entry& entry : entries) {
        counts[entry.getIpString()]++;
    }
}

template <class Entry>
void countPerMinute(const std::vector<Entry>& entries, std::map<int, int>& histogram) {
    constexpr int kSecondsPerMinute = 60;
    const Timestamp yearStart("Jan", 1, 0, 0, 0);
    for (const Entry& entry : entries) {
        histogram[entry.getTimestamp().secondsSince(yearStart) / kSecondsPerMinute]++;
    }
}

// Alerta pastreaza un LogEntry ca declansator: intrarile SSH sunt deja LogEntry, celelalte se convertesc.
inline const LogEntry& asTrigger(const LogEntry& entry) { return entry; }

template <class Entry>
LogEntry asTrigger(const Entry& entry) {
    return entry.toTriggerEntry();
}

// O singura alerta pe IP, chiar daca IP-ul apare de multe ori in sursa.
template <class Entry>
std::vector<Alert> blacklistHits(const std::vector<Entry>& entries, const IpList& blacklist,
                                 const std::string& sourceLabel) {
    std::vector<Alert> hits;
    std::set<std::string> seen;
    for (const Entry& entry : entries) {
        if (blacklist.contains(entry.getAddress()) && seen.insert(entry.getIpString()).second) {
            hits.emplace_back("IP din blacklist", "a aparut in log-urile " + sourceLabel, asTrigger(entry),
                              Alert::kBlacklistScore);
        }
    }
    return hits;
}

}  // namespace entry_ops

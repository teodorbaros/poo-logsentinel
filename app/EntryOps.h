#pragma once

#include <cstddef>
#include <functional>
#include <iostream>
#include <map>
#include <ranges>
#include <string>
#include <vector>
#include "Alert.h"
#include "IpList.h"
#include "LogEntry.h"

// Operatiile identice pentru orice sursa (afisare, numarare pe IP si pe minut, blacklist) sunt scrise o singura data,
// in EntryOps.cpp, pe RecordView: momentul si IP-ul unei inregistrari (ca LogEntry) plus textul ei deja formatat.
// Fiecare sursa le cheama direct cu lista ei (entries_); sabloanele de mai jos doar o transforma in RecordView.
namespace entry_ops {

class RecordView {
private:
    LogEntry trigger_;
    std::string text_;

public:
    // writeText scrie inregistrarea originala o singura data; textul rezultat se pastreaza pentru afisari
    RecordView(const LogEntry& trigger, const std::function<void(std::ostream&)>& writeText);

    const LogEntry& trigger() const { return trigger_; }

    friend std::ostream& operator<<(std::ostream& os, const RecordView& record);
};

int printMatchingIp(std::ostream& os, const std::vector<RecordView>& records, const std::string& targetIp);
void printFirst(std::ostream& os, const std::vector<RecordView>& records, int limit);  // limit <= 0: toate
void printInterval(std::ostream& os, const std::vector<RecordView>& records);
std::size_t distinctIpCount(const std::vector<RecordView>& records);
void countPerIp(const std::vector<RecordView>& records, std::map<std::string, int>& counts);
void countPerMinute(const std::vector<RecordView>& records, std::map<int, int>& histogram);
// o singura alerta pe IP, chiar daca IP-ul apare de multe ori in sursa
std::vector<Alert> blacklistHits(const std::vector<RecordView>& records, const IpList& blacklist,
                                 const std::string& sourceLabel);

// Alerta pastreaza un LogEntry ca declansator: intrarile SSH sunt deja LogEntry, celelalte se convertesc.
inline const LogEntry& asTrigger(const LogEntry& entry) { return entry; }

template <class Entry>
LogEntry asTrigger(const Entry& entry) {
    return entry.toTriggerEntry();
}

template <class Entry>
RecordView toRecordView(const Entry& entry) {
    return {asTrigger(entry), [&entry](std::ostream& os) { os << entry; }};
}

template <class Entry>
std::vector<RecordView> viewsOf(const std::vector<Entry>& entries) {
    const auto views = entries | std::views::transform(toRecordView<Entry>);
    return std::vector<RecordView>(views.begin(), views.end());
}

// variantele apelate de surse, cu lista lor de inregistrari
template <class Entry>
int printMatchingIp(std::ostream& os, const std::vector<Entry>& entries, const std::string& targetIp) {
    return printMatchingIp(os, viewsOf(entries), targetIp);
}

template <class Entry>
void printFirst(std::ostream& os, const std::vector<Entry>& entries, int limit) {
    printFirst(os, viewsOf(entries), limit);
}

template <class Entry>
void printInterval(std::ostream& os, const std::vector<Entry>& entries) {
    printInterval(os, viewsOf(entries));
}

template <class Entry>
std::size_t distinctIpCount(const std::vector<Entry>& entries) {
    return distinctIpCount(viewsOf(entries));
}

template <class Entry>
void countPerIp(const std::vector<Entry>& entries, std::map<std::string, int>& counts) {
    countPerIp(viewsOf(entries), counts);
}

template <class Entry>
void countPerMinute(const std::vector<Entry>& entries, std::map<int, int>& histogram) {
    countPerMinute(viewsOf(entries), histogram);
}

template <class Entry>
std::vector<Alert> blacklistHits(const std::vector<Entry>& entries, const IpList& blacklist,
                                 const std::string& sourceLabel) {
    return blacklistHits(viewsOf(entries), blacklist, sourceLabel);
}

}  // namespace entry_ops

#include "EntryOps.h"

#include <set>
#include <sstream>
#include "Timestamp.h"

namespace entry_ops {

RecordView::RecordView(const LogEntry& trigger, const std::function<void(std::ostream&)>& writeText)
    : trigger_(trigger) {
    std::ostringstream text;
    writeText(text);
    text_ = text.str();
}

std::ostream& operator<<(std::ostream& os, const RecordView& record) { return os << record.text_; }

int printMatchingIp(std::ostream& os, const std::vector<RecordView>& records, const std::string& targetIp) {
    int matched = 0;
    for (const RecordView& record : records) {
        if (record.trigger().matchesIpString(targetIp)) {
            os << "  " << record << "\n";
            matched++;
        }
    }
    return matched;
}

void printFirst(std::ostream& os, const std::vector<RecordView>& records, int limit) {
    const std::size_t count = (limit > 0 && static_cast<std::size_t>(limit) < records.size())
                                  ? static_cast<std::size_t>(limit)
                                  : records.size();
    for (std::size_t i = 0; i < count; i++) {
        os << "  " << records[i] << "\n";
    }
}

void printInterval(std::ostream& os, const std::vector<RecordView>& records) {
    os << "  interval: " << records.front().trigger().getTimestamp() << " - "
       << records.back().trigger().getTimestamp() << "\n";
}

std::size_t distinctIpCount(const std::vector<RecordView>& records) {
    std::set<std::string> ips;
    for (const RecordView& record : records) {
        ips.insert(record.trigger().getIpString());
    }
    return ips.size();
}

void countPerIp(const std::vector<RecordView>& records, std::map<std::string, int>& counts) {
    for (const RecordView& record : records) {
        counts[record.trigger().getIpString()]++;
    }
}

void countPerMinute(const std::vector<RecordView>& records, std::map<int, int>& histogram) {
    constexpr int kSecondsPerMinute = 60;
    const Timestamp yearStart("Jan", 1, 0, 0, 0);
    for (const RecordView& record : records) {
        histogram[record.trigger().getTimestamp().secondsSince(yearStart) / kSecondsPerMinute]++;
    }
}

std::vector<Alert> blacklistHits(const std::vector<RecordView>& records, const IpList& blacklist,
                                 const std::string& sourceLabel) {
    std::vector<Alert> hits;
    std::set<std::string> seen;
    for (const RecordView& record : records) {
        const LogEntry& trigger = record.trigger();
        if (blacklist.contains(trigger.getAddress()) && seen.insert(trigger.getIpString()).second) {
            hits.emplace_back("IP din blacklist", "a aparut in log-urile " + sourceLabel, trigger,
                              Alert::kBlacklistScore);
        }
    }
    return hits;
}

}  // namespace entry_ops

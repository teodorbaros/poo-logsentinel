#include "Statistics.h"

#include <algorithm>
#include <cmath>
#include <iomanip>
#include <map>
#include "Analyzer.h"

IpAnomaly::IpAnomaly(const std::string& ip, int events, double zScore) : ip_(ip), events_(events), zScore_(zScore) {}

std::ostream& operator<<(std::ostream& os, const IpAnomaly& anomaly) {
    return os << anomaly.ip_ << " (" << anomaly.events_ << " evenimente, z=" << anomaly.zScore_ << ")";
}

Statistics::Statistics(const Analyzer& analyzer) {
    std::map<std::string, int> ipCounts;
    std::map<int, int> minuteHist;

    for (const auto& src : analyzer.getSources()) {
        src->collectIpCounts(ipCounts);
        src->collectMinuteHistogram(minuteHist);
    }

    for (const auto& [ip, count] : ipCounts) {
        topIps_.emplace_back(ip, count);
    }
    std::sort(topIps_.begin(), topIps_.end(), [](const auto& a, const auto& b) { return a.second > b.second; });

    if (!ipCounts.empty()) {
        double sum = 0.0;
        for (const auto& [ip, count] : ipCounts) {
            sum += static_cast<double>(count);
        }
        meanEventsPerIp_ = sum / static_cast<double>(ipCounts.size());

        double sqDiffSum = 0.0;
        for (const auto& [ip, count] : ipCounts) {
            const double diff = static_cast<double>(count) - meanEventsPerIp_;
            sqDiffSum += diff * diff;
        }
        stdDevEventsPerIp_ = std::sqrt(sqDiffSum / static_cast<double>(ipCounts.size()));

        if (stdDevEventsPerIp_ > 0.0) {
            for (const auto& [ip, count] : topIps_) {
                const double z = (static_cast<double>(count) - meanEventsPerIp_) / stdDevEventsPerIp_;
                if (z > kAnomalyZScore) {
                    anomalies_.emplace_back(ip, count, z);
                }
            }
        }
    }

    if (topIps_.size() > kTopIpCount) {
        topIps_.resize(kTopIpCount);
    }
    for (const auto& [minute, count] : minuteHist) {
        eventsPerMinute_.push_back(count);
    }
}

std::ostream& operator<<(std::ostream& os, const Statistics& stats) {
    // std::fixed/setprecision raman setate pe stream; le refacem la final ca sa nu schimbe afisarea de dupa
    const std::ios_base::fmtflags oldFlags = os.flags();
    const std::streamsize oldPrecision = os.precision();

    os << "Top IP-uri dupa nr. de evenimente:\n";
    for (const auto& [ip, count] : stats.topIps_) {
        os << "  " << std::left << std::setw(Statistics::kIpColumn) << ip << std::right << count << " evenimente\n";
    }
    os << std::fixed << std::setprecision(2) << "Medie/IP: " << stats.meanEventsPerIp_
       << ", deviatie standard: " << stats.stdDevEventsPerIp_ << "\n";
    if (!stats.eventsPerMinute_.empty()) {
        const int busiest = *std::max_element(stats.eventsPerMinute_.begin(), stats.eventsPerMinute_.end());
        os << "Activitate: " << stats.eventsPerMinute_.size() << " minute cu evenimente, maximum " << busiest
           << " evenimente intr-un minut\n";
    }
    if (!stats.anomalies_.empty()) {
        os << "Anomalii statistice (z-score > " << Statistics::kAnomalyZScore << "):\n";
        for (const IpAnomaly& anomaly : stats.anomalies_) {
            os << "  " << anomaly << "\n";
        }
    }

    os.flags(oldFlags);
    os.precision(oldPrecision);
    return os;
}

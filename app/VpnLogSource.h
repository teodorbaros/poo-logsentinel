#pragma once

#include <map>
#include <string>
#include <vector>
#include "LogSource.h"
#include "VpnEntry.h"

class VpnLogSource : public LogSource {
private:
    static constexpr int kImpossibleTravelScore = 9;
    // doua logari reusite ale aceluiasi utilizator din tari diferite, la mai putin de 2 ore: nu poate fi acelasi om
    static constexpr int kMaxTravelSeconds = 2 * 60 * 60;
    static constexpr int kSecondsPerMinute = 60;

    std::vector<VpnEntry> entries_;

protected:
    void parseLine(const std::string& line) override;
    void sortEntries() override;
    void doPrint(std::ostream& os) const override;

public:
    explicit VpnLogSource(const std::string& sourceName);

    std::unique_ptr<LogSource> clone() const override;
    std::vector<Alert> detect(const DetectionPolicy& policy, const IpList& whitelist) const override;
    std::vector<Alert> findBlacklisted(const IpList& blacklist) const override;
    void printTelemetrySummary(std::ostream& os) const override;
    int printEntriesForIp(std::ostream& os, const std::string& targetIp) const override;
    void printEntries(std::ostream& os, int limit) const override;
    int getEntryCount() const override { return static_cast<int>(entries_.size()); }
    void collectIpCounts(std::map<std::string, int>& counts) const override;
    void collectMinuteHistogram(std::map<int, int>& histogram) const override;
};

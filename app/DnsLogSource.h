#pragma once

#include <string>
#include <vector>
#include "DnsEntry.h"
#include "LogSource.h"

class DnsLogSource : public LogSource {
private:
    static constexpr int kNxDomainAlertThreshold = 5;
    static constexpr int kNxDomainRiskScore = 6;
    static constexpr int kTunnelingRiskScore = 8;

    std::vector<DnsEntry> entries_;

protected:
    void parseLine(const std::string& line) override;
    void sortEntries() override;
    void doPrint(std::ostream& os) const override;

public:
    explicit DnsLogSource(const std::string& sourceName);

    std::unique_ptr<LogSource> clone() const override;
    std::vector<Alert> detect(const DetectionPolicy& policy, const IpList& whitelist) const override;
    std::vector<Alert> findBlacklisted(const IpList& blacklist) const override;
    void printTelemetrySummary(std::ostream& os) const override;
    int printEntriesForIp(std::ostream& os, const std::string& targetIp) const override;
    void printEntries(std::ostream& os, int limit) const override;
    int getEntryCount() const override { return static_cast<int>(entries_.size()); }
    void collectIpCounts(std::map<std::string, int>& counts) const override;
    void collectMinuteHistogram(std::map<int, int>& histogram) const override;

    int countTunnelingSuspects() const;
};

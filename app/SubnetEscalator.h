#pragma once

#include <iostream>
#include <map>
#include <string>
#include <vector>
#include "IpList.h"
#include "IpRange.h"

class SubnetProposal {
private:
    IpRange range_;
    int evidence_;
    std::string evidenceUnit_;

public:
    SubnetProposal(const IpRange& range, int evidence, const std::string& evidenceUnit);

    const IpRange& getRange() const { return range_; }
    std::string evidenceText() const;

    friend std::ostream& operator<<(std::ostream& os, const SubnetProposal& proposal);
};

class SubnetEscalator {
private:
    static constexpr int kSingleIp = 32;
    static constexpr int kSmallPrefix = 24;
    static constexpr int kLargePrefix = 16;

    int minBadIpsPer24_;
    int minBad24sPer16_;

    static std::map<std::string, int> countBySubnet(const std::vector<IpRange>& items, int prefix);
    static bool isSafeToPropose(const IpRange& range, const IpList& blacklist, const IpList& whitelist);

public:
    SubnetEscalator(int minBadIpsPer24, int minBad24sPer16);

    std::vector<SubnetProposal> propose(const IpList& blacklist, const IpList& whitelist) const;

    friend std::ostream& operator<<(std::ostream& os, const SubnetEscalator& escalator);
};

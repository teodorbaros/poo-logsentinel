#include "FirewallEntry.h"

#include <algorithm>
#include <iomanip>

FirewallEntry::FirewallEntry(const std::string& month, int day, int hour, int minute, int second,
                             const std::string& sourceIp, int destPort, const std::string& protocol, bool blocked)
    : timestamp_(month, day, hour, minute, second),
      sourceIp_(sourceIp),
      destPort_(destPort),
      protocol_(protocol),
      blocked_(blocked) {}

bool FirewallEntry::isValid() const {
    const bool validProtocol = protocol_ == "TCP" || protocol_ == "UDP" || protocol_ == "ICMP";
    return timestamp_.isValid() && sourceIp_.isValid() && destPort_ >= 1 && destPort_ <= kMaxPort && validProtocol;
}

bool FirewallEntry::targetsCriticalService() const {
    return std::find(kCriticalPorts.begin(), kCriticalPorts.end(), destPort_) != kCriticalPorts.end();
}

void FirewallEntry::updateScanMetrics(std::vector<int>& distinctPorts, int& blockedCount, int& criticalHits) const {
    if (!blocked_) {
        return;
    }
    blockedCount++;
    if (targetsCriticalService()) {
        criticalHits++;
    }
    if (std::find(distinctPorts.begin(), distinctPorts.end(), destPort_) == distinctPorts.end()) {
        distinctPorts.push_back(destPort_);
    }
}

std::ostream& operator<<(std::ostream& os, const FirewallEntry& fw) {
    os << fw.timestamp_ << "  " << std::left << std::setw(FirewallEntry::kIpColumn) << fw.sourceIp_.toString()
       << "  " << std::setw(FirewallEntry::kStatusColumn) << (fw.blocked_ ? "blocat" : "permis") << std::right
       << "  " << fw.protocol_ << " port " << fw.destPort_;
    if (fw.targetsCriticalService()) {
        os << " (serviciu critic)";
    }
    return os;
}

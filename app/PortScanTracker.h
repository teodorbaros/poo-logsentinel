#pragma once

#include <vector>
#include "Alert.h"
#include "DetectionPolicy.h"
#include "FirewallEntry.h"

class PortScanTracker {
private:
    FirewallEntry firstPacket_;
    std::vector<int> distinctPorts_;
    int blockedPackets_;
    int criticalPortHits_;

    int distinctPortCount() const { return static_cast<int>(distinctPorts_.size()); }

public:
    explicit PortScanTracker(const FirewallEntry& firstPacket);

    bool tracksSameIp(const FirewallEntry& entry) const { return firstPacket_.hasSameSourceIp(entry); }
    void recordPacket(const FirewallEntry& entry, const DetectionPolicy& policy);
    bool isPortScan(const DetectionPolicy& policy) const { return policy.isPortScan(distinctPortCount()); }
    Alert createScanAlert(const FirewallEntry& lastPacket) const;
};

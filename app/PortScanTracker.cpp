#include "PortScanTracker.h"

#include <sstream>

PortScanTracker::PortScanTracker(const FirewallEntry& firstPacket)
    : firstPacket_(firstPacket), blockedPackets_(0), criticalPortHits_(0) {
    firstPacket.updateScanMetrics(distinctPorts_, blockedPackets_, criticalPortHits_);
}

void PortScanTracker::recordPacket(const FirewallEntry& entry, const DetectionPolicy& policy) {
    if (policy.isOutsideWindow(entry.secondsSince(firstPacket_))) {
        firstPacket_ = entry;
        distinctPorts_.clear();
        blockedPackets_ = 0;
        criticalPortHits_ = 0;
    }
    entry.updateScanMetrics(distinctPorts_, blockedPackets_, criticalPortHits_);
}

Alert PortScanTracker::createScanAlert(const FirewallEntry& lastPacket) const {
    std::ostringstream msg;
    msg << distinctPortCount() << " porturi blocate in " << lastPacket.secondsSince(firstPacket_) << " s";
    if (criticalPortHits_ > 0) {
        msg << ", " << criticalPortHits_ << " critice";
    }
    return {"port scan", msg.str(), lastPacket.toTriggerEntry(), distinctPortCount() + criticalPortHits_};
}

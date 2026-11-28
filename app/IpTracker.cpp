#include "IpTracker.h"

#include <algorithm>
#include <iterator>
#include <sstream>

IpTracker::IpTracker(const LogEntry& firstAttempt) : firstAttempt_(firstAttempt), failedAttempts_(0), totalAttempts_(0) {
    firstAttempt.updateCounters(totalAttempts_, failedAttempts_);
}

void IpTracker::recordAttempt(const LogEntry& entry, const DetectionPolicy& policy) {
    if (policy.isOutsideWindow(entry.secondsSince(firstAttempt_))) {
        firstAttempt_ = entry;
        totalAttempts_ = 0;
        failedAttempts_ = 0;
    }
    entry.updateCounters(totalAttempts_, failedAttempts_);
}

Alert IpTracker::createAlert(const LogEntry& lastAttempt, const std::string& kind) const {
    std::ostringstream msg;
    msg << failedAttempts_ << " parole gresite din " << totalAttempts_ << " in "
        << lastAttempt.secondsSince(firstAttempt_) << " s";
    return {kind, msg.str(), lastAttempt, failedAttempts_};
}

std::vector<Alert> IpTracker::findBruteForce(const std::vector<LogEntry>& attempts, const DetectionPolicy& policy,
                                             const IpList& whitelist, const std::string& kind) {
    std::vector<IpTracker> trackers;
    std::vector<Alert> alerts;
    for (const LogEntry& attempt : attempts) {
        if (whitelist.contains(attempt.getAddress())) {
            continue;
        }
        auto tracker = std::find_if(trackers.begin(), trackers.end(),
                                    [&attempt](const IpTracker& t) { return t.tracksSameIp(attempt); });
        if (tracker == trackers.end()) {
            trackers.emplace_back(attempt);
            tracker = std::prev(trackers.end());
        } else {
            tracker->recordAttempt(attempt, policy);
        }
        if (tracker->isAttack(policy)) {
            alerts.push_back(tracker->createAlert(attempt, kind));
            trackers.erase(tracker);
        }
    }
    return alerts;
}

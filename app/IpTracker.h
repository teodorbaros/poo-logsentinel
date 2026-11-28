#pragma once

#include <string>
#include <vector>
#include "Alert.h"
#include "DetectionPolicy.h"
#include "IpList.h"
#include "LogEntry.h"

class IpTracker {
private:
    LogEntry firstAttempt_;
    int failedAttempts_;
    int totalAttempts_;

public:
    explicit IpTracker(const LogEntry& firstAttempt);

    bool tracksSameIp(const LogEntry& entry) const { return firstAttempt_.hasSameIp(entry); }
    void recordAttempt(const LogEntry& entry, const DetectionPolicy& policy);
    bool isAttack(const DetectionPolicy& policy) const { return policy.isBruteForce(failedAttempts_, totalAttempts_); }
    Alert createAlert(const LogEntry& lastAttempt, const std::string& kind) const;

    // Brute-force pe orice serviciu cu autentificare (SSH, FTP): cate un tracker pe IP, o alerta cand trece pragul.
    static std::vector<Alert> findBruteForce(const std::vector<LogEntry>& attempts, const DetectionPolicy& policy,
                                             const IpList& whitelist, const std::string& kind);
};

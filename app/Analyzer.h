#pragma once

#include <iostream>
#include <memory>
#include <string>
#include <vector>
#include "Alert.h"
#include "DetectionPolicy.h"
#include "IpList.h"
#include "LogSource.h"

class Analyzer {
private:
    std::vector<std::unique_ptr<LogSource>> sources_;
    // pointeri (nu referinte), ca operator= sa poata functiona; listele sunt detinute de SiemConsoleApp
    const IpList* whitelist_;
    const IpList* blacklist_;
    DetectionPolicy policy_;

    std::vector<Alert> sourceAlerts_;
    std::vector<Alert> correlatedAlerts_;
    std::vector<Alert> blacklistAlerts_;

    static bool containsIp(const std::vector<Alert>& alerts, const std::string& ip);
    static int printMatching(std::ostream& os, const std::vector<Alert>& alerts, const std::string& ip);
    bool isReported(const Alert& alert, const std::string& severity, bool hideCorrelated) const;
    void printSeverity(std::ostream& os, const std::vector<Alert>& alerts, const std::string& severity,
                       bool hideCorrelated) const;
    int countSeverity(const std::vector<Alert>& alerts, const std::string& severity, bool hideCorrelated) const;
    static void addHighUniqueByIp(std::vector<Alert>& result, const std::vector<Alert>& alerts);
    void correlateMultiStageAttacks(const std::vector<Alert>& fwAlerts, const std::vector<Alert>& sshAlerts);

public:
    Analyzer(const IpList& whitelist, const IpList& blacklist);
    Analyzer(const Analyzer& other);
    Analyzer& operator=(Analyzer other);
    ~Analyzer() = default;

    friend void swap(Analyzer& a, Analyzer& b) noexcept;

    void addSource(std::unique_ptr<LogSource> newSource);
    // arunca InvalidConfigError daca nu exista o sursa cu numele cerut (ex. "load xyz ...")
    LogSource& source(const std::string& name);
    const LogSource& source(const std::string& name) const;
    const std::vector<std::unique_ptr<LogSource>>& getSources() const { return sources_; }

    const DetectionPolicy& getPolicy() const { return policy_; }
    void updatePolicy(const DetectionPolicy& policy) { policy_ = policy; }

    int runFullSiemAnalysis();
    int countDnsTunnelingSuspects() const;
    int countReported(const std::string& severity) const;
    std::vector<Alert> getHighRiskAlertsUniqueByIp() const;
    int printAlertsForIp(std::ostream& os, const std::string& ip) const;
    bool hasAnyAlerts() const;
    Alert getTopPriorityAlert() const;

    friend std::ostream& operator<<(std::ostream& os, const Analyzer& analyzer);
};

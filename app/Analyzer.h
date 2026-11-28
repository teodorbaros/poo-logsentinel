#pragma once

#include <iostream>
#include <memory>
#include <string>
#include <utility>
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
    bool isReported(const Alert& alert, const std::string& severity, bool hideCorrelated) const;
    void appendReported(std::vector<Alert>& result, const std::vector<Alert>& alerts, const std::string& severity,
                        bool hideCorrelated) const;
    static void addHighUniqueByIp(std::vector<Alert>& result, const std::vector<Alert>& alerts);
    std::size_t indexOfSource(const std::string& nameOrNumber) const;
    void correlateMultiStageAttacks(const std::vector<Alert>& fwAlerts, const std::vector<Alert>& sshAlerts);

public:
    Analyzer(const IpList& whitelist, const IpList& blacklist);
    Analyzer(const Analyzer& other);
    Analyzer& operator=(Analyzer other);
    ~Analyzer() = default;

    friend void swap(Analyzer& a, Analyzer& b) noexcept;

    void addSource(std::unique_ptr<LogSource> newSource);
    // sursa dupa nume ("dns") sau dupa numarul din lista ("3");
    // arunca InvalidConfigError daca nu exista (ex. "load xyz ...")
    LogSource& source(const std::string& nameOrNumber);
    const LogSource& source(const std::string& nameOrNumber) const;
    const std::vector<std::unique_ptr<LogSource>>& getSources() const { return sources_; }
    std::string numberedSourceList() const;  // ex. "1 ssh, 2 fw, 3 dns"
    // citeste un fisier de log in sursa ceruta; arunca LogFileError / InvalidConfigError
    // intoarce {linii valide, linii respinse}
    std::pair<int, int> loadFile(const std::string& sourceName, const std::string& path);

    const DetectionPolicy& getPolicy() const { return policy_; }
    void updatePolicy(const DetectionPolicy& policy) { policy_ = policy; }

    int runFullSiemAnalysis();
    int countDnsTunnelingSuspects() const;
    int countReported(const std::string& severity) const;
    // alertele din raport, de la CRITICAL la MEDIUM (fara cele inglobate intr-un atac in doua etape)
    std::vector<Alert> reportedAlerts() const;
    // toate alertele unui IP, de la CRITICAL la MEDIUM
    std::vector<Alert> alertsForIp(const std::string& ip) const;
    std::vector<Alert> getHighRiskAlertsUniqueByIp() const;
    int printAlertsForIp(std::ostream& os, const std::string& ip) const;
    bool hasAnyAlerts() const;
    Alert getTopPriorityAlert() const;

    friend std::ostream& operator<<(std::ostream& os, const Analyzer& analyzer);
};

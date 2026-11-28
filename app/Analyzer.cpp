#include "Analyzer.h"

#include <algorithm>
#include <utility>
#include "DnsLogSource.h"
#include "Exceptions.h"
#include "FirewallLogSource.h"
#include "SshLogSource.h"

Analyzer::Analyzer(const IpList& whitelist, const IpList& blacklist) : whitelist_(&whitelist), blacklist_(&blacklist) {}

Analyzer::Analyzer(const Analyzer& other)
    : whitelist_(other.whitelist_),
      blacklist_(other.blacklist_),
      policy_(other.policy_),
      sourceAlerts_(other.sourceAlerts_),
      correlatedAlerts_(other.correlatedAlerts_),
      blacklistAlerts_(other.blacklistAlerts_) {
    sources_.reserve(other.sources_.size());
    for (const auto& src : other.sources_) {
        sources_.push_back(src->clone());
    }
}

Analyzer& Analyzer::operator=(Analyzer other) {
    swap(*this, other);
    return *this;
}

void swap(Analyzer& a, Analyzer& b) noexcept {
    using std::swap;
    swap(a.sources_, b.sources_);
    swap(a.whitelist_, b.whitelist_);
    swap(a.blacklist_, b.blacklist_);
    swap(a.policy_, b.policy_);
    swap(a.sourceAlerts_, b.sourceAlerts_);
    swap(a.correlatedAlerts_, b.correlatedAlerts_);
    swap(a.blacklistAlerts_, b.blacklistAlerts_);
}

void Analyzer::addSource(std::unique_ptr<LogSource> newSource) { sources_.push_back(std::move(newSource)); }

LogSource& Analyzer::source(const std::string& name) {
    for (const auto& src : sources_) {
        if (src->getName() == name) {
            return *src;
        }
    }
    throw InvalidConfigError("sursa necunoscuta: " + name);
}

const LogSource& Analyzer::source(const std::string& name) const {
    for (const auto& src : sources_) {
        if (src->getName() == name) {
            return *src;
        }
    }
    throw InvalidConfigError("sursa necunoscuta: " + name);
}

bool Analyzer::containsIp(const std::vector<Alert>& alerts, const std::string& ip) {
    return std::any_of(alerts.begin(), alerts.end(), [&ip](const Alert& alert) { return alert.matchesIpString(ip); });
}

int Analyzer::printMatching(std::ostream& os, const std::vector<Alert>& alerts, const std::string& ip) {
    int count = 0;
    for (const Alert& alert : alerts) {
        if (alert.matchesIpString(ip)) {
            os << alert << "\n";
            count++;
        }
    }
    return count;
}

bool Analyzer::isReported(const Alert& alert, const std::string& severity, bool hideCorrelated) const {
    return alert.hasSeverity(severity) && !(hideCorrelated && containsIp(correlatedAlerts_, alert.getIpString()));
}

void Analyzer::printSeverity(std::ostream& os, const std::vector<Alert>& alerts, const std::string& severity,
                             bool hideCorrelated) const {
    for (const Alert& alert : alerts) {
        if (isReported(alert, severity, hideCorrelated)) {
            os << alert << "\n";
        }
    }
}

int Analyzer::countSeverity(const std::vector<Alert>& alerts, const std::string& severity, bool hideCorrelated) const {
    return static_cast<int>(std::count_if(alerts.begin(), alerts.end(), [&](const Alert& alert) {
        return isReported(alert, severity, hideCorrelated);
    }));
}

void Analyzer::addHighUniqueByIp(std::vector<Alert>& result, const std::vector<Alert>& alerts) {
    for (const Alert& alert : alerts) {
        if (alert.isHighOrCritical() && !containsIp(result, alert.getIpString())) {
            result.push_back(alert);
        }
    }
}

void Analyzer::correlateMultiStageAttacks(const std::vector<Alert>& fwAlerts, const std::vector<Alert>& sshAlerts) {
    correlatedAlerts_.clear();
    for (const Alert& scan : fwAlerts) {
        if (containsIp(correlatedAlerts_, scan.getIpString())) {
            continue;
        }
        const auto bruteForce = std::find_if(sshAlerts.begin(), sshAlerts.end(),
                                             [&scan](const Alert& ssh) { return scan.involvesSameIpAs(ssh); });
        if (bruteForce != sshAlerts.end()) {
            correlatedAlerts_.push_back(scan.promoteToCorrelatedAlert(*bruteForce));
        }
    }
}

int Analyzer::runFullSiemAnalysis() {
    sourceAlerts_.clear();
    blacklistAlerts_.clear();

    std::vector<Alert> fwAlerts;
    std::vector<Alert> sshAlerts;

    for (const auto& src : sources_) {
        const std::vector<Alert> detected = src->detect(policy_, *whitelist_);
        // corelarea "port scan, apoi brute-force" are sens doar intre firewall si SSH
        if (dynamic_cast<const FirewallLogSource*>(src.get()) != nullptr) {
            fwAlerts.insert(fwAlerts.end(), detected.begin(), detected.end());
        } else if (dynamic_cast<const SshLogSource*>(src.get()) != nullptr) {
            sshAlerts.insert(sshAlerts.end(), detected.begin(), detected.end());
        }
        sourceAlerts_.insert(sourceAlerts_.end(), detected.begin(), detected.end());

        for (const Alert& hit : src->findBlacklisted(*blacklist_)) {
            if (!containsIp(blacklistAlerts_, hit.getIpString())) {
                blacklistAlerts_.push_back(hit);
            }
        }
    }

    correlateMultiStageAttacks(fwAlerts, sshAlerts);
    return static_cast<int>(sourceAlerts_.size() + correlatedAlerts_.size() + blacklistAlerts_.size());
}

int Analyzer::countDnsTunnelingSuspects() const {
    int total = 0;
    for (const auto& src : sources_) {
        if (const auto* dns = dynamic_cast<const DnsLogSource*>(src.get())) {
            total += dns->countTunnelingSuspects();
        }
    }
    return total;
}

int Analyzer::countReported(const std::string& severity) const {
    return countSeverity(correlatedAlerts_, severity, false) + countSeverity(blacklistAlerts_, severity, false) +
           countSeverity(sourceAlerts_, severity, true);
}

std::vector<Alert> Analyzer::getHighRiskAlertsUniqueByIp() const {
    std::vector<Alert> result;
    addHighUniqueByIp(result, correlatedAlerts_);
    addHighUniqueByIp(result, sourceAlerts_);
    return result;
}

int Analyzer::printAlertsForIp(std::ostream& os, const std::string& ip) const {
    return printMatching(os, blacklistAlerts_, ip) + printMatching(os, correlatedAlerts_, ip) +
           printMatching(os, sourceAlerts_, ip);
}

bool Analyzer::hasAnyAlerts() const {
    return !correlatedAlerts_.empty() || !blacklistAlerts_.empty() || !sourceAlerts_.empty();
}

Alert Analyzer::getTopPriorityAlert() const {
    if (!correlatedAlerts_.empty()) {
        return correlatedAlerts_.front();
    }
    if (!blacklistAlerts_.empty()) {
        return blacklistAlerts_.front();
    }
    return sourceAlerts_.front();
}

std::ostream& operator<<(std::ostream& os, const Analyzer& analyzer) {
    if (!analyzer.hasAnyAlerts()) {
        return os << "Niciun IP n-a depasit pragurile.\n";
    }
    for (const char* severity : {"CRITICAL", "HIGH", "MEDIUM"}) {
        analyzer.printSeverity(os, analyzer.correlatedAlerts_, severity, false);
        analyzer.printSeverity(os, analyzer.blacklistAlerts_, severity, false);
        analyzer.printSeverity(os, analyzer.sourceAlerts_, severity, true);
    }
    return os;
}

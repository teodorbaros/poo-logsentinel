#include "Analyzer.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iterator>
#include <utility>
#include "DnsLogSource.h"
#include "Exceptions.h"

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

std::size_t Analyzer::indexOfSource(const std::string& nameOrNumber) const {
    constexpr std::size_t kMaxDigits = 3;
    const bool isNumber = !nameOrNumber.empty() && nameOrNumber.size() <= kMaxDigits &&
                          std::all_of(nameOrNumber.begin(), nameOrNumber.end(),
                                      [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; });
    if (isNumber) {
        constexpr std::size_t kBase = 10;
        std::size_t number = 0;
        for (const char digit : nameOrNumber) {
            number = number * kBase + static_cast<std::size_t>(digit - '0');
        }
        if (number >= 1 && number <= sources_.size()) {
            return number - 1;
        }
    }
    const auto found = std::find_if(sources_.begin(), sources_.end(), [&nameOrNumber](const auto& src) {
        return src->getName() == nameOrNumber;
    });
    if (found == sources_.end()) {
        throw InvalidConfigError("sursa necunoscuta: " + nameOrNumber + " (disponibile: " + numberedSourceList() +
                                 ")");
    }
    return static_cast<std::size_t>(found - sources_.begin());
}

LogSource& Analyzer::source(const std::string& nameOrNumber) { return *sources_[indexOfSource(nameOrNumber)]; }

const LogSource& Analyzer::source(const std::string& nameOrNumber) const {
    return *sources_[indexOfSource(nameOrNumber)];
}

std::pair<int, int> Analyzer::loadFile(const std::string& sourceName, const std::string& path) {
    LogSource& target = source(sourceName);
    std::ifstream file(path);
    if (!file.is_open()) {
        throw LogFileError("nu pot deschide fisierul " + path);
    }
    const int rejectedBefore = target.getRejectedCount();
    const int added = target.ingestUntilEof(file);
    return {added, target.getRejectedCount() - rejectedBefore};
}

std::string Analyzer::numberedSourceList() const {
    std::string list;
    for (std::size_t i = 0; i < sources_.size(); i++) {
        list += (i == 0 ? "" : ", ") + std::to_string(i + 1) + " " + sources_[i]->getName();
    }
    return list;
}

bool Analyzer::containsIp(const std::vector<Alert>& alerts, const std::string& ip) {
    return std::any_of(alerts.begin(), alerts.end(), [&ip](const Alert& alert) { return alert.matchesIpString(ip); });
}

bool Analyzer::isReported(const Alert& alert, const std::string& severity, bool hideCorrelated) const {
    return alert.hasSeverity(severity) && !(hideCorrelated && containsIp(correlatedAlerts_, alert.getIpString()));
}

void Analyzer::appendReported(std::vector<Alert>& result, const std::vector<Alert>& alerts,
                              const std::string& severity, bool hideCorrelated) const {
    std::copy_if(alerts.begin(), alerts.end(), std::back_inserter(result),
                 [&](const Alert& alert) { return isReported(alert, severity, hideCorrelated); });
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

    std::vector<Alert> reconAlerts;
    std::vector<Alert> intrusionAlerts;

    for (const auto& src : sources_) {
        const std::vector<Alert> detected = src->detect(policy_, *whitelist_);
        // fiecare sursa spune singura ce rol are intr-un atac in doua etape (port scan, apoi brute-force)
        if (src->attackStage() == LogSource::AttackStage::Reconnaissance) {
            reconAlerts.insert(reconAlerts.end(), detected.begin(), detected.end());
        } else if (src->attackStage() == LogSource::AttackStage::Intrusion) {
            intrusionAlerts.insert(intrusionAlerts.end(), detected.begin(), detected.end());
        }
        sourceAlerts_.insert(sourceAlerts_.end(), detected.begin(), detected.end());

        for (const Alert& hit : src->findBlacklisted(*blacklist_)) {
            if (!containsIp(blacklistAlerts_, hit.getIpString())) {
                blacklistAlerts_.push_back(hit);
            }
        }
    }

    correlateMultiStageAttacks(reconAlerts, intrusionAlerts);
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

std::vector<Alert> Analyzer::reportedAlerts() const {
    std::vector<Alert> result;
    for (const char* severity : {"CRITICAL", "HIGH", "MEDIUM"}) {
        appendReported(result, correlatedAlerts_, severity, false);
        appendReported(result, blacklistAlerts_, severity, false);
        appendReported(result, sourceAlerts_, severity, true);
    }
    return result;
}

int Analyzer::countReported(const std::string& severity) const {
    const std::vector<Alert> reported = reportedAlerts();
    return static_cast<int>(std::count_if(reported.begin(), reported.end(),
                                          [&severity](const Alert& alert) { return alert.hasSeverity(severity); }));
}

std::vector<Alert> Analyzer::alertsForIp(const std::string& ip) const {
    std::vector<Alert> result;
    for (const std::vector<Alert>* group : {&blacklistAlerts_, &correlatedAlerts_, &sourceAlerts_}) {
        std::copy_if(group->begin(), group->end(), std::back_inserter(result),
                     [&ip](const Alert& alert) { return alert.matchesIpString(ip); });
    }
    std::stable_sort(result.begin(), result.end(),
                     [](const Alert& a, const Alert& b) { return a.isMoreSevereThan(b); });
    return result;
}

std::vector<Alert> Analyzer::getHighRiskAlertsUniqueByIp() const {
    std::vector<Alert> result;
    addHighUniqueByIp(result, correlatedAlerts_);
    addHighUniqueByIp(result, sourceAlerts_);
    std::stable_sort(result.begin(), result.end(),
                     [](const Alert& a, const Alert& b) { return a.isMoreSevereThan(b); });
    return result;
}

int Analyzer::printAlertsForIp(std::ostream& os, const std::string& ip) const {
    const std::vector<Alert> alerts = alertsForIp(ip);
    for (const Alert& alert : alerts) {
        os << alert << "\n";
    }
    return static_cast<int>(alerts.size());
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
    const std::vector<Alert> alerts = analyzer.reportedAlerts();
    if (alerts.empty()) {
        return os << "Niciun IP n-a depasit pragurile.\n";
    }
    for (const Alert& alert : alerts) {
        os << alert << "\n";
    }
    return os;
}

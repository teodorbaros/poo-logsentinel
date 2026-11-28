#pragma once

#include <iostream>
#include <string>
#include <vector>
#include "LogEntry.h"

class Alert {
private:
    static constexpr int kCriticalScore = 8;
    static constexpr int kHighScore = 5;
    static constexpr int kSeverityColumn = 9;
    static constexpr int kIpColumn = 16;

    static int nextId_;

    int id_;
    std::string kind_;
    std::string severity_;
    std::string details_;
    LogEntry trigger_;

    static std::string severityFor(int riskScore);
    static int severityRank(const std::string& severity);  // 0 = CRITICAL, cea mai grava

public:
    static constexpr int kCorrelationScore = 10;
    static constexpr int kEscalationScore = 9;
    static constexpr int kBlacklistScore = 7;

    Alert(const std::string& kind, const std::string& details, const LogEntry& trigger, int riskScore);

    bool hasSeverity(const std::string& severity) const { return severity_ == severity; }
    bool isHighOrCritical() const { return severity_ == "HIGH" || severity_ == "CRITICAL"; }
    bool involvesSameIpAs(const Alert& other) const { return trigger_.hasSameIp(other.trigger_); }
    bool matchesIpString(const std::string& targetIp) const { return trigger_.matchesIpString(targetIp); }
    const std::string& getIpString() const { return trigger_.getIpString(); }
    std::string reason() const { return severity_ + ", " + kind_; }
    bool isMoreSevereThan(const Alert& other) const {
        return severityRank(severity_) < severityRank(other.severity_);
    }
    // coloanele: #id, gravitate, IP, tip, ora, detalii (pentru tabelele din TUI)
    std::vector<std::string> toTableRow() const;

    Alert promoteToCorrelatedAlert(const Alert& secondStage) const;
    Alert escalatedToTier2() const;

    friend std::ostream& operator<<(std::ostream& os, const Alert& alert);
};

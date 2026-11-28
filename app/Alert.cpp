#include "Alert.h"

#include <iomanip>
#include <sstream>

int Alert::nextId_ = 1;

std::string Alert::severityFor(int riskScore) {
    if (riskScore >= kCriticalScore) {
        return "CRITICAL";
    }
    if (riskScore >= kHighScore) {
        return "HIGH";
    }
    return "MEDIUM";
}

int Alert::severityRank(const std::string& severity) {
    if (severity == "CRITICAL") {
        return 0;
    }
    return severity == "HIGH" ? 1 : 2;
}

std::vector<std::string> Alert::toTableRow() const {
    std::ostringstream when;
    when << trigger_.getTimestamp();
    return {"#" + std::to_string(id_), severity_, getIpString(), kind_, when.str(), details_};
}

Alert::Alert(const std::string& kind, const std::string& details, const LogEntry& trigger, int riskScore)
    : id_(nextId_++), kind_(kind), severity_(severityFor(riskScore)), details_(details), trigger_(trigger) {}

Alert Alert::promoteToCorrelatedAlert(const Alert& secondStage) const {
    const std::string details =
        kind_ + " (" + details_ + "), apoi " + secondStage.kind_ + " (" + secondStage.details_ + ")";
    return {"atac in doua etape", details, secondStage.trigger_, kCorrelationScore};
}

Alert Alert::escalatedToTier2() const {
    return {"predat echipei Tier-2", kind_ + ": " + details_, trigger_, kEscalationScore};
}

std::ostream& operator<<(std::ostream& os, const Alert& alert) {
    return os << "  #" << alert.id_ << " " << std::left << std::setw(Alert::kSeverityColumn) << alert.severity_
              << std::setw(Alert::kIpColumn) << alert.getIpString() << std::right << alert.kind_ << ", "
              << alert.trigger_.getTimestamp() << "\n"
              << "  " << std::setw(Alert::kSeverityColumn) << "" << alert.details_;
}

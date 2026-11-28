#include "CommandInfo.h"

#include <iomanip>

CommandInfo::CommandInfo(int number, const std::string& keyword, const std::string& usage, const std::string& summary,
                         const std::string& details)
    : number_(number), keyword_(keyword), usage_(usage), summary_(summary), details_(details) {}

void CommandInfo::printDetails(std::ostream& os) const {
    os << keyword_ << " (sau " << number_ << ") - " << summary_ << "\n\n"
       << "  " << usage_ << "\n\n"
       << details_ << "\n";
}

void CommandInfo::printUsageError(std::ostream& os) const {
    os << "Comanda incompleta sau gresita. Se scrie: " << usage_ << "\n"
       << "Exemple si detalii: help " << keyword_ << "\n";
}

std::ostream& operator<<(std::ostream& os, const CommandInfo& cmd) {
    return os << std::setw(2) << cmd.number_ << "  " << std::left << std::setw(CommandInfo::kKeywordWidth)
              << cmd.keyword_ << std::right << cmd.summary_;
}

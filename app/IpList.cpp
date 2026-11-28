#include "IpList.h"

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <sstream>
#include "FirewallBlockAdvisor.h"

IpList::IpList(const std::string& name, const std::string& filePath) : name_(name), filePath_(filePath) {}

void IpList::save(std::ostream& out) const {
    std::ofstream file(filePath_);
    if (!file.is_open()) {
        out << "Eroare: nu pot salva " << name_ << " in " << filePath_
            << " (permisiuni?). Modificarea se pierde la iesire.\n";
        return;
    }
    for (std::size_t i = 0; i < ranges_.size(); i++) {
        file << ranges_[i] << " " << reasons_[i] << "\n";
    }
}

bool IpList::add(const std::string& entry, const std::string& reason, std::ostream& out) {
    const IpRange range(entry);
    if (!range.isValid()) {
        out << "Eroare: '" << entry << "' nu e o adresa IP sau un subnet valid. Exemple: 10.0.0.5, 10.0.0.0/24\n";
        return false;
    }
    if (containsRange(range)) {
        out << range << " e deja in " << name_ << ".\n";
        return false;
    }
    ranges_.push_back(range);
    reasons_.push_back(reason.empty() ? "adaugat manual" : reason);
    out << range << " a fost adaugat in " << name_ << " (" << reasons_.back() << ").\n";
    save(out);
    return true;
}

bool IpList::remove(const std::string& entry, std::ostream& out) {
    const IpRange target(entry);
    for (std::size_t i = 0; i < ranges_.size(); i++) {
        if (ranges_[i].sameAs(target)) {
            out << ranges_[i] << " a fost scos din " << name_ << ".\n";
            ranges_.erase(ranges_.begin() + static_cast<std::ptrdiff_t>(i));
            reasons_.erase(reasons_.begin() + static_cast<std::ptrdiff_t>(i));
            save(out);
            return true;
        }
    }
    out << entry << " nu e in " << name_ << ". Vezi lista cu '" << name_ << " list'.\n";
    return false;
}

int IpList::load(std::ostream& out) {
    std::ifstream file(filePath_);
    if (!file.is_open()) {
        return 0;
    }
    std::string line;
    int invalidCount = 0;
    while (std::getline(file, line)) {
        std::istringstream fields(line);
        std::string entry;
        if (!(fields >> entry) || entry[0] == '#') {
            continue;
        }
        std::string reason;
        std::getline(fields >> std::ws, reason);
        const IpRange range(entry);
        if (!range.isValid()) {
            invalidCount++;
        } else if (!containsRange(range)) {
            ranges_.push_back(range);
            reasons_.push_back(reason);
        }
    }
    if (invalidCount > 0) {
        out << "Atentie: " << invalidCount << " linii din " << filePath_
            << " nu sunt IP-uri valide si au fost sarite.\n";
    }
    return static_cast<int>(ranges_.size());
}

bool IpList::contains(const Ipv4Address& ip) const {
    return std::any_of(ranges_.begin(), ranges_.end(), [&ip](const IpRange& range) { return range.contains(ip); });
}

bool IpList::containsRange(const IpRange& candidate) const {
    return std::any_of(ranges_.begin(), ranges_.end(),
                       [&candidate](const IpRange& range) { return range.sameAs(candidate); });
}

bool IpList::overlaps(const IpRange& candidate) const {
    return std::any_of(ranges_.begin(), ranges_.end(),
                       [&candidate](const IpRange& range) { return range.overlaps(candidate); });
}

std::vector<IpRange> IpList::rangesWithPrefix(int prefix) const {
    std::vector<IpRange> result;
    std::copy_if(ranges_.begin(), ranges_.end(), std::back_inserter(result),
                 [prefix](const IpRange& range) { return range.getPrefix() == prefix; });
    return result;
}

bool IpList::exportBlockScript(const std::string& path, std::ostream& out) const {
    if (ranges_.empty()) {
        out << name_ << " e goala, nu am ce exporta.\n";
        return false;
    }
    std::ofstream script(path);
    if (!script.is_open()) {
        out << "Eroare: nu pot crea fisierul " << path << ".\n";
        return false;
    }
    script << "# Generat de LogSentinel SIEM - verifica fiecare linie inainte sa rulezi!\n";
    for (std::size_t i = 0; i < ranges_.size(); i++) {
        script << "# Motiv: " << reasons_[i] << "\n" << FirewallBlockAdvisor(ranges_[i]).blockCommand() << "\n";
    }
    out << "Am scris " << ranges_.size() << " comenzi de blocare in " << path << ".\n"
        << "Citeste fisierul inainte sa-l rulezi (de exemplu: sudo sh " << path << ").\n";
    return true;
}

std::ostream& operator<<(std::ostream& os, const IpList& list) {
    if (list.ranges_.empty()) {
        return os << list.name_ << ": goala";
    }
    os << list.name_ << " (" << list.ranges_.size() << "):";
    for (std::size_t i = 0; i < list.ranges_.size(); i++) {
        os << "\n  " << std::left << std::setw(IpList::kRangeColumn) << list.ranges_[i].toText() << std::right
           << list.reasons_[i];
    }
    return os;
}

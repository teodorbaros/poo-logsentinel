#include "HelpTopic.h"

#include <cctype>
#include <iomanip>

HelpTopic::HelpTopic(const std::string& name, const std::string& summary, const std::string& text)
    : name_(name), summary_(summary), text_(text) {}

void HelpTopic::printFull(std::ostream& os) const {
    std::string title = summary_;
    title[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(title[0])));
    os << title << "\n\n" << text_ << "\n";
}

std::ostream& operator<<(std::ostream& os, const HelpTopic& topic) {
    return os << "help " << std::left << std::setw(HelpTopic::kNameWidth) << topic.name_ << std::right
              << topic.summary_;
}

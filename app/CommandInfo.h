#pragma once

#include <iostream>
#include <string>

class CommandInfo {
private:
    static constexpr int kKeywordWidth = 14;

    int number_;
    std::string keyword_;
    std::string usage_;
    std::string summary_;
    std::string details_;

public:
    CommandInfo(int number, const std::string& keyword, const std::string& usage, const std::string& summary,
                const std::string& details);

    bool matches(const std::string& token) const { return token == keyword_ || token == std::to_string(number_); }
    int getNumber() const { return number_; }
    const std::string& getKeyword() const { return keyword_; }

    void printDetails(std::ostream& os) const;
    void printUsageError(std::ostream& os) const;

    friend std::ostream& operator<<(std::ostream& os, const CommandInfo& cmd);
};

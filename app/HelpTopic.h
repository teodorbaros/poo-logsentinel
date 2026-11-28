#pragma once

#include <iostream>
#include <string>

class HelpTopic {
private:
    static constexpr int kNameWidth = 14;

    std::string name_;
    std::string summary_;
    std::string text_;

public:
    HelpTopic(const std::string& name, const std::string& summary, const std::string& text);

    bool matches(const std::string& token) const { return token == name_; }
    void printFull(std::ostream& os) const;

    friend std::ostream& operator<<(std::ostream& os, const HelpTopic& topic);
};

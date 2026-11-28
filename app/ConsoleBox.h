#pragma once

#include <cstddef>
#include <iostream>
#include <string>
#include <vector>

class ConsoleBox {
private:
    static constexpr std::size_t kInnerWidth = 76;
    static constexpr std::size_t kWrapIndent = 4;

    std::vector<std::string> lines_;
    std::vector<bool> isRule_;

    void pushLine(const std::string& text);
    static std::string rule();

public:
    ConsoleBox& addLine(const std::string& text, std::size_t wrapIndent = kWrapIndent);
    ConsoleBox& addText(const std::string& text);
    ConsoleBox& addTitle(const std::string& left, const std::string& right);
    ConsoleBox& addRule();

    friend std::ostream& operator<<(std::ostream& os, const ConsoleBox& box);
};

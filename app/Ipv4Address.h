#pragma once

#include <cstdint>
#include <iostream>
#include <string>

class Ipv4Address {
private:
    static constexpr std::uint32_t kMaxOctet = 255;

    std::string text_;
    std::uint32_t value_;
    bool valid_;

    void parse();

public:
    explicit Ipv4Address(const std::string& text);

    bool isValid() const { return valid_; }
    std::uint32_t toNumber() const { return value_; }
    const std::string& toString() const { return text_; }

    bool sameAs(const Ipv4Address& other) const { return valid_ && other.valid_ && value_ == other.value_; }
    bool isPrivate() const;
    static std::string numberToText(std::uint32_t number);

    friend std::ostream& operator<<(std::ostream& os, const Ipv4Address& ip);
};

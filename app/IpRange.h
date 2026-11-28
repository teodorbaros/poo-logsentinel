#pragma once

#include <cstdint>
#include <iostream>
#include <string>
#include "Ipv4Address.h"

class IpRange {
private:
    static constexpr int kMaxPrefix = 32;

    std::string text_;
    std::uint32_t network_;
    std::uint32_t mask_;
    int prefix_;
    bool valid_;

    static std::uint32_t maskFor(int prefix);
    static int parsePrefix(const std::string& text);

public:
    explicit IpRange(const std::string& text);
    static IpRange containing(const Ipv4Address& ip, int prefix);

    bool isValid() const { return valid_; }
    const std::string& toText() const { return text_; }
    int getPrefix() const { return prefix_; }

    bool contains(const Ipv4Address& ip) const;
    bool sameAs(const IpRange& other) const;
    bool overlaps(const IpRange& other) const;
    std::uint64_t addressCount() const { return std::uint64_t{1} << (kMaxPrefix - prefix_); }
    Ipv4Address networkAddress() const { return Ipv4Address(Ipv4Address::numberToText(network_)); }

    friend std::ostream& operator<<(std::ostream& os, const IpRange& range);
};

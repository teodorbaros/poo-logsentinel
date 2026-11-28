#include "Ipv4Address.h"

Ipv4Address::Ipv4Address(const std::string& text) : text_(text), value_(0), valid_(false) { parse(); }

void Ipv4Address::parse() {
    std::uint32_t octet = 0;
    int digits = 0;
    int dots = 0;
    for (const char c : text_) {
        if (c == '.') {
            if (digits == 0) {
                return;
            }
            value_ = (value_ << 8) | octet;
            dots++;
            octet = 0;
            digits = 0;
        } else if (c >= '0' && c <= '9') {
            octet = octet * 10 + static_cast<std::uint32_t>(c - '0');
            digits++;
            if (digits > 3 || octet > kMaxOctet) {
                return;
            }
        } else {
            return;
        }
    }
    if (dots == 3 && digits > 0) {
        value_ = (value_ << 8) | octet;
        valid_ = true;
    }
}

bool Ipv4Address::isPrivate() const {
    if (!valid_) {
        return false;
    }
    const std::uint32_t first = value_ >> 24;
    const std::uint32_t second = (value_ >> 16) & kMaxOctet;
    return first == 10 || first == 127 || (first == 172 && second >= 16 && second <= 31) ||
           (first == 192 && second == 168);
}

std::string Ipv4Address::numberToText(std::uint32_t number) {
    return std::to_string((number >> 24) & kMaxOctet) + "." + std::to_string((number >> 16) & kMaxOctet) + "." +
           std::to_string((number >> 8) & kMaxOctet) + "." + std::to_string(number & kMaxOctet);
}

std::ostream& operator<<(std::ostream& os, const Ipv4Address& ip) { return os << ip.text_; }

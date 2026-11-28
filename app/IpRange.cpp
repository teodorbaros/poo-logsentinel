#include "IpRange.h"

std::uint32_t IpRange::maskFor(int prefix) { return prefix == 0 ? 0U : (0xFFFFFFFFU << (kMaxPrefix - prefix)); }

int IpRange::parsePrefix(const std::string& text) {
    if (text.empty() || text.size() > 2) {
        return -1;
    }
    int value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') {
            return -1;
        }
        value = value * 10 + (c - '0');
    }
    return value <= kMaxPrefix ? value : -1;
}

IpRange::IpRange(const std::string& text) : text_(text), network_(0), mask_(0), prefix_(kMaxPrefix), valid_(false) {
    const std::size_t slash = text.find('/');
    const Ipv4Address address(text.substr(0, slash));
    if (slash != std::string::npos) {
        prefix_ = parsePrefix(text.substr(slash + 1));
    }
    if (!address.isValid() || prefix_ < 0) {
        return;
    }
    mask_ = maskFor(prefix_);
    network_ = address.toNumber() & mask_;
    text_ = Ipv4Address::numberToText(network_);
    if (prefix_ < kMaxPrefix) {
        text_ += "/" + std::to_string(prefix_);
    }
    valid_ = true;
}

IpRange IpRange::containing(const Ipv4Address& ip, int prefix) {
    return IpRange(ip.toString() + "/" + std::to_string(prefix));
}

bool IpRange::contains(const Ipv4Address& ip) const {
    return valid_ && ip.isValid() && (ip.toNumber() & mask_) == network_;
}

bool IpRange::sameAs(const IpRange& other) const {
    return valid_ && other.valid_ && network_ == other.network_ && prefix_ == other.prefix_;
}

bool IpRange::overlaps(const IpRange& other) const {
    const std::uint32_t common = mask_ & other.mask_;
    return valid_ && other.valid_ && (network_ & common) == (other.network_ & common);
}

std::ostream& operator<<(std::ostream& os, const IpRange& range) { return os << range.text_; }

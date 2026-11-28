#pragma once

#include <iostream>
#include <string>
#include "IpRange.h"

class FirewallBlockAdvisor {
private:
    IpRange target_;

#if defined(_WIN32)
    std::string ruleName() const;
#endif

public:
    explicit FirewallBlockAdvisor(const IpRange& target);

    std::string blockCommand() const;
    std::string unblockCommand() const;
    std::string verifyCommand() const;

    friend std::ostream& operator<<(std::ostream& os, const FirewallBlockAdvisor& advisor);
};

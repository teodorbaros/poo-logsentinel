#include "FirewallBlockAdvisor.h"

#include <cstdint>

FirewallBlockAdvisor::FirewallBlockAdvisor(const IpRange& target) : target_(target) {}

#if defined(_WIN32)
std::string FirewallBlockAdvisor::ruleName() const { return "LogSentinel block " + target_.toText(); }
#endif

std::string FirewallBlockAdvisor::blockCommand() const {
#if defined(_WIN32)
    return "netsh advfirewall firewall add rule name=\"" + ruleName() + "\" dir=in action=block remoteip=" +
           target_.toText();
#else
    return "sudo ufw insert 1 deny from " + target_.toText() + " to any";
#endif
}

std::string FirewallBlockAdvisor::unblockCommand() const {
#if defined(_WIN32)
    return "netsh advfirewall firewall delete rule name=\"" + ruleName() + "\"";
#else
    return "sudo ufw delete deny from " + target_.toText() + " to any";
#endif
}

std::string FirewallBlockAdvisor::verifyCommand() const {
#if defined(_WIN32)
    return "netsh advfirewall firewall show rule name=\"" + ruleName() + "\"";
#else
    return "sudo ufw status numbered";
#endif
}

std::ostream& operator<<(std::ostream& os, const FirewallBlockAdvisor& advisor) {
    if (!advisor.target_.isValid()) {
        return os << "Eroare: aceasta nu e o adresa IP sau un subnet valid.\n";
    }
    const std::uint64_t count = advisor.target_.addressCount();
    os << "Ca sa blochezi " << advisor.target_ << " (" << count << (count == 1 ? " adresa" : " adrese")
#if defined(_WIN32)
       << ") in Windows Firewall, ruleaza ca Administrator:\n"
#else
       << ") cu ufw:\n"
#endif
       << "  blocare:    " << advisor.blockCommand() << "\n"
       << "  anulare:    " << advisor.unblockCommand() << "\n"
       << "  verificare: " << advisor.verifyCommand() << "\n";
#if !defined(_WIN32)
    os << "Daca ufw nu are inca nicio regula, scrie 'sudo ufw deny from ...' (fara 'insert 1').\n";
#endif
    return os;
}

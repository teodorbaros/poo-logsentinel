#include "DetectionPolicy.h"

#include "Exceptions.h"

DetectionPolicy::DetectionPolicy()
    : sshThreshold_(kDefaultSshThreshold),
      portThreshold_(kDefaultPortThreshold),
      windowSeconds_(kDefaultWindowSeconds),
      minFailureRatio_(kDefaultMinFailureRatio) {}

DetectionPolicy::DetectionPolicy(int sshThreshold, int portThreshold, int windowSeconds, double minFailureRatio)
    : sshThreshold_(sshThreshold),
      portThreshold_(portThreshold),
      windowSeconds_(windowSeconds),
      minFailureRatio_(minFailureRatio) {
    if (!isValid()) {
        throw InvalidConfigError("praguri invalide (pragurile si fereastra trebuie sa fie > 0, iar rata in (0, 1])");
    }
}

bool DetectionPolicy::isValid() const {
    return sshThreshold_ > 0 && portThreshold_ > 0 && windowSeconds_ > 0 && minFailureRatio_ > 0.0 &&
           minFailureRatio_ <= 1.0;
}

bool DetectionPolicy::isBruteForce(int failedAttempts, int totalAttempts) const {
    return totalAttempts > 0 && failedAttempts >= sshThreshold_ &&
           static_cast<double>(failedAttempts) / totalAttempts >= minFailureRatio_;
}

void DetectionPolicy::printChangesFrom(std::ostream& os, const DetectionPolicy& old) const {
    bool changed = false;
    if (sshThreshold_ != old.sshThreshold_ || minFailureRatio_ != old.minFailureRatio_) {
        os << "  brute-force SSH: " << old.sshThreshold_ << " -> " << sshThreshold_ << " parole gresite, rata minima "
           << old.minFailureRatio_ << " -> " << minFailureRatio_ << "\n";
        changed = true;
    }
    if (portThreshold_ != old.portThreshold_) {
        os << "  port scan: " << old.portThreshold_ << " -> " << portThreshold_ << " porturi diferite\n";
        changed = true;
    }
    if (windowSeconds_ != old.windowSeconds_) {
        os << "  fereastra de timp: " << old.windowSeconds_ << " -> " << windowSeconds_ << " secunde\n";
        changed = true;
    }
    if (!changed) {
        os << "  (aceleasi valori ca inainte)\n";
    }
}

std::ostream& operator<<(std::ostream& os, const DetectionPolicy& policy) {
    return os << "brute-force SSH de la " << policy.sshThreshold_ << " parole gresite (rata >= "
              << policy.minFailureRatio_ << "), port scan de la " << policy.portThreshold_ << " porturi, in "
              << policy.windowSeconds_ << " s";
}

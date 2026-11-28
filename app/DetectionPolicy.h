#pragma once

#include <iostream>

class DetectionPolicy {
private:
    static constexpr int kDefaultSshThreshold = 5;
    static constexpr int kDefaultPortThreshold = 4;
    static constexpr int kDefaultWindowSeconds = 60;
    static constexpr double kDefaultMinFailureRatio = 0.8;

    int sshThreshold_;
    int portThreshold_;
    int windowSeconds_;
    double minFailureRatio_;

    bool isValid() const;

public:
    DetectionPolicy();
    // Arunca InvalidConfigError daca pragurile sunt imposibile, deci nu exista niciodata o politica invalida.
    DetectionPolicy(int sshThreshold, int portThreshold, int windowSeconds, double minFailureRatio);

    bool isBruteForce(int failedAttempts, int totalAttempts) const;
    bool isPortScan(int distinctPorts) const { return distinctPorts >= portThreshold_; }
    bool isOutsideWindow(int secondsElapsed) const { return secondsElapsed > windowSeconds_; }

    int getSshThreshold() const { return sshThreshold_; }
    int getPortThreshold() const { return portThreshold_; }
    int getWindowSeconds() const { return windowSeconds_; }
    double getMinFailureRatio() const { return minFailureRatio_; }

    void printChangesFrom(std::ostream& os, const DetectionPolicy& old) const;
    friend std::ostream& operator<<(std::ostream& os, const DetectionPolicy& policy);
};

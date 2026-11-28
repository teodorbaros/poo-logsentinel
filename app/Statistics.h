#pragma once

#include <iostream>
#include <string>
#include <utility>
#include <vector>

class Analyzer;

class IpAnomaly {
private:
    std::string ip_;
    int events_;
    double zScore_;

public:
    IpAnomaly(const std::string& ip, int events, double zScore);

    friend std::ostream& operator<<(std::ostream& os, const IpAnomaly& anomaly);
};

class Statistics {
private:
    static constexpr std::size_t kTopIpCount = 5;
    static constexpr double kAnomalyZScore = 3.0;
    static constexpr int kIpColumn = 16;

    std::vector<std::pair<std::string, int>> topIps_;
    std::vector<int> eventsPerMinute_;
    double meanEventsPerIp_ = 0.0;
    double stdDevEventsPerIp_ = 0.0;
    std::vector<IpAnomaly> anomalies_;

public:
    explicit Statistics(const Analyzer& analyzer);

    const std::vector<std::pair<std::string, int>>& getTopIps() const { return topIps_; }
    const std::vector<int>& getEventsPerMinute() const { return eventsPerMinute_; }

    friend std::ostream& operator<<(std::ostream& os, const Statistics& stats);
};

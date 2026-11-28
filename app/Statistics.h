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
    static constexpr int kMaxActivityBars = 12;

    std::vector<std::pair<std::string, int>> topIps_;
    // histograma: (ora de inceput a intervalului "HH:MM", evenimente in interval), intervale de bucketMinutes_
    std::vector<std::pair<std::string, int>> activity_;
    int bucketMinutes_ = 1;
    int activeMinutes_ = 0;
    int busiestMinute_ = 0;
    double meanEventsPerIp_ = 0.0;
    double stdDevEventsPerIp_ = 0.0;
    std::vector<IpAnomaly> anomalies_;

    static std::string clockLabel(int minuteOfYear);

public:
    explicit Statistics(const Analyzer& analyzer);

    const std::vector<std::pair<std::string, int>>& getTopIps() const { return topIps_; }
    const std::vector<std::pair<std::string, int>>& getActivity() const { return activity_; }
    int getBucketMinutes() const { return bucketMinutes_; }

    friend std::ostream& operator<<(std::ostream& os, const Statistics& stats);
};

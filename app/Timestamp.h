#pragma once

#include <array>
#include <iostream>
#include <string>

class Timestamp {
private:
    static constexpr int kMonths = 12;
    static constexpr int kSecondsPerMinute = 60;
    static constexpr int kSecondsPerHour = 3600;
    static constexpr int kSecondsPerDay = 86400;
    static constexpr std::array<const char*, kMonths> kMonthNames = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    static constexpr std::array<int, kMonths> kDaysInMonth = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};

    int seconds_;

    static int dayOfYear(int monthIndex, int day);

public:
    Timestamp(const std::string& month, int day, int hour, int minute, int second);

    static int monthIndexOf(const std::string& month);
    static std::string monthName(int monthIndex);
    static Timestamp now();

    bool isValid() const { return seconds_ >= 0; }
    bool isBefore(const Timestamp& other) const { return seconds_ < other.seconds_; }
    int secondsSince(const Timestamp& start) const { return seconds_ - start.seconds_; }

    friend std::ostream& operator<<(std::ostream& os, const Timestamp& ts);
};

#include "Timestamp.h"

#include <ctime>
#include <iomanip>

int Timestamp::dayOfYear(int monthIndex, int day) {
    int days = day - 1;
    for (int m = 0; m < monthIndex; m++) {
        days += kDaysInMonth[static_cast<std::size_t>(m)];
    }
    return days;
}

Timestamp::Timestamp(const std::string& month, int day, int hour, int minute, int second) : seconds_(-1) {
    const int monthIndex = monthIndexOf(month);
    if (monthIndex < 0 || day < 1 || day > kDaysInMonth[static_cast<std::size_t>(monthIndex)] || hour < 0 ||
        hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
        return;
    }
    seconds_ = dayOfYear(monthIndex, day) * kSecondsPerDay + hour * kSecondsPerHour + minute * kSecondsPerMinute +
               second;
}

int Timestamp::monthIndexOf(const std::string& month) {
    for (int i = 0; i < kMonths; i++) {
        if (month == kMonthNames[static_cast<std::size_t>(i)]) {
            return i;
        }
    }
    return -1;
}

std::string Timestamp::monthName(int monthIndex) {
    if (monthIndex < 0 || monthIndex >= kMonths) {
        return "?";
    }
    return kMonthNames[static_cast<std::size_t>(monthIndex)];
}

Timestamp Timestamp::now() {
    const std::time_t raw = std::time(nullptr);
    const std::tm* local = std::localtime(&raw);
    if (local == nullptr) {
        return {"?", 0, 0, 0, 0};
    }
    return {monthName(local->tm_mon), local->tm_mday, local->tm_hour, local->tm_min, local->tm_sec};
}

std::ostream& operator<<(std::ostream& os, const Timestamp& ts) {
    if (!ts.isValid()) {
        return os << "?";
    }
    const int dayIndex = ts.seconds_ / Timestamp::kSecondsPerDay;
    const int rest = ts.seconds_ % Timestamp::kSecondsPerDay;
    int month = 0;
    while (month + 1 < Timestamp::kMonths && Timestamp::dayOfYear(month + 1, 1) <= dayIndex) {
        month++;
    }
    const int day = dayIndex - Timestamp::dayOfYear(month, 1) + 1;
    const char oldFill = os.fill('0');
    os << Timestamp::monthName(month) << " " << std::setw(2) << day << " " << std::setw(2)
       << rest / Timestamp::kSecondsPerHour << ":" << std::setw(2)
       << (rest % Timestamp::kSecondsPerHour) / Timestamp::kSecondsPerMinute << ":" << std::setw(2)
       << rest % Timestamp::kSecondsPerMinute;
    os.fill(oldFill);
    return os;
}

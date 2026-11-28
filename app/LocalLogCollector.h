#pragma once

#include <iostream>
#include <string>
#include "LogSource.h"

class LocalLogCollector {
private:
    enum class LineFormat { JournalSsh, KernelFirewall, WindowsFirewall };

    static constexpr int kSecondsPerMinute = 60;

    std::string tempFile_;

    std::string sshExportCommand(int minutes) const;
    std::string firewallExportCommand(int minutes) const;
    static std::string fieldValue(const std::string& line, const std::string& key);
    static std::string syslogTime(const std::string& line);
    static std::string convertJournalSsh(const std::string& line);
    static std::string convertKernelFirewall(const std::string& line);
    static std::string convertWindowsFirewall(const std::string& line, int minutes);
    static std::string convertAll(std::istream& in, LineFormat format, int minutes);
    std::string runExport(const std::string& command, std::ostream& out) const;

public:
    explicit LocalLogCollector(const std::string& tempFile);

    int collectSsh(int minutes, LogSource& target, std::ostream& out) const;
    int collectFirewall(int minutes, LogSource& target, std::ostream& out) const;

    friend std::ostream& operator<<(std::ostream& os, const LocalLogCollector& collector);
};

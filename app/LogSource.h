#pragma once

#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <vector>

class Alert;
class DetectionPolicy;
class IpList;

class LogSource {
private:
    std::string sourceName_;
    int ignoredLines_ = 0;
    static int totalEvents_;

    bool ingestLine(const std::string& line);

protected:
    explicit LogSource(const std::string& sourceName);
    // protejate: derivatele se pot copia (pentru clone), dar nu se poate copia/atribui prin LogSource (slicing)
    LogSource(const LogSource&) = default;
    LogSource& operator=(const LogSource&) = default;

    virtual void parseLine(const std::string& line) = 0;
    virtual void sortEntries() = 0;
    virtual void doPrint(std::ostream& os) const = 0;

public:
    // rolul sursei intr-un atac in doua etape: recunoastere (port scan), apoi patrundere (brute-force)
    enum class AttackStage { None, Reconnaissance, Intrusion };

    virtual ~LogSource() = default;

    // NVI: citire (prinde MalformedLineError aruncat din parseLine)
    int ingestUntilEof(std::istream& in);
    int ingestFromStream(std::istream& in, int lineCount);

    // NVI: afisare
    void print(std::ostream& os) const;

    // Interfata polimorfica
    virtual std::unique_ptr<LogSource> clone() const = 0;
    virtual std::vector<Alert> detect(const DetectionPolicy& policy, const IpList& whitelist) const = 0;
    virtual std::vector<Alert> findBlacklisted(const IpList& blacklist) const = 0;
    virtual void printTelemetrySummary(std::ostream& os) const = 0;
    virtual int printEntriesForIp(std::ostream& os, const std::string& targetIp) const = 0;
    virtual void printEntries(std::ostream& os, int limit) const = 0;
    virtual int getEntryCount() const = 0;
    virtual void collectIpCounts(std::map<std::string, int>& counts) const = 0;
    virtual void collectMinuteHistogram(std::map<int, int>& histogram) const = 0;
    // implicit nicio etapa: doar sursele care participa la corelare o suprascriu
    virtual AttackStage attackStage() const { return AttackStage::None; }

    const std::string& getName() const { return sourceName_; }
    int getRejectedCount() const { return ignoredLines_; }
    static int totalEvents() { return totalEvents_; }
};

std::ostream& operator<<(std::ostream& os, const LogSource& source);

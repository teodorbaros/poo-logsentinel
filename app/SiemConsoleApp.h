#pragma once

#include <iostream>
#include <string>
#include <vector>
#include "Alert.h"
#include "Analyzer.h"
#include "CommandInfo.h"
#include "ConsoleBox.h"
#include "HelpTopic.h"
#include "IpList.h"
#include "IpRange.h"
#include "LocalLogCollector.h"
#include "SubnetEscalator.h"

class SiemConsoleApp {
private:
    static constexpr int kDefaultShowCount = 10;
    static constexpr int kMinBadIpsPer24 = 3;
    static constexpr int kMinBad24sPer16 = 3;
    static constexpr int kSuggestionColumn = 40;
    static constexpr int kSourceNameColumn = 6;
    static constexpr int kSourceCountColumn = 5;

    enum class Answer { Yes, No, All, None };

    std::ostream& out_;
    IpList whitelist_;
    IpList blacklist_;
    Analyzer analyzer_;
    SubnetEscalator escalator_;
    LocalLogCollector localCollector_;
    std::vector<CommandInfo> commands_;
    std::vector<HelpTopic> helpTopics_;
    std::vector<Alert> archivedAlerts_;
    int executedCommands_;
    std::string lastCommand_;

    void registerCommands();
    const CommandInfo* findCommand(const std::string& token) const;
    void printUsage(const std::string& keyword) const;
    static std::string restOfLine(std::istream& in);
    static void skipLines(std::istream& in, int count);
    static std::string suggestion(const std::string& command, const std::string& description);
    static std::string lineCount(int count);
    static std::string validRejected(int valid, int rejected);
    Answer askConfirmation(std::istream& in, const std::string& question) const;
    int confirmAndBlacklist(std::istream& in, const std::vector<IpRange>& targets,
                            const std::vector<std::string>& reasons);
    std::string commandLine(const std::string& number) const;
    void addCommandSections(ConsoleBox& box) const;
    void printStartup() const;
    void printSourceTotals(const LogSource& source) const;

    void handleHelp(std::istream& in) const;
    void handleShow(std::istream& in) const;
    void handleStreamIngestion(std::istream& in, const std::string& sourceName, const std::string& usageKey);
    void handleNamedIngestion(std::istream& in);
    void handleFileIngestion(std::istream& in);
    void handleLocalScan(std::istream& in);
    void handlePolicyUpdate(std::istream& in);
    bool handleFullScan();
    void offerBlacklist(std::istream& in);
    void offerSubnetEscalation(std::istream& in);
    void handleIpListCommand(std::istream& in, IpList& list, const IpList& otherList, const std::string& keyword);
    void handleIpInvestigation(std::istream& in) const;
    void handleAlertArchival();
    void handleStatus() const;
    void handleSourceList() const;
    bool dispatch(int option, std::istream& in);

public:
    explicit SiemConsoleApp(std::ostream& out);

    Analyzer& getAnalyzer() { return analyzer_; }
    // arunca LogFileError daca fisierul nu se poate deschide si InvalidConfigError daca sursa nu exista
    void loadFromFile(const std::string& sourceType, const std::string& path);
    void run(std::istream& in);

    friend std::ostream& operator<<(std::ostream& os, const SiemConsoleApp& app);
};

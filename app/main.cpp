#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#include <CLI/CLI.hpp>
#include <nlohmann/json.hpp>
#include "Exceptions.h"
#include "SiemConsoleApp.h"
#include "TuiApp.h"

int main(int argc, char** argv) {
    try {
        CLI::App cli{"LogSentinel SIEM"};
        bool tuiMode = false;
        std::vector<std::string> loadArgs;
        std::string exportJsonPath;

        cli.add_flag("--tui", tuiMode, "Porneste dashboard-ul interactiv FTXUI");
        cli.add_option("--load", loadArgs, "Incarca log-uri in format tip=fisier (ex: dns=assets/sample_dns.log)");
        cli.add_option("--export", exportJsonPath, "Exporta alertele in format JSON");

        CLI11_PARSE(cli, argc, argv);

        SiemConsoleApp app(std::cout);
        for (const std::string& item : loadArgs) {
            const std::size_t eq = item.find('=');
            if (eq == std::string::npos) {
                throw InvalidConfigError("format --load invalid (asteptat tip=fisier): " + item);
            }
            app.loadFromFile(item.substr(0, eq), item.substr(eq + 1));
        }

        if (tuiMode) {
            app.getAnalyzer().runFullSiemAnalysis();
            TuiApp tui(app.getAnalyzer());
            tui.run();
        } else {
            app.run(std::cin);
            std::cout << app << "\n";
        }

        if (!exportJsonPath.empty()) {
            app.getAnalyzer().runFullSiemAnalysis();
            nlohmann::json report;
            report["total_events"] = LogSource::totalEvents();
            report["critical"] = app.getAnalyzer().countReported("CRITICAL");
            report["high"] = app.getAnalyzer().countReported("HIGH");
            report["medium"] = app.getAnalyzer().countReported("MEDIUM");
            report["dns_tunneling_suspects"] = app.getAnalyzer().countDnsTunnelingSuspects();

            std::ofstream out(exportJsonPath);
            if (!out.is_open()) {
                throw LogFileError("nu pot scrie raportul JSON in " + exportJsonPath);
            }
            out << report.dump(2) << "\n";
        }
        return 0;
    } catch (const LogSentinelError& e) {
        std::cerr << "Eroare LogSentinel: " << e.what() << "\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Eroare neasteptata: " << e.what() << "\n";
        return 2;
    }
}

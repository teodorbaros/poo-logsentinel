#include "TuiApp.h"

#include <algorithm>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
#include <ftxui/component/component.hpp>
#include <ftxui/component/screen_interactive.hpp>
#include <ftxui/dom/elements.hpp>
#include "Analyzer.h"
#include "DetectionPolicy.h"
#include "Statistics.h"

namespace {

// paragraph() din FTXUI rearanjeaza cuvintele si strica coloanele; aici fiecare linie ramane cum e
ftxui::Element textLines(const std::string& text) {
    ftxui::Elements lines;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        lines.push_back(ftxui::text(line));
    }
    return ftxui::vbox(std::move(lines));
}

}  // namespace

TuiApp::TuiApp(Analyzer& analyzer) : analyzer_(analyzer) {}

void TuiApp::run() {
    using namespace ftxui;

    auto screen = ScreenInteractive::Fullscreen();
    int tabSelected = 0;
    const std::vector<std::string> tabNames = {"Dashboard", "Alerte", "Surse", "Cautare IP", "Praguri"};
    auto tabToggle = Toggle(&tabNames, &tabSelected);

    std::string ipQuery;
    auto ipInput = Input(&ipQuery, "ex: 198.51.100.23");

    int sshThresh = analyzer_.getPolicy().getSshThreshold();
    int portThresh = analyzer_.getPolicy().getPortThreshold();
    int windowSec = analyzer_.getPolicy().getWindowSeconds();

    auto sliderSsh = Slider("Prag SSH:", &sshThresh, 1, 20, 1);
    auto sliderPort = Slider("Prag Porturi:", &portThresh, 1, 20, 1);
    auto sliderWin = Slider("Fereastra (s):", &windowSec, 10, 300, 10);
    auto applyBtn = Button("Aplica si Rescaneaza", [&] {
        // rata minima nu are slider: o pastram pe cea curenta
        const double ratio = analyzer_.getPolicy().getMinFailureRatio();
        analyzer_.updatePolicy(DetectionPolicy(sshThresh, portThresh, windowSec, ratio));
        analyzer_.runFullSiemAnalysis();
    });

    auto dashboardTab = Renderer([&] {
        const int crit = analyzer_.countReported("CRITICAL");
        const int high = analyzer_.countReported("HIGH");
        const int med = analyzer_.countReported("MEDIUM");
        const float denom = static_cast<float>(std::max(1, crit + high + med));
        const Statistics stats(analyzer_);

        Elements topIpLines;
        for (const auto& [ip, count] : stats.getTopIps()) {
            topIpLines.push_back(text(ip + " : " + std::to_string(count)));
        }

        return vbox({
                   text("Total evenimente: " + std::to_string(LogSource::totalEvents())) | bold,
                   separator(),
                   hbox({text("CRITICAL: "), gauge(static_cast<float>(crit) / denom) | color(Color::Red)}),
                   hbox({text("HIGH:     "), gauge(static_cast<float>(high) / denom) | color(Color::Yellow)}),
                   hbox({text("MEDIUM:   "), gauge(static_cast<float>(med) / denom) | color(Color::Blue)}),
                   separator(),
                   window(text("Top IP-uri"), vbox(std::move(topIpLines))),
               }) |
               border;
    });

    auto alertsTab = Renderer([&] {
        std::ostringstream oss;
        oss << analyzer_;
        return window(text("Alerte"), textLines(oss.str()) | frame);
    });

    auto sourcesTab = Renderer([&] {
        Elements panels;
        for (const auto& src : analyzer_.getSources()) {
            std::ostringstream oss;
            oss << *src << "\n";
            src->printTelemetrySummary(oss);
            panels.push_back(window(text(src->getName()), textLines(oss.str())));
        }
        return vbox(std::move(panels));
    });

    auto ipTab = Renderer(ipInput, [&] {
        std::ostringstream oss;
        if (!ipQuery.empty()) {
            for (const auto& src : analyzer_.getSources()) {
                src->printEntriesForIp(oss, ipQuery);
            }
            analyzer_.printAlertsForIp(oss, ipQuery);
        }
        return vbox({
            hbox({text("IP: "), ipInput->Render()}) | border,
            window(text("Rezultate"), textLines(oss.str()) | frame),
        });
    });

    auto policyTab = Container::Vertical({sliderSsh, sliderPort, sliderWin, applyBtn});

    auto tabContainer = Container::Tab({dashboardTab, alertsTab, sourcesTab, ipTab, policyTab}, &tabSelected);
    auto mainContainer = Container::Vertical({tabToggle, tabContainer});

    auto renderer = Renderer(mainContainer, [&] {
        return vbox({
            text("LOGSENTINEL SIEM - TUI (q / Ctrl+C pentru iesire)") | bold | center,
            tabToggle->Render() | center,
            separator(),
            tabContainer->Render() | flex,
        });
    });

    constexpr int kIpSearchTab = 3;  // acolo 'q' e o litera din adresa cautata, nu iesire
    auto app = CatchEvent(renderer, [&](const Event& event) {
        if (event == Event::Character('q') && tabSelected != kIpSearchTab) {
            screen.ExitLoopClosure()();
            return true;
        }
        return false;
    });

    screen.Loop(app);
}

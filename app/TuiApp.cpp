#include "TuiApp.h"

#include <algorithm>
#include <cmath>
#include <iomanip>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
#include <ftxui/component/component.hpp>
#include <ftxui/component/component_options.hpp>
#include <ftxui/component/screen_interactive.hpp>
#include <ftxui/dom/elements.hpp>
#include <ftxui/dom/table.hpp>
#include "Alert.h"
#include "Analyzer.h"
#include "DetectionPolicy.h"
#include "Exceptions.h"
#include "Statistics.h"

namespace {

constexpr int kPercent = 100;
constexpr int kSeverityWidth = 10;
constexpr int kCountWidth = 5;
constexpr int kIpWidth = 17;
constexpr int kSourceNameWidth = 6;
constexpr int kSourceMenuWidth = 16;
constexpr int kPreviewEntries = 15;
constexpr int kSliderLabelWidth = 28;
constexpr int kSliderValueWidth = 8;
constexpr int kDetailsWidth = 48;
constexpr int kBarWidth = 7;
constexpr int kChartHeight = 8;

// coloanele din Alert::toTableRow()
constexpr std::size_t kIdColumn = 0;
constexpr std::size_t kSeverityColumn = 1;
constexpr std::size_t kIpColumn = 2;
constexpr std::size_t kKindColumn = 3;
constexpr std::size_t kTimeColumn = 4;
constexpr std::size_t kDetailsColumn = 5;

ftxui::Color severityColor(const std::string& severity) {
    if (severity == "CRITICAL") {
        return ftxui::Color::Red;
    }
    if (severity == "HIGH") {
        return ftxui::Color::Yellow;
    }
    return ftxui::Color::Cyan;
}

// paragraph() din FTXUI rearanjeaza cuvintele si strica coloanele; aici fiecare linie ramane cum e
ftxui::Element textLines(const std::string& content) {
    ftxui::Elements lines;
    std::istringstream in(content);
    std::string line;
    while (std::getline(in, line)) {
        lines.push_back(ftxui::text(line));
    }
    return ftxui::vbox(std::move(lines));
}

// o bara pe sursa, cu numarul ei (apare automat orice sursa noua); liniile respinse sunt in tab-ul Surse
ftxui::Element sourceBars(const Analyzer& analyzer) {
    using namespace ftxui;
    int maxCount = 1;
    for (const auto& src : analyzer.getSources()) {
        maxCount = std::max(maxCount, src->getEntryCount());
    }
    Elements rows;
    int number = 1;
    for (const auto& src : analyzer.getSources()) {
        const int count = src->getEntryCount();
        rows.push_back(hbox({
            text(std::to_string(number++) + " ") | dim,
            text(src->getName()) | bold | size(WIDTH, EQUAL, kSourceNameWidth),
            text(std::to_string(count)) | size(WIDTH, EQUAL, kCountWidth),
            gauge(static_cast<float>(count) / static_cast<float>(maxCount)) | color(Color::Blue) | flex,
        }));
    }
    return vbox(std::move(rows));
}

// cate un rand pe gravitate: eticheta colorata, numarul si o bara relativa la cea mai mare valoare
ftxui::Element severityBars(const Analyzer& analyzer) {
    using namespace ftxui;
    std::vector<std::pair<std::string, int>> counts;
    int maxCount = 1;
    for (const char* severity : {"CRITICAL", "HIGH", "MEDIUM"}) {
        counts.emplace_back(severity, analyzer.countReported(severity));
        maxCount = std::max(maxCount, counts.back().second);
    }
    Elements rows;
    for (const auto& [severity, count] : counts) {
        const Color shade = severityColor(severity);
        rows.push_back(hbox({
            text(severity) | bold | color(shade) | size(WIDTH, EQUAL, kSeverityWidth),
            text(std::to_string(count)) | bold | size(WIDTH, EQUAL, kCountWidth),
            gauge(static_cast<float>(count) / static_cast<float>(maxCount)) | color(shade) | flex,
        }));
    }
    return vbox(std::move(rows));
}

ftxui::Element severitySummary(const Analyzer& analyzer) {
    using namespace ftxui;
    Elements parts;
    for (const char* severity : {"CRITICAL", "HIGH", "MEDIUM"}) {
        parts.push_back(text(std::to_string(analyzer.countReported(severity)) + " " + severity + "   ") | bold |
                        color(severityColor(severity)));
    }
    return hbox(std::move(parts));
}

ftxui::Element topIpBars(const Statistics& stats) {
    using namespace ftxui;
    const auto& topIps = stats.getTopIps();
    if (topIps.empty()) {
        return text("Nu e nimic incarcat.") | dim;
    }
    const int maxCount = std::max(1, topIps.front().second);
    Elements rows;
    for (const auto& [ip, count] : topIps) {
        rows.push_back(hbox({
            text(ip) | size(WIDTH, EQUAL, kIpWidth),
            text(std::to_string(count)) | bold | size(WIDTH, EQUAL, kCountWidth),
            gauge(static_cast<float>(count) / static_cast<float>(maxCount)) | color(Color::Magenta) | flex,
        }));
    }
    return vbox(std::move(rows));
}

// histograma in timp: o bara pe interval, cu numarul de evenimente deasupra si ora de inceput dedesubt
ftxui::Element activityChart(const Statistics& stats) {
    using namespace ftxui;
    const auto& buckets = stats.getActivity();
    if (buckets.empty()) {
        return text("Nu e nimic incarcat.") | dim;
    }
    int maxCount = 1;
    for (const auto& [label, count] : buckets) {
        maxCount = std::max(maxCount, count);
    }
    Elements bars;
    for (const auto& [label, count] : buckets) {
        const float height = static_cast<float>(count) / static_cast<float>(maxCount);
        bars.push_back(vbox({
                           text(count > 0 ? std::to_string(count) : "") | bold | hcenter,
                           hbox({gaugeUp(height), gaugeUp(height), gaugeUp(height)}) | color(Color::Green) |
                               hcenter | flex,
                           text(label) | dim | hcenter,
                       }) |
                       size(WIDTH, EQUAL, kBarWidth));
    }
    const int minutes = stats.getBucketMinutes();
    const std::string interval = minutes == 1 ? "un minut" : std::to_string(minutes) + " minute";
    return vbox({
        text("Fiecare bara = evenimentele din " + interval + ", incepand de la ora de sub ea. Cifra = cate au fost.") |
            dim,
        hbox(std::move(bars)) | size(HEIGHT, EQUAL, kChartHeight),
    });
}

std::string alertLabel(const std::vector<std::string>& row) {
    std::ostringstream label;
    label << std::left << std::setw(kCountWidth) << row[kIdColumn] << std::setw(kSeverityWidth) << row[kSeverityColumn]
          << std::setw(kIpWidth) << row[kIpColumn] << row[kKindColumn];
    return label.str();
}

ftxui::Element alertDetails(const std::vector<std::string>& row) {
    using namespace ftxui;
    return vbox({
        hbox({text("Gravitate  "), text(row[kSeverityColumn]) | bold | color(severityColor(row[kSeverityColumn]))}),
        text("IP         " + row[kIpColumn]),
        text("Tip        " + row[kKindColumn]),
        text("Ora        " + row[kTimeColumn]),
        separator(),
        paragraph(row[kDetailsColumn]),
        separator(),
        text("Tot istoricul IP-ului: tab-ul Cautare IP") | dim,
    });
}

// alertele unui IP intr-un tabel, cu gravitatea colorata
ftxui::Element ipAlertTable(const std::vector<Alert>& alerts) {
    using namespace ftxui;
    std::vector<std::vector<std::string>> rows = {{"#", "Gravitate", "Tip", "Ora", "Detalii"}};
    for (const Alert& alert : alerts) {
        const std::vector<std::string> row = alert.toTableRow();
        rows.push_back({row[kIdColumn], row[kSeverityColumn], row[kKindColumn], row[kTimeColumn], row[kDetailsColumn]});
    }
    Table table(rows);
    table.SelectAll().Border(LIGHT);
    table.SelectAll().SeparatorVertical(LIGHT);
    table.SelectRow(0).Decorate(bold);
    table.SelectRow(0).Border(LIGHT);
    for (std::size_t i = 1; i < rows.size(); i++) {
        table.SelectCell(1, static_cast<int>(i)).Decorate(color(severityColor(rows[i][1])) | bold);
    }
    return table.Render();
}

std::string sampleFileFor(const std::string& sourceName) { return "assets/sample_" + sourceName + ".log"; }

}  // namespace

TuiApp::TuiApp(Analyzer& analyzer) : analyzer_(analyzer) {}

void TuiApp::run() {
    using namespace ftxui;

    auto screen = ScreenInteractive::Fullscreen();

    int tabSelected = 0;
    const std::vector<std::string> tabNames = {"Dashboard", "Alerte", "Surse", "Cautare IP", "Praguri"};
    auto tabMenu = Menu(&tabNames, &tabSelected, MenuOption::HorizontalAnimated());

    // ---- Alerte: lista selectabila, de la CRITICAL la MEDIUM, cu detaliile alertei alese in dreapta
    std::vector<std::vector<std::string>> alertRows;
    std::vector<std::string> alertLabels;
    int selectedAlert = 0;
    const auto refreshAlerts = [&] {
        alertRows.clear();
        alertLabels.clear();
        for (const Alert& alert : analyzer_.reportedAlerts()) {
            alertRows.push_back(alert.toTableRow());
            alertLabels.push_back(alertLabel(alertRows.back()));
        }
        selectedAlert = std::clamp(selectedAlert, 0, std::max(0, static_cast<int>(alertRows.size()) - 1));
    };
    refreshAlerts();

    MenuOption alertMenuOption = MenuOption::Vertical();
    alertMenuOption.entries = &alertLabels;
    alertMenuOption.selected = &selectedAlert;
    alertMenuOption.entries_option.transform = [&alertRows](const EntryState& state) {
        Element entry = text((state.active ? "> " : "  ") + state.label);
        const auto index = static_cast<std::size_t>(state.index);
        if (index < alertRows.size()) {
            entry = entry | color(severityColor(alertRows[index][kSeverityColumn]));
        }
        if (state.active) {
            entry = entry | bold;
        }
        if (state.focused) {
            entry = entry | inverted;
        }
        return entry;
    };
    auto alertMenu = Menu(alertMenuOption);

    auto alertsTab = Renderer(alertMenu, [&] {
        if (alertRows.empty()) {
            return text("Nicio alerta. Incarca log-uri din tab-ul Surse sau coboara pragurile din tab-ul Praguri.") |
                   center;
        }
        const auto& row = alertRows[static_cast<std::size_t>(selectedAlert)];
        return hbox({
            window(text(" Alerte, de la CRITICAL la MEDIUM "), alertMenu->Render() | vscroll_indicator | frame) | flex,
            window(text(" Detalii "), alertDetails(row)) | size(WIDTH, EQUAL, kDetailsWidth),
        });
    });

    // ---- Dashboard: un rand cu trei panouri si graficul dedesubt; xflex ca panourile sa nu fie taiate pe verticala
    auto dashboardTab = Renderer([&] {
        const Statistics stats(analyzer_);
        return vbox({
            hbox({
                window(text(" Surse de log-uri "), vbox({
                                                        text(std::to_string(LogSource::totalEvents()) +
                                                             " evenimente in total") |
                                                            bold,
                                                        separator(),
                                                        sourceBars(analyzer_),
                                                    })) |
                    xflex,
                window(text(" Alerte pe gravitate "),
                       vbox({
                           severityBars(analyzer_),
                           separator(),
                           text("DNS tunneling: " + std::to_string(analyzer_.countDnsTunnelingSuspects())) | dim,
                       })) |
                    xflex,
                window(text(" Top IP-uri "), topIpBars(stats)) | xflex,
            }),
            window(text(" Activitate in timp (toate sursele) "), activityChart(stats)),
        });
    });

    // ---- Cautare IP
    std::string ipQuery;
    InputOption ipOption;
    ipOption.multiline = false;
    auto ipInput = Input(&ipQuery, "ex: 10.94.211.80", ipOption);
    auto ipTab = Renderer(ipInput, [&] {
        Elements content;
        content.push_back(hbox({text(" IP: ") | bold, ipInput->Render() | flex}) | border);
        if (ipQuery.empty()) {
            content.push_back(text("Scrie o adresa ca sa vezi tot ce a facut, in fiecare sursa.") | dim);
            return vbox(std::move(content));
        }
        for (const auto& src : analyzer_.getSources()) {
            std::ostringstream lines;
            const int hits = src->printEntriesForIp(lines, ipQuery);
            if (hits > 0) {
                content.push_back(
                    window(text(" " + src->getName() + " (" + std::to_string(hits) + ") "), textLines(lines.str())));
            }
        }
        const std::vector<Alert> alerts = analyzer_.alertsForIp(ipQuery);
        if (!alerts.empty()) {
            content.push_back(window(text(" Alerte, de la CRITICAL la MEDIUM "), ipAlertTable(alerts)));
        }
        if (content.size() == 1) {
            content.push_back(text("Adresa nu apare in log-urile incarcate.") | dim);
        }
        return vbox(std::move(content)) | yframe;
    });

    // ---- Praguri: efectul se vede pe o copie a analizorului; doar "Aplica" il schimba pe cel adevarat
    const DetectionPolicy& current = analyzer_.getPolicy();
    int sshThreshold = current.getSshThreshold();
    int portThreshold = current.getPortThreshold();
    int windowSeconds = current.getWindowSeconds();
    int ratioPercent = static_cast<int>(std::lround(current.getMinFailureRatio() * kPercent));
    std::string policyStatus;

    Analyzer preview = analyzer_;
    const auto updatePreview = [&] {
        preview = analyzer_;
        preview.updatePolicy(DetectionPolicy(sshThreshold, portThreshold, windowSeconds,
                                             static_cast<double>(ratioPercent) / kPercent));
        preview.runFullSiemAnalysis();
        policyStatus.clear();
    };
    const auto makeSlider = [&updatePreview](int* value, int min, int max, int step) {
        SliderOption<int> option;
        option.value = value;
        option.min = min;
        option.max = max;
        option.increment = step;
        option.color_active = Color::GreenLight;
        option.on_change = updatePreview;
        return Slider(option);
    };
    auto sshSlider = makeSlider(&sshThreshold, 1, 20, 1);
    auto portSlider = makeSlider(&portThreshold, 1, 20, 1);
    auto windowSlider = makeSlider(&windowSeconds, 10, 300, 10);
    auto ratioSlider = makeSlider(&ratioPercent, 10, 100, 5);

    auto applyButton = Button(
        " Aplica pragurile ",
        [&] {
            analyzer_ = preview;
            refreshAlerts();
            policyStatus = "Pragurile au fost aplicate, alertele sunt actualizate.";
        },
        ButtonOption::Animated(Color::Green));
    auto resetButton = Button(
        " Revino la pragurile curente ",
        [&] {
            const DetectionPolicy& active = analyzer_.getPolicy();
            sshThreshold = active.getSshThreshold();
            portThreshold = active.getPortThreshold();
            windowSeconds = active.getWindowSeconds();
            ratioPercent = static_cast<int>(std::lround(active.getMinFailureRatio() * kPercent));
            updatePreview();
        },
        ButtonOption::Animated(Color::GrayDark));

    const auto sliderRow = [](const std::string& label, const Component& slider, const std::string& value) {
        return hbox({
            text(label) | size(WIDTH, EQUAL, kSliderLabelWidth),
            slider->Render() | flex,
            text(" " + value) | bold | size(WIDTH, EQUAL, kSliderValueWidth),
        });
    };
    auto policyControls = Container::Vertical({sshSlider, portSlider, windowSlider, ratioSlider,
                                                Container::Horizontal({applyButton, resetButton})});
    auto policyTab = Renderer(policyControls, [&] {
        return vbox({
                   text("Muta un prag cu stanga/dreapta. Jos vezi cate alerte ar fi, inainte sa aplici.") | dim,
                   separator(),
                   sliderRow("Parole gresite (brute-force)", sshSlider, std::to_string(sshThreshold)),
                   sliderRow("Porturi diferite blocate", portSlider, std::to_string(portThreshold)),
                   sliderRow("Fereastra de timp", windowSlider, std::to_string(windowSeconds) + " s"),
                   sliderRow("Rata minima de esec", ratioSlider, std::to_string(ratioPercent) + " %"),
                   separator(),
                   hbox({text("Acum:              "), severitySummary(analyzer_)}),
                   hbox({text("Cu pragurile noi:  "), severitySummary(preview)}),
                   separator(),
                   hbox({applyButton->Render(), text("  "), resetButton->Render()}),
                   text(policyStatus) | color(Color::Green),
               }) |
               border;
    });

    // ---- Surse: alegi o sursa, vezi ce contine si incarci un fisier in ea (merge pentru orice sursa)
    std::vector<std::string> sourceNames;
    std::vector<std::string> sourceLabels;  // "1  ssh", ca numerele din consola
    for (const auto& src : analyzer_.getSources()) {
        sourceNames.push_back(src->getName());
        sourceLabels.push_back(std::to_string(sourceNames.size()) + "  " + src->getName());
    }
    int selectedSource = 0;
    std::string loadPath = sourceNames.empty() ? "" : sampleFileFor(sourceNames.front());
    std::string loadStatus;
    bool loadFailed = false;

    MenuOption sourceMenuOption = MenuOption::Vertical();
    sourceMenuOption.entries = &sourceLabels;
    sourceMenuOption.selected = &selectedSource;
    sourceMenuOption.on_change = [&] {
        loadPath = sampleFileFor(sourceNames[static_cast<std::size_t>(selectedSource)]);
        loadStatus.clear();
    };
    auto sourceMenu = Menu(sourceMenuOption);

    InputOption pathOption;
    pathOption.multiline = false;
    auto pathInput = Input(&loadPath, "cale catre fisierul de log", pathOption);
    auto loadButton = Button(
        " Incarca fisierul ",
        [&] {
            const std::string& name = sourceNames[static_cast<std::size_t>(selectedSource)];
            try {
                const auto [added, rejected] = analyzer_.loadFile(name, loadPath);
                analyzer_.runFullSiemAnalysis();
                refreshAlerts();
                updatePreview();
                loadStatus = "Am incarcat " + std::to_string(added) + " inregistrari (" + std::to_string(rejected) +
                             " respinse) si am rescanat.";
                loadFailed = false;
            } catch (const LogSentinelError& e) {
                loadStatus = e.what();
                loadFailed = true;
            }
        },
        ButtonOption::Animated(Color::Blue));

    auto sourcesControls = Container::Horizontal({sourceMenu, Container::Vertical({pathInput, loadButton})});
    auto sourcesTab = Renderer(sourcesControls, [&] {
        if (sourceNames.empty()) {
            return text("Nicio sursa.") | center;
        }
        const LogSource& src = analyzer_.source(sourceNames[static_cast<std::size_t>(selectedSource)]);
        std::ostringstream summary;
        summary << src << "\n";
        src.printTelemetrySummary(summary);
        std::ostringstream firstEntries;
        src.printEntries(firstEntries, kPreviewEntries);
        Element entries = src.getEntryCount() == 0 ? text("Sursa e goala: incarca un fisier mai jos.") | dim
                                                   : textLines(firstEntries.str()) | frame;
        return hbox({
            window(text(" Surse "), sourceMenu->Render()) | size(WIDTH, EQUAL, kSourceMenuWidth),
            vbox({
                window(text(" Rezumat "), textLines(summary.str())),
                window(text(" Primele " + std::to_string(kPreviewEntries) + " inregistrari "), entries) | flex,
                window(text(" Incarca un fisier in sursa " + src.getName() + " "),
                       vbox({
                           hbox({text("Fisier: "), pathInput->Render() | flex}),
                           hbox({loadButton->Render(), text("  "),
                                 text(loadStatus) | color(loadFailed ? Color::Red : Color::Green)}),
                       })),
            }) | flex,
        });
    });

    // ---- fereastra principala
    auto tabContainer = Container::Tab({dashboardTab, alertsTab, sourcesTab, ipTab, policyTab}, &tabSelected);
    auto mainContainer = Container::Vertical({tabMenu, tabContainer});
    auto renderer = Renderer(mainContainer, [&] {
        return vbox({
            hbox({
                text(" LOGSENTINEL SIEM ") | bold | inverted,
                text("  surse: " + analyzer_.numberedSourceList()) | dim,
                filler(),
                text(" " + std::to_string(alertRows.size()) + " alerte ") | bold,
            }),
            tabMenu->Render(),
            separator(),
            tabContainer->Render() | flex,
            separator(),
            text(" stanga/dreapta: tab-uri   jos/sus: intri in tab   Enter: buton   q sau Ctrl+C: iesire") | dim,
        });
    });

    auto app = CatchEvent(renderer, [&](const Event& event) {
        // cand scrii intr-un camp de text, 'q' e o litera, nu iesire
        const bool typing = ipInput->Focused() || pathInput->Focused();
        if (event == Event::Character('q') && !typing) {
            screen.ExitLoopClosure()();
            return true;
        }
        return false;
    });

    screen.Loop(app);
}

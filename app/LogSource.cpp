#include "LogSource.h"

#include "Exceptions.h"

int LogSource::totalEvents_ = 0;

LogSource::LogSource(const std::string& sourceName) : sourceName_(sourceName) {}

bool LogSource::ingestLine(const std::string& line) {
    try {
        parseLine(line);
    } catch (const MalformedLineError&) {
        ignoredLines_++;
        return false;
    }
    totalEvents_++;
    return true;
}

int LogSource::ingestUntilEof(std::istream& in) {
    int added = 0;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && ingestLine(line)) {
            added++;
        }
    }
    sortEntries();
    return added;
}

int LogSource::ingestFromStream(std::istream& in, int lineCount) {
    int added = 0;
    std::string line;
    // std::ws sare peste restul liniei cu numarul de linii (si peste liniile goale), altfel prima linie citita e goala
    for (int i = 0; i < lineCount && std::getline(in >> std::ws, line); i++) {
        if (ingestLine(line)) {
            added++;
        }
    }
    sortEntries();
    return added;
}

void LogSource::print(std::ostream& os) const {
    doPrint(os);
    os << ", " << ignoredLines_ << (ignoredLines_ == 1 ? " linie respinsa" : " linii respinse");
}

std::ostream& operator<<(std::ostream& os, const LogSource& source) {
    source.print(os);
    return os;
}

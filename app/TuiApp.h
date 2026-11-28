#pragma once

class Analyzer;

class TuiApp {
private:
    Analyzer& analyzer_;

public:
    explicit TuiApp(Analyzer& analyzer);
    void run();
};

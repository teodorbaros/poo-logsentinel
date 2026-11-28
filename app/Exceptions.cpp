#include "Exceptions.h"

LogSentinelError::LogSentinelError(const std::string& message)
    : std::runtime_error(message) {}

LogFileError::LogFileError(const std::string& message)
    : LogSentinelError("Eroare la fisier: " + message) {}

MalformedLineError::MalformedLineError(const std::string& message)
    : LogSentinelError("Linie de log gresita: " + message) {}

InvalidConfigError::InvalidConfigError(const std::string& message)
    : LogSentinelError("Configuratie invalida: " + message) {}

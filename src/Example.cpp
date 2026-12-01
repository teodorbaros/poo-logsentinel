#include "Example.h"

#include <algorithm>
#include <iostream>

#include "internal/Detail.h"   // not visible to app/ and tests/

namespace {
// no header declares this, so it is tested through the public interface, never directly
bool allowed(int value) {
    return value >= 0 && value <= Example::limit;
}
} // namespace

// an initial value outside [0, limit] is clamped into it, so no broken object is ever handed out
Example::Example(int initial) : value_(std::clamp(initial, 0, limit)) {}

int Example::value() const {
    return value_;
}

bool Example::add(int delta) {
    const int next = value_ + delta;
    if (!allowed(next)) {
        return false;
    }
    value_ = next;
    return true;
}

void Example::g() const {
    Detail d;
    d.g();
    std::cout << "value: " << value_ << "\n";
}

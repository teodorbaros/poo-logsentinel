// Main ships no test framework on purpose: plain assert / static_assert only.
// Full framework examples live on tests/gtest and tests/Boost-ext-ut branches.

// assert() disappears when NDEBUG is defined (Release, RelWithDebInfo): the
// binary would exit 0 having checked nothing, and CI would call that a pass.
// Keep the checks on in every build type.
#undef NDEBUG
#include <cassert>

#include "Example.h"      // the library under test; include/ comes from oop

static_assert(Example::limit > 0, "the invariant below assumes a positive limit");

// checked through the public interface only: the helper behind the invariant is
// file-local in src/Example.cpp and cannot even be named here
int main() {
    Example e;
    assert(e.value() == 0);

    bool accepted = e.add(7);
    assert(accepted && e.value() == 7);
    accepted = e.add(-7);
    assert(accepted && e.value() == 0);

    accepted = e.add(-1);
    assert(!accepted && "add() must refuse to go below 0");
    assert(e.value() == 0 && "a refused call leaves the object untouched");

    accepted = e.add(Example::limit + 1);
    assert(!accepted && "add() must refuse to go above limit");
    assert(e.value() == 0);

    const Example clamped{Example::limit + 1};
    assert(clamped.value() == Example::limit && "the constructor must not hand out a broken object either");

    return 0;
}

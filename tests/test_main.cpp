#include <iostream>

int RunAhoCorasickTests();
int RunCorrelatorTests();
int RunModAnalyzerTests();

int main() {
    int fails = 0;
    fails += RunAhoCorasickTests();
    fails += RunCorrelatorTests();
    fails += RunModAnalyzerTests();
    if (fails == 0) {
        std::cout << "[ALL TESTS PASSED]\n";
        return 0;
    }
    std::cerr << "[" << fails << " TEST(S) FAILED]\n";
    return 1;
}

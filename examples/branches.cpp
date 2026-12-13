#include <cstdio>

unsigned score(unsigned code) {
    using Digit = unsigned;
    typedef unsigned Points;
    Points total = 0U;
    while (unsigned rest = code) {
        const Digit digit = rest % 10u;
        code = rest / 10u;
        switch (digit) {
            case 0: case 1: total += 0b10u; break;
            case 2: total += 03u; [[fallthrough]];
            case 3: total += 0x4u; break;
            default:
                if (const unsigned twice = digit * 2u; twice >= 10u)
                    total += twice;
                else
                    total += digit;
                break;
        }
    }
    return total;
}

int main() {
    struct Entry { char key; unsigned value; };
    const Entry items[] = {{'A', 1'203u}, {'B', 456u}, {'C', 78u}};
    for (auto [label, number] : items)
        std::printf("%c=%u\n", label, score(number));
}

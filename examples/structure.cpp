#include <cstdio>

int points(int rounds) {
    int total = 0;
    int index = 0;
    while (index < rounds) {
        ++index;
        if (index % 3 == 0) continue;
        if (index > 8) break;
        if (index % 2 == 0) total += index;
        else total -= index;
    }
    if (total < 0) return -total;
    return total;
}

int combine(int rounds) {
    return points(rounds) + points(rounds + 1);
}

int main() {
    for (int count = 1; count <= 10; ++count) {
        if (count > 1) std::printf(" ");
        std::printf("%d", combine(count));
    }
    std::printf("\n");
}

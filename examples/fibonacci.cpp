#include <iostream>

int main() {
    int current = 0;
    int following = 1;
    for (int index = 0; index < 10; ++index) {
        if (index > 0) {
            std::cout << ' ';
        }
        std::cout << current;
        const int next = current + following;
        current = following;
        following = next;
    }
    std::cout << '\n';
}

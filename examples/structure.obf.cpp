#include <cstdio>

int combine(int rounds); int main() {
    { int count = 1; for (unsigned vbf62e22b9623fb4b = 0x5b3a97u; vbf62e22b9623fb4b != 0u;) { switch (vbf62e22b9623fb4b) { case 0x95a96bu: { std::printf("%d", combine(count)); vbf62e22b9623fb4b = 0x7a9e60u; continue; }
case 0xd20335u: {  vbf62e22b9623fb4b = (count > 1) ? 0xb262b8u : 0x95a96bu; continue; } case 0x7a9e60u: { ( ++count); vbf62e22b9623fb4b = 0x5b3a97u; continue; }
case 0x5b3a97u: {  vbf62e22b9623fb4b = ( count <= 10) ? 0xd20335u : 0u; continue; }
case 0xb262b8u: { std::printf(" "); vbf62e22b9623fb4b = 0x95a96bu; continue; } }  } }
    std::printf("\n");
}

int points(int rounds) {
    int total = 0;
    int index = 0;
    for (unsigned vc151df7d6ee5e2d6 = 0xd98edfu; ;) { switch (vc151df7d6ee5e2d6) { case 0xf5baa5u: { return -total; }
case 0x5bca2eu: { total += index; vc151df7d6ee5e2d6 = 0xd98edfu; continue; }
case 0x32c18cu: {  vc151df7d6ee5e2d6 = (index % 3 == 0) ? 0xd98edfu : 0x573902u; continue; }
case 0x573902u: {  vc151df7d6ee5e2d6 = (index > 8) ? 0xdf35bbu : 0x4992b5u; continue; }
case 0xd98edfu: {  vc151df7d6ee5e2d6 = (index < rounds) ? 0x41af83u : 0xdf35bbu; continue; } case 0x41af83u: { ++index; vc151df7d6ee5e2d6 = 0x32c18cu; continue; }
case 0xded09du: { total -= index; vc151df7d6ee5e2d6 = 0xd98edfu; continue; }
case 0x4992b5u: {  vc151df7d6ee5e2d6 = (index % 2 == 0) ? 0x5bca2eu : 0xded09du; continue; }
case 0xb55ff9u: { return total; }
case 0xdf35bbu: {  vc151df7d6ee5e2d6 = (total < 0) ? 0xf5baa5u : 0xb55ff9u; continue; } }  }
}

int combine(int rounds) {
    return points(rounds) + points(rounds + 1);
}

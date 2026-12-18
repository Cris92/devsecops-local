#include <stdio.h>
#include <string.h>
/* Both variants use the same bounded code; only compiler hardening differs. */
int main(int argc, char **argv) {
    char text[64];
    snprintf(text, sizeof(text), "%s", argc > 1 ? argv[1] : "demo");
    puts(text);
    return 0;
}

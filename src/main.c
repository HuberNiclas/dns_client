#include <stdio.h>
#include <stdlib.h>
#include "dnsnsget.h"

int main(int argc, char *argv[])
{
    if (argc != 3) {
        fprintf(stderr,
                "Usage: %s <hostname> <nameserver>\n",
                argv[0]);
        return EXIT_FAILURE;
    }

    return dnsnsget(argv[1], argv[2]);
}

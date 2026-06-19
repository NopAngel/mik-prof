#include <stdio.h>
#include <stdarg.h>

void 
printz(char* arg, char* fmt, ...) 
{
    printf("  %-10s ", arg);

    va_list args;
    va_start(args, fmt);

    vprintf(fmt, args);

    va_end(args);
}
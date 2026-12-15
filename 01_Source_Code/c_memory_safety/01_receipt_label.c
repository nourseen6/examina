/*
 * Lecture 4, exercise 1: stack buffer overflow (CWE-121, CWE-120).
 *
 * eXamina prints a receipt line "Receipt for <student name>". The name comes
 * from the user. The line buffer lives on the stack, next to the saved return
 * address of the function.
 *
 *   Vulnerable: strcpy + strcat copy until the end of the input, however long
 *               it is. 100 characters overwrite the stack past line[47]: the
 *               classic way to replace the return address and run code.
 *   Fixed:      the input length is checked first (strnlen never reads more
 *               than the limit), and snprintf writes at most sizeof line bytes
 *               and reports truncation.
 *
 * Build: make (see Makefile). Run: ./01_receipt_label "Sara Ahmed"
 */
#include <stdio.h>
#include <string.h>

#define NAME_MAX_LEN 32                     /* the same limit as the web form */

static int print_receipt(const char *name)
{
    char line[48];                          /* "Receipt for " (12) + 32 + NUL fits */

#ifdef FIXED
    size_t len = strnlen(name, NAME_MAX_LEN + 1);
    if (len > NAME_MAX_LEN) {
        fprintf(stderr, "rejected: name is longer than %d bytes\n", NAME_MAX_LEN);
        return 1;
    }
    int n = snprintf(line, sizeof line, "Receipt for %s", name);
    if (n < 0 || (size_t)n >= sizeof line) {
        fprintf(stderr, "rejected: receipt line would be cut\n");
        return 1;
    }
#else
    strcpy(line, "Receipt for ");
    strcat(line, name);                     /* BUG: no length check at all */
#endif

    puts(line);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s <student name>\n", argv[0]);
        return 2;
    }
    return print_receipt(argv[1]);
}

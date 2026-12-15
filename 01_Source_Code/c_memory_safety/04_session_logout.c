/*
 * Lecture 4, exercise 4: use after free (CWE-416).
 *
 * A tiny session manager runs a list of commands: login <name>, logout,
 * whoami, grade (staff only).
 *
 *   Vulnerable: logout frees the session but the pointer still points to it
 *               (a dangling pointer). whoami and grade then read freed memory.
 *               If the allocator reuses that memory for something the
 *               attacker controls, "role" can read as STAFF.
 *   Fixed:      logout frees AND sets the pointer to NULL (through a pointer
 *               to the pointer, so the caller's copy changes), and every use
 *               checks for NULL. The session is also wiped before free so no
 *               old data stays in memory.
 *
 * Run: ./04_session_logout login sara whoami logout whoami
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum role { STUDENT = 1, STAFF = 2 };

struct session {
    char user[16];
    int role;
};

static struct session *login(const char *name)
{
    struct session *s = calloc(1, sizeof *s);
    if (s == NULL)
        return NULL;
    snprintf(s->user, sizeof s->user, "%s", name);
    s->role = STUDENT;
    return s;
}

#ifdef FIXED
static void logout(struct session **s)
{
    if (*s == NULL)
        return;
    memset(*s, 0, sizeof **s);          /* no old data left behind */
    free(*s);
    *s = NULL;                          /* no dangling pointer */
}
#else
static void logout(struct session *s)
{
    free(s);                            /* BUG: the caller still holds s */
}
#endif

int main(int argc, char **argv)
{
    struct session *current = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "login") == 0 && i + 1 < argc) {
#ifdef FIXED
            logout(&current);
#endif
            current = login(argv[++i]);
            printf("signed in as %s\n", current ? current->user : "(failed)");
        } else if (strcmp(argv[i], "logout") == 0) {
#ifdef FIXED
            logout(&current);
#else
            logout(current);
#endif
            puts("signed out");
        } else if (strcmp(argv[i], "whoami") == 0) {
#ifdef FIXED
            if (current == NULL) {
                puts("not signed in");
                continue;
            }
#endif
            printf("you are %s (role %d)\n", current->user, current->role);
        } else if (strcmp(argv[i], "grade") == 0) {
#ifdef FIXED
            if (current == NULL || current->role != STAFF) {
                puts("refused: staff only");
                continue;
            }
#endif
            puts(current->role == STAFF ? "grades changed" : "refused: staff only");
        } else {
            fprintf(stderr, "unknown command: %s\n", argv[i]);
            return 2;
        }
    }
#ifdef FIXED
    logout(&current);
#endif
    return 0;
}

/*
 * Lecture 4, exercise 3: out-of-bounds read and memory disclosure
 * (CWE-125, CWE-129; the Heartbleed pattern, CVE-2014-0160).
 *
 * A student asks for question <index> and says how many characters of it
 * to return (<length>), like the Heartbleed request said how long its payload
 * was. The answer keys sit in another heap block close by.
 *
 *   Vulnerable: the index is checked only against the top (a negative index
 *               passes), and the length the client claims is trusted. Asking
 *               for 200 characters of a 40-character question reads past the
 *               block into neighbouring heap memory, which can include the
 *               answer key.
 *   Fixed:      0 <= index < count, and length <= the real size of the text,
 *               both checked before any memory is touched. The output buffer
 *               is zeroed, and every block is freed.
 *
 * Run: ./03_question_lookup 1 20    (normal)
 *      ./03_question_lookup 1 200   (over-read)
 *      ./03_question_lookup -1 10   (negative index)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define QUESTION_COUNT 3
#define MAX_REPLY 256

static const char *SOURCE[QUESTION_COUNT] = {
    "Which defense stops SQL injection?",
    "What does a unique salt protect against?",
    "Which header stops framing?",
};

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <question index> <length>\n", argv[0]);
        return 2;
    }

    char *questions[QUESTION_COUNT];
    size_t sizes[QUESTION_COUNT];
    for (int i = 0; i < QUESTION_COUNT; i++) {
        sizes[i] = strlen(SOURCE[i]);
        questions[i] = malloc(sizes[i] + 1);
        if (questions[i] == NULL)
            return 1;
        memcpy(questions[i], SOURCE[i], sizes[i] + 1);
    }
    char *answer_key = malloc(32);                   /* the secret next door */
    if (answer_key == NULL)
        return 1;
    snprintf(answer_key, 32, "KEY: 2,1,3");

    long index = strtol(argv[1], NULL, 10);
    long length = strtol(argv[2], NULL, 10);
    char reply[MAX_REPLY + 1];
    int status = 0;

#ifdef FIXED
    memset(reply, 0, sizeof reply);
    if (index < 0 || index >= QUESTION_COUNT) {
        fprintf(stderr, "rejected: question %ld does not exist\n", index);
        status = 1;
    } else if (length < 0 || (size_t)length > sizes[index]) {
        fprintf(stderr, "rejected: length %ld is more than the question has (%zu)\n", length, sizes[index]);
        status = 1;
    } else {
        memcpy(reply, questions[index], (size_t)length);
        reply[length] = '\0';
        printf("question %ld: %s\n", index, reply);
    }
#else
    if (index < QUESTION_COUNT && length <= MAX_REPLY) {   /* BUG: no lower bound, length trusted */
        memcpy(reply, questions[index], (size_t)length);
        reply[length] = '\0';
        printf("question %ld: ", index);
        fwrite(reply, 1, (size_t)length, stdout);           /* prints every byte read */
        putchar('\n');
    }
#endif

    for (int i = 0; i < QUESTION_COUNT; i++)
        free(questions[i]);
    free(answer_key);
    return status;
}

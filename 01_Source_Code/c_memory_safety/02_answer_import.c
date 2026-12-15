/*
 * Lecture 4, exercise 2: integer wraparound before malloc (CWE-190 -> CWE-122).
 *
 * An instructor imports N saved answers. The program allocates N records of
 * 16 bytes each, then fills them.
 *
 *   Vulnerable: the size is computed in 32 bits: count * 16. For
 *               count = 268435457 (0x10000001) the true size is 4 GiB + 16,
 *               which wraps around to just 16 bytes. malloc(16) succeeds, and
 *               the loop then writes far past the end of the heap block.
 *               Also: strtoul accepts "-1", "12abc" and silently clamps.
 *   Fixed:      the number is parsed strictly (digits only, range checked),
 *               a business limit is applied (an exam has at most 100
 *               questions per student, 10 000 students -> 1 000 000 answers),
 *               the multiplication is checked with __builtin_mul_overflow,
 *               calloc is used (it also checks the multiplication), and the
 *               memory is freed.
 *
 * Run: ./02_answer_import 3        (normal)
 *      ./02_answer_import 268435457 (attack)
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_ANSWERS 1000000u

struct answer {                 /* 16 bytes */
    uint32_t question_id;
    uint32_t option;
    uint64_t saved_at;
};

#ifdef FIXED
static int parse_count(const char *text, uint32_t *out)
{
    if (text[0] == '\0' || strspn(text, "0123456789") != strlen(text) || strlen(text) > 10)
        return -1;                                  /* digits only: no sign, no spaces, no junk */
    errno = 0;
    unsigned long value = strtoul(text, NULL, 10);
    if (errno == ERANGE || value == 0 || value > MAX_ANSWERS)
        return -1;
    *out = (uint32_t)value;
    return 0;
}
#endif

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s <number of answers>\n", argv[0]);
        return 2;
    }

#ifdef FIXED
    uint32_t count;
    if (parse_count(argv[1], &count) != 0) {
        fprintf(stderr, "rejected: count must be a whole number from 1 to %u\n", MAX_ANSWERS);
        return 1;
    }
    size_t bytes;
    if (__builtin_mul_overflow((size_t)count, sizeof(struct answer), &bytes)) {
        fprintf(stderr, "rejected: size overflow\n");
        return 1;
    }
    struct answer *answers = calloc(count, sizeof *answers);
#else
    uint32_t count = (uint32_t)strtoul(argv[1], NULL, 10);
    uint32_t bytes = count * (uint32_t)sizeof(struct answer);   /* BUG: wraps around */
    struct answer *answers = malloc(bytes);
#endif
    if (answers == NULL) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }

    for (uint32_t i = 0; i < count; i++) {          /* writes count records */
        answers[i].question_id = i + 1;
        answers[i].option = 1;
        answers[i].saved_at = 0;
    }
    printf("imported %u answers into %zu bytes\n", count, (size_t)bytes);
    free(answers);
    return 0;
}

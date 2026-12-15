# C memory-safety exercises (Lecture 4, Milestone 4)

eXamina is written in Python, which checks every array index and manages memory
itself, so buffer overflows cannot happen in our own code. The course asks
Python teams for a separate C exercise. Each program below is a small piece of
eXamina's logic written in C, first with the memory bug and then fixed. One
file holds both versions: `-DFIXED` switches to the fixed code, so the
difference is easy to read.

| # | Program | Bug class | CWE |
|---|---|---|---|
| 1 | `01_receipt_label.c` | Stack buffer overflow (`strcpy`/`strcat`) | CWE-121, CWE-120 |
| 2 | `02_answer_import.c` | Integer wraparound before `malloc`, then heap overflow | CWE-190, CWE-122 |
| 3 | `03_question_lookup.c` | Out-of-bounds read, memory disclosure (Heartbleed pattern) | CWE-125, CWE-129, CWE-200 |
| 4 | `04_session_logout.c` | Use after free (dangling pointer) | CWE-416 |

## How to run

On Linux or WSL with gcc and make:

```bash
make run          # builds every program 4 ways, then runs run_all.sh
```

Without a local gcc (how the evidence was produced, on Windows with Docker):

```bash
docker run --rm -v "$PWD/../..:/repo" -w /repo/01_Source_Code/c_memory_safety ubuntu:24.04 \
  bash -c "apt-get update -qq && apt-get install -y -qq gcc make libc6-dev >/dev/null && make run"
```

Every program is built four ways (see `Makefile`):

| Build | Flags | Purpose |
|---|---|---|
| `*_vuln_asan` | `-fsanitize=address,undefined -g -O1` | Shows exactly where the memory error happens |
| `*_fixed_asan` | same, plus `-DFIXED -Werror` | Must run with no ASan report and no leak |
| `*_vuln_hard` | `-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -pie -z relro -z now` | What a normal hardened release build does when attacked |
| `*_fixed_hard` | same, plus `-DFIXED -Werror` | The build we would ship |

`run_all.sh` runs 16 checks and saves the full output of each one in
`03_Security/evidence/c_memory_safety/`, with `SUMMARY.txt` listing PASS or FAIL.

## Analysis (Milestone 4)

### 1. Stack buffer overflow: `01_receipt_label.c`

**Unsafe operation.** `strcpy(line, "Receipt for "); strcat(line, name);` copies
the student name into `char line[48]` until the name's terminating zero,
however long the name is.

**Exploit.** `line` is on the stack, below the saved frame pointer and the
return address of `print_receipt`. A 100-byte name writes 64 bytes past the
end of `line`. An attacker who controls those bytes controls the return
address, so the function "returns" into code the attacker chose. The classic
case is shellcode or a ROP chain.

**What caught it.**
- ASan build: `stack-buffer-overflow ... WRITE` in `strcat`, with the exact frame and variable (`line`).
- Hardened build, no ASan: `_FORTIFY_SOURCE` replaces `strcat` with `__strcat_chk`, which knows the size of `line` and aborts with `*** buffer overflow detected ***` (exit 134) before the return address is used.

The hardened build stops the crash from becoming code execution. It does not
make the code correct: the program still dies, which is a denial of service.

**Fix.**
1. Check the length first with `strnlen(name, 33)`. It never reads more than 33 bytes, even if there is no terminator.
2. Refuse names over 32 bytes. This is the same limit as the web form.
3. Build the line with `snprintf(line, sizeof line, ...)`, which never writes past `sizeof line`, and check its return value for truncation.

### 2. Integer wraparound before `malloc`: `02_answer_import.c`

**Unsafe operation.** `uint32_t bytes = count * 16; malloc(bytes);` then a loop
writes `count` records.

**Exploit.** With `count = 268435457` (0x10000001), the true size is
4 294 967 312 bytes. In 32 bits this wraps to **16**. `malloc(16)` succeeds, and
the loop writes 268 million records into a 16-byte block. This is a heap
overflow the attacker can steer: it overwrites the allocator's metadata and
the objects next to the block. Also, `strtoul` accepts `-1` (it becomes
4294967295) and text like `12abc`.

**What caught it.** ASan: `heap-buffer-overflow ... WRITE of size 4`, on the
second record, with the 16-byte allocation shown.

**Fix.**
1. Parse strictly: digits only, at most 10, and check `ERANGE`.
2. Apply a business limit: 1 to 1 000 000 answers.
3. Check the multiplication with `__builtin_mul_overflow` in `size_t`.
4. Allocate with `calloc(count, size)`, which also checks the multiplication and zeroes the memory.
5. `free` at the end. LeakSanitizer confirms there is no leak.

The same rule is in the Python app. `int_in_range` and `BoundedIntConverter`
reject numbers outside the range SQLite can store (finding R2).

### 3. Out-of-bounds read and memory disclosure: `03_question_lookup.c`

**Unsafe operation.**
- `if (index < 3 && length <= 256) memcpy(reply, questions[index], length);`
- The index has no lower bound.
- The length is what the client says, not the real size of the question.

**Exploit.** This is the Heartbleed pattern: the request says how many bytes it
wants back, and the server believes it.
- `1 200` asks for 200 bytes of a 40-byte question. The plain build (no ASan) **printed the neighbouring heap blocks, including `KEY: 2,1,3`, the answer key**, with no crash and exit code 0. See `03-vuln-overread-plain.txt`. Nothing in the logs would show the leak.
- `-1 10` reads `questions[-1]`, memory before the array on the stack.

**What caught it.** ASan:
- `heap-buffer-overflow ... READ of size 200` for the over-read.
- `stack-buffer-overflow` (underflow) for index -1.

Hardening flags do not stop an over-read. Only a bounds check does.

**Fix.**
- Check both bounds first: `0 <= index < count` and `0 <= length <= size of that question`.
- Zero the reply buffer.
- Free every block.

The Python app does the same in the exam room: the question number must be in
`1..number of questions`, otherwise 404 and a `bounds_rejected` log entry.

### 4. Use after free: `04_session_logout.c`

**Unsafe operation.** `logout(s)` calls `free(s)` but the caller's pointer still
points to the freed block. `whoami` then reads `current->user` and
`current->role` from it.

**Exploit.** After `free`, the allocator gives the same memory to the next
allocation of that size. If the attacker can cause that allocation (for
example, a 20-byte string they choose), the "session" now holds their bytes.
The `role` field can read as STAFF, and `grade` is allowed. Use after free is
one of the most exploited bug classes in browsers.

**What caught it.** ASan: `heap-use-after-free ... READ`, showing where the
block was freed and where it was used again.

**Fix.**
1. `logout(struct session **s)` wipes the session (`memset`), frees it, and sets the caller's pointer to `NULL`.
2. Every use checks for `NULL` first: "not signed in" / "refused".
3. Logging in again first logs out the old session, so nothing leaks.

The Python app has the same idea at a higher level. Logout deletes the
session row on the server, and an old cookie no longer works (test TL6_15).

## Results

See `03_Security/evidence/c_memory_safety/SUMMARY.txt`:
- Every vulnerable build is caught by ASan, or by the fortify check in the hardened build.
- Every fixed build works on normal input.
- Every fixed build refuses the attack input cleanly, with exit code 1 and no sanitizer report.

## What the lab flags do, and do not do

| Protection | Stops | Does not stop |
|---|---|---|
| Stack canary (`-fstack-protector-strong`) | Return-address overwrite by a linear stack overflow (aborts) | Over-reads, heap overflows, use after free |
| `_FORTIFY_SOURCE=2` | `strcpy`/`memcpy`/`sprintf` into a buffer of known size | Buffers whose size the compiler cannot see (heap, our exercise 3) |
| PIE + ASLR | Jumping to a known address (addresses change each run) | The overflow itself; a leak like exercise 3 can reveal addresses |
| RELRO + `now` | Overwriting the GOT function table | Everything else |
| ASan (testing only, not in release) | Nearly every overflow, over-read and use after free, with the exact line | Nothing at release: it is too slow, and only covers paths that the tests run |

The real fix is always in the code: check the length, check the bounds, check
the arithmetic, and do not use memory after it is freed. The flags are a
safety net under that, not a replacement.

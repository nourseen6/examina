# Lecture 4: every exercise is built four ways.
#   *_vuln_asan   vulnerable code + AddressSanitizer: shows WHERE the memory error is
#   *_fixed_asan  fixed code + AddressSanitizer: must run clean (no error, no leak)
#   *_vuln_hard   vulnerable code + the hardening flags of the lab (no ASan):
#                 what a normal release build does when attacked
#   *_fixed_hard  fixed code + hardening flags: the build we would ship
# Needs gcc on Linux (WSL Ubuntu or the gcc Docker image). make run = build + run_all.sh

CC      ?= gcc
WARN     = -Wall -Wextra -Wformat=2 -Wformat-security
# -U_FORTIFY_SOURCE: Ubuntu gcc turns fortify on by default; off here so ASan itself is shown
ASAN     = -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -U_FORTIFY_SOURCE
HARDEN   = -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now

PROGRAMS = 01_receipt_label 02_answer_import 03_question_lookup 04_session_logout
BINS     = $(foreach p,$(PROGRAMS),build/$(p)_vuln_asan build/$(p)_fixed_asan build/$(p)_vuln_hard build/$(p)_fixed_hard)

all: $(BINS)

build:
	mkdir -p build

build/%_vuln_asan: %.c | build
	$(CC) $(WARN) $(ASAN) -o $@ $<
build/%_fixed_asan: %.c | build
	$(CC) $(WARN) -Werror $(ASAN) -DFIXED -o $@ $<
build/%_vuln_hard: %.c | build
	$(CC) $(WARN) $(HARDEN) -o $@ $<
build/%_fixed_hard: %.c | build
	$(CC) $(WARN) -Werror $(HARDEN) -DFIXED -o $@ $<

run: all
	./run_all.sh

clean:
	rm -rf build

.PHONY: all run clean

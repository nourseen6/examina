#!/usr/bin/env bash
# Runs every exercise with a normal input and an attack input, saves the full
# output as evidence, and checks the expected result (tests T4-4 to T4-7):
#   vulnerable + attack -> AddressSanitizer reports the error
#   fixed + normal      -> works, no ASan report, no leak
#   fixed + attack      -> refused cleanly (exit 1), no ASan report
set -u
cd "$(dirname "$0")"
OUT=../../03_Security/evidence/c_memory_safety
mkdir -p "$OUT"
export ASAN_OPTIONS=detect_leaks=1:abort_on_error=0
pass=0; fail=0

# check <name> <binary> <expect: asan|ok|rejected|aborted> <args...>
check() {
    local name=$1 bin=$2 expect=$3; shift 3
    local file="$OUT/$name.txt"
    { echo "\$ ./$bin $*"; echo; } > "$file"
    ./build/$bin "$@" >> "$file" 2>&1
    local code=$?
    echo >> "$file"; echo "exit code: $code" >> "$file"
    local ok=0
    case $expect in
        asan)     grep -q "ERROR: AddressSanitizer" "$file" && ok=1 ;;
        ok)       [ $code -eq 0 ] && ! grep -q "Sanitizer" "$file" && ok=1 ;;
        rejected) [ $code -eq 1 ] && grep -q "rejected\|refused\|not signed in" "$file" && ! grep -q "Sanitizer" "$file" && ok=1 ;;
        aborted)  [ $code -ge 128 ] && ok=1 ;;
    esac
    if [ $ok -eq 1 ]; then pass=$((pass+1)); r=PASS; else fail=$((fail+1)); r=FAIL; fi
    printf '%-4s %-36s expected %-8s exit %s\n' "$r" "$name" "$expect" "$code" | tee -a "$OUT/SUMMARY.txt"
}

LONG=$(printf 'A%.0s' $(seq 1 100))
{ echo "C memory-safety exercises, $(date -u '+%Y-%m-%d %H:%M:%S') UTC"; gcc --version | head -1; echo; } > "$OUT/SUMMARY.txt"

check 01-vuln-attack-asan      01_receipt_label_vuln_asan   asan     "$LONG"
check 01-vuln-attack-hardened  01_receipt_label_vuln_hard   aborted  "$LONG"
check 01-fixed-normal          01_receipt_label_fixed_asan  ok       "Sara Ahmed"
check 01-fixed-attack          01_receipt_label_fixed_asan  rejected "$LONG"

check 02-vuln-attack-asan      02_answer_import_vuln_asan   asan     268435457
check 02-fixed-normal          02_answer_import_fixed_asan  ok       3
check 02-fixed-attack          02_answer_import_fixed_asan  rejected 268435457
check 02-fixed-negative        02_answer_import_fixed_asan  rejected -1

check 03-vuln-overread-asan    03_question_lookup_vuln_asan asan     1 200
check 03-vuln-negative-asan    03_question_lookup_vuln_asan asan     -1 10
check 03-vuln-overread-plain   03_question_lookup_vuln_hard ok       1 200
check 03-fixed-normal          03_question_lookup_fixed_asan ok      1 20
check 03-fixed-overread        03_question_lookup_fixed_asan rejected 1 200
check 03-fixed-negative        03_question_lookup_fixed_asan rejected -1 10

check 04-vuln-uaf-asan         04_session_logout_vuln_asan  asan     login sara logout whoami
check 04-fixed-normal          04_session_logout_fixed_asan ok       login sara whoami logout whoami grade

echo | tee -a "$OUT/SUMMARY.txt"
echo "passed $pass, failed $fail" | tee -a "$OUT/SUMMARY.txt"
[ $fail -eq 0 ]

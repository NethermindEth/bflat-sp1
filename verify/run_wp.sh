#!/usr/bin/env bash
# Deductive proof of the ACSL contracts of the sources in verify/files.txt (Frama-C WP).
#
# Each file goes through WP with RTE guards, as a whole translation unit, for the target build/build.sh compiles
# it for: rv64im/lp64 (machdep_rv64.yaml). The run fails unless every goal of every file is proved. Where the
# guest calls an SP1 precompile (an ecall), Frama-C sees a declaration, as the host build of the tests does, whose
# contract states what the precompile reads and writes and which operands it accepts: the proofs assume that
# contract, and prove that every call meets it.
#
# A file can give WP extra options in verify/<name>.opts, <name> being the file's base name (one option per line,
# # comments).
#
# Usage: verify/run_wp.sh [file...]   (files as verify/files.txt lists them, e.g. modexp/modexp)
#   FRAMAC=<frama-c binary>        (default: frama-c)
#   WP_TIMEOUT=<seconds per goal>  (default: 30)
#
# Locally (needs docker):
#   docker run --rm -v "$PWD":/w -w /w framac/frama-c:30.0 verify/run_wp.sh

set -uo pipefail

TOP="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "${TOP}"

FRAMAC="${FRAMAC:-frama-c}"
WP_TIMEOUT="${WP_TIMEOUT:-30}"
NPROC="$(nproc 2>/dev/null || echo 4)"

command -v "${FRAMAC}" > /dev/null 2>&1 || {
	echo "error: frama-c not found (use the framac/frama-c docker image)" >&2
	exit 1
}

# Z3, which the image ships, settles some bit-level goals (equal's xor) that Alt-Ergo does not. Why3 registers it
# in the user's configuration, which the image does not have yet.
PROVERS=alt-ergo
if command -v why3 > /dev/null 2>&1 && command -v z3 > /dev/null 2>&1 ; then
	why3 config detect > /dev/null 2>&1 && PROVERS=alt-ergo,z3
fi

fail=0
printf "%-22s %10s  %s\n" file proved status
while read -r f ; do
	case "${f}" in ''|'#'*) continue ;; esac
	if [ $# -gt 0 ] && ! printf '%s\n' "$@" | grep -qx "${f}" ; then
		continue
	fi
	opts=""
	if [ -f "verify/$(basename "${f}").opts" ] ; then
		opts=$(grep -v '^[[:space:]]*#' "verify/$(basename "${f}").opts" | tr '\n' ' ')
	fi
	# -CC keeps the annotations inside macro bodies; bitrange settles the bounds of masked indices and shifts,
	# which the provers alone do not find.
	# shellcheck disable=SC2086 # the options are words on purpose
	out=$("${FRAMAC}" -machdep verify/machdep_rv64.yaml -cpp-extra-args="-CC -Isrc" \
		-wp -wp-rte -wp-timeout "${WP_TIMEOUT}" -wp-par "${NPROC}" -wp-no-warn-memory-model -wp-prover "${PROVERS}" \
		-wp-auto wp:bitrange,wp:bitshift,wp:split ${opts} "src/${f}.c" 2>&1)
	rc=$?

	proved=$(echo "${out}" \
		| sed -n 's/.*Proved goals:[[:space:]]*\([0-9][0-9]*\)[[:space:]]*\/[[:space:]]*\([0-9][0-9]*\).*/\1 \2/p' \
		| tail -1)
	ok=${proved%% *}
	total=${proved##* }

	if [ "${rc}" -ne 0 ] || [ -z "${proved}" ] || [ "${ok}" != "${total}" ] || [ "${total}" = "0" ] ; then
		printf "%-22s %10s  FAILED\n" "${f}" "${ok:-?}/${total:-?}"
		echo "${out}" | grep -E "\[(Timeout|Unknown|Failed)\]|[Ee]rror|aborted" | head -${WP_SHOW:-20} | sed 's/^/    /'
		fail=1
	else
		printf "%-22s %10s  ok\n" "${f}" "${ok}/${total}"
	fi
done < verify/files.txt

exit "${fail}"

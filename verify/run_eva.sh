#!/usr/bin/env bash
# Abstract interpretation (Frama-C Eva) of the harnesses in verify/eva/, for the accelerators WP does not cover: the
# elliptic-curve code (bn254/g1.c, secp256k1/ecrecover.c, the pairings of pairing/). A harness calls its entry points
# (functions eva_*) on every input in a range, an analysis each, run in parallel. The run fails unless each reports
# no alarm and no unproved annotation, and every statement is reached by one of them (verify/eva/unreached, a
# Frama-C plug-in, lists the places each analysis reaches), but for the lines verify/eva/<harness>.unreached names,
# as "<file>: <the line, trimmed>" or "<file>: function <name>", each with the reason in a comment above it.
#
# The postconditions and loop invariants of common/u256.h are WP's, which Eva leaves unknown without failing the run:
# verify/run_wp.sh proves them, but for those of bit_length and wnaf (verify/modexp.opts), whose callers Eva covers.
#
# The precompiles are calls with contracts (common/u256.h, secp256k1/secp256k1_ops.h), and the host side of the
# secp256k1 hooks is modelled by the harness.
#
# Usage: verify/run_eva.sh [harness...]
#   FRAMAC=<frama-c binary>  (default: frama-c)
#   JOBS=<parallel analyses> (default: the processor count)
#   ENTRIES=<regex>          only the entry points it matches, and no check of coverage (to look into one)
#
# Locally (needs docker):
#   docker run --rm -v "$PWD":/w -w /w framac/frama-c:30.0 verify/run_eva.sh

set -uo pipefail

TOP="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "${TOP}"

FRAMAC="${FRAMAC:-frama-c}"
JOBS="${JOBS:-$(nproc 2> /dev/null || echo 2)}"

# <harness in verify/eva/> <platforms>
HARNESSES="
g1 sp1
ecrecover sp1
bn254_pairing sp1
kzg sp1
"

# The sources besides the harness and the options of its analyses.
harness_setup() {
	sources=()
	# Loops of a constant count of at most 300 unrolled (the digits of a scalar, the steps of a Miller loop, the
	# tables of multiples), and the states of a call kept apart by its result.
	options=(-eva-precision 1 -eva-auto-loop-unroll 300 -eva-split-return auto -eva-split-limit 1000 -eva-domains octagon)
}

# Options of one entry point, after those of its harness.
entry_options() {
	:
}
export -f entry_options

command -v "${FRAMAC}" > /dev/null 2>&1 || {
	echo "error: frama-c not found (use the framac/frama-c docker image)" >&2
	exit 1
}

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT

# The plug-in, built where the sources are left untouched.
plugin=""
build_plugin() {
	[ -n "${plugin}" ] && return 0
	cp -r verify/eva/unreached "${work}/unreached"
	if ! (cd "${work}/unreached" && dune build ./unreached.cmxs 2>&1) ; then
		echo "error: cannot build verify/eva/unreached" >&2
		return 1
	fi
	plugin="${work}/unreached/_build/default/unreached.cmxs"
}

# Runs one analysis into <log>; <main> is the entry point, or "" for main.
analyse() {
	local log=$1 main=$2 def=$3 h=$4
	shift 4
	local args=(-machdep verify/machdep_rv64.yaml -cpp-extra-args="-CC -Isrc" -eva "$@")
	[ -n "${main}" ] && args+=(-main "${main}" -load-module "${plugin}" $(entry_options "${main}"))
	"${FRAMAC}" "${args[@]}" "verify/eva/${h}.c" > "${log}" 2>&1
	echo $? > "${log}.rc"
}
export -f analyse
export FRAMAC

# Whether the analysis of <log> passed: no error, alarm, unproved annotation or degeneration. With <coverage>, also
# every statement reached.
passed() {
	local log=$1 coverage=$2
	[ "$(cat "${log}.rc")" -eq 0 ] && grep -q "^  0 alarms generated" "${log}" &&
		! unproved "${log}" && ! grep -qE "status invalid|degeneration" "${log}" &&
		{ [ -z "${coverage}" ] || grep -qE "statements reached \(out of [0-9]+\): 100% coverage" "${log}"; }
}

# The annotations an analysis leaves unknown, but for the postconditions and loop invariants of common/u256.h, which
# WP proves.
unproved() {
	awk '/^\[eva:alarm\]/ { loc = $2 } /status unknown/ { if (!(loc ~ /^src\/common\/u256.h:/ && /postcondition|loop invariant/)) bad = 1 }
		END { exit !bad }' "$1"
}

report() {
	grep -E "eva:alarm|alarms generated|coverage|status (unknown|invalid)|degeneration|[Ee]rror" "$1" |
		head -20 | sed 's/^/    /'
}

# One analysis: of entry point <main> ("" for main) of harness <h> on platform <p>, into <log>.
job() {
	local log=$1 h=$2 p=$3 main=$4 def
	def=""
	harness_setup "${h}" "${p}"
	analyse "${log}" "${main}" "${def}" "${h}" "${options[@]}" "${sources[@]}"
}
export -f job harness_setup

# The harnesses and platforms asked for, each with its entry points.
runs=()
while read -r h platforms ; do
	[ -n "${h}" ] || continue
	if [ $# -gt 0 ] && ! printf '%s\n' "$@" | grep -qx "${h}" ; then
		continue
	fi
	entries=$(grep -oE "^void eva_[a-z0-9_]+\(void\)" "verify/eva/${h}.c" | sed 's/^void //; s/(void)$//')
	if [ -n "${ENTRIES:-}" ] ; then
		[ -n "${entries}" ] || continue
		entries=$(echo "${entries}" | grep -E "${ENTRIES}") || continue
	fi
	for p in ${platforms//,/ } ; do
		if [ -n "${PLATFORMS:-}" ] && ! echo ",${PLATFORMS}," | grep -q ",${p}," ; then
			continue
		fi
		runs+=("${h} ${p} $(echo ${entries})")
	done
done <<< "${HARNESSES}"

# Every analysis of every run at once, JOBS at a time, the longest (an MSM, the pairings) first.
fail=0
for r in "${runs[@]}" ; do
	set -- ${r}
	[ $# -gt 2 ] && { build_plugin || exit 1; }
done
export plugin
for r in "${runs[@]}" ; do
	set -- ${r}
	h=$1 p=$2
	shift 2
	mkdir -p "${work}/${h}.${p}"
	if [ $# -eq 0 ] ; then
		printf '%s %s %s %s\n' 1 "${work}/${h}.${p}/main.log" "${h}" "${p}"
	fi
	for e in "$@" ; do
		case "${e}" in
			*verify_batch*|*pairing*|*kzg*) w=0 ;;
			*) w=1 ;;
		esac
		printf '%s %s %s %s %s\n' "${w}" "${work}/${h}.${p}/${e}.log" "${h}" "${p}" "${e}"
	done
done | sort -s -k1,1 | cut -d' ' -f2- |
	xargs -P "${JOBS}" -L 1 bash -c 'job "$0" "$1" "$2" "${3:-}"' 2> /dev/null

printf "%-12s %-10s %-32s %s\n" harness platform entry status
for r in "${runs[@]}" ; do
	set -- ${r}
	h=$1 p=$2
	shift 2
	if [ $# -eq 0 ] ; then
		log="${work}/${h}.${p}/main.log"
		if passed "${log}" coverage ; then
			printf "%-12s %-10s %-32s ok\n" "${h}" "${p}" main
		else
			printf "%-12s %-10s %-32s FAILED\n" "${h}" "${p}" main
			report "${log}"
			fail=1
		fi
		continue
	fi
	for e in "$@" ; do
		log="${work}/${h}.${p}/${e}.log"
		if passed "${log}" "" ; then
			printf "%-12s %-10s %-32s ok\n" "${h}" "${p}" "${e}"
		else
			printf "%-12s %-10s %-32s FAILED\n" "${h}" "${p}" "${e}"
			report "${log}"
			fail=1
		fi
	done
	[ -n "${ENTRIES:-}" ] && continue
	# The places of statements in src/ that no entry point reaches, but for the lines verify/eva/<harness>.unreached
	# names, each with the reason no input of the harness gets there.
	allowed="verify/eva/${h}.unreached"
	unreached=$(cat "${work}/${h}.${p}"/*.log | grep "^STMT [a-z]* src/" |
		awk '$2 == "reached" { r[$3] = 1 } { all[$3] = $4 } END { for (l in all) if (!(l in r)) print l, all[l] }' |
		sort -t: -k1,1 -k2,2n -k3,3n |
		while read -r place fn ; do
			f=${place%%:*} rest=${place#*:}
			l=${rest%%:*}
			text=$(sed -n "${l}p" "${f}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
			[ -f "${allowed}" ] && grep -qxF -e "${f}: ${text}" -e "${f}: function ${fn}" "${allowed}" && continue
			echo "${place} (${fn}): ${text}"
		done)
	if [ -n "${unreached}" ] ; then
		printf "%-12s %-10s %-32s FAILED\n" "${h}" "${p}" "(coverage)"
		echo "${unreached}" | sed 's/^/    unreached: /'
		fail=1
	else
		printf "%-12s %-10s %-32s ok\n" "${h}" "${p}" "(coverage)"
	fi
done

exit "${fail}"

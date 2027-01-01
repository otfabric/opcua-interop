#!/usr/bin/env bash
# Reference-stack self-test: every client adapter against every server adapter.
#
# Usage: interop.sh <adapter> [<adapter> ...]      e.g. interop.sh open62541 milo
#
# For each pairing, each case of tests/cases.tsv: the result document must match
# the expectation of the case. OPC UA servers differ in what they may answer
# (browse results, endpoint lists), so the documents of two pairings are not
# compared with each other, as they are in modbus-interop and iec104-interop.
# Then codec documents across stacks (tests/codec-cases.tsv), secured channels
# (tests/secure-cases.tsv) and the scenarios of scripts/features.sh.
#
# When an adapter declares upstream.independentEngine false, only the pairings
# with it run: an own stack against the references, not the references again.
#
# tests/known-bugs.tsv lists deviations of specific upstream versions; a document
# with the signature of one is counted as a known deviation instead of a failure.
#
# Every outcome goes to results.json (interop-result-v1): in REPORT_DIR when it
# is set. A run with no pass, or with a known deviation that no longer reproduces,
# fails.
#
# This tests the reference adapters against each other. It says nothing about
# any library that consumes the images.
#
# Environment: REGISTRY, VERSION (image tag, default dev), VERBOSE=1,
#              REPORT_DIR (keeps every result document when set).

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib.sh
source "${SCRIPT_DIR}/lib.sh"
# shellcheck source=scripts/features.sh
source "${SCRIPT_DIR}/features.sh"

[[ $# -ge 1 ]] || { echo "usage: interop.sh <adapter> [<adapter> ...]" >&2; exit 2; }
ADAPTERS=("$@")
SUITE=cross
require_tools
WORK=$(mktemp -d)
trap 'results_abort; rm -rf "${WORK}"; cleanup' EXIT
results_open interop "${REPORT_DIR:-${WORK}}" "VERSION=${VERSION} scripts/interop.sh $*"
network_up
load_caps "${ADAPTERS[@]}" || { finish; exit 1; }
load_known_bugs "${ADAPTERS[@]}"

FOCUS=""
for adapter in "${ADAPTERS[@]}"; do
    if is_own "${adapter}"; then FOCUS="${FOCUS} ${adapter}"; fi
done

# in_scope <client> <server>
in_scope() {
    [[ -z "${FOCUS}" ]] && return 0
    [[ " ${FOCUS} " == *" $1 "* || " ${FOCUS} " == *" $2 "* ]] || return 1
    # A GDS image (dotnet-gds) serves no fixture: only run_gds_pull below is for it.
    has_cap "$1" client read && has_cap "$2" client read
}

# with_focus <client> <server>: an own stack is one of the two.
with_focus() { [[ " ${FOCUS} " == *" $1 "* || " ${FOCUS} " == *" $2 "* ]]; }

# named <adapter>: it is among the adapters of this run.
named() { [[ " ${ADAPTERS[*]} " == *" $1 "* ]]; }

log "adapters: ${ADAPTERS[*]} (${VERSION})"
for server in "${ADAPTERS[@]}"; do
    name="srv-${server}-${RUN_ID}"
    started=""
    for client in "${ADAPTERS[@]}"; do
        in_scope "${client}" "${server}" || continue
        has_role "${server}" server || continue
        if [[ -z "${started}" ]]; then
            server_up "${name}" "${server}" || { finish; exit 1; }
            started=1
        fi
        log "${client} -> ${server}"
        run_cases "${client}" "${server}" "$(url_of "${name}")"
    done
    [[ -z "${started}" ]] || stop_server "${name}"
done

for enc in "${ADAPTERS[@]}"; do
    for dec in "${ADAPTERS[@]}"; do
        in_scope "${enc}" "${dec}" || continue
        has_cap "${enc}" client codec && has_cap "${dec}" client codec || continue
        run_codec "${enc}" "${dec}"
    done
done

run_secure_cases in_scope "${ADAPTERS[@]}"

if [[ -n "${FOCUS}" ]]; then
    for client in "${ADAPTERS[@]}"; do
        for server in "${ADAPTERS[@]}"; do
            in_scope "${client}" "${server}" || continue
            if has_cap "${client}" client reverse-listen && has_cap "${server}" server reverse-connect; then run_reverse "${client}" "${server}"; fi
            if has_cap "${client}" client transport-wss && has_cap "${server}" server transport-wss; then run_transports "${client}" "${server}"; fi
            if has_cap "${client}" client push && has_cap "${server}" server push-management; then run_push "${client}" "${server}"; fi
            if has_cap "${client}" client verify-server-endpoints; then run_verify_endpoints "${client}" "${server}"; fi
        done
    done
    for client in "${ADAPTERS[@]}"; do
        for server in "${ADAPTERS[@]}"; do
            with_focus "${client}" "${server}" || continue
            if has_cap "${client}" client gds-pull && has_cap "${server}" server gds-pull; then run_gds_pull "${client}" "${server}"; fi
        done
    done
    for adapter in ${FOCUS}; do
        if has_cap "${adapter}" client codec; then run_codec_literals "${adapter}"; fi
    done
fi

# Every client of the run (with an own stack: that one) against a server without a None endpoint.
if named open62541; then
    no_none=()
    for client in "${ADAPTERS[@]}"; do
        in_scope "${client}" open62541 && has_cap "${client}" client read || continue
        no_none+=("${client}")
    done
    [[ ${#no_none[@]} -eq 0 ]] || run_no_none open62541 "${no_none[@]}"
fi

if [[ -z "${FOCUS}" ]]; then
    if named open62541 && named milo; then run_lds_features open62541 milo; fi
    if named dotnet && named open62541; then run_chain dotnet open62541; fi
    # The endpoint check of a client that declares it (UA-.NETStandard 2.0.4) against every
    # reference server of the run (itself in smoke.sh).
    for client in "${ADAPTERS[@]}"; do
        has_cap "${client}" client verify-server-endpoints || continue
        for server in "${ADAPTERS[@]}"; do
            [[ "${server}" != "${client}" ]] && has_role "${server}" server && has_cap "${server}" client read || continue
            run_verify_endpoints "${client}" "${server}"
        done
    done
    if named asyncua && named open62541; then run_register_with asyncua open62541; fi
    if named o6-python && named open62541; then run_register_with o6-python open62541; fi
    # asyncua's server reverse connect (asyncua 3.0.1) between independent stacks:
    # the open62541 client listens, the asyncua server dials it.
    if named open62541 && named asyncua && has_cap open62541 client reverse-listen && has_cap asyncua server reverse-connect; then
        run_reverse open62541 asyncua
    fi
fi

finish
status=$?
trap 'rm -rf "${WORK}"; cleanup' EXIT
exit "${status}"

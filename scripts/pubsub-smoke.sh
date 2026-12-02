#!/usr/bin/env bash
# PubSub (OPC UA Part 14) smoke test of an adapter image.
#
# Usage:
#   pubsub-smoke.sh <adapter> [scenario ...]
#
# Scenarios (default: all but discovery and reader-status, the open62541 set; `make pubsub` runs
# this set for open62541 and the UA-.NETStandard set for dotnet):
#   codec          UADP / JSON NetworkMessage encode → decode round trips (no transport)
#   udp-unicast    UADP over opc.udp:// unicast, container → container
#   udp-multicast  UADP over opc.udp:// multicast (224.0.0.22), container → container
#   mqtt-uadp      UADP over MQTT through Eclipse Mosquitto
#   mqtt-json      JSON over MQTT through Eclipse Mosquitto
#   mqtt-late-broker  the publisher starts before the broker answers and must
#                  recover from Error
#   udp-secure     UADP unicast, SignAndEncrypt (PubSub-Aes256-CTR), static keys
#   sks            the publisher is the Security Key Service, the subscriber pulls
#                  its keys with GetSecurityKeys (SignAndEncrypt), UADP SignAndEncrypt
#   sks-push       the subscriber starts without keys; SetSecurityKeys pushes them
#   infomodel      PubSub information model methods: GetSecurityKeys,
#                  AddSecurityGroup, AddConnection / RemoveConnection, Disable / Enable
#   discovery      UADP discovery: `client pubsub-discover` probes the multicast
#                  publisher for DataSetMetaData and DataSetWriterConfiguration
#                  (adapters whose capabilities declare pubsub.discovery)
#   codec-cross    the codec documents of <adapter> decoded by PUBLISHER_ADAPTER,
#                  and the reverse
#   delta-frames   the unicast pair, one KeyFrame in 1000: fresh values can only
#                  arrive in DeltaFrames, and a listener sees them on the wire
#                  (pubsub.dataSetMessageTypes)
#   mqtt-v5        the mqtt-uadp pair over MQTT 5.0 (pubsub.mqttVersions); the broker's
#                  log says what connected
#   sign           the udp-secure pair with SecurityMode Sign
#   aes128         the udp-secure pair with PubSub-Aes128-CTR
#   datavalue, rawdata  the unicast pair with this field encoding; with DataValue every
#                  field on the wire carries the SourceTimestamp and ServerTimestamp
#                  that the DataSetFieldContentMask selects
#   chunking       the unicast pair with messages larger than MaxNetworkMessageSize
#   reader-status  the Status / State of the subscriber's DataSetReader with a
#                  MessageReceiveTimeout: Operational while the publisher runs, Error
#                  without it, Operational when it is back (pubsub.componentStatus; not
#                  open62541, whose reader stays in Error)
#
# Across stacks: PUBLISHER_ADAPTER and SUBSCRIBER_ADAPTER replace the adapter in that
# role, CLIENT_ADAPTER the adapter whose `client` runs the checks. Unset, a scenario is
# about the one adapter.
#
# Every transport scenario starts a subscriber and a publisher container (the
# configurations in fixtures/pubsub/) on a dedicated Docker network, writes
# fresh values into the publisher's PubSub.* variables with `client write` and
# checks with `client read` that the subscriber's TargetVariables follow
# (Dynamic.Counter is published into the subscriber's PubSub.Int64).
#
# Exit codes: 0 all checks passed, 1 one or more failed or none passed.
#
# Environment: REGISTRY, VERSION (image tag, default dev), REPORT_DIR, MOSQUITTO_IMAGE,
#              PUBLISHER_ADAPTER, SUBSCRIBER_ADAPTER, CLIENT_ADAPTER.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
EXAMPLES="${REPO_ROOT}/fixtures/pubsub"
ADAPTER="${1:?Usage: pubsub-smoke.sh <adapter> [scenario ...]}"
shift
SCENARIOS=("$@")
if [[ ${#SCENARIOS[@]} -eq 0 ]]; then
    SCENARIOS=(codec udp-unicast udp-multicast mqtt-uadp mqtt-json mqtt-late-broker udp-secure sks sks-push infomodel datavalue)
fi

# Eclipse Mosquitto 2.0.22 (multi-arch index digest), see docs/CAPABILITIES.md "MQTT broker"
MOSQUITTO_IMAGE="${MOSQUITTO_IMAGE:-eclipse-mosquitto:2.0.22@sha256:81a6193ae693942a3231cd3ac52875b02b7e3a19da671b2fb4b55cc874c5b279}"

FOLLOW_TIMEOUT=20

# shellcheck source=scripts/lib.sh
source "${SCRIPT_DIR}/lib.sh"
IMG="$(image_of "${ADAPTER}")"
PUB_IMG="$(image_of "${PUBLISHER_ADAPTER:-${ADAPTER}}")"
SUB_IMG="$(image_of "${SUBSCRIBER_ADAPTER:-${ADAPTER}}")"
CLIENT_IMG="$(image_of "${CLIENT_ADAPTER:-${ADAPTER}}")"
# What a result is called across stacks: the same scenario runs once per pairing.
PAIRING=""
[[ -z "${PUBLISHER_ADAPTER:-}" ]] || PAIRING+=".from-${PUBLISHER_ADAPTER}"
[[ -z "${SUBSCRIBER_ADAPTER:-}" ]] || PAIRING+=".to-${SUBSCRIBER_ADAPTER}"
[[ -z "${CLIENT_ADAPTER:-}" ]] || PAIRING+=".by-${CLIENT_ADAPTER}"
SUITE=pubsub
require_tools
WORK=$(mktemp -d)
results_open "pubsub-${ADAPTER}${PAIRING}" "${REPORT_DIR:-${WORK}}" "VERSION=${VERSION} PUBLISHER_ADAPTER=${PUBLISHER_ADAPTER:-} SUBSCRIBER_ADAPTER=${SUBSCRIBER_ADAPTER:-} CLIENT_ADAPTER=${CLIENT_ADAPTER:-} scripts/pubsub-smoke.sh ${ADAPTER} ${SCENARIOS[*]}"
load_caps "${ADAPTER}" ${PUBLISHER_ADAPTER:+"${PUBLISHER_ADAPTER}"} ${SUBSCRIBER_ADAPTER:+"${SUBSCRIBER_ADAPTER}"} ${CLIENT_ADAPTER:+"${CLIENT_ADAPTER}"}
load_known_bugs "${ADAPTER}" ${PUBLISHER_ADAPTER:+"${PUBLISHER_ADAPTER}"}
# A scenario here is about the one adapter, publisher and subscriber alike.
RESULT_SUBJECT="${ADAPTER}"

NET="pubsub-smoke-$$"
TMP=""
DERIVED=""
OWN_FIXTURE=""
CONTAINERS=()

cleanup() {
    local c
    for c in ${CONTAINERS[@]+"${CONTAINERS[@]}"}; do docker rm -f "${c}" &>/dev/null || true; done
    docker network rm "${NET}" &>/dev/null || true
    if [[ -n "${TMP}" ]]; then rm -rf "${TMP}"; fi
    if [[ -n "${DERIVED:-}" ]]; then rm -rf "${DERIVED}"; fi
    if [[ -n "${OWN_FIXTURE}" ]]; then rm -rf "${OWN_FIXTURE}"; fi
    results_abort
    rm -rf "${WORK}"
}
trap cleanup EXIT

docker network create "${NET}" >/dev/null

# client <args...>: adapter client on the smoke network (stdout: the JSON envelope)
client() {
    local raw rc=0
    raw=$(docker run --rm --network "${NET}" ${TMP:+-v "${TMP}/pki:/pki"} "${CLIENT_IMG}" client "$@" 2>/dev/null) || rc=$?
    printf '%s\n' "${raw}" | grep -m1 '^{' || printf '%s\n' "${raw}"
    return ${rc}
}

expect() {
    local label="$1" filter="$2" output="$3"
    if echo "${output}" | jq -e "${filter}" >/dev/null 2>&1; then
        ok "${label}"
    else
        fail "${label}: ${output}"
    fi
}

prepare_pki() {
    [[ -n "${TMP}" ]] && return
    local pki="${OPCUA_INTEROP_PKI_DIR:-${REPO_ROOT}/certs/test-pki}"
    if [[ ! -f "${pki}/ca/ca.crt" ]]; then
        log "Generating test PKI..."
        "${REPO_ROOT}/certs/generate.sh" >/dev/null 2>&1
    fi
    TMP=$(mktemp -d "${TMPDIR:-/tmp}/opcua-interop-pubsub.XXXXXX")
    cp -R "${pki}" "${TMP}/pki"
    chmod -R a+rwX "${TMP}"
}

# The user of the PubSub configuration and SKS Methods on an own server, which grants
# their Call by the RolePermissions of the standard NodeSet: AddConnection and
# RemoveConnection to ConfigureAdmin, AddSecurityGroup to SecurityKeyServerAdmin,
# SetSecurityKeys to SecurityKeyServerAdmin and SecurityKeyServerPush (the SKS roles of
# OPC 10000-14 §8.8); Enable and Disable, which have none there, get those of
# AddConnection. "The Client shall be authorized to modify the configuration" (§8.5.2,
# §9.1.10.2, §9.1.10.3; "should", §9.1.3.4, §9.1.3.5).
PUBSUB_ADMIN_USER=pubsub-admin
PUBSUB_ADMIN_PASSWORD=pubsub-admin-password
PUBSUB_ADMIN_ROLES='["AuthenticatedUser", "ConfigureAdmin", "SecurityKeyServerAdmin", "SecurityKeyServerPush"]'
PUBSUB_ADMIN=(--username "${PUBSUB_ADMIN_USER}" --password "${PUBSUB_ADMIN_PASSWORD}")

# own_fixture: the baseline fixture with the user of PUBSUB_ADMIN, for an own server
# (the own adapter maps the roles by name). The references serve the baseline itself.
own_fixture() {
    [[ -z "${OWN_FIXTURE}" ]] || return 0
    OWN_FIXTURE=$(mktemp -d "${TMPDIR:-/tmp}/opcua-interop-own-fixture.XXXXXX")
    jq --arg user "${PUBSUB_ADMIN_USER}" --arg password "${PUBSUB_ADMIN_PASSWORD}" --argjson roles "${PUBSUB_ADMIN_ROLES}" \
        '.users += [{"username": $user, "password": $password, "roles": $roles}]' \
        "${REPO_ROOT}/fixtures/baseline/fixture.json" >"${OWN_FIXTURE}/fixture.json"
    chmod -R a+rX "${OWN_FIXTURE}"
}

# start_server <container> <network-alias> <config> [extra server args...]
start_server() {
    local name="$1" net_alias="$2" config="$3" img="${IMG}" adapter="${ADAPTER}"
    shift 3
    case "${net_alias}" in
        pubsub-publisher)  img="${PUB_IMG}" adapter="${PUBLISHER_ADAPTER:-${ADAPTER}}" ;;
        pubsub-subscriber) img="${SUB_IMG}" adapter="${SUBSCRIBER_ADAPTER:-${ADAPTER}}" ;;
    esac
    local fixture=(--fixture /fixtures/baseline/fixture.json) own=()
    if is_own "${adapter}"; then
        own_fixture
        fixture=(--fixture /own/fixture.json)
        own=(-v "${OWN_FIXTURE}:/own:ro")
    fi
    docker rm -f "${name}" &>/dev/null || true
    CONTAINERS+=("${name}")
    docker run -d --name "${name}" --network "${NET}" --network-alias "${net_alias}" \
        -v "${REPO_ROOT}/fixtures:/fixtures:ro" -v "${DERIVED:-${EXAMPLES}}:/pubsub:ro" \
        ${TMP:+-v "${TMP}/pki:/pki"} ${own[@]+"${own[@]}"} \
        "${img}" server "${fixture[@]}" \
        --advertised-host "${net_alias}" --endpoint-path "${ENDPOINT_PATH}" \
        --pubsub-config "/pubsub/${config}" "$@" >/dev/null
    if ! wait_ready "${name}"; then
        at "harness.server-ready-${config%.json}"
        infra "${name}: server with ${config} did not become ready"
        return 1
    fi
}

stop_servers() {
    local c
    for c in "$@"; do docker rm -f "${c}" &>/dev/null || true; done
}

ensure_mosquitto() {
    local name="pubsub-smoke-mosquitto-$$"
    if docker ps --format '{{.Names}}' | grep -qx "${name}"; then return; fi
    CONTAINERS+=("${name}")
    docker run -d --name "${name}" --network "${NET}" --network-alias mosquitto \
        -v "${EXAMPLES}/mosquitto.conf:/mosquitto-interop.conf:ro" \
        "${MOSQUITTO_IMAGE}" mosquitto -c /mosquitto-interop.conf >/dev/null
    sleep 1
}

# check_follow <label> [extra client args for the publisher...]
# Writes fresh values on the publisher and waits until the subscriber's
# TargetVariables carry them; Dynamic.Counter (→ PubSub.Int64) must advance.
check_follow() {
    local label="$1"
    shift
    label+="${PAIRING}"
    at "${label}.follow"
    local pub="opc.tcp://pubsub-publisher:4840${ENDPOINT_PATH}"
    local sub="opc.tcp://pubsub-subscriber:4840${ENDPOINT_PATH}"
    local n=$(( (RANDOM << 8) + RANDOM + 1 ))
    local s="pubsub-${label}-${n}"
    local u64
    u64="9$(printf '%018d' "${n}")"   # > 2^63, < 2^64
    local w out
    for w in "PubSub.Int32 Int32 ${n}" "PubSub.String String ${s}" \
             "PubSub.UInt64 UInt64 ${u64}" "PubSub.Int32Array Int32[] ${n},-1,7"; do
        read -r node type value <<<"${w}"
        out=$(client write --endpoint "${pub}" --node "${MODEL}${node}" --type "${type}" --value "${value}") || true
        if ! echo "${out}" | jq -e '.success == true' >/dev/null 2>&1; then
            fail "${label}: write ${node} on the publisher: ${out}"
            return
        fi
    done

    local deadline=$((SECONDS + FOLLOW_TIMEOUT)) first="" counter=""
    while (( SECONDS < deadline )); do
        out=$(client read --endpoint "${sub}" --node "${MODEL}PubSub.Int32" --node "${MODEL}PubSub.String" \
                --node "${MODEL}PubSub.UInt64" --node "${MODEL}PubSub.Int32Array" \
                --node "${MODEL}PubSub.Int64") || true
        counter=$(echo "${out}" | jq -r '.results[4].value // empty' 2>/dev/null || true)
        [[ -z "${first}" && -n "${counter}" ]] && first="${counter}"
        if echo "${out}" | jq -e --argjson n "${n}" --arg s "${s}" --arg u "${u64}" \
              '.results[0].value == $n and .results[1].value == $s and .results[2].value == $u
               and .results[3].value == [$n, -1, 7]' >/dev/null 2>&1 \
           && [[ -n "${counter}" && "${counter}" != "${first}" ]]; then
            ok "${label}: subscriber TargetVariables follow the publisher (Int32=${n}, Counter ${first}→${counter})"
            return
        fi
        sleep 1
    done
    fail "${label}: subscriber did not follow within ${FOLLOW_TIMEOUT}s (expected Int32=${n}): ${out}"
}

# mqtt-late-broker: the publisher starts while the broker refuses connections
# (the name "mosquitto" resolves, nothing listens on 1883), as a broker that is
# still starting up: the first sends fail and the WriterGroup and connection
# enter Error. They must recover (the adapter re-enables them) and data must
# reach a subscriber once the real broker is up. (open62541 cannot configure
# MQTT components while the broker's name does not resolve.)
scenario_mqtt_late_broker() {
    local broker="pubsub-smoke-mosquitto-$$" refuser="pubsub-smoke-refuser-$$"
    local pubc="pubsub-smoke-pub-$$" subc="pubsub-smoke-sub-$$"
    # grep a captured log: grep -q on a pipe can SIGPIPE docker logs (pipefail)
    local plog; plog=$(mktemp "${TMPDIR:-/tmp}/opcua-interop-late-broker.XXXXXX")
    publog() { docker logs "${pubc}" > "${plog}" 2>&1 || true; }
    log "Scenario mqtt-late-broker: mqtt-json with the publisher started before the broker is up"
    docker rm -f "${broker}" &>/dev/null || true
    CONTAINERS+=("${refuser}")
    docker run -d --name "${refuser}" --network "${NET}" --network-alias mosquitto \
        --entrypoint sleep "${MOSQUITTO_IMAGE}" 600 >/dev/null
    start_server "${pubc}" pubsub-publisher "mqtt-json-publisher.json" || { stop_servers "${refuser}"; return; }
    at mqtt-late-broker.error-state
    # A stack may try a broker for a while before it calls that an Error (10 s in some).
    for _ in $(seq 1 60); do
        publog; grep -q "is in Error" "${plog}" && break
        sleep 0.5
    done
    if grep -q "is in Error" "${plog}"; then
        ok "mqtt-late-broker: the publisher went to Error while the broker refused connections"
    else
        fail "mqtt-late-broker: the publisher did not report Error while the broker refused connections"
    fi
    stop_servers "${refuser}"
    ensure_mosquitto
    if [[ "$(docker inspect -f '{{.State.Running}}' "${pubc}" 2>/dev/null)" != true ]]; then
        at mqtt-late-broker.publisher-alive
        fail "mqtt-late-broker: the publisher exited ($(docker inspect -f '{{.State.ExitCode}}' "${pubc}" 2>/dev/null))"
        stop_servers "${pubc}"
        return
    fi
    start_server "${subc}" pubsub-subscriber "mqtt-json-subscriber.json" || { stop_servers "${pubc}"; return; }
    local before=${FAIL}
    check_follow "mqtt-late-broker"
    publog
    at mqtt-late-broker.recovery
    if grep -q "re-enabled" "${plog}"; then
        ok "mqtt-late-broker: the publisher re-enabled its components"
    else
        fail "mqtt-late-broker: no recovery reported by the publisher"
    fi
    if (( FAIL > before )); then
        log "publisher PubSub log (tail):"; grep "pubsub\|open62541\]" "${plog}" | tail -12 >&2
        log "subscriber PubSub log (tail):"
        docker logs "${subc}" 2>&1 | grep "pubsub\|MQTT\|open62541\]" | tail -12 >&2 || true
    fi
    rm -f "${plog}"
    stop_servers "${pubc}" "${subc}"
}

# run_pair <label> <config-prefix> [-- publisher-args -- subscriber-args]
run_pair() {
    local label="$1" prefix="$2"
    local pubc="pubsub-smoke-pub-$$" subc="pubsub-smoke-sub-$$"
    local pub_args=() sub_args=()
    if [[ "${3:-}" == "--pub" ]]; then
        shift 3
        while [[ $# -gt 0 && "$1" != "--sub" ]]; do pub_args+=("$1"); shift; done
        [[ "${1:-}" == "--sub" ]] && shift
        sub_args=("$@")
    fi
    log "Scenario ${label}: ${prefix}-subscriber.json ← ${prefix}-publisher.json"
    any_version "${prefix}-subscriber.json"
    # The subscriber first: a unicast publisher resolves its destination at start.
    start_server "${subc}" pubsub-subscriber "${prefix}-subscriber.json" ${sub_args[@]+"${sub_args[@]}"} || return
    start_server "${pubc}" pubsub-publisher "${prefix}-publisher.json" ${pub_args[@]+"${pub_args[@]}"} || { stop_servers "${subc}"; return; }
    check_follow "${label}"
    stop_servers "${pubc}" "${subc}"
    reset_derived
}

# any_version <subscriber file>: an open62541 publisher generates its
# ConfigurationVersion (§14.10), and a reader that checks it (§14.14) would drop every
# message. Across these two stacks the subscriber does not configure one.
any_version() {
    [[ "${PUBLISHER_ADAPTER:-}" == open62541 ]] || return 0
    derive "$1" 'del(.configuration.Connections[].ReaderGroups[].DataSetReaders[].DataSetMetaData.ConfigurationVersion)'
}

scenario_codec() {
    local desc out b64 json
    desc='{"publisherId":{"type":"UInt16","value":2234},"groupHeader":{"writerGroupId":100,"sequenceNumber":7},
           "payloadHeader":true,"timestamp":"2026-10-23T10:00:00.1234567Z",
           "messages":[{"dataSetWriterId":1,"messageType":"KeyFrame","fieldEncoding":"Variant","sequenceNumber":3,
             "fields":[{"name":"Int32","dataType":"Int32","value":-5},{"name":"String","dataType":"String","value":"hi"},
                       {"name":"UInt64","dataType":"UInt64","value":"18446744073709551615"},
                       {"name":"Arr","dataType":"Int32","value":[1,2,3]}]}]}'
    out=$(client codec pubsub-uadp-encode --document "${desc}") || true
    b64=$(echo "${out}" | jq -r '.results[0].encoded // empty')
    at "codec-pubsub-uadp-encode"
    expect "codec: pubsub-uadp-encode" '.success == true and (.results[0].encoded | length) > 0' "${out}"
    out=$(client codec pubsub-uadp-decode --document "${b64}") || true
    at "codec-pubsub-uadp-decode-round-trip"
    expect "codec: pubsub-uadp-decode round trip" \
        ".success == true and .results[0].reencoded == \"${b64}\"
         and .results[0].networkMessage.publisherId == {\"type\":\"UInt16\",\"value\":2234}
         and .results[0].networkMessage.messages[0].fields[2].value == \"18446744073709551615\"" "${out}"

    # RawData needs the DataSetMetaData to decode
    desc='{"publisherId":{"type":"Byte","value":5},"payloadHeader":true,
           "messages":[{"dataSetWriterId":1,"messageType":"KeyFrame","fieldEncoding":"RawData",
             "fields":[{"name":"a","dataType":"Int32","value":7},{"name":"b","dataType":"Double","value":1.5}]}]}'
    b64=$(client codec pubsub-uadp-encode --document "${desc}" | jq -r '.results[0].encoded // empty') || true
    out=$(client codec pubsub-uadp-decode --document "${b64}" \
            --metadata '{"Name":"ds","Fields":[{"Name":"a","BuiltInType":6,"DataType":"i=6","ValueRank":-1},{"Name":"b","BuiltInType":11,"DataType":"i=11","ValueRank":-1}]}') || true
    at "codec-rawdata-decode-with-metadata"
    expect "codec: RawData decode with --metadata" \
        '.success == true and .results[0].networkMessage.messages[0].fields[1].value == 1.5' "${out}"

    desc='{"messageId":"m-1","publisherId":{"type":"String","value":"pub-a"},
           "messages":[{"dataSetWriterId":7,"messageType":"KeyFrame","fieldEncoding":"DataValue","sequenceNumber":9,
             "fields":[{"name":"Temp","dataType":"Double","value":21.5,"sourceTimestamp":"2026-10-23T09:59:59.5Z"}]}]}'
    out=$(client codec pubsub-json-encode --document "${desc}") || true
    at "codec-pubsub-json-encode"
    expect "codec: pubsub-json-encode" '.success == true and (.results[0].encoded | fromjson | .Messages[0].Payload.Temp.Value) == 21.5' "${out}"
    json=$(echo "${out}" | jq -r '.results[0].encoded // empty')
    out=$(client codec pubsub-json-decode --document "${json}") || true
    at "codec-pubsub-json-decode-round-trip"
    expect "codec: pubsub-json-decode round trip" \
        ".success == true and .results[0].reencoded == $(jq -Rn --arg j "${json}" '$j')
         and .results[0].networkMessage.messages[0].fields[0].name == \"Temp\"" "${out}"
}

# SKS push: subscriber without keys, the static-key publisher of udp-secure,
# then SetSecurityKeys (PublishSubscribe i=17364) on the subscriber.
# An own subscriber takes the keys only from the SKS that the SecurityKeyServices of the
# group name: "The OPC UA Client calling this Method shall be the SKS application with
# the ApplicationUri that matches the ApplicationUri in the SecurityKeyServices
# parameter" (OPC 10000-14 §9.1.3.3). Here the SKS is the client, with the certificate
# of open62541-client, and the user has SecurityKeyServerPush (PUBSUB_ADMIN).
scenario_sks_push() {
    prepare_pki
    local pubc="pubsub-smoke-pub-$$" subc="pubsub-smoke-sub-$$" out key user=() set_keys
    local sub_ep="opc.tcp://pubsub-subscriber:4840${ENDPOINT_PATH}"
    log "Scenario sks-push: sks-push-subscriber.json ← udp-secure-publisher.json + SetSecurityKeys"
    any_version sks-push-subscriber.json
    if is_own "${SUBSCRIBER_ADAPTER:-${ADAPTER}}"; then
        derive sks-push-subscriber.json \
            '.configuration.Connections[].ReaderGroups[].SecurityKeyServices = [{"Server": {"ApplicationUri": "urn:otfabric:opcua-interop:client:open62541"}}]'
        user=("${PUBSUB_ADMIN[@]}")
    fi
    start_server "${subc}" pubsub-subscriber sks-push-subscriber.json \
        --certificate /pki/open62541-server/cert.crt --private-key /pki/open62541-server/cert.key \
        --pki-dir /pki/open62541-server/pki || return
    start_server "${pubc}" pubsub-publisher udp-secure-publisher.json || { stop_servers "${subc}"; return; }
    key=$(jq -r '.securityGroups[0].keys[0].key' "${EXAMPLES}/udp-secure-publisher.json")
    set_keys=(--endpoint "${sub_ep}" --security-policy Basic256Sha256 --security-mode SignAndEncrypt
              --certificate /pki/open62541-client/cert.crt --private-key /pki/open62541-client/cert.key
              --trust-list /pki/ca/ca.crt --object i=14443 --method i=17364
              --input String:InteropGroup
              --input 'String:http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes256-CTR'
              --input UInt32:1 --input "ByteString:${key}" --input 'ByteString[]:'
              --input Double:0 --input Double:60000)
    if [[ ${#user[@]} -gt 0 ]]; then
        out=$(client call "${set_keys[@]}") || true
        at "sks-push-setsecuritykeys-anonymous-is-refused"
        expect "sks-push: SetSecurityKeys of an anonymous user is refused" \
            '.results[0].statusCode.name == "BadUserAccessDenied"' "${out}"
    fi
    out=$(client call "${set_keys[@]}" ${user[@]+"${user[@]}"}) || true
    at "sks-push-setsecuritykeys-signandencrypt"
    expect "sks-push: SetSecurityKeys (SignAndEncrypt)" '.success == true' "${out}"
    check_follow "sks-push"
    stop_servers "${pubc}" "${subc}"
    reset_derived
}

scenario_infomodel() {
    prepare_pki
    local pubc="pubsub-smoke-im-$$" ep="opc.tcp://pubsub-publisher:4840${ENDPOINT_PATH}" out
    local chan=(--security-policy Basic256Sha256 --security-mode SignAndEncrypt
                --certificate /pki/open62541-client/cert.crt --private-key /pki/open62541-client/cert.key
                --trust-list /pki/ca/ca.crt)
    local sec=("${chan[@]}" --username test-user --password test-password)
    local subc="pubsub-smoke-im-sub-$$"
    log "Scenario infomodel: SKS publisher, PublishSubscribe methods"
    # (the publisher's unicast destination must resolve when it starts)
    start_server "${subc}" pubsub-subscriber udp-unicast-subscriber.json || return
    start_server "${pubc}" pubsub-publisher sks-publisher.json \
        --certificate /pki/open62541-server/cert.crt --private-key /pki/open62541-server/cert.key \
        --pki-dir /pki/open62541-server/pki || return

    out=$(client call --endpoint "${ep}" "${sec[@]}" --object i=14443 --method i=15215 \
            --input String:InteropGroup --input UInt32:0 --input UInt32:1) || true
    # 68-byte (PubSub-Aes256-CTR) / 52-byte (PubSub-Aes128-CTR) keys = 92 / 72 Base64 characters
    at "infomodel-getsecuritykeys-signandencrypt-returns-pubsub-aes256"
    expect "infomodel: GetSecurityKeys (SignAndEncrypt) returns PubSub-Aes256-CTR keys of 68 bytes" \
        '.success == true and (.results[0].outputArguments[0] | endswith("PubSub-Aes256-CTR"))
         and (.results[0].outputArguments[2] | length) >= 1
         and (.results[0].outputArguments[2][0] | length) == 92' "${out}"
    out=$(client call --endpoint "${ep}" --object i=14443 --method i=15215 \
            --input String:InteropGroup --input UInt32:0 --input UInt32:1) || true
    at "infomodel-getsecuritykeys-over-none-is-refused"
    expect "infomodel: GetSecurityKeys over None is refused" \
        '.results[0].statusCode.name == "BadSecurityModeInsufficient"' "${out}"
    # An own stack restricts the configuration methods (open62541 does not): AddSecurityGroup
    # needs "at least a signed communication channel" and a user "authorized to modify the
    # configuration for the SKS functionality" (OPC 10000-14 §8.5.2), the others such a
    # user (PUBSUB_ADMIN). Over None the user of PUBSUB_ADMIN, whom only the channel
    # refuses, gets BadSecurityModeInsufficient: §8.5.2 lists it and BadUserAccessDenied,
    # and no clause says which comes first when both apply.
    local add_sec=() cfg=() add_group
    add_group=(--object i=15443 --method i=15444 --input String:SmokeGroup
               --input Double:30000 --input 'String:http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes128-CTR'
               --input UInt32:2 --input UInt32:1)
    if is_own "${PUBLISHER_ADAPTER:-${ADAPTER}}"; then
        add_sec=("${chan[@]}" "${PUBSUB_ADMIN[@]}")
        cfg=("${PUBSUB_ADMIN[@]}")
        out=$(client call --endpoint "${ep}" "${PUBSUB_ADMIN[@]}" "${add_group[@]}") || true
        at "infomodel-addsecuritygroup-over-none-is-refused"
        expect "infomodel: AddSecurityGroup over None is refused" \
            '.results[0].statusCode.name == "BadSecurityModeInsufficient"' "${out}"
        out=$(client call --endpoint "${ep}" "${sec[@]}" "${add_group[@]}") || true
        at "infomodel-addsecuritygroup-without-securitykeyserveradmin-is-refused"
        expect "infomodel: AddSecurityGroup of a user without SecurityKeyServerAdmin is refused" \
            '.results[0].statusCode.name == "BadUserAccessDenied"' "${out}"
    fi
    out=$(client call --endpoint "${ep}" ${add_sec[@]+"${add_sec[@]}"} "${add_group[@]}") || true
    at "infomodel-addsecuritygroup"
    expect "infomodel: AddSecurityGroup" '.success == true and .results[0].outputArguments[0] == "SmokeGroup"' "${out}"
    out=$(client call --endpoint "${ep}" "${sec[@]}" --object i=14443 --method i=15215 \
            --input String:SmokeGroup --input UInt32:0 --input UInt32:2) || true
    at "infomodel-getsecuritykeys-of-the-added-group-pubsub-aes128-ctr"
    expect "infomodel: GetSecurityKeys of the added group (PubSub-Aes128-CTR, 52-byte keys)" \
        '.success == true and (.results[0].outputArguments[2][0] | length) == 72' "${out}"

    # AddConnection with a binary PubSubConnectionDataType (built by the codec)
    local doc body cid
    doc='{"UaTypeId":"i=15617","UaBody":{"Name":"ViaMethod","Enabled":true,"PublisherId":{"UaType":5,"Value":77},
          "TransportProfileUri":"http://opcfoundation.org/UA-Profile/Transport/pubsub-udp-uadp",
          "Address":{"UaTypeId":"i=15510","UaBody":{"Url":"opc.udp://224.0.0.23:4840"}}}}'
    body=$(client codec decode --format json --type ExtensionObject --document "${doc}" \
            | jq -r '.results[0].binary' | base64 -d | tail -c +10 | base64 | tr -d '\n') || true
    if [[ ${#cfg[@]} -gt 0 ]]; then
        out=$(client call --endpoint "${ep}" --object i=14443 --method i=17366 \
                --input "ExtensionObject:i=15694|${body}") || true
        at "infomodel-addconnection-anonymous-is-refused"
        expect "infomodel: AddConnection of an anonymous user is refused" \
            '.results[0].statusCode.name == "BadUserAccessDenied"' "${out}"
    fi
    out=$(client call --endpoint "${ep}" ${cfg[@]+"${cfg[@]}"} --object i=14443 --method i=17366 \
            --input "ExtensionObject:i=15694|${body}") || true
    at "infomodel-addconnection-pubsubconnectiondatatype"
    expect "infomodel: AddConnection (PubSubConnectionDataType)" '.success == true' "${out}"
    cid=$(echo "${out}" | jq -r '.results[0].outputArguments[0] // empty')
    out=$(client call --endpoint "${ep}" ${cfg[@]+"${cfg[@]}"} --object i=14443 --method i=17369 --input "NodeId:${cid}") || true
    at "infomodel-removeconnection"
    expect "infomodel: RemoveConnection" '.success == true' "${out}"

    # Disable / Enable the WriterGroup through its Status object
    local conn wg status state
    conn=$(client browse --endpoint "${ep}" --node i=14443 | jq -r '.results[] | select(.browseName.name=="InteropPublisher") | .nodeId')
    wg=$(client browse --endpoint "${ep}" --node "${conn}" | jq -r '.results[] | select(.browseName.name=="InteropWriterGroup") | .nodeId')
    status=$(client browse --endpoint "${ep}" --node "${wg}" | jq -r '.results[] | select(.browseName.name=="Status") | .nodeId')
    state=$(client browse --endpoint "${ep}" --node "${status}" | jq -r '.results[] | select(.browseName.name=="State") | .nodeId')
    if [[ ${#cfg[@]} -gt 0 ]]; then
        out=$(client call --endpoint "${ep}" --object "${status}" --method i=14646) || true
        at "infomodel-writergroup-status.disable-anonymous-is-refused"
        expect "infomodel: WriterGroup Status.Disable of an anonymous user is refused" \
            '.results[0].statusCode.name == "BadUserAccessDenied"' "${out}"
    fi
    out=$(client call --endpoint "${ep}" ${cfg[@]+"${cfg[@]}"} --object "${status}" --method i=14646) || true
    at "infomodel-writergroup-status.disable"
    expect "infomodel: WriterGroup Status.Disable" '.success == true' "${out}"
    out=$(client read --endpoint "${ep}" --node "${state}") || true
    at "infomodel-writergroup-state-disabled-0"
    expect "infomodel: WriterGroup State = Disabled (0)" '.results[0].value == 0' "${out}"
    out=$(client call --endpoint "${ep}" ${cfg[@]+"${cfg[@]}"} --object "${status}" --method i=14645) || true
    at "infomodel-writergroup-status.enable"
    expect "infomodel: WriterGroup Status.Enable" '.success == true' "${out}"
    out=$(client read --endpoint "${ep}" --node "${state}") || true
    at "infomodel-writergroup-state-operational-2"
    expect "infomodel: WriterGroup State = Operational (2)" '.results[0].value == 2' "${out}"
    stop_servers "${pubc}" "${subc}"
}

# discovery: probe the multicast publisher (its connection address is the
# group 224.0.0.22:4840) and check the announcements describe its DataSet.
scenario_discovery() {
    local pubc="pubsub-smoke-pub-$$" out
    log "Scenario discovery: pubsub-discover <- udp-multicast-publisher.json"
    start_server "${pubc}" pubsub-publisher udp-multicast-publisher.json || return
    out=$(client pubsub-discover --url opc.udp://224.0.0.22:4840 --type DataSetMetaData --timeout-ms 5000) || true
    at "discovery-datasetmetadata-announcement"
    expect "discovery: DataSetMetaData announcement" \
        '.success == true and .results[0].dataSetMetaData[0].publisherId == {"type":"UInt16","value":2234}
         and .results[0].dataSetMetaData[0].dataSetWriterId == 1
         and .results[0].dataSetMetaData[0].metaData.name == "InteropDataSet"
         and (.results[0].dataSetMetaData[0].metaData.fields | map(.name) | index("Counter")) != null' "${out}"
    out=$(client pubsub-discover --url opc.udp://224.0.0.22:4840 --type DataSetWriterConfiguration --writer-ids 1 --timeout-ms 5000) || true
    at "discovery-datasetwriterconfiguration-announcement"
    expect "discovery: DataSetWriterConfiguration announcement" \
        '.success == true and .results[0].writerConfigurations[0].writerGroup.writerGroupId == 100
         and .results[0].writerConfigurations[0].writerGroup.dataSetWriters[0].dataSetWriterId == 1' "${out}"
    stop_servers "${pubc}"
}

# derive <file> <jq filter>: a copy of the example files with the filter applied to
# the named one, mounted as /pubsub instead of the originals.
derive() {
    if [[ -z "${DERIVED:-}" ]]; then
        DERIVED=$(mktemp -d "${TMPDIR:-/tmp}/opcua-interop-derived.XXXXXX")
        cp "${EXAMPLES}"/*.json "${DERIVED}/"
        chmod -R a+rX "${DERIVED}"
    fi
    local tmp; tmp=$(mktemp)
    jq "$2" "${DERIVED}/$1" >"${tmp}"
    mv "${tmp}" "${DERIVED}/$1"
    chmod a+r "${DERIVED}/$1"
}

reset_derived() {
    if [[ -n "${DERIVED:-}" ]]; then rm -rf "${DERIVED}"; fi
    DERIVED=""
}

# sniff <file> <count>: what the unicast publisher of the file puts on the wire. A
# UDP listener (Python, of the asyncua image) takes the subscriber's place; the
# datagrams come back as lines of Base64.
sniff() {
    local file="$1" count="$2" snif="pubsub-smoke-sniff-$$" pubc="pubsub-smoke-pub-$$"
    CONTAINERS+=("${snif}")
    docker run -d --name "${snif}" --network "${NET}" --network-alias pubsub-subscriber --entrypoint python3 \
        "$(image_of asyncua)" -c "
import socket, base64
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('0.0.0.0', 4841))
for _ in range(${count}):
    print(base64.b64encode(s.recvfrom(65535)[0]).decode(), flush=True)
" >/dev/null
    sleep 1
    start_server "${pubc}" pubsub-publisher "${file}" || { stop_servers "${snif}"; return 1; }
    local deadline=$((SECONDS + FOLLOW_TIMEOUT))
    while (( SECONDS < deadline )) && [[ "$(docker inspect -f '{{.State.Running}}' "${snif}" 2>/dev/null)" == true ]]; do sleep 1; done
    docker logs "${snif}" 2>/dev/null
    stop_servers "${snif}" "${pubc}"
}

# wire_has <label> <jq filter on a decoded message> [decode arguments]: a datagram of
# SNIFFED satisfies it.
wire_has() {
    local label="$1" filter="$2" line out
    shift 2
    label+="${PAIRING}"
    at "${label}.on-the-wire"
    while read -r line; do
        out=$(client codec pubsub-uadp-decode --document "${line}" "$@") || true
        if echo "${out}" | jq -e ".results[0].networkMessage | ${filter}" >/dev/null 2>&1; then
            ok "${label}: on the wire: ${filter}"
            return
        fi
    done <<<"${SNIFFED}"
    fail "${label}: no datagram of $(wc -l <<<"${SNIFFED}") has ${filter}"
}

# uadp_data <base64 datagram>: the UADP header says DataSetMessages (Part 14 7.2.4.4.2:
# NetworkMessageType, bits 2-4 of ExtendedFlags2, is 0). A publisher may announce
# discovery messages on the same address, which decoders treat differently.
uadp_data() {
    local -a b
    read -r -a b <<<"$(base64 -d <<<"$1" 2>/dev/null | od -An -tu1 -N3)"
    (( ${#b[@]} > 0 )) || return 1
    (( b[0] & 0x80 )) || return 0
    (( ${#b[@]} > 1 && (b[1] & 0x80) )) || return 0
    (( ${#b[@]} > 2 && ((b[2] >> 2) & 7) == 0 ))
}

# wire_every <label> <case> <jq filter on a decoded message> [decode arguments]: every
# data datagram of SNIFFED decodes and satisfies it. The case is the one a line of
# tests/known-bugs.tsv names, with the publisher as the server.
wire_every() {
    local label="$1" id="$2" filter="$3" line out n=0 doc=""
    shift 3
    label+="${PAIRING}"
    while read -r line; do
        [[ -n "${line}" ]] && uadp_data "${line}" || continue
        n=$((n + 1))
        out=$(client codec pubsub-uadp-decode --document "${line}" "$@") || true
        if ! echo "${out}" | jq -e ".success == true and (.results[0].networkMessage | ${filter})" >/dev/null 2>&1; then
            doc="${out}"
            break
        fi
    done <<<"${SNIFFED}"
    at "${label}.on-the-wire-every" "${CLIENT_ADAPTER:-${ADAPTER}}" "${PUBLISHER_ADAPTER:-${ADAPTER}}"
    if (( n == 0 )); then fail "${label}: no data datagram on the wire"; return; fi
    if [[ -z "${doc}" ]]; then ok "${label}: every datagram of ${n}: ${filter}"; return; fi
    judge "${id}" "${CLIENT_ADAPTER:-${ADAPTER}}" "${PUBLISHER_ADAPTER:-${ADAPTER}}" - \
        ".results[0].networkMessage | ${filter}" "${doc}" 0
}

# delta-frames: fresh values only reach the subscriber in DeltaFrames, and the wire
# shows them. An open62541 subscriber discards DeltaFrames (§14.10): no such pairing.
scenario_delta_frames() {
    local delta='.deltaFrames = true | .configuration.Connections[].WriterGroups[].DataSetWriters[].KeyFrameCount = 1000'
    derive udp-unicast-publisher.json "${delta}"
    run_pair delta-frames udp-unicast
    derive udp-unicast-publisher.json "${delta}"
    SNIFFED=$(sniff udp-unicast-publisher.json 20)
    reset_derived
    wire_has delta-frames '.messages | any(.messageType == "DeltaFrame")'
}

# chunking: a MaxNetworkMessageSize below the size of a message (pubsub.chunking).
scenario_chunking() {
    local small='.configuration.Connections[].WriterGroups[].MaxNetworkMessageSize = 100'
    derive udp-unicast-publisher.json "${small}"
    run_pair chunking udp-unicast
    derive udp-unicast-publisher.json "${small}"
    SNIFFED=$(sniff udp-unicast-publisher.json 6)
    reset_derived
    wire_has chunking '.chunk == true'
}

# field-encoding <label> <mask> <name>: the unicast pair with this
# DataSetFieldContentMask, and the wire shows that encoding. With DataValue, every
# field of every datagram carries the timestamps the mask selects (SourceTimestamp 2,
# ServerTimestamp 4), and they are of this run: the fixture sets none.
scenario_field_encoding() {
    local mask=".configuration.Connections[].WriterGroups[].DataSetWriters[].DataSetFieldContentMask = $2"
    local reader=".configuration.Connections[].ReaderGroups[].DataSetReaders[].DataSetFieldContentMask = $2"
    local md since ts=""
    if [[ "$3" == RawData ]]; then
        # Strings and arrays have a fixed length in RawData (Part 14 §7.2.4.5.11): the
        # data set has no bounds.
        local bounds='(.. | objects | select(has("BuiltInType"))) |= ((if .BuiltInType == 12 or .BuiltInType == 15
            then .MaxStringLength = 64 else . end) | if .ValueRank == 1 then .ArrayDimensions = [3] else . end)'
        mask+=" | ${bounds}" reader+=" | ${bounds}"
    fi
    md=$(jq -c "${mask} | .configuration.PublishedDataSets[0].DataSetMetaData" "${EXAMPLES}/udp-unicast-publisher.json")
    derive udp-unicast-publisher.json "${mask}"
    derive udp-unicast-subscriber.json "${reader}"
    run_pair "$1" udp-unicast
    derive udp-unicast-publisher.json "${mask}"
    # A minute of slack for the clocks of the containers.
    since=$(date -u -r $(( $(date +%s) - 60 )) +%Y-%m-%dT%H:%M:%S 2>/dev/null || date -u -d @$(( $(date +%s) - 60 )) +%Y-%m-%dT%H:%M:%S)
    SNIFFED=$(sniff udp-unicast-publisher.json 6)
    reset_derived
    # RawData cannot be read without the metadata.
    wire_has "$1" ".messages | any(.fieldEncoding == \"$3\")" --metadata "${md}"
    [[ "$3" == DataValue ]] || return 0
    (( $2 & 2 )) && ts+=' and ((.sourceTimestamp // "")[0:19] >= "'"${since}"'")'
    (( $2 & 4 )) && ts+=' and ((.serverTimestamp // "")[0:19] >= "'"${since}"'")'
    [[ -n "${ts}" ]] || return 0
    wire_every "$1-timestamps" "$1.timestamps" \
        "[.messages[] | select(.fieldEncoding == \"DataValue\") | .fields[]] | length > 0 and all(true${ts})" --metadata "${md}"
}

# aes128: the udp-secure pair with PubSub-Aes128-CTR and a key of 52 bytes.
scenario_aes128() {
    local aes128='.securityGroups[].securityPolicyUri = "http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes128-CTR"
        | .securityGroups[].keys[].key = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyBBQkNERUZHSElKS0xNTk9QsbKztA=="'
    derive udp-secure-publisher.json "${aes128}"
    derive udp-secure-subscriber.json "${aes128}"
    run_pair aes128 udp-secure
}

# mqtt-v5: Mosquitto logs every connection with its protocol version (p5).
scenario_mqtt_v5() {
    local broker="pubsub-smoke-mosquitto-$$" log
    derive mqtt-uadp-publisher.json '.mqtt = {"protocolVersion": "5.0"}'
    derive mqtt-uadp-subscriber.json '.mqtt = {"protocolVersion": "5.0"}'
    ensure_mosquitto
    run_pair mqtt-v5 mqtt-uadp
    at "mqtt-v5.broker-saw-p5"
    log=$(docker logs "${broker}" 2>&1 | grep -c 'p5,' || true)
    if [[ "${log}" -ge 2 ]]; then ok "mqtt-v5: the broker logged ${log} MQTT 5 connections"
    else fail "mqtt-v5: the broker logged ${log} MQTT 5 connections, want 2"; fi
}

# sign: SecurityMode Sign (2) on both groups of the udp-secure pair.
scenario_sign() {
    derive udp-secure-publisher.json '.configuration.Connections[].WriterGroups[].SecurityMode = 2'
    derive udp-secure-subscriber.json '.configuration.Connections[].ReaderGroups[].SecurityMode = 2'
    run_pair sign udp-secure
}

# reader_state <endpoint> <connection> <group> <reader>: the State below PublishSubscribe
# (Part 14 9.1.10), empty when a component is not there.
reader_state() {
    local ep="$1" node=i=14443 name
    shift
    for name in "$@" Status State; do
        node=$(client browse --endpoint "${ep}" --node "${node}" \
            | jq -r --arg n "${name}" 'first(.results[]? | select(.browseName.name == $n) | .nodeId) // empty') || true
        [[ -n "${node}" ]] || return 0
    done
    client read --endpoint "${ep}" --node "${node}" | jq -r '.results[0].value // empty' || true
}

# check_reader_state <label> <case> <want>: the State of the subscriber's reader becomes it.
check_reader_state() {
    local label="$1" want="$3" got="" deadline=$((SECONDS + FOLLOW_TIMEOUT))
    at "reader-status-$2"
    while (( SECONDS < deadline )); do
        got=$(reader_state "opc.tcp://pubsub-subscriber:4840${ENDPOINT_PATH}" InteropSubscriber InteropReaderGroup InteropReader)
        if [[ "${got}" == "${want}" ]]; then ok "reader-status: ${label} (${want})"; return; fi
        sleep 1
    done
    fail "reader-status: ${label}: State is ${got:-not there}, want ${want}"
}

scenario_reader_status() {
    local pubc="pubsub-smoke-pub-$$" subc="pubsub-smoke-sub-$$"
    log "Scenario reader-status: the DataSetReader State of the subscriber"
    derive udp-unicast-subscriber.json '.configuration.Connections[].ReaderGroups[].DataSetReaders[].MessageReceiveTimeout = 3000'
    start_server "${subc}" pubsub-subscriber udp-unicast-subscriber.json || { reset_derived; return; }
    start_server "${pubc}" pubsub-publisher udp-unicast-publisher.json || { stop_servers "${subc}"; reset_derived; return; }
    check_reader_state "Operational while the publisher runs" operational 2
    stop_servers "${pubc}"
    check_reader_state "Error without the publisher" receive-timeout-error 3
    if start_server "${pubc}" pubsub-publisher udp-unicast-publisher.json; then
        check_reader_state "Operational when the publisher is back" recovered 2
    fi
    stop_servers "${pubc}" "${subc}"
    reset_derived
}

# codec-cross: the documents of one stack decoded by the other, both ways.
scenario_codec_cross() {
    local peer="${PUBLISHER_ADAPTER:?codec-cross needs PUBLISHER_ADAPTER}" peer_img="${PUB_IMG}" here_img="${IMG}"
    local md='{"Name":"ds","Fields":[{"Name":"a","BuiltInType":6,"DataType":"i=6","ValueRank":-1},{"Name":"b","BuiltInType":11,"DataType":"i=11","ValueRank":-1}]}'
    local -a names=(uadp-variant uadp-rawdata uadp-datavalue json-datavalue)
    local -a docs=(
      '{"publisherId":{"type":"UInt16","value":2234},"groupHeader":{"writerGroupId":100,"sequenceNumber":7},"payloadHeader":true,"timestamp":"2026-10-23T10:00:00.1234567Z","messages":[{"dataSetWriterId":1,"messageType":"KeyFrame","fieldEncoding":"Variant","sequenceNumber":3,"fields":[{"name":"Int32","dataType":"Int32","value":-5},{"name":"String","dataType":"String","value":"hi"},{"name":"UInt64","dataType":"UInt64","value":"18446744073709551615"},{"name":"Arr","dataType":"Int32","value":[1,2,3]}]}]}'
      '{"publisherId":{"type":"Byte","value":5},"payloadHeader":true,"messages":[{"dataSetWriterId":1,"messageType":"KeyFrame","fieldEncoding":"RawData","fields":[{"name":"a","dataType":"Int32","value":7},{"name":"b","dataType":"Double","value":1.5}]}]}'
      '{"publisherId":{"type":"UInt32","value":70000},"groupHeader":{"writerGroupId":9},"payloadHeader":true,"messages":[{"dataSetWriterId":2,"messageType":"KeyFrame","fieldEncoding":"DataValue","fields":[{"name":"a","dataType":"Double","value":2.5,"sourceTimestamp":"2026-10-23T09:59:59.5000000Z"}]}]}'
      '{"messageId":"m-1","publisherId":{"type":"String","value":"pub-a"},"messages":[{"dataSetWriterId":7,"messageType":"KeyFrame","fieldEncoding":"DataValue","sequenceNumber":9,"fields":[{"name":"Temp","dataType":"Double","value":21.5,"sourceTimestamp":"2026-10-23T09:59:59.5Z"}]}]}'
    )
    local i from enc out kind args filter enc_img enc_name dec_img dec_name
    for i in "${!names[@]}"; do
        kind=uadp; [[ "${names[i]}" == json-* ]] && kind=json
        args=(); [[ "${names[i]}" == uadp-rawdata ]] && args=(--metadata "${md}")
        for from in "${here_img}|${ADAPTER}|${peer_img}|${peer}" "${peer_img}|${peer}|${here_img}|${ADAPTER}"; do
            IFS='|' read -r enc_img enc_name dec_img dec_name <<<"${from}"
            enc=$(docker run --rm "${enc_img}" client codec "pubsub-${kind}-encode" --document "${docs[i]}" 2>/dev/null | grep -m1 '^{' | jq -r '.results[0].encoded // empty') || true
            at "codec-cross.${names[i]}.${enc_name}-to-${dec_name}"
            if [[ -z "${enc}" ]]; then fail "codec-cross ${names[i]}: ${enc_name} did not encode"; continue; fi
            out=$(docker run --rm "${dec_img}" client codec "pubsub-${kind}-decode" --document "${enc}" ${args[@]+"${args[@]}"} 2>/dev/null | grep -m1 '^{') || true
            # The decoder sees what was written: every field value and the writer id.
            filter=$(jq -cn --argjson d "${docs[i]}" '$d.messages[0] | [.dataSetWriterId, (.fields | map(.value))]')
            expect "codec-cross ${names[i]}: ${enc_name} encodes, ${dec_name} decodes" \
                ".success == true and ([.results[0].networkMessage.messages[0] | .dataSetWriterId, (.fields | map(.value))] == ${filter})" "${out}"
        done
    done
}

for sc in "${SCENARIOS[@]}"; do
    case "${sc}" in
        codec)         scenario_codec ;;
        udp-unicast)   run_pair udp-unicast udp-unicast ;;
        udp-multicast) run_pair udp-multicast udp-multicast ;;
        mqtt-uadp)     ensure_mosquitto; run_pair mqtt-uadp mqtt-uadp ;;
        mqtt-json)     ensure_mosquitto; run_pair mqtt-json mqtt-json ;;
        mqtt-late-broker) scenario_mqtt_late_broker ;;
        udp-secure)    run_pair udp-secure udp-secure ;;
        sks)
            prepare_pki
            run_pair sks sks \
                --pub --certificate /pki/open62541-server/cert.crt --private-key /pki/open62541-server/cert.key \
                      --pki-dir /pki/open62541-server/pki \
                --sub --certificate /pki/open62541-client/cert.crt --private-key /pki/open62541-client/cert.key \
                      --pki-dir /pki/open62541-client/pki
            ;;
        sks-push)      scenario_sks_push ;;
        infomodel)     scenario_infomodel ;;
        discovery)     scenario_discovery ;;
        codec-cross)   scenario_codec_cross ;;
        delta-frames)  scenario_delta_frames ;;
        mqtt-v5)       scenario_mqtt_v5 ;;
        sign)          scenario_sign ;;
        aes128)        scenario_aes128 ;;
        datavalue)     scenario_field_encoding datavalue 7 DataValue ;;   # StatusCode, SourceTimestamp, ServerTimestamp
        rawdata)       scenario_field_encoding rawdata 32 RawData ;;
        chunking)      scenario_chunking ;;
        reader-status) scenario_reader_status ;;
        *) echo "unknown scenario: ${sc}" >&2; exit 1 ;;
    esac
done

finish

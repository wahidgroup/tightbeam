#!/usr/bin/env bash
# The function members reads each group array through its name.
# shellcheck disable=SC2034
set -euo pipefail

# Runs Tamarin and ProVerif on the protocol models, in a container with no
# network and a read-only model folder.
#
#   prove.sh all                       runs each group in turn
#   prove.sh list [group]              prints each group, or each run of one
#   prove.sh group <group>             runs each run of one group
#   prove.sh run '<run>'               runs one run
#   prove.sh trace <model> [flags]     prints the full output, with any attack
#   prove.sh <model.spthy> [flags]     proves one model, and prints its summary
#
# Tamarin exits 0 on a falsified lemma, and ProVerif exits 0 on an
# equivalence it cannot prove, so each run reads the output. A sound run must
# verify every lemma of a model in one mode, an equivalence must hold, and
# each control must give its attack. No run reads the result of another, so
# a group runs PARALLEL of its runs at a time.
#
# LIMIT_SECONDS bounds one run of a prover, 1800 by default. PARALLEL is 2 by
# default, which fits the 4 cores and 16 GB of a GitHub runner.

HERE="$(cd "$(dirname "$0")" && pwd)"
IMAGE=tightbeam-tamarin:1.12.0
PROVERIF_IMAGE=tightbeam-proverif:2.05
LIMIT_SECONDS="${LIMIT_SECONDS:-1800}"
PARALLEL="${PARALLEL:-2}"
FAILED=0

# Each set drops the HPKE rules that its controls do not need, and the header
# of hpke.spthy names each flag.
HANDSHAKE='--defines=NO_SETTLEMENT --defines=NO_LEAK'
SETTLEMENT='--defines=NO_ANONYMOUS --defines=NO_IDENTIFIED --defines=NO_LEAK'
LEAK='--defines=NO_SETTLEMENT --defines=NO_IDENTIFIED --defines=NO_COMPROMISE'
REPLY='--defines=NO_SETTLEMENT --defines=NO_ANONYMOUS --defines=NO_IDENTIFIED --defines=NO_COMPROMISE'
SERVED='--defines=NO_SETTLEMENT --defines=NO_ANONYMOUS --defines=NO_COMPROMISE'

# Each run is a sound run, an equivalence, or a control, and its words carry
# no quote and no glob. A shard `k/n` of a sound run proves the lemmas k,
# k + n, k + 2n, and so on, so the n shards of one mode prove each lemma once.
# An equivalence names its library and its result: `true`, or `attack` for a
# control. A control names its lemma and the result that shows the attack:
# `attack` for a falsified lemma, and `verified` for an exists-trace lemma.
#
# The runs fall into one group for each model and mode, and the workflow runs
# each group of GROUP_NAMES as one job.
GROUP_NAMES=(hpke hybrid cms rekey identity)

HPKE=(
	"sound hpke.spthy 1/2"
	"sound hpke.spthy 2/2"
	"control hpke.spthy client_authenticates_server attack --defines=UNBOUND_SIGNATURE $REPLY"
	"control hpke.spthy forward_secrecy_client attack --defines=STATIC_SERVER_KEY $HANDSHAKE"
	"control hpke.spthy forward_secrecy_client attack --defines=STATIC_SERVER_KEY $LEAK"
	"control hpke.spthy server_authenticates_client attack --defines=UNBOUND_FINISHED $HANDSHAKE"
	"control hpke.spthy client_agrees_on_negotiation attack --defines=UNBOUND_OFFER $HANDSHAKE"
	"control hpke.spthy client_agrees_on_negotiation attack --defines=UNBOUND_TRANSPORT $HANDSHAKE"
	"control hpke.spthy client_agrees_on_negotiation attack --defines=UNBOUND_TERMS $HANDSHAKE"
	"control hpke.spthy attack_on_closing_once verified --defines=REPLAYED_REPLY $HANDSHAKE"
	"control hpke.spthy closing_stays_secret attack --defines=STATIC_SERVER_KEY $HANDSHAKE"
	"control hpke.spthy forward_secrecy_server attack --defines=STATIC_SERVER_KEY $HANDSHAKE"
	"control hpke.spthy client_agrees_on_receipt attack --defines=UNPINNED_RECEIPT $SETTLEMENT --defines=NO_VERIFIER"
	"control hpke.spthy attack_on_settles_once verified --defines=REPLAYED_REPLY $SETTLEMENT --defines=NO_VERIFIER"
	"control hpke.spthy receipt_proves_agreement attack --defines=UNBOUND_ANSWER $SETTLEMENT"
	"control hpke.spthy answer_stays_secret attack --defines=UNSEALED_ACK $SETTLEMENT --defines=NO_VERIFIER"
)

HYBRID=(
	"sound hpke.spthy 1/4 --defines=PREVIEW_PQC"
	"sound hpke.spthy 2/4 --defines=PREVIEW_PQC"
	"sound hpke.spthy 3/4 --defines=PREVIEW_PQC"
	"sound hpke.spthy 4/4 --defines=PREVIEW_PQC"
	"control hpke.spthy hybrid_key_needs_both_breaks attack --defines=PREVIEW_PQC --defines=CLASSICAL_ONLY $LEAK"
	"control hpke.spthy hybrid_key_needs_both_breaks attack --defines=PREVIEW_PQC --defines=PQ_ONLY $LEAK"
	"control hpke.spthy hybrid_server_key_needs_both_breaks attack --defines=PREVIEW_PQC --defines=CLASSICAL_ONLY $SERVED"
	"control hpke.spthy hybrid_closing_needs_both_breaks attack --defines=PREVIEW_PQC --defines=PQ_ONLY $SERVED"
	"control hpke.spthy hybrid_answer_needs_both_breaks attack --defines=PREVIEW_PQC --defines=CLASSICAL_ONLY --defines=NO_ANONYMOUS --defines=NO_IDENTIFIED --defines=NO_VERIFIER --defines=NO_COMPROMISE"
)

CMS=(
	"sound cms.spthy 1/2"
	"sound cms.spthy 2/2"
	"control cms.spthy attack_on_server_authentication verified --defines=UNBOUND_SIGNATURE --defines=FOCUS --defines=ACCEPT_ONLY"
	"control cms.spthy attack_on_client_authentication verified --defines=UNBOUND_FINISHED --defines=FOCUS"
	"control cms.spthy attack_on_forward_secrecy verified --defines=NO_EE --defines=FOCUS"
	"control cms.spthy client_key_needs_both_secrets attack --defines=NO_BASE"
	"control cms.spthy client_agrees_on_negotiation attack --defines=UNBOUND_OFFER --defines=FOCUS"
	"control cms.spthy client_agrees_on_negotiation attack --defines=UNBOUND_TRANSPORT --defines=FOCUS"
	"control cms.spthy client_agrees_on_negotiation attack --defines=UNBOUND_TERMS"
	"control cms.spthy attack_on_closing_once verified --defines=REPLAYED_REPLY"
	"control cms.spthy attack_on_server_key verified --defines=NO_BASE --defines=NO_SERVER_LEAK"
	"control cms.spthy closing_stays_secret attack --defines=NO_BASE"
)

REKEY=(
	"sound rekey.spthy"
	"control rekey.spthy next_epoch_secret_at_client attack --defines=NO_FRESH_EXCHANGE"
	"control rekey.spthy next_epoch_secret_at_client attack --defines=UNPINNED_SHARE"
	"control rekey.spthy exchange_secret_at_client attack --defines=UNPINNED_SHARE"
	"control rekey.spthy exchange_secret_at_server attack --defines=NO_ROLE_TAG"
	"control rekey.spthy server_agrees_with_client attack --defines=NO_ROLE_TAG"
	"control rekey.spthy next_epoch_secret_at_server attack --defines=NO_FRESH_EXCHANGE"
	"control rekey.spthy client_agrees_with_server attack --defines=UNPINNED_SHARE"
	"control rekey.spthy client_agrees_with_server attack --defines=UNCHAINED_PIN --heuristic=C"
)

IDENTITY=(
	"equivalence identity.pv identity-sealed.pvl true"
	"equivalence identity.pv identity-unsealed.pvl attack"
	"equivalence identity.pv identity-accepts-identified.pvl attack"
	"equivalence identity.pv identity-accepts-settled.pvl attack"
)

# Builds the image of one target of the Dockerfile, once.
image() {
	if ! docker image inspect "$2" > /dev/null 2>&1; then
		docker build --target "$1" -t "$2" "$HERE" >&2
	fi
}

# One thread of the runtime needs less memory than one for each core, so two
# runs share a runner. The derivation check has a time limit of its own,
# which load can trip.
tamarin() {
	image tamarin "$IMAGE"
	docker run --rm --network none --memory=7g --cpus=2 -e LC_ALL=C.UTF-8 -v "$HERE:/work:ro" -w /work "$IMAGE" \
		timeout "$LIMIT_SECONDS" tamarin-prover +RTS -N1 -RTS --quit-on-warning --derivcheck-timeout=0 "$@" 2>&1
}

proverif() {
	image proverif "$PROVERIF_IMAGE"
	docker run --rm --network none --memory=7g --cpus=2 -v "$HERE:/work:ro" -w /work "$PROVERIF_IMAGE" \
		timeout "$LIMIT_SECONDS" proverif "$@" 2>&1
}

prove() {
	case " $* " in
		*' --prove='*) ;;
		*) set -- --prove "$@" ;;
	esac

	tamarin "$@"
}

summary() {
	sed -n '/summary of summaries:/,$p'
}

# Prints the exit code and the end of the output of a run of Tamarin that
# gave no result, so the log of a failed job shows the cause.
ending() {
	printf '        exit code %s, and the output ends:\n' "$1"
	printf '%s\n' "$2" | tail -n 20 | sed 's/^/        /'
}

# Proves every lemma of a model in the mode its flags select, or of one shard
# of that mode, and holds each to `verified`. One run per lemma keeps the
# memory of a run to one proof, because one run of every lemma holds every
# proof until it ends.
sound() {
	local model="$1"
	shift
	local started=$SECONDS

	local shard=1/1
	if [[ "${1:-}" =~ ^[0-9]+/[0-9]+$ ]]; then
		shard="$1"
		shift
	fi

	local index="${shard%/*}"
	local count="${shard#*/}"

	# A run that proves nothing lists every lemma of the mode.
	local lemmas
	lemmas="$(tamarin "$model" "$@" | summary | sed -nE 's/^ *([A-Za-z0-9_]+) \((all-traces|exists-trace)\).*/\1/p')"

	local position=0
	local proved=0
	local total=0
	local lemma
	for lemma in $lemmas; do
		position=$((position + 1))
		if [ $(((position - 1) % count + 1)) -ne "$index" ]; then
			continue
		fi

		total=$((total + 1))

		local output
		local status=0
		output="$(prove "$model" "$@" "--prove=$lemma")" || status=$?

		local line
		line="$(printf '%s\n' "$output" | summary | grep -E "^ *$lemma \(" || true)"
		if [ "$status" -eq 0 ] && grep -q ': verified' <<< "$line"; then
			proved=$((proved + 1))
		else
			printf '        %s: %s\n' "$lemma" "${line:-no result}"
			if [ -z "$line" ]; then
				ending "$status" "$output"
			fi
		fi
	done

	local verdict=FAILED
	if [ "$total" -gt 0 ] && [ "$proved" -eq "$total" ]; then
		verdict=ok
	fi

	local name="$model"
	if [ "$shard" != 1/1 ]; then
		name="$model $shard"
	fi

	[ "$verdict" = ok ] || FAILED=$((FAILED + 1))
	printf '%-7s %5ss  sound %s%s, %s of %s lemmas\n' "$verdict" "$((SECONDS - started))" "$name" "${*:+ $*}" "$proved" "$total"
}

# Runs one control, and holds its lemma to the result that shows the attack.
# Every other lemma of the run reads `analysis incomplete`, so the check reads
# the line of this lemma alone.
control() {
	local model="$1"
	local lemma="$2"
	local result="$3"
	shift 3
	local started=$SECONDS

	if [ "$result" = attack ]; then
		result='falsified - found trace'
	fi

	local output
	local status=0
	output="$(prove "$model" "--prove=$lemma" "$@")" || status=$?

	local line
	line="$(printf '%s\n' "$output" | summary | grep -E "^ *$lemma \(" || true)"

	local verdict=FAILED
	if [ "$status" -eq 0 ] && grep -q ": $result" <<< "$line"; then
		verdict=ok
	fi

	[ "$verdict" = ok ] || FAILED=$((FAILED + 1))
	printf '%-7s %5ss  %s %s: %s\n' "$verdict" "$((SECONDS - started))" "$model" "$*" "${line:-no result}"
	if [ -z "$line" ]; then
		ending "$status" "$output"
	fi
}

# Runs ProVerif on a model with one library, and holds its result. `true`
# needs the equivalence to hold. `attack` needs the trace that tells the two
# sides apart, after which ProVerif reports that it cannot prove the
# equivalence.
equivalence() {
	local model="$1"
	local library="$2"
	local result="$3"
	local started=$SECONDS

	local output
	local status=0
	output="$(proverif -lib "$library" "$model")" || status=$?

	local holds=0
	if grep -q '^RESULT Observational equivalence is true\.' <<< "$output" \
		&& ! grep -q '^RESULT Observational equivalence \(cannot be proved\|is false\)' <<< "$output"; then
		holds=1
	fi

	local found=0
	if grep -q '^A trace has been found\.' <<< "$output"; then
		found=1
	fi

	local verdict=FAILED
	if [ "$status" -eq 0 ] && [ "$result" = true ] && [ "$holds" -eq 1 ]; then
		verdict=ok
	fi
	if [ "$status" -eq 0 ] && [ "$result" = attack ] && [ "$holds" -eq 0 ] && [ "$found" -eq 1 ]; then
		verdict=ok
	fi

	local line
	line="$(grep '^RESULT ' <<< "$output" | tail -n 1 || true)"

	[ "$verdict" = ok ] || FAILED=$((FAILED + 1))
	printf '%-7s %5ss  %s -lib %s: %s\n' "$verdict" "$((SECONDS - started))" "$model" "$library" "${line:-no result}"
	if [ -z "$line" ]; then
		ending "$status" "$output"
	fi
}

# Runs one run. Its words carry no quote and no glob, so a split at each space
# gives its arguments.
perform() {
	local words
	read -ra words <<< "$1"
	"${words[@]}"
}

# Prints each run of the group `$1`, one per line.
members() {
	if ! printf '%s\n' "${GROUP_NAMES[@]}" | grep -qx -- "$1"; then
		echo "no such group: $1" >&2
		return 1
	fi

	local -n runs="${1^^}"
	printf '%s\n' "${runs[@]}"
}

# Runs each run of the group `$1` in a process of its own, PARALLEL at a time,
# and fails when one of them fails.
group() {
	local started=$SECONDS
	local status=0
	members "$1" | xargs -d '\n' -P "$PARALLEL" -I{} "$0" run {} || status=$?

	printf '%s: %ss\n' "$1" "$((SECONDS - started))"
	return "$status"
}

if [ "${1:-}" = list ]; then
	if [ -n "${2:-}" ]; then
		members "$2"
	else
		printf '%s\n' "${GROUP_NAMES[@]}"
	fi
	exit
fi

if [ "${1:-}" = group ]; then
	group "${2:-}"
	exit
fi

if [ "${1:-}" = all ]; then
	failed=0
	for name in "${GROUP_NAMES[@]}"; do
		group "$name" || failed=$((failed + 1))
	done

	echo "$failed of ${#GROUP_NAMES[@]} groups failed, total ${SECONDS}s"
	[ "$failed" -eq 0 ]
	exit
fi

if [ "${1:-}" = run ]; then
	for name in "${GROUP_NAMES[@]}"; do
		while IFS= read -r entry; do
			if [ "$entry" = "${2:-}" ]; then
				perform "$entry"
				[ "$FAILED" -eq 0 ]
				exit
			fi
		done < <(members "$name")
	done

	echo "no such run: ${2:-}" >&2
	exit 1
fi

if [ "${1:-}" = trace ]; then
	shift
	prove "$@"
	exit
fi

OUTPUT="$(prove "$@")" || STATUS=$?
if ! printf '%s\n' "$OUTPUT" | grep -q 'summary of summaries:'; then
	echo "no summary, exit code ${STATUS:-0}" >&2
	printf '%s\n' "$OUTPUT" | tail -n 30 >&2
	exit 1
fi

printf '%s\n' "$OUTPUT" | summary

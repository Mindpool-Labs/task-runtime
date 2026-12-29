#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Reject private-repository references and internal delivery terminology from
# tracked public source. This script intentionally does not scan itself because
# its built-in test corpus contains forbidden examples.

set -u

# The section sign is built from its UTF-8 bytes, so this file holds only ASCII text.
section_sign=$(printf '\302\247')
pattern='docs/(superpowers|aegisvm-artifacts)|(prd|arch|standards|spec|design)[[:space:]]*'"$section_sign"'|prd[[:space:]]*(fr|nfr)-[0-9]+|(^|[^[:alnum:]_])(per[[:space:]]+)?(fr|nfr)-[0-9]+(\.[0-9]+)?|(^|[^[:alnum:]])phase[-_[:space:]]*[0-9]+([^[:alnum:]]|$)|(^|[^[:alnum:]_])p-0[1-9]([^[:alnum:]_]|$)|(^|[^[:alnum:]_])spike([^[:alnum:]_]|$)|(^|[^[:alnum:]])bring[-_[:space:]]*ups?([^[:alnum:]]|$)|research[[:space:]]+note[[:space:]]*'"$section_sign"'|audit[[:space:]-]*finding[[:space:]-]*(id[[:space:]-]*)?#[[:space:]]*[0-9]+|audit[[:space:]-]*finding[[:space:]-]*(id[[:space:]-]*)?[a-z]+-?[0-9]+|bsl-1\.1|neuronedge\.ai|design[[:space:]-]+partners?|joined[[:space:]]+mindpool|premium[[:space:]-]+tier|/users/[^/]+/(development|desktop|documents|downloads)/|commercial/ne-control-plane|(^|[^[:alnum:]_])lp-[1-4]([^[:alnum:]_]|$)|tenantstate|sessionstore|infrastacks'

delivery='(^|[^[:alnum:]_])(P-1[0-9]|ADR-[0-9]+|wave[0-2]|OD-[A-Z0-9-]+|Wave [A-Z][0-9])([^[:alnum:]_]|$)'

matches_pattern() {
    printf '%s\n' "$1" | grep -E -i "$pattern" >/dev/null
}

expect_match() {
    if ! matches_pattern "$2"; then
        echo "public-boundary self-test failed: expected match: $1" >&2
        exit 2
    fi
}

expect_no_match() {
    if matches_pattern "$2"; then
        echo "public-boundary self-test failed: unexpected match: $1" >&2
        exit 2
    fi
}

run_self_test() {
    expect_match 'private superpowers path' 'See docs/superpowers/specs/CURRENT.md'
    expect_match 'commercial domain' 'Hosted at https://app.neuronedge.ai'
    expect_match 'internal plan id' 'Scheduled for LP-1 execution'
    expect_match 'section citation' "See the PRD ${section_sign}4"
    home_root=Users
    expect_match 'local checkout path' "/${home_root}/dev/Development/private/repo"
    expect_match 'legacy org name' 'Transferred from Infrastacks'
    expect_match 'bsl reference' 'Previous version used BSL-1.1'
    expect_no_match 'neutral technical doc' 'Verifies RFC 8785 canonical JSON digests and Ed25519 signatures.'
    expect_no_match 'apache license text' 'Licensed under the Apache License, Version 2.0.'
}

run_self_test

status=0
for source in working index; do
    for rule in public delivery; do
        if [ "$rule" = public ]; then
            set -- -I -n -E -i -e "$pattern"
        else
            set -- -I -n -E -e "$delivery"
        fi
        if [ "$source" = index ]; then
            set -- --cached "$@"
        else
            set -- --untracked "$@"
        fi
        git grep "$@" -- . ':!scripts/check-public-boundary.sh'
        case $? in
            1) ;;
            *) status=1 ;;
        esac
    done
done

# Check the incoming history. A shallow checkout still checks the tip.
base=${PUBLIC_BOUNDARY_BASE:-main}
if git rev-parse --verify -q "$base^{commit}" >/dev/null && [ "$(git rev-parse "$base")" != "$(git rev-parse HEAD)" ]; then
    messages=$(git log --format=%B "$base..HEAD") || exit 2
else
    messages=$(git log -1 --format=%B) || exit 2
fi
if matches_pattern "$messages" || printf '%s\n' "$messages" | grep -E "$delivery" >/dev/null; then
    echo "public-boundary violation in commit messages" >&2
    status=1
fi
exit "$status"

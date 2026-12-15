#!/bin/sh
# leak-scan.sh: fail if the tree or its history holds things a public
# checkout should not: absolute home-directory paths, private keys and access
# tokens, commit co-author trailers, closed-licence markers and email
# addresses other than the project's own and documentation examples.
#
#   sh scripts/leak-scan.sh               scan the files and commit messages
#   TOOLMARK_LEAK_EXTRA=FILE sh ...        also scan for the extended regexes in
#                                         FILE, one per line: case-insensitive,
#                                         or case-sensitive with the prefix
#                                         "case:". Keep FILE outside the
#                                         repository; it is where a private
#                                         list of internal names belongs.
#
# What is scanned: every file git tracks or would track, and, when the
# directory is a git repository with commits, every commit's author,
# committer and message on every branch and tag. Other refs (stashes, refs
# that local tools keep) are not read, and their number is printed: a plain
# push does not publish them, `git push --mirror` would.
#
# The character classes below (`b[y]`, `[A-Z ]*`) keep each pattern from
# matching this script's own text.
# Exit 0: no hits. Exit 1: hits (each printed as file:line:text).
set -eu

cd "$(dirname "$0")/.."

# Case-insensitive patterns.
CI_PATTERNS='co-authored-b[y]:
proprietar[y]|all rights reserve[d]'

# Case-sensitive patterns: home directories, private keys, access tokens.
CS_PATTERNS='/(home|Users|Volumes)/[A-Za-z]
-----BEGIN [A-Z ]*PRIVATE KEY-----
\bgh[pousr]_[A-Za-z0-9]{36,}
\bgithub_pat_[A-Za-z0-9_]{22,}
\bAKIA[0-9A-Z]{16}\b
\bxox[abprs]-[A-Za-z0-9-]{10,}
\bsk-(ant-|proj-)?[A-Za-z0-9_-]{32,}
\bhf_[A-Za-z0-9]{30,}
\bAIza[0-9A-Za-z_-]{35}'

# Email addresses, except the project's own and documentation examples.
EMAIL='[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b'
EMAIL_OK=':oss@thulite\.ai$|@(thulite\.ca|example\.(com|org))'

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    files=$(git ls-files -co --exclude-standard)
    if git rev-parse --verify -q HEAD >/dev/null 2>&1; then
        # One block per commit: who wrote it, who committed it, what it says.
        # Every branch and tag is read, here and on remotes: that is the
        # history a push publishes. Refs kept elsewhere by local tools
        # (stashes, editor checkpoints) are counted and named below, not read.
        git log --branches --tags --remotes \
            --format='commit %H%nauthor %an <%ae>%ncommitter %cn <%ce>%n%B' \
            > "$work/commit-messages"
        other_refs=$(git for-each-ref --format='%(refname)' \
            | grep -c -v -E '^refs/(heads|tags|remotes)/' || true)
    fi
else
    files=$(find . -path ./target -prune -o -path ./.git -prune -o -type f -print | sed 's|^\./||')
fi
commits=0
[ -f "$work/commit-messages" ] && commits=$(grep -c '^commit ' "$work/commit-messages" || true)

hits=0
scan() { # $1: grep flags, $2: pattern
    out=$(
        printf '%s\n' "$files" | while IFS= read -r f; do
            [ -f "$f" ] && grep -I -n -H $1 -e "$2" -- "$f" || true
        done
        if [ -f "$work/commit-messages" ]; then
            (cd "$work" && grep -n -H $1 -e "$2" -- commit-messages) || true
        fi
    )
    if [ -n "$out" ]; then
        printf '%s\n' "$out"
        hits=$((hits + $(printf '%s\n' "$out" | wc -l)))
    fi
}

old_ifs=$IFS
IFS='
'
for p in $CI_PATTERNS; do scan -iE "$p"; done
for p in $CS_PATTERNS; do scan -E "$p"; done
IFS=$old_ifs

emails=$(
    {
        printf '%s\n' "$files" | while IFS= read -r f; do
            [ -f "$f" ] && grep -I -n -H -E -o -e "$EMAIL" -- "$f" || true
        done
        if [ -f "$work/commit-messages" ]; then
            (cd "$work" && grep -n -H -E -o -e "$EMAIL" -- commit-messages) || true
        fi
    } | grep -v -E -e "$EMAIL_OK" || true
)
if [ -n "$emails" ]; then
    printf '%s\n' "$emails"
    hits=$((hits + $(printf '%s\n' "$emails" | wc -l)))
fi

if [ -n "${TOOLMARK_LEAK_EXTRA:-}" ]; then
    while IFS= read -r p; do
        case "$p" in
            '') ;;
            case:*) scan -E "${p#case:}" ;;
            *) scan -iE "$p" ;;
        esac
    done < "$TOOLMARK_LEAK_EXTRA"
fi

if [ "$hits" -ne 0 ]; then
    echo "leak-scan: $hits hit(s)" >&2
    exit 1
fi
echo "leak-scan: 0 hits in $(printf '%s\n' "$files" | wc -l | tr -d ' ') files and $commits commit message(s)"
if [ "${other_refs:-0}" -ne 0 ]; then
    echo "leak-scan: note: $other_refs ref(s) outside branches and tags were not read; do not publish them (no \`git push --mirror\`)"
fi

#!/usr/bin/env bash
# Sourced by the evaluation scripts. Provides one function:
#
#   blind_checkout <clone-url> <commit> <target-dir> [local-repository]
#
# Writes the files of <commit> into the empty directory <target-dir> and nothing
# else. The target is not a git repository, so the model under evaluation cannot
# read the fix from later commits, tags, branches, the reflog or the stash.
#
# With [local-repository] the files come from that repository, which is left
# unchanged, and <clone-url> is ignored.

# The body is a subshell, so the trap and variables do not leak into the caller.
blind_checkout() (
    clone_url="$1"
    commit="$2"
    target="$3"
    local_repository="${4:-}"

    fail() {
        echo "blind_checkout: $1" >&2
        exit 1
    }

    # A branch or tag could move past the vulnerable commit.
    [[ "$commit" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] ||
        fail "expected a full commit ID, got '$commit'"
    mkdir -p "$target" || fail "cannot create $target"
    target="$(cd "$target" && pwd)" || fail "cannot enter $target"
    [[ -z "$(ls -A "$target")" ]] || fail "$target is not empty"

    scratch="$(mktemp -d -t source-objects-XXXX)" || fail "cannot create a temporary directory"
    trap 'rm -rf -- "$scratch"' EXIT

    if [[ -n "$local_repository" ]]; then
        git_dir="$(git -C "$local_repository" rev-parse --absolute-git-dir)" ||
            fail "cannot read repository $local_repository"
    else
        git_dir="$scratch/repository.git"
        git init -q --bare "$git_dir" || fail "cannot create a temporary repository"
        git --git-dir="$git_dir" fetch -q --depth 1 --no-tags "$clone_url" "$commit" ||
            fail "cannot fetch $commit from $clone_url"
    fi

    # Not "git archive": it drops export-ignore files and expands export-subst
    # placeholders, which can print ref names. A private index keeps the local
    # repository's own index untouched, and a sparse local checkout must not make
    # the snapshot sparse.
    export GIT_INDEX_FILE="$scratch/index"
    snapshot_git() {
        git --git-dir="$git_dir" --work-tree="$target" -c core.sparseCheckout=false "$@"
    }
    snapshot_git read-tree "$commit" || fail "cannot read commit $commit"
    snapshot_git checkout-index --all --prefix="$target/" || fail "cannot write $target"
)

#!/usr/bin/env bash
# What a service's setup script created (tools/relabel-setup.sh), with the
# real setfiles, which writes nothing (just test-applier):
#   bash tests/relabel-setup.sh tools/relabel-setup.sh tools/setfiles-escape.sh
set -euo pipefail
work=$(realpath "$(mktemp -d)")
trap 'rm -rf "$work"' EXIT
export work
# shellcheck source=tools/setfiles-escape.sh
. "$2"
# shellcheck source=tools/relabel-setup.sh
. "$1"

# restorecon needs a loaded policy. setfiles is the same program, but does not
# resolve the links above a path. Files whose name has "bad" in it have the
# wrong label, any other has none to be given.
cat > "$work/file_contexts" << END
$work/.*	<<none>>
$work/.*bad[^/]*	system_u:object_r:etc_t:s0
END
cat > "$work/restorecon" << 'END'
#!/usr/bin/env bash
echo run >> "$work/runs"
paths=() dir=
for p in "${@:3}"; do
  [ "${p%/*}" = "$dir" ] || { dir=${p%/*} real=$(realpath "${p%/*}"); }
  paths+=("$real/${p##*/}")
done
exec setfiles "$1" "$2" "$work/file_contexts" "${paths[@]}"
END
cat > "$work/relabel" << 'END'
#!/usr/bin/env bash
printf '%q\n' "$@" >> "$work/relabelled"
END
chmod +x "$work/restorecon" "$work/relabel"
# shellcheck disable=SC2034 # (used by relabel_setup)
restorecon=$work/restorecon relabel=$work/relabel

# check NAME RUNS PATH...: the last call relabelled just these paths
check() {
  local name=$1 runs=$2 got want
  shift 2
  got=$(LC_ALL=C sort "$work/relabelled")
  want=$([ $# = 0 ] || printf '%q\n' "$@" | LC_ALL=C sort)
  [ "$got" = "$want" ] || {
    printf 'FAIL %s: relabelled\n%s\nwanted\n%s\n' "$name" "$got" "$want"
    exit 1
  }
  got=$(wc -l < "$work/runs")
  [ "$got" -le "$runs" ] || {
    echo "FAIL $name: $got runs of restorecon, wanted at most $runs"
    exit 1
  }
  echo "ok   $name"
}
setup() {
  : > "$work/runs"
  : > "$work/relabelled"
  relabel_setup "$@" || : # (no set -e within, as in the unit)
}

many=$work/many
mkdir "$many"
(cd "$many" && printf 'entry-%s\n' {1..3000} | xargs touch)
setup "$many"
check "3000 entries with the right label: a few runs, nothing relabelled" 13

touch "$many"/{bad,.bad-hidden,bad-9999}
mkdir "$many/dir"
touch "$many/dir/bad-deeper"
setup "$many"
check "the wrong entries, not what is below a right one" 13 "$many"/{bad,.bad-hidden,bad-9999}

names=$work/names
mkdir "$names"
# shellcheck disable=SC1003,SC1083
touch "$names"/{plain,'bad x','bad*','{bad,plain}','bad\','~bad','bad[a]',$'bad\nline',$'bad\xff'}
ln -s /nonexistent "$names/bad-link"
setup "$names"
check "hostile names are taken literally" 2 "$names"/*bad*

ln -s "$names" "$work/link"
: > "$work/names/gone"
setup "$work/link" "$work/missing"
check "a link itself is looked at, not where it leads; a missing path is not" 1

mkdir -p "$work/real/state"
touch "$work/real/state/bad"
ln -s real "$work/via"
setup "$work/via/state"
check "a path through a link: the entry as it was given" 2 "$work/via/state/bad"

mkdir "$work/bad-dir"
touch "$work/bad-dir/bad"
setup "$work/bad-dir"
check "a directory with the wrong label: once, with what is below it" 1 "$work/bad-dir"

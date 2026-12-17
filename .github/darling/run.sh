#!/bin/bash
# Cargo runner: run.sh <test binary> [args]. Boots Darling and runs each test.
set -euo pipefail

# One prefix per container, in the mounted /tmp: overlayfs cannot use the
# container's own filesystem as its upper layer.
state=/var/tmp/darling-home
[ -e "$state" ] || mktemp -d /tmp/darling.XXXXXX >"$state"
HOME=$(<"$state")
export HOME DPREFIX=$HOME/prefix

# Darling refuses to start for a user without a passwd entry.
getent passwd "$(id -u)" >/dev/null ||
  echo "cross:x:$(id -u):$(id -g)::$HOME:/bin/bash" >>/etc/passwd

# Darling mounts the container at /Volumes/SystemRoot. Link the directories the
# binaries refer to by absolute path.
links=
for path in "$1" "$PWD"; do
  top=/$(cut -d/ -f2 <<<"$path")
  links+="[ -e $path ] || ln -sfn /Volumes/SystemRoot$top $top; "
done
binary=$1
shift

printf -v command '%q ' "/Volumes/SystemRoot/opt/darling-runner/tests.sh" "$binary" "$@"
printf -v cwd '%q' "$PWD"
exec darling shell /bin/bash -c "$links cd $cwd && RUST_LOG=off CLASH_RS_CI=true /bin/bash $command"

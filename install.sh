#!/usr/bin/env bash
# Install or update Snifferoo from its GitHub repository on Kali Linux.
set -Eeuo pipefail

repo_url=https://github.com/myfriendshane/snifferoo.git
install_dir=/opt/snifferoo
branch=main

usage() {
  cat <<'EOF'
Usage: sudo bash install.sh

Installs Kali dependencies and clones or safely updates Snifferoo in
/opt/snifferoo. Close the GUI and any active capture before updating.
EOF
}

fail() {
  printf 'Install failed: %s\n' "$*" >&2
  exit 1
}

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  usage
  exit 0
fi
(( $# == 0 )) || { usage >&2; exit 2; }
(( EUID == 0 )) || fail 'Run with sudo on Kali Linux.'
[[ -r /etc/os-release ]] || fail 'Cannot identify this Linux distribution.'
# shellcheck source=/dev/null
. /etc/os-release
[[ ${ID:-} == kali ]] || fail 'This installer is intended for Kali Linux.'
command -v apt-get >/dev/null || fail 'apt-get is unavailable.'
command -v flock >/dev/null || fail 'flock is unavailable; install util-linux first.'
command -v stat >/dev/null || fail 'stat is unavailable; install coreutils first.'
umask 077

lock_dir=/run/lock/snifferoo
[[ -d /run/lock ]] || fail '/run/lock is unavailable.'
if [[ -e $lock_dir || -L $lock_dir ]]; then
  [[ -d $lock_dir && ! -L $lock_dir ]] || fail "$lock_dir is not a directory."
else
  mkdir -m 700 -- "$lock_dir" || fail "Could not create $lock_dir."
fi
[[ $(stat -c %u -- "$lock_dir") == 0 && $(stat -c %a -- "$lock_dir") == 700 ]] ||
  fail "$lock_dir must be private and owned by root."
exec 9>>"$lock_dir/capture.lock"
flock -n 9 || fail 'A capture or another installation is active. Stop it before updating.'

existing=0
if [[ -e $install_dir || -L $install_dir ]]; then
  existing=1
  command -v git >/dev/null || fail 'Git is required to validate the existing checkout.'
  [[ ! -L $install_dir && -d $install_dir && -d $install_dir/.git ]] ||
    fail "$install_dir exists but is not a Git checkout. Nothing was changed there."
  [[ $(stat -c %u -- "$install_dir") == 0 && $(stat -c %u -- "$install_dir/.git") == 0 ]] ||
    fail "$install_dir must be owned by root."
  [[ $(git -C "$install_dir" remote get-url origin) == "$repo_url" ]] ||
    fail "$install_dir does not point to $repo_url."
  [[ $(git -C "$install_dir" branch --show-current) == "$branch" ]] ||
    fail "$install_dir is not on branch $branch."
  checkout_status=$(git -C "$install_dir" status --porcelain --untracked-files=normal) ||
    fail "Could not inspect $install_dir for local changes."
  [[ -z $checkout_status ]] ||
    fail "$install_dir has local changes. Review them before updating."
  git -C "$install_dir" fetch origin "$branch"
  git -C "$install_dir" merge-base --is-ancestor HEAD FETCH_HEAD ||
    fail 'Local history has diverged from GitHub. No files were overwritten.'
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  git ca-certificates python3 python3-tk arp-scan dsniff tcpdump iptables \
  iproute2 util-linux procps coreutils

if (( existing )); then
  git -C "$install_dir" merge --ff-only FETCH_HEAD
else
  git clone --branch "$branch" --single-branch "$repo_url" "$install_dir"
fi

for file in kali_mitm_gui.py kali_mitm_core.py kali-mitm-demo.sh; do
  [[ -f $install_dir/$file ]] || fail "The Git checkout is missing $file."
done

revision=$(git -C "$install_dir" rev-parse --short HEAD) || fail 'Could not read the installed revision.'
printf 'Installed Snifferoo %s in %s\n' "$revision" "$install_dir"
printf '%s\n' 'Launch from your Kali desktop session:'
printf '%s\n' '  sudo --preserve-env=DISPLAY,XAUTHORITY,WAYLAND_DISPLAY,XDG_RUNTIME_DIR \'
printf '%s\n' '    /usr/bin/python3 -Es /opt/snifferoo/kali_mitm_gui.py'

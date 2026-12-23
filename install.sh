#!/usr/bin/env bash
# Installs Ossyra for the current user (no sudo).
#   ./install.sh [--upstream 127.0.0.1:3000] [--listen 127.0.0.1:8080] [--service]
#   ./install.sh --uninstall        (keeps your configuration and database)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bin_dir="${HOME}/.local/bin"
config_dir="${XDG_CONFIG_HOME:-${HOME}/.config}/ossyra"
unit="${HOME}/.config/systemd/user/ossyra.service"
listen="127.0.0.1:8080"
upstream="127.0.0.1:3000"
service=no

while [ $# -gt 0 ]; do
  case "$1" in
    --listen) listen="$2"; shift 2 ;;
    --upstream) upstream="$2"; shift 2 ;;
    --service) service=yes; shift ;;
    --uninstall)
      if [ -f "$unit" ]; then
        systemctl --user disable --now ossyra.service || true
        rm -f "$unit"
        systemctl --user daemon-reload
      fi
      rm -f "${bin_dir}/ossyra"
      echo "Removed ossyra. Configuration kept in ${config_dir}."
      exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ ! -f "${here}/Cargo.toml" ] && [ -x "${here}/ossyra" ]; then
  # A release archive ships the binary next to this script.
  prebuilt="${here}/ossyra"
else
  command -v cargo >/dev/null || { echo "Rust is required: https://rustup.rs" >&2; exit 1; }
  command -v cc >/dev/null || { echo "A C compiler is required (e.g. build-essential)." >&2; exit 1; }
  echo "Building (the first build takes a few minutes)..."
  (cd "$here" && cargo build --release --locked -p ossyra)
  prebuilt=""
fi
target_dir="${CARGO_TARGET_DIR:-${here}/target}"
# Cargo ran in $here, so a relative target directory is relative to it.
case "$target_dir" in /*) ;; *) target_dir="${here}/${target_dir}" ;; esac
built="${prebuilt:-${target_dir}/release/ossyra}"
install -D -m 0755 "$built" "${bin_dir}/ossyra"

if [ -f "${config_dir}/ossyra.toml" ]; then
  echo "Keeping the existing setup in ${config_dir}."
else
  "${bin_dir}/ossyra" init --dir "$config_dir" --listen "$listen" --upstream "$upstream"
fi

if [ "$service" = yes ]; then
  install -D -m 0644 "${here}/deploy/ossyra.service" "$unit"
  # Point the unit at the directory set up above, which XDG_CONFIG_HOME may have moved.
  # Escape what sed treats specially in a replacement, and % which systemd expands.
  unit_dir="$(printf '%s' "$config_dir" | sed -e 's/%/%%/g' -e 's/[\\&|]/\\&/g')"
  sed -i "s|--dir %h/.config/ossyra|--dir \"${unit_dir}\"|" "$unit"
  systemctl --user daemon-reload
  systemctl --user enable ossyra.service
  systemctl --user restart ossyra.service
  sleep 1
  systemctl --user is-active --quiet ossyra.service || {
    echo "The service did not start. See: journalctl --user -u ossyra" >&2
    exit 1
  }
  echo "Running as a user service. Console sign-in link: ossyra console"
else
  echo "Start it with: ossyra run"
fi

echo "Installed ${bin_dir}/ossyra"
case ":${PATH}:" in
  *":${bin_dir}:"*) ;;
  *) echo "Add ${bin_dir} to your PATH." ;;
esac

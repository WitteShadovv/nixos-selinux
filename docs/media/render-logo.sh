#!/usr/bin/env bash
# Regenerate the nixos-selinux logo and social preview from docs/media/src/.
# Tools come from this flake's pinned nixpkgs: resvg (with usvg), IBM Plex
# Mono (the name) and Inter (the preview's other text), so the output does
# not depend on the fonts of this machine.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

bin=$(nix build --no-link --print-out-paths --inputs-from "$repo" nixpkgs#resvg)/bin
inter=$(nix build --no-link --print-out-paths --inputs-from "$repo" nixpkgs#inter)/share/fonts
plex=$(nix build --no-link --print-out-paths --inputs-from "$repo" nixpkgs#ibm-plex)/share/fonts
font_args=(--skip-system-fonts --use-fonts-dir "$inter" --use-fonts-dir "$plex")

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Theme name, ink (the label and the name), accent (the label's hole and the hyphen).
while read -r theme ink accent; do
  sed -e "s/INK/$ink/g" -e "s/ACCENT/$accent/g" "$here/src/logo.svg" >"$tmp/logo-$theme.svg"
  # usvg turns the text into paths, so the SVG looks the same without the font.
  "$bin/usvg" "${font_args[@]}" "$tmp/logo-$theme.svg" "$here/logo-$theme.svg"
done <<'THEMES'
light #1C1917 #A85C0A
dark #F5F2EE #F2A13A
THEMES

"$bin/resvg" "${font_args[@]}" "$here/src/social-preview.svg" "$here/social-preview.png"

ls -l "$here"/logo-*.svg "$here"/social-preview.png

#!/usr/bin/env bash
set -euo pipefail

curl --proto '=https' --tlsv1.2 -sSf -L \
  https://install.determinate.systems/nix \
  | sh -s -- install --no-confirm

. /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh

nix profile install nixpkgs#direnv nixpkgs#nix-direnv
echo 'eval "$(direnv hook bash)"' >> ~/.bashrc
mkdir -p ~/.config/direnv
cat > ~/.config/direnv/direnvrc <<'DIRENVRC'
source $HOME/.nix-profile/share/nix-direnv/direnvrc
DIRENVRC

cd /root/xmitd
direnv allow .
eval "$(direnv hook bash)"
eval "$(direnv export bash)"

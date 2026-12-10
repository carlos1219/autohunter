#!/usr/bin/env bash
# Instala Go (sin sudo) + herramientas ProjectDiscovery + apkeep en WSL Ubuntu.
# naabu necesita libpcap-dev para compilar: sudo apt-get install -y libpcap-dev (una vez, a mano)
set -euo pipefail
GOV=1.24.4
mkdir -p "$HOME/.local" "$HOME/bin"
if [ ! -x "$HOME/.local/go/bin/go" ]; then
  curl -sSL "https://go.dev/dl/go${GOV}.linux-amd64.tar.gz" | tar -xz -C "$HOME/.local"
fi
export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH" GOTOOLCHAIN=auto
grep -q 'go/bin' "$HOME/.bashrc" || echo 'export PATH="$HOME/.local/go/bin:$HOME/go/bin:$HOME/bin:$PATH"' >> "$HOME/.bashrc"
for t in \
  github.com/projectdiscovery/subfinder/v2/cmd/subfinder \
  github.com/projectdiscovery/dnsx/cmd/dnsx \
  github.com/projectdiscovery/httpx/cmd/httpx \
  github.com/projectdiscovery/nuclei/v3/cmd/nuclei \
  github.com/projectdiscovery/katana/cmd/katana \
  github.com/google/osv-scanner/v2/cmd/osv-scanner \
  github.com/zricethezav/gitleaks/v8 \
  github.com/lc/gau/v2/cmd/gau \
  github.com/BishopFox/jsluice/cmd/jsluice \
  github.com/ffuf/ffuf/v2 \
  github.com/projectdiscovery/naabu/v2/cmd/naabu ; do
  echo "[*] go install $t"; go install -v "$t@latest" 2>&1 | tail -1
done
curl -sSL -o "$HOME/bin/apkeep" https://github.com/EFForg/apkeep/releases/latest/download/apkeep-x86_64-unknown-linux-gnu && chmod +x "$HOME/bin/apkeep"
"$HOME/go/bin/nuclei" -ut -silent || true
ls -la "$HOME/go/bin" "$HOME/bin"
echo INSTALL_DONE

#!/usr/bin/env bash
# Fetches the Solidity dependencies into contracts/lib (not committed), each pinned to an exact commit.
#   forge-std                      v1.9.4
#   skalenetwork/mldsa-solidity    088fee22dcacfc788fbf79bcc1b62daf4f26a5cf (v1.0.0, MIT) - the ML-DSA (FIPS 204) verifier
#     its submodules at the commits that tag pins:
#     OpenZeppelin/openzeppelin-contracts  acd4ff74de833399287ed6b31b4debf6b2b35527 (5.2.0)
#     skalenetwork/pq-verifier-interface   6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p lib
fetch() { # repo commit dest
  if [ ! -d "$3" ] || [ -z "$(ls -A "$3" 2>/dev/null)" ]; then
    rm -rf "$3"; mkdir -p "$(dirname "$3")"
    local tmp; tmp=$(mktemp -d)
    curl -sfL "https://github.com/$1/archive/$2.tar.gz" | tar xz -C "$tmp"
    mv "$tmp"/* "$3"; rm -rf "$tmp"
  fi
}
fetch foundry-rs/forge-std 1eea5bae12ae557d589f9f0f0edae2faa47cb262 lib/forge-std
fetch skalenetwork/mldsa-solidity 088fee22dcacfc788fbf79bcc1b62daf4f26a5cf lib/mldsa-solidity
fetch OpenZeppelin/openzeppelin-contracts acd4ff74de833399287ed6b31b4debf6b2b35527 lib/mldsa-solidity/lib/openzeppelin-contracts
fetch skalenetwork/pq-verifier-interface 6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02 lib/mldsa-solidity/lib/pq-verifier-interface
echo "contracts/lib ready (forge-std, mldsa-solidity + submodules)"

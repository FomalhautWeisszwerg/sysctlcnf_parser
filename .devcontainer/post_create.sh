#!/usr/bin/env bash

# This script installs latest updates and dev-tools that not included the base image.

set -euo pipefail
sudo apt-get update
sudo apt-get upgrade --assume-yes

rustup update
rustup component add llvm-tools rust-docs

# - cargo-edit
#   - A utility for managing cargo dependencies
# - cargo-expand
#   - debug helper by expanding macros
# - cargo-llvm-cov
#   - easily use LLVM source-based code coverage
# - cargo-outdated
#   - displaying when dependencies have newer versions available
cargo install      \
    cargo-edit     \
    cargo-expand   \
    cargo-llvm-cov \
    cargo-outdated

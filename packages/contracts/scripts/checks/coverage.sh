#!/usr/bin/env bash

set -euo pipefail

export COVERAGE=true
export SOLIDITY_COVERAGE=true

# Hardhat coverage

# FHE
export FHE=true; hardhat coverage
mv coverage coverage-fhe

# Regular
export FHE=false; hardhat coverage

# Reports are then uploaded to Codecov automatically by workflow, and merged.

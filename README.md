# intent-order-check

Offline checker for synthetic ERC-7683 intent orders, ERC-7930 address envelopes, framed ABI values, and dependency plans.

[![Checks](https://github.com/bde-labs/intent-order-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/intent-order-check/actions/workflows/checks.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.10+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/intent-order-check intent-order-check path/to/order.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/intent-order-check
intent-order-check path/to/order.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/intent-order-check.git && cd intent-order-check
python3 -B -m intent_order_check samples/clean.json
```

The bundled synthetic sample exits 0:

```
samples/clean.json: steps[0].arguments[0] framed-abi info: framed ABI value is static (96 bytes)
samples/clean.json: steps[0].arguments[1] framed-abi info: framed ABI value is static (96 bytes)
samples/clean.json: steps[0].arguments[2] framed-abi info: framed ABI value is dynamic (160 bytes)
samples/clean.json: variables[1].blockNumber order-shape info: block number is latest
plan: v0 v1 s0
```

## Overview

An offline Python 3.10+ checker for synthetic resolved intent orders. It checks address envelopes, framed ABI values, order shape, and dependency plans. It does not connect to a network or execute orders.

Run `python3 -B -m intent_order_check samples/clean.json` from this directory. Findings are printed in phase order, followed by a dependency plan when the hard graph is acyclic. Exit status is 0 for no errors, 1 for findings with errors, and 2 for invalid input or command usage. Run `bash check` for the offline tests and samples.

References: [ERC-7683](https://eips.ethereum.org/EIPS/eip-7683), [ERC-7930](https://eips.ethereum.org/EIPS/eip-7930), [CAIP-350 eip155](https://chainagnostic.org/CAIPs/caip-350), and the [Solidity ABI specification](https://docs.soliditylang.org/en/latest/abi-spec.html). The `openintentsframework/erc7683` repository is prior art; it is unlicensed and no code was copied from it.

## Check

```sh
bash check
```

## Contributing

Bug reports and sanitized fixtures are welcome. Open an [issue](https://github.com/bde-labs/intent-order-check/issues) or start a [discussion](https://github.com/bde-labs/intent-order-check/discussions). Run `bash check` from the repository root to verify all tests offline.

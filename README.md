# fork-poc

Foundry fork test that reproduces two stale-oracle issues on Ethereum mainnet in the Monolith
market contracts (`MonolithMarket/Monolith`, `src/Lender.sol`), pinned to block 26731663.

Run locally:
```
forge install foundry-rs/forge-std --no-commit
forge test --fork-url $ETH_RPC --fork-block-number 26731663 -vvv
```
CI (`.github/workflows/poc.yml`) runs the same command against a list of public RPCs and uploads
`out.txt`.

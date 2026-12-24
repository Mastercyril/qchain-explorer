# 13th Chamber Chain - block explorer

A public explorer for a node running the 13th Chamber Proof-of-Quantum-Work chain:
QSAM (Quantum State Amplitude Modulation, 1,000,000,000, transferable) and QBTC
(21,000,000, non-transferable) in one ledger, with every block carrying its own
quantum work proof.

The page connects live to the public node at https://qsam-qchain.fly.dev
(`/api/status`, `/api/blocks`, `/api/verify`, and `/api/block/<height>`). If that
node is unreachable, the explorer automatically uses a static fallback snapshot
baked into `index.html` and captured from the same node. Live and snapshot
payloads are rendered with the canonical QSAM name, Quantum State Amplitude
Modulation.

Mining, gossip, the Kotlin verifier and the self-replicating policy engine live
in the private source repository.

Canonical Solana QSAM is the Token-2022 mint
`48YZxAUXFcEG14kEWHyBBaEx1gabprkXxQsz2ViuPZPN`: 6 decimals, fixed supply of
1,000,000,000, mint and freeze authority revoked, metadata locked.
`5nHg43TTkmCafvUPpjnvu57hWMRXUheN3CFdDuzdQM9x` is the legacy, non-canonical token.
Chain signatures are Ed25519 by default; a transaction may also carry a
Winternitz signature over SHA-256, which the chain verifies on admission and
again on every block.

- Official hub: https://qsam.13thchamberllc.com
- Qryptocurrency: https://13thchamberllc.com/qryptocurrency/
- Public QChain node: https://qsam-qchain.fly.dev

13th Chamber LLC

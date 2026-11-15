# Post-quantum signatures (published copy)

`pq_sign.py` is the post-quantum signing module from the 13th Chamber chain,
published here so the code can be read without access to the private source repo.

It depends on two small helpers from the chain's `wallet.py`:

* `b58encode` / `b58decode` - base58, the address and key encoding used everywhere
* `canonical` - sorted-key JSON bytes, so a signature covers exactly one byte string

What it implements: Winternitz one-time signatures (w=8) over SHA-256, plus
hybrid signing where the post-quantum root is committed inside the Ed25519 payload
and the post-quantum signature covers the Ed25519 signature. A hybrid spend needs
both secrets. Each post-quantum key signs exactly one transaction by design.

Status: implemented and tested, not yet wired into live block validation. The
running chain still validates Ed25519 alone.

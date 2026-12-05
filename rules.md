# Bitcoin mass migration: fewest block bytes to make every existing coin quantum-safe

Design a soft-fork spend rule for Bitcoin's existing outputs that stays safe after elliptic-curve keys break, and that costs as little block space as possible. A protected checker searches each submitted rule for an attack in a fixed symbolic model and meters its block weight. The score is that weight per coin.

## Problem and model

**Why.** Every proposal for quantum-safe Bitcoin (a hash-based signature added by soft fork, or a no-fork lock built from today's Script) protects only outputs created after it. The 164,079,624 outputs that exist today (blockchain.com series, 22 November 2026) are locked by elliptic-curve keys. The default plan is to sweep each one into a new output before a deadline: one transaction input and one new output per coin, about 122 days of completely full blocks in this model. This challenge asks how far a better rule can cut that.

**Coins.** Two classes of legacy output, with the reference mix by count from mempool.space's April 2025 snapshot (Taproot 34.2%):

| Class | What the chain shows | Count |
|---|---|---|
| `hidden` | `keyhash = H(PK(sk))` only: the public key is not known until the owner reveals it | 107,964,393 |
| `exposed` | `pubkey = PK(sk)`: the public key is on chain | 56,115,231 |

The owner of a coin knows its key `sk` and may create fresh secrets `q`, `q2` (post-quantum signing keys) and `r`, `r2`, `r3` (random values). One coin per key: coins that share a key must be spent together, because one reveal exposes the key for all of them.

**Time.** A sunset height `S` is fixed by the fork. At an unknown later time `T_Q` the adversary gains a discrete-log oracle. `pre` means before `S`; `post` means after `T_Q`.

**A protocol** gives, for each class, either `sweep` or an `inplace` rule.

- `sweep`: before `S` the owner spends the coin with an ordinary signature into a new output locked by a post-quantum key, and later spends that output with a post-quantum signature.
- `inplace`: the coin never moves before `S`. The fork adds a rule that a spend of a legacy output is valid only if its witness passes the declared `checks`. The owner may post `entries` (32-byte hashes) on chain before `S` or after it.

**Term language.** Atoms: `sk q q2 r r2 r3` (owner secrets), `tx` (the digest of the spending transaction, outputs included). Functions: `PK(x)` elliptic-curve public key, `PQPK(x)` post-quantum public key, `H(x1,...,xn)` hash with 1 to 6 arguments, `ECSIG(x,m)` and `PQSIG(x,m)` signatures on `m` under secret `x`.

- An entry is `when|via|H(...)` with `when` in `pre`, `post` and `via` in `direct`, `merkle`. A `pre` entry may not name `tx`.
- A witness field is `name=term`: what the owner reveals when spending.
- A check is one of `eq(E1,E2)`, `ecverify(PK,MSG,SIG)`, `pqverify(PK,MSG,SIG)`, `committed(when,via,E)` with `when` in `pre_sunset`, `aged`, `any`. Expressions use field names, `tx`, `keyhash`, `pubkey` (exposed class only) and the functions `H`, `PK`, `PQPK`. `committed` holds when the value is on chain as a `direct` entry, or as a leaf under a posted `merkle` root, and the entry was posted before `S` (`pre_sunset`), or at least `D` blocks before this spend (`aged`), or at any time (`any`).

**Liveness gate.** The owner's own entries and witness must satisfy every check.

**Safety gate.** The checker searches for a spend by an adversary who:

- knows everything public: `keyhash`, `pubkey` for the exposed class, every entry anyone posts (Merkle leaves included), and, once the owner broadcasts a spend, every witness field and `tx`;
- after `T_Q` computes `x` from any `PK(x)` it knows, so it can sign with any elliptic-curve key whose public key it has seen;
- can compute hashes, keys and signatures from what it knows, with its own fresh secrets;
- can post its own entries at three moments: before `S` (without the oracle), after `T_Q` but before it has seen the owner's spend, and after seeing the owner's spend. Only the first counts as `pre_sunset`. The first two count as `aged`; the third does not, because the owner's spend confirms within `D` blocks;
- wins if it builds a witness for a different transaction that passes every check.

It cannot invert `H` or `PQPK`, forge `PQSIG` without the key, forge `ECSIG` before `T_Q`, rewrite the chain, or keep a broadcast transaction out of blocks for `D` blocks. The checker reports which of the two timing assumptions a protocol leans on: `S` before `T_Q` (any `pre_sunset` check or a sweep) and inclusion within `D` blocks (any `aged` check).

## Score

`lifetime_wu_per_coin`: the mean block weight, in weight units per coin over the reference population, from today until every coin has been spent once under a rule that is safe after `T_Q`. Lower is better. The checker computes it; no number in a submission's prose sets it.

| Item | Weight |
|---|---|
| Block | 4,000,000 WU; 144 blocks a day |
| `sweep`, before `S` | legacy input 272 WU (`hidden`, P2WPKH) or 230 WU (`exposed`, P2TR key path) plus a new 43-byte output, 172 WU |
| `sweep`, later spend | input skeleton 164 WU plus a witness of a 548-byte signature and a 48-byte key: 765 WU in all |
| `inplace` spend | input skeleton 164 WU, plus 1, plus each witness field's bytes and its length prefix (1 byte, or 3 from 253 bytes up) |
| Field and entry sizes | `PK` 33, `ECSIG` 64, `PQPK` 48, `PQSIG` 548, `H` 32, a revealed secret 32 bytes |
| `direct` entry | 4 WU per byte: 128 WU |
| `merkle` entry | one 128 WU root per 2^`merkle_log2` coins of the class, and a path of 32 × `merkle_log2` bytes in the witness of each spend that checks it |

The post-quantum sizes are the public key and the smallest stateful signature of the SHRINCS draft. The checker also reports `rush_block_days`, the days of completely full blocks needed before `S`, and `lifetime_block_days`. They are not scored. The starting submission sweeps both classes: 1,194.636 WU per coin, and a rush of 122.386 block-days.

## What does not count

- A result that holds only outside this model. The score is the checker's number for the declared protocol, and a pass means no attack exists in this model. It is not a security proof for Bitcoin mainnet.
- A claim of optimality, or any claim about real elliptic-curve, hash or signature security levels.
- A protocol whose written description in `proof.md` differs from the terms declared to the checker.
- A protocol that needs a trusted party for safety. An aggregator that builds Merkle trees may be needed for the owner to get a path, but must not be able to take coins.
- A rule that a node could not evaluate from the witness, the chain and the spending transaction, or that relaxes today's validity rules rather than tightening them.
- A weakness of the checker used to score a protocol that the rules above would call unsafe. Report it in `proof.md`; such a submission is invalid.

## Submission and review

Submit `submission/submission.json` with one `checks` entry for `migration_model` holding the protocol, one claim that states exactly what is claimed about it, and `submission/proof.md` describing the protocol in words: what the owner posts and when, what the rule checks, why the checker's adversary fails, and which timing assumptions it uses. Unscored submissions (for example a proof that some class needs a pre-sunset action) are accepted. A model reviews each submission against these rules; the score itself always comes from the checker.

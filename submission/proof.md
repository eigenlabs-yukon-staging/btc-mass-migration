# In-place migration with hashes only: nobody moves a coin, exposed keys register one hash

## The protocol in words

No coin moves before the sunset `S`. The fork adds one rule per class for spending a legacy output afterwards. Commitments are batched four to a Merkle root (`merkle_log2` is 2).

**Hidden class** (the chain shows only `keyhash = H(PK(sk))`). The owner does nothing before `S`.

1. To spend, the owner first gets the hash `H(PK(sk), tx)` into a posted Merkle batch (`post|merkle`), where `tx` is the exact spending transaction.
2. The owner waits `D` blocks.
3. The owner broadcasts the spend and reveals one field, `a = PK(sk)`, with the two-hash Merkle path.

The rule checks `eq(H(a), keyhash)`: the revealed key is this coin's key. It checks `committed(aged, merkle, H(a, tx))`: a commitment to this key and this exact transaction has been on chain for at least `D` blocks.

**Exposed class** (the chain shows `pubkey = PK(sk)`). Before `S` the owner picks a random secret `r` and gets the hash `H(sk, r)` into a posted Merkle batch (`pre|merkle`). That is the only action before the sunset.

1. To spend, the owner first gets `H(r, tx)` into a posted Merkle batch (`post|merkle`).
2. The owner waits `D` blocks.
3. The owner broadcasts the spend and reveals two fields, `k = sk` and `u = r`, with the two Merkle paths.

The rule checks `eq(PK(k), pubkey)`: the revealed secret key is this coin's key. It checks `committed(pre_sunset, merkle, H(k, u))`: a hash of that key and `u` was on chain before `S`. It checks `committed(aged, merkle, H(u, tx))`: a commitment to `u` and this exact transaction has been on chain for at least `D` blocks.

Every check uses only the witness, the chain and the spending transaction, so a node can evaluate it. The rule only adds conditions to spends of legacy outputs, so it tightens validity.

## Why the checker's adversary fails

**Hidden class.** Until the owner broadcasts, the adversary holds `keyhash` and the owner's commitment, both hashes, and cannot invert them, so it does not know `PK(sk)` and cannot build a commitment `H(PK(sk), tx')` for its own transaction `tx'`. After the broadcast it knows `PK(sk)`, and with the oracle `sk`, but a commitment it posts now is not `aged`: the owner's spend confirms within `D` blocks. The owner's own commitment names `tx`, not `tx'`.

**Exposed class.** Before `T_Q` the adversary has no oracle, so it does not know `sk` and cannot compute any hash `H(sk, x)`. The sunset precedes `T_Q`, so no entry of the adversary's that contains `sk` counts as `pre_sunset`. After `T_Q` it knows `sk`, but the only `pre_sunset` hash of the form `H(sk, x)` on chain is the owner's, with `x = r`, and `r` is secret until the owner's spend is broadcast. The adversary therefore cannot post `H(r, tx')` before that broadcast, and one posted after it is not `aged`. Revealing `sk` gives the adversary nothing new: after `T_Q` it can compute `sk` from `pubkey` anyway.

**The aggregator** that builds Merkle batches is not trusted for safety. It sees every leaf, as the model's adversary does. It can refuse to include a leaf or withhold a path, which delays the owner, who can use another aggregator or post the hash directly. It cannot take a coin.

Timing assumptions used: the sunset precedes `T_Q` (the exposed class), and inclusion within `D` blocks (both classes).

## The cost, from the table in rules.md

| | hidden (107,964,393 coins) | exposed (56,115,231 coins) |
|---|---|---|
| Before `S` | 0 | one root per 4 coins: 128 / 4 = 32 WU |
| Commitment at spend | 128 / 4 = 32 WU | 128 / 4 = 32 WU |
| Spend: skeleton 164 + 1 + fields | 33 + 1 = 34 | (32 + 1) + (32 + 1) = 66 |
| Merkle paths: 64 + 1 each | 65 | 130 |
| Lifetime | 296 WU | 425 WU |

Mean: (107,964,393 × 296 + 56,115,231 × 425) / 164,079,624 = 340.118 WU per coin. Weight before `S`: 56,115,231 / 4 roots × 128 WU, which is 3.118 days of full blocks. The checker computes these numbers itself:

```json
{
 "passed": true,
 "lifetime_wu_per_coin": 340.118,
 "rush_wu_per_coin": 10.944,
 "rush_block_days": 3.118,
 "lifetime_block_days": 96.886,
 "live_hidden": true,
 "live_exposed": true,
 "safe_hidden": true,
 "safe_exposed": true,
 "needs_sunset_before_q": true,
 "needs_inclusion_within_d": true,
 "uses_pq_signature": false,
 "owner_steps_after_sunset": 2,
 "message": "no attack found in the model; owner's run accepted"
}
```

## Limits

- This is a result in the challenge's symbolic model. Hashes, keys and signatures are ideal objects there, and the two timing bounds are assumed. It is not a security proof for Bitcoin mainnet and not a claim that this is the cheapest rule.
- One coin per key. Coins that share a key must be spent together, because one reveal exposes the key for all of them.
- The rule is a soft fork that does not exist today. Nothing here says it would be adopted.
- A coin whose owner never acts is outside the protocol. An exposed-key coin whose owner posts nothing before the sunset is not protected by this rule.
- The weights come from the cost table in rules.md: commitments at 4 weight units per byte with no per-entry transaction overhead, which assumes many entries share a transaction.
- Spending takes two steps and a wait of `D` blocks, and the transaction cannot be changed after it is committed, so its fee is fixed in advance.
- After the spend, the coin's new output still needs a lock that is safe after `T_Q`. This protocol covers the legacy coin's last spend, not what comes after.

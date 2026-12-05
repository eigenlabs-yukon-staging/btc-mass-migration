# -*- coding: utf-8 -*-
"""Protected checker for the Bitcoin mass-migration challenge.

Reads one migration protocol (JSON on stdin), checks it in a symbolic model
against an adversary that gains a discrete-log oracle, and meters its cost in
Bitcoin block weight. Standard library only; no network; no submitted code is
executed: the protocol is data in a small term language.

The model, the term language and every constant below are stated in rules.md.
A pass means "no attack exists in this model", not "secure on mainnet".
"""
import json
import sys
from fractions import Fraction
from itertools import product

# --------------------------------------------------------------------------
# Reference population and weights (all in weight units, WU; 4 WU = 1 vbyte)
# --------------------------------------------------------------------------
N_TOTAL = 164079624            # unspent outputs, blockchain.com series, 22 Nov 2026
N_EXPOSED = 56115231           # 34.2% (P2TR share by count, mempool.space, Apr 2025)
N_HIDDEN = N_TOTAL - N_EXPOSED  # 107,964,393
N_CLASS = {"hidden": N_HIDDEN, "exposed": N_EXPOSED}

BLOCK_WU = 4000000
BLOCKS_PER_DAY = 144
DAY_WU = BLOCK_WU * BLOCKS_PER_DAY      # 576,000,000

INPUT_SKELETON = 164           # outpoint 36 + empty scriptSig 1 + sequence 4 = 41 B x 4
LEGACY_INPUT = {"hidden": 272, "exposed": 230}   # P2WPKH input; P2TR key-path input
NEW_OUTPUT = 172               # 43-byte output with a 34-byte script, x 4
ENTRY_WU_PER_BYTE = 4          # on-chain commitments are non-witness bytes
ROOT_WU = 32 * ENTRY_WU_PER_BYTE

SIZE = {"PK": 33, "ECSIG": 64, "PQPK": 48, "PQSIG": 548, "H": 32}
ATOM_SIZE = 32                 # a revealed secret
OWNER_ATOMS = ("sk", "q", "q2", "r", "r2", "r3")
ADV_ATOMS = ("ka", "ra")
ARITY = {"PK": 1, "PQPK": 1, "ECSIG": 2, "PQSIG": 2}
MAX_TERM_NODES = 64


class SpecError(Exception):
    pass


# --------------------------------------------------------------------------
# Terms: ("a", name) atom, ("v", name) variable, ("f", name, (args...))
# --------------------------------------------------------------------------
def A(name):
    return ("a", name)


def F(name, *args):
    return ("f", name, tuple(args))


def tokenize(text):
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t":
            i += 1
        elif c in "(),":
            out.append(c)
            i += 1
        elif c.isalnum() or c == "_":
            j = i
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            out.append(text[i:j])
            i = j
        else:
            raise SpecError("bad character in term: %r" % c)
    return out


def parse_term(text, env):
    """env maps identifiers to terms. Unknown identifiers are errors."""
    toks = tokenize(text)
    pos = [0]
    count = [0]

    def node():
        count[0] += 1
        if count[0] > MAX_TERM_NODES:
            raise SpecError("term too large")
        if pos[0] >= len(toks):
            raise SpecError("unexpected end of term")
        t = toks[pos[0]]
        pos[0] += 1
        if t in "(),":
            raise SpecError("unexpected %r" % t)
        if pos[0] < len(toks) and toks[pos[0]] == "(":
            pos[0] += 1
            args = []
            if pos[0] < len(toks) and toks[pos[0]] == ")":
                raise SpecError("empty argument list")
            while True:
                args.append(node())
                if pos[0] >= len(toks):
                    raise SpecError("missing )")
                if toks[pos[0]] == ",":
                    pos[0] += 1
                    continue
                if toks[pos[0]] == ")":
                    pos[0] += 1
                    break
                raise SpecError("expected , or )")
            if t == "H":
                if not 1 <= len(args) <= 6:
                    raise SpecError("H takes 1 to 6 arguments")
            elif t in ARITY:
                if len(args) != ARITY[t]:
                    raise SpecError("%s takes %d argument(s)" % (t, ARITY[t]))
            else:
                raise SpecError("unknown function %r" % t)
            return F(t, *args)
        if t in env:
            return env[t]
        raise SpecError("unknown name %r" % t)

    term = node()
    if pos[0] != len(toks):
        raise SpecError("trailing text in term")
    return term


def split_top(text, sep, expect):
    parts, depth, cur = [], 0, []
    for c in text:
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        if c == sep and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
    parts.append("".join(cur).strip())
    if expect is not None and len(parts) != expect:
        raise SpecError("expected %d parts separated by %r" % (expect, sep))
    return parts


def subterms(t):
    yield t
    if t[0] == "f":
        for a in t[2]:
            for s in subterms(a):
                yield s


def has_atom(t, name):
    return any(s == A(name) for s in subterms(t))


def term_size(t):
    """Bytes a term occupies when it is revealed or posted."""
    if t[0] == "a":
        return 0 if t[1] in ("tx", "tx_adv") else ATOM_SIZE
    return SIZE[t[1]]


def show(t):
    if t[0] in ("a", "v"):
        return t[1]
    return "%s(%s)" % (t[1], ",".join(show(a) for a in t[2]))


# --------------------------------------------------------------------------
# Unification
# --------------------------------------------------------------------------
def walk(t, s):
    while t[0] == "v" and t[1] in s:
        t = s[t[1]]
    return t


def resolve(t, s):
    t = walk(t, s)
    if t[0] == "f":
        return ("f", t[1], tuple(resolve(a, s) for a in t[2]))
    return t


def occurs(name, t, s):
    t = walk(t, s)
    if t[0] == "v":
        return t[1] == name
    if t[0] == "f":
        return any(occurs(name, a, s) for a in t[2])
    return False


def unify(x, y, s):
    """Returns an extended substitution or None."""
    x, y = walk(x, s), walk(y, s)
    if x == y:
        return s
    if x[0] == "v":
        if occurs(x[1], y, s):
            return None
        s2 = dict(s)
        s2[x[1]] = y
        return s2
    if y[0] == "v":
        return unify(y, x, s)
    if x[0] == "f" and y[0] == "f" and x[1] == y[1] and len(x[2]) == len(y[2]):
        for p, q in zip(x[2], y[2]):
            s = unify(p, q, s)
            if s is None:
                return None
        return s
    return None


def free_vars(t, s, acc):
    t = walk(t, s)
    if t[0] == "v":
        acc.add(t[1])
    elif t[0] == "f":
        for a in t[2]:
            free_vars(a, s, acc)


# --------------------------------------------------------------------------
# What the adversary can compute
# --------------------------------------------------------------------------
def derivable(t, known, dl):
    """known: frozenset of ground terms the adversary holds. dl: has the oracle."""
    if t in known:
        return True
    if t[0] == "a":
        if t[1] in ADV_ATOMS or t[1] == "tx_adv":
            return True
        # the discrete-log oracle: a key whose public key is known is known
        return dl and F("PK", t) in known
    if t[0] == "f":
        return all(derivable(a, known, dl) for a in t[2])
    return False


# --------------------------------------------------------------------------
# One class of legacy output
# --------------------------------------------------------------------------
WHEN_ENTRY = ("pre", "post")
WHEN_CHECK = ("pre_sunset", "aged", "any")
VIA = ("direct", "merkle")
CHECK_KINDS = ("eq", "ecverify", "pqverify", "committed")


def parse_class(cls, spec):
    """spec: dict with mode, entries, fields, checks (lists of strings)."""
    mode = spec["mode"]
    if mode == "sweep":
        if spec["entries"] or spec["fields"] or spec["checks"]:
            raise SpecError("%s: sweep takes no entries, fields or checks" % cls)
        return {"mode": "sweep"}
    if mode != "inplace":
        raise SpecError("%s: unknown mode" % cls)

    owner_env = dict((a, A(a)) for a in OWNER_ATOMS)
    owner_env["tx"] = A("tx")

    entries = []
    for raw in spec["entries"]:
        when, via, text = split_top(raw, "|", 3)
        if when not in WHEN_ENTRY or via not in VIA:
            raise SpecError("%s: bad entry header %r" % (cls, raw))
        term = parse_term(text, owner_env)
        if when == "pre" and has_atom(term, "tx"):
            raise SpecError("%s: an entry posted before the sunset cannot name the spending transaction" % cls)
        if term[0] != "f" or term[1] != "H":
            raise SpecError("%s: an entry must be a hash H(...)" % cls)
        entries.append((when, via, term))

    fields, order = {}, []
    for raw in spec["fields"]:
        name, text = split_top(raw, "=", 2)
        if not name.isidentifier() or not name.islower() or name in owner_env or name in ("keyhash", "pubkey") \
                or name in ADV_ATOMS or name == "tx_adv" or name in fields:
            raise SpecError("%s: bad or duplicate field name %r" % (cls, name))
        term = parse_term(text, owner_env)
        if term == A("tx"):
            raise SpecError("%s: tx is implicit, not a witness field" % cls)
        fields[name] = term
        order.append(name)
    if not order:
        raise SpecError("%s: an in-place rule needs at least one witness field" % cls)

    # check expressions: field names are variables; public data are constants
    cenv = dict((n, ("v", n)) for n in order)
    cenv["tx"] = ("v", "__tx")
    cenv["keyhash"] = F("H", F("PK", A("sk")))
    if cls == "exposed":
        cenv["pubkey"] = F("PK", A("sk"))

    checks = []
    for raw in spec["checks"]:
        raw = raw.strip()
        if "(" not in raw or not raw.endswith(")"):
            raise SpecError("%s: bad check %r" % (cls, raw))
        kind = raw[:raw.index("(")].strip()
        body = raw[raw.index("(") + 1:-1]
        if kind not in CHECK_KINDS:
            raise SpecError("%s: unknown check %r" % (cls, kind))
        if kind == "eq":
            a, b = split_top(body, ",", 2)
            checks.append(("eq", parse_term(a, cenv), parse_term(b, cenv)))
        elif kind in ("ecverify", "pqverify"):
            p, m, sg = split_top(body, ",", 3)
            checks.append((kind, parse_term(p, cenv), parse_term(m, cenv), parse_term(sg, cenv)))
        else:
            parts = split_top(body, ",", None)
            if len(parts) < 3:
                raise SpecError("%s: committed needs when, via, value" % cls)
            when, via = parts[0], parts[1]
            if when not in WHEN_CHECK or via not in VIA:
                raise SpecError("%s: bad committed header" % cls)
            checks.append(("committed", when, via, parse_term(",".join(parts[2:]), cenv)))
    if not checks:
        raise SpecError("%s: an in-place rule needs at least one check" % cls)
    used = set()
    for c in checks:
        for part in c[1:]:
            if isinstance(part, tuple):
                free_vars(part, {}, used)
    for n in order:
        if n not in used:
            raise SpecError("%s: witness field %r is never checked" % (cls, n))
    return {"mode": "inplace", "entries": entries, "fields": fields, "order": order, "checks": checks}


def timing_ok(check_when, entry_when):
    if check_when == "pre_sunset":
        return entry_when == "pre"
    return True   # aged: the owner waits D blocks; any: always


def honest_run(cls, p):
    """Liveness: the owner's own entries and witness satisfy the rule."""
    s = dict((n, p["fields"][n]) for n in p["order"])
    s["__tx"] = A("tx")
    for c in p["checks"]:
        if c[0] == "eq":
            if resolve(c[1], s) != resolve(c[2], s):
                return "owner's witness fails %s" % c[0]
        elif c[0] in ("ecverify", "pqverify"):
            pk, msg, sig = resolve(c[1], s), resolve(c[2], s), resolve(c[3], s)
            sname, kname = ("ECSIG", "PK") if c[0] == "ecverify" else ("PQSIG", "PQPK")
            if not (sig[0] == "f" and sig[1] == sname and sig[2][1] == msg and F(kname, sig[2][0]) == pk):
                return "owner's witness fails %s" % c[0]
        else:
            v = resolve(c[3], s)
            if not any(t == v and via == c[2] and timing_ok(c[1], when) for when, via, t in p["entries"]):
                return "owner posted no entry matching committed(%s,%s,...)" % (c[1], c[2])
    return None


def find_attack(cls, p):
    """Search for a spend of the output by the adversary. Returns a description or None."""
    public = {F("H", F("PK", A("sk")))}
    if cls == "exposed":
        public.add(F("PK", A("sk")))
    pre_vals = set(t for when, via, t in p["entries"] if when == "pre")
    post_vals = set(t for when, via, t in p["entries"] if when == "post")
    k_pre = frozenset(public | pre_vals)
    k_early = frozenset(public | pre_vals | post_vals)
    k_late = frozenset(public | pre_vals | post_vals | set(p["fields"].values()) | {A("tx")})

    def stage_ok(when, term):
        if when == "pre_sunset":
            return derivable(term, k_pre, False)
        if when == "aged":
            return derivable(term, k_pre, False) or derivable(term, k_early, True)
        return derivable(term, k_late, True)

    fresh = [0]

    def newvar():
        fresh[0] += 1
        return ("v", "__x%d" % fresh[0])

    checks = p["checks"]
    solutions = []

    def go(i, s, obligations):
        if solutions:
            return
        if i == len(checks):
            finish(s, obligations)
            return
        c = checks[i]
        if c[0] == "eq":
            s2 = unify(c[1], c[2], s)
            if s2 is not None:
                go(i + 1, s2, obligations)
        elif c[0] in ("ecverify", "pqverify"):
            sname, kname = ("ECSIG", "PK") if c[0] == "ecverify" else ("PQSIG", "PQPK")
            x = newvar()
            s2 = unify(c[3], F(sname, x, c[2]), s)
            if s2 is not None:
                s2 = unify(c[1], F(kname, x), s2)
            if s2 is not None:
                go(i + 1, s2, obligations)
        else:
            when, via, val = c[1], c[2], c[3]
            for ewhen, evia, eterm in p["entries"]:      # reuse one of the owner's entries
                if evia == via and timing_ok(when, ewhen):
                    s2 = unify(val, eterm, s)
                    if s2 is not None:
                        go(i + 1, s2, obligations)
                        if solutions:
                            return
            go(i + 1, s, obligations + [(when, val)])    # or post one of its own

    def finish(s, obligations):
        pool = set(k_late)
        for t in list(k_late):
            for sub in subterms(t):
                if derivable(sub, k_late, True):
                    pool.add(sub)
        for a in ADV_ATOMS:
            pool.update([A(a), F("PK", A(a)), F("PQPK", A(a)), F("H", A(a))])
        pool.add(A("tx_adv"))
        if derivable(A("sk"), k_late, True):
            pool.update([A("sk"), F("PK", A("sk"))])
        first = (A("ka"), A("ra"), A("tx_adv"))
        pool = sorted(pool, key=lambda t: (0 if t in first else 1, show(t)))
        names = set()
        for n in p["order"]:
            free_vars(("v", n), s, names)
        for _, val in obligations:
            free_vars(val, s, names)
        names = sorted(names)
        if len(names) > 4:
            raise SpecError("%s: rule leaves too many unconstrained values to search" % cls)
        for combo in product(pool, repeat=len(names)):
            s2 = dict(s)
            for n, t in zip(names, combo):
                s2[n] = t
            wit = dict((n, resolve(("v", n), s2)) for n in p["order"])
            if not all(derivable(t, k_late, True) for t in wit.values()):
                continue
            if not all(stage_ok(when, resolve(val, s2)) for when, val in obligations):
                continue
            posted = ["%s:%s" % (when, show(resolve(val, s2))) for when, val in obligations]
            solutions.append("adversary spends with " + "; ".join("%s=%s" % (n, show(wit[n])) for n in p["order"])
                             + ((" after posting " + ", ".join(posted)) if posted else ""))
            return

    go(0, {"__tx": A("tx_adv")}, [])
    return solutions[0] if solutions else None


# --------------------------------------------------------------------------
# Cost
# --------------------------------------------------------------------------
def item_wu(nbytes):
    return nbytes + (1 if nbytes < 253 else 3)


NATIVE_PQ_SPEND = INPUT_SKELETON + 1 + item_wu(SIZE["PQSIG"]) + item_wu(SIZE["PQPK"])   # 765


def class_cost(cls, p, merkle_log2):
    """Returns (rush_total, post_total) in WU for the whole class population."""
    n = N_CLASS[cls]
    if p["mode"] == "sweep":
        return n * (LEGACY_INPUT[cls] + NEW_OUTPUT), n * NATIVE_PQ_SPEND
    rush = post = 0
    for when, via, term in p["entries"]:
        if via == "direct":
            cost = n * term_size(term) * ENTRY_WU_PER_BYTE
        else:
            roots = -(-n // (1 << merkle_log2))
            cost = roots * ROOT_WU
        if when == "pre":
            rush += cost
        else:
            post += cost
    spend = INPUT_SKELETON + 1 + sum(item_wu(term_size(p["fields"][f])) for f in p["order"])
    for c in p["checks"]:
        if c[0] == "committed" and c[2] == "merkle" and merkle_log2 > 0:
            spend += item_wu(32 * merkle_log2)
    post += n * spend
    return rush, post


def to_milli(fr):
    """Round a non-negative Fraction to 3 decimals, half up, as a float."""
    return int(fr * 1000 + Fraction(1, 2)) / 1000.0


def evaluate(inp):
    out = {"passed": False, "lifetime_wu_per_coin": 0.0, "rush_wu_per_coin": 0.0,
           "rush_block_days": 0.0, "lifetime_block_days": 0.0,
           "live_hidden": False, "live_exposed": False, "safe_hidden": False, "safe_exposed": False,
           "needs_sunset_before_q": False, "needs_inclusion_within_d": False, "uses_pq_signature": False,
           "owner_steps_after_sunset": 0, "message": ""}
    try:
        merkle_log2 = inp["merkle_log2"]
        parsed = {}
        for cls in ("hidden", "exposed"):
            parsed[cls] = parse_class(cls, {
                "mode": inp[cls + "_mode"], "entries": inp[cls + "_entries"],
                "fields": inp[cls + "_fields"], "checks": inp[cls + "_checks"]})
        notes = []
        steps = 1
        for cls in ("hidden", "exposed"):
            p = parsed[cls]
            if p["mode"] == "sweep":
                out["live_" + cls] = out["safe_" + cls] = True
                out["needs_sunset_before_q"] = True
                out["uses_pq_signature"] = True
                continue
            why = honest_run(cls, p)
            out["live_" + cls] = why is None
            if why:
                notes.append("%s: %s" % (cls, why))
                continue
            attack = find_attack(cls, p)
            out["safe_" + cls] = attack is None
            if attack:
                notes.append("%s: %s" % (cls, attack))
            for c in p["checks"]:
                if c[0] == "committed" and c[1] == "pre_sunset":
                    out["needs_sunset_before_q"] = True
                if c[0] == "committed" and c[1] == "aged":
                    out["needs_inclusion_within_d"] = True
                if c[0] == "pqverify":
                    out["uses_pq_signature"] = True
            if any(when == "post" for when, _, _ in p["entries"]):
                steps = 2
        out["owner_steps_after_sunset"] = steps
        ok = all(out[k] for k in ("live_hidden", "live_exposed", "safe_hidden", "safe_exposed"))
        if ok:
            rush = post = 0
            for cls in ("hidden", "exposed"):
                r, q = class_cost(cls, parsed[cls], merkle_log2)
                rush += r
                post += q
            out["passed"] = True
            out["lifetime_wu_per_coin"] = to_milli(Fraction(rush + post, N_TOTAL))
            out["rush_wu_per_coin"] = to_milli(Fraction(rush, N_TOTAL))
            out["rush_block_days"] = to_milli(Fraction(rush, DAY_WU))
            out["lifetime_block_days"] = to_milli(Fraction(rush + post, DAY_WU))
            out["message"] = "no attack found in the model; owner's run accepted"
        else:
            out["message"] = " | ".join(notes)[:500]
    except SpecError as e:
        out["message"] = ("spec error: %s" % e)[:500]
    except (KeyError, TypeError, ValueError) as e:
        out["message"] = ("malformed input: %s" % type(e).__name__)[:500]
    return out


if __name__ == "__main__":
    print(json.dumps(evaluate(json.load(sys.stdin)), ensure_ascii=True))

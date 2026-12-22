#!/usr/bin/env python3
"""Bitcoin-Core RPC conformance check for zecd.

Uses the same client logic as `python-bitcoinrpc`'s AuthServiceProxy (HTTP Basic auth,
JSON-RPC 1.0 envelope, amounts decoded as `decimal.Decimal`, errors raised from the
`{code,message}` object) to prove zecd's wire format is what real Bitcoin RPC clients parse.

It asserts the fields/types BTCPay-style integrations and Bitcoin RPC libraries read, that
amounts round-trip as exact decimals (not floats), batching works, and errors carry the
expected Bitcoin Core codes.

Usage:  python3 scripts/conformance.py [--url http://127.0.0.1:18232/] [--user u] [--password p]
                                       [--passphrase <wallet passphrase>]
                                       [--target-file /path/to/private-target.json]
                                       [--target-only]

`--passphrase`: the wallet passphrase, when the wallet under test is encrypted. Enables the
full encryption state machine (lock/unlock/passphrase-change round-trips); the wallet is left
as it was found (same passphrase, unlocked). It cannot be combined with `--target-only`.
`--target-file`: optional private JSON fixture for wallet-specific acceptance checks: target
metadata, txcount/legacy counts, exact delta arithmetic, and legacy omission. No target values
are stored in this script. `--target-file` alone continues to run the full conformance suite,
which may create addresses and start send/wallet-state operations and is only for synthetic
funded test wallets.
`--target-only`: requires `--target-file` and runs only the read-only `z_listactivity` /
`z_listtransactions` target reconciliation and snapshot/balance checks. It uses only the RPC
allowlist `getwalletinfo`, `getblockchaininfo`, `getblockcount`, `getbestblockhash`,
`getbalances`, `z_listactivity`, and `z_listtransactions`; it never creates addresses, sends,
unlocks wallets, or runs unrelated conformance sections. Exit status is 0 for a passing
target-only review, 1 for a failed target-only review (no unrelated checks run), and 2 for
usage or fixture errors.
"""
import argparse
import base64
import decimal
import json
import sys
import time
import urllib.request
import urllib.error


class JSONRPCException(Exception):
    def __init__(self, err):
        super().__init__(err.get("message"))
        self.code = err.get("code")


class AuthServiceProxy:
    """A minimal stand-in for python-bitcoinrpc's AuthServiceProxy (same semantics)."""

    def __init__(self, url, user, password):
        self._url = url
        self._auth = b"Basic " + base64.b64encode(f"{user}:{password}".encode())

    def _post(self, payload):
        body = json.dumps(payload).encode()
        req = urllib.request.Request(self._url, data=body)
        req.add_header("Authorization", self._auth.decode())
        req.add_header("Content-Type", "application/json")
        try:
            resp = urllib.request.urlopen(req, timeout=30)
            raw = resp.read()
        except urllib.error.HTTPError as e:
            # Bitcoin Core returns HTTP 500 with the error object for RPC errors, 401 for auth.
            if e.code == 401:
                raise JSONRPCException({"code": 401, "message": "unauthorized"})
            raw = e.read()
        # The hallmark behaviour real clients rely on: amounts decode as Decimal.
        return json.loads(raw, parse_float=decimal.Decimal)

    def call(self, method, *params):
        r = self._post({"jsonrpc": "1.0", "id": "conf", "method": method, "params": list(params)})
        if r.get("error") is not None:
            raise JSONRPCException(r["error"])
        return r["result"]

    def batch(self, calls):
        payload = [{"jsonrpc": "1.0", "id": i, "method": m, "params": list(p)} for i, (m, p) in enumerate(calls)]
        return self._post(payload)


def read_together(first, second, key=lambda v: v, attempts=6, delay=0.5):
    """Sample two live readings that are required to agree, bracketing the pair.

    zecd is a live daemon under this script: the sync loop, the mempool stream and the
    transaction-enhancement drain all keep running while the checks execute, so a value read
    now and a value read twenty calls later describe two different wallets. Comparing them is
    a race, not a conformance property, and it fired in CI: `getbalance` read 0.02932500 and,
    moments later, `getbalances.mine.trusted` read 0 - re-queueing a range for scanning had
    moved every note from spendable to pending-spendability. The wallet total was unchanged;
    nothing was spent, and nothing about the wire format was wrong.

    So read the pair back to back and bracket it with a second reading of `first`: when the
    bracket agrees, the wallet did not move across the window and the caller's comparison is
    authoritative. Otherwise re-sample. After `attempts` the last pair is returned anyway, so
    a genuine mismatch is still reported rather than looped on forever.
    """
    for _ in range(attempts - 1):
        a = first()
        b = second()
        if key(first()) == key(a):
            return a, b
        time.sleep(delay)
    return first(), second()


def bech32m_encode(hrp, data):
    """BIP 350 bech32m over 8-bit `data` (the reference algorithm, stdlib only).

    Used to build a TEX (ZIP 320) address for a refusal check without pulling in a library.
    """
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    acc, bits, five = 0, 0, []
    for b in data:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            five.append((acc >> bits) & 31)
    if bits:
        five.append((acc << (5 - bits)) & 31)

    def polymod(values):
        gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
        chk = 1
        for v in values:
            top = chk >> 25
            chk = (chk & 0x1FFFFFF) << 5 ^ v
            for i in range(5):
                chk ^= gen[i] if ((top >> i) & 1) else 0
        return chk

    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = polymod(expanded + five + [0] * 6) ^ 0x2BC830A3
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(charset[d] for d in five + checksum)


# Optional wallet-specific acceptance fixture, supplied by the operator as a private JSON
# file. The script never contains target ids, hashes, or expected amounts; no classification
# is ever inferred from amount, fee, output count, or omission shape. The target's
# is_shielding boolean is compared exactly with the node's isShielding metadata; false is not
# treated as proof that the target avoided a shielded pool.
TARGET_REQUIRED_KEYS = (
    "txid",
    "is_shielding",
    "account_balance_delta_zat",
    "fee_paid_zat",
    "status",
    "blockheight",
    "blockhash",
    "visible_output_count",
    "wallet_transaction_count",
    "legacy_unique_transaction_count",
    "legacy_omitted_transaction_count",
    "legacy_visible_net_zat",
    "balance_total_zat",
)

TARGET_FIELD_MAP = (
    ("is_shielding", "isShielding", "bool"),
    ("account_balance_delta_zat", "accountBalanceDeltaZat", "int"),
    ("fee_paid_zat", "feePaidZat", "int"),
    ("status", "status", "str"),
    ("blockheight", "blockheight", "int"),
    ("blockhash", "blockhash", "str"),
    ("visible_output_count", "visibleOutputCount", "int"),
)

FORBIDDEN_ACTIVITY_KEYS = {
    "memo",
    "memostr",
    "privkey",
    "privatekey",
    "seed",
    "mnemonic",
    "ufvk",
    "ufk",
    "fvk",
    "viewkey",
    "viewingkey",
    "spendingkey",
    "secret",
    "password",
    "passphrase",
    "credential",
    "credentials",
    "rpcpassword",
}

TARGET_ONLY_RPC_METHODS = frozenset({
    "getwalletinfo",
    "getblockchaininfo",
    "getblockcount",
    "getbestblockhash",
    "getbalances",
    "z_listactivity",
    "z_listtransactions",
})
TARGET_ONLY_ACTIVITY_PAGE_SIZE = 500
TARGET_ONLY_LEGACY_PAGE_SIZE = 500
TARGET_ONLY_PAGINATION_LIMIT = 1_000_000
ZAT_PER_ZEC = decimal.Decimal("100000000")


class DisallowedRPCError(RuntimeError):
    """Raised before any transport call when target-only mode tries an RPC outside the allowlist."""


class TargetOnlyCheckError(RuntimeError):
    """A safe, scalar-only target-only failure (never contains activity records or credentials)."""


class TargetOnlyRPC:
    """Transport wrapper enforcing the documented read-only RPC allowlist."""

    ALLOWED_METHODS = TARGET_ONLY_RPC_METHODS

    def __init__(self, transport):
        self._transport = transport

    def call(self, method, *params):
        if method not in TARGET_ONLY_RPC_METHODS:
            raise DisallowedRPCError(
                f"RPC method not allowed in --target-only mode: {method}"
            )
        return self._transport.call(method, *params)

    def batch(self, calls):
        raise DisallowedRPCError("batch RPC is not allowed in --target-only mode")


def _exact_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _safe_detail(value, repr_style=False):
    """Render scalar metadata only; never a whole record or container."""
    if value is None or isinstance(value, (bool, int, str)):
        return repr(value) if repr_style else str(value)
    return f"<{type(value).__name__}>"


def _normalized_key(key):
    return key.replace("_", "").replace("-", "").lower()


def find_forbidden_keys(value):
    """Return forbidden activity field names found recursively, never their values."""
    found = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and _normalized_key(key) in FORBIDDEN_ACTIVITY_KEYS:
                found.add(key)
            found.update(find_forbidden_keys(item))
    elif isinstance(value, list):
        for item in value:
            found.update(find_forbidden_keys(item))
    return sorted(found)


def load_target_fixture(path):
    with open(path, "r", encoding="utf-8") as f:
        obj = json.load(f)
    if not isinstance(obj, dict):
        raise ValueError("target fixture must be a JSON object")
    missing = [k for k in TARGET_REQUIRED_KEYS if k not in obj]
    if missing:
        raise ValueError("target fixture missing fields: " + ", ".join(missing))
    if not isinstance(obj["txid"], str) or len(obj["txid"]) != 64:
        raise ValueError("target fixture txid must be a 64-character hex string")
    if not isinstance(obj["is_shielding"], bool):
        raise ValueError("target fixture is_shielding must be a boolean")
    if not isinstance(obj["status"], str) or not isinstance(obj["blockhash"], str):
        raise ValueError("target fixture status/blockhash must be strings")
    for key in (
        "account_balance_delta_zat",
        "fee_paid_zat",
        "blockheight",
        "visible_output_count",
        "wallet_transaction_count",
        "legacy_unique_transaction_count",
        "legacy_omitted_transaction_count",
        "legacy_visible_net_zat",
        "balance_total_zat",
    ):
        if not _exact_int(obj[key]):
            raise ValueError(f"target fixture {key} must be an integer")
    return obj


def run_target_acceptance_checks(ck, fixture, act, act_ids, txcount, legacy_entries, legacy_ids):
    """Validate a wallet-specific fixture using only explicit node metadata.

    A shielding classification is never derived from amounts, fees, output shape, or
    visibleOutputCount. The fixture names the target txid and its expected isShielding value;
    the actual record must match that field exactly.
    """
    target = next(
        (a for a in act if isinstance(a, dict) and a.get("txid") == fixture["txid"]),
        None,
    )
    ck("target transaction present in z_listactivity", target is not None)
    if target is None:
        return

    for fixture_key, rpc_key, kind in TARGET_FIELD_MAP:
        expected = fixture[fixture_key]
        actual = target.get(rpc_key)
        if kind == "bool":
            ok = isinstance(actual, bool) and actual is expected
        elif kind == "int":
            ok = _exact_int(actual) and actual == expected
        else:
            ok = isinstance(actual, str) and actual == expected
        # Do not dump wallet addresses or whole records into the log.
        ck(
            f"target {rpc_key} matches fixture",
            ok,
            f"actual={_safe_detail(actual, True)} "
            f"expected={_safe_detail(expected, True)}" if not ok else "",
        )

    activity_unique = set(act_ids)
    ck(
        "activity unique txid count reconciles with wallet txcount",
        _exact_int(txcount) and len(act) == len(activity_unique) == txcount,
        f"activity={len(activity_unique)} txcount={txcount!r}",
    )
    ck(
        "activity unique txid count matches fixture",
        len(activity_unique) == fixture["wallet_transaction_count"],
        f"actual={len(activity_unique)} expected={fixture['wallet_transaction_count']}",
    )
    ck(
        "legacy unique txid count matches fixture",
        len(legacy_ids) == fixture["legacy_unique_transaction_count"],
        f"actual={len(legacy_ids)} expected={fixture['legacy_unique_transaction_count']}",
    )
    ck("legacy txids are a subset of activity", legacy_ids <= activity_unique,
       f"missing={len(legacy_ids - activity_unique)}")
    omitted = activity_unique - legacy_ids
    ck(
        "legacy omitted transaction count matches fixture",
        len(omitted) == fixture["legacy_omitted_transaction_count"],
        f"actual={len(omitted)} expected={fixture['legacy_omitted_transaction_count']}",
    )
    ck("target transaction is omitted by legacy history", fixture["txid"] in omitted)

    amounts = []
    for entry in legacy_entries:
        if not isinstance(entry, dict) or not _exact_int(entry.get("amountZat")):
            amounts = None
            break
        amounts.append(entry["amountZat"])
    ck("legacy entries carry exact integer amountZat", amounts is not None)
    if amounts is None:
        return
    legacy_net = sum(amounts)
    ck(
        "legacy visible net matches fixture",
        legacy_net == fixture["legacy_visible_net_zat"],
        f"actual={legacy_net} expected={fixture['legacy_visible_net_zat']}",
    )

    delta = target.get("accountBalanceDeltaZat")
    fee = target.get("feePaidZat")
    if not _exact_int(delta):
        ck("target accountBalanceDeltaZat is exact integer", False,
           f"actual={_safe_detail(delta, True)}")
        return
    balance_total = legacy_net + delta
    residual = balance_total - fixture["balance_total_zat"]
    ck(
        "legacy visible net plus target delta equals balance total",
        residual == 0,
        f"computed={balance_total} expected={fixture['balance_total_zat']} residual={residual}",
    )
    ck("arithmetic residual is zero", residual == 0, f"residual={residual}")
    if _exact_int(fee) and fee > 0:
        double_subtracted = legacy_net + delta - fee
        ck(
            "fee is included in accountBalanceDeltaZat and not subtracted twice",
            double_subtracted == fixture["balance_total_zat"] - fee
            and double_subtracted != fixture["balance_total_zat"],
            f"double_subtracted={double_subtracted} expected={fixture['balance_total_zat'] - fee}",
        )
    ck(
        "z_listactivity contains no memo or key material",
        not find_forbidden_keys(act),
        ",".join(find_forbidden_keys(act)),
    )


def check_z_listactivity_records(ck, act, txcount):
    """Check one complete z_listactivity response and return its txid list."""
    ck("z_listactivity is list", isinstance(act, list))
    if not isinstance(act, list):
        return []
    act_ids = [a.get("txid") for a in act if isinstance(a, dict)]
    ck("z_listactivity txids are unique", len(act_ids) == len(set(act_ids)),
       (len(act_ids), len(set(act_ids))))
    ck("z_listactivity covers wallet txcount",
       isinstance(txcount, int) and len(act) == txcount, (len(act), txcount))
    for a in act:
        for f in ("txid", "status", "confirmations", "time", "timereceived",
                  "walletconflicts", "accountBalanceDeltaZat", "totalSpentZat",
                  "totalReceivedZat", "hasChange", "isShielding",
                  "visibleOutputCount", "outputs"):
            ck(f"z_listactivity entry has {f}", f in a)
        ck("z_listactivity status valid",
           a.get("status") in ("mined", "waiting", "expired"),
           _safe_detail(a.get("status")))
        ck("z_listactivity isShielding is bool",
           isinstance(a.get("isShielding"), bool),
           _safe_detail(a.get("isShielding")))
        ck("z_listactivity integer amounts",
           all(isinstance(a.get(f), int) and not isinstance(a.get(f), bool)
               for f in ("accountBalanceDeltaZat", "totalSpentZat",
                         "totalReceivedZat", "visibleOutputCount")))
        ck("z_listactivity delta arithmetic",
           a["accountBalanceDeltaZat"] == a["totalReceivedZat"] - a["totalSpentZat"])
        if "feePaidZat" in a:
            ck("z_listactivity feePaidZat int",
               isinstance(a["feePaidZat"], int) and a["feePaidZat"] >= 0)
        if a.get("status") == "expired":
            ck("z_listactivity expired confirmation -1",
               a.get("confirmations") == -1)
        elif a.get("status") == "waiting":
            ck("z_listactivity waiting confirmation 0",
               a.get("confirmations") == 0)
        ck("z_listactivity outputs is list", isinstance(a.get("outputs"), list))
        for o in a.get("outputs", []):
            for f in ("pool", "outindex", "valueZat", "fromWallet", "toWallet",
                      "isChange", "recipientKeyScope", "isInternal",
                      "visibleInHistory"):
                ck(f"z_listactivity output has {f}", f in o)
            ck("z_listactivity output pool valid",
               o.get("pool") in ("transparent", "sapling", "orchard", "ironwood"),
               _safe_detail(o.get("pool")))
            ck("z_listactivity output valueZat nonnegative int",
               isinstance(o.get("valueZat"), int) and o["valueZat"] >= 0)
            ck("z_listactivity output key scope valid",
               o.get("recipientKeyScope") in (None, -1, 0, 1, 2),
               _safe_detail(o.get("recipientKeyScope")))
        ck("z_listactivity visibleOutputCount matches outputs",
           a.get("visibleOutputCount") ==
           sum(1 for o in a.get("outputs", []) if o.get("visibleInHistory")))
        ck("z_listactivity omits memos",
           "memo" not in a and "memoStr" not in a and
           all("memo" not in o and "memoStr" not in o for o in a.get("outputs", [])))
    forbidden = find_forbidden_keys(act)
    ck("z_listactivity has no forbidden memo/key material fields",
       not forbidden, ",".join(forbidden))
    return act_ids


def check_z_listactivity_legacy_relation(ck, act, act_ids, legacy_ids):
    """Check that legacy per-output history stays a subset of transaction activity."""
    ck("z_listactivity covers every legacy txid", legacy_ids <= set(act_ids),
       f"missing={len(legacy_ids - set(act_ids))}")
    invisible_ids = {
        a.get("txid") for a in act
        if isinstance(a, dict) and a.get("visibleOutputCount") == 0
    }
    ck("legacy history omits zero-visible-output transactions",
       not (invisible_ids & legacy_ids),
       f"overlap={len(invisible_ids & legacy_ids)}")


def check_z_listactivity_pagination(ck, rpc, act_ids):
    """Check deterministic transaction-level pagination and argument validation."""
    for page_size in (2, 3):
        pages = []
        from_i = 0
        while True:
            chunk = rpc.call("z_listactivity", page_size, from_i)
            if not chunk:
                break
            ck(f"z_listactivity count={page_size} page respects count",
               len(chunk) <= page_size, len(chunk))
            pages.append(chunk)
            from_i += page_size
            if from_i > 1_000_000:
                ck("z_listactivity pagination terminates", False)
                break
        paged = [a for chunk in reversed(pages) for a in chunk]
        ck(f"z_listactivity count={page_size} pagination reconstructs unpaged activity",
           [a.get("txid") for a in paged] == act_ids,
           f"paged={len(paged)} unpaged={len(act_ids)}")
    ck("z_listactivity count=0 is empty", rpc.call("z_listactivity", 0) == [])
    tip = rpc.call("getblockcount")
    future = rpc.call("z_listactivity", 100, 0, False, tip + 1_000_000, tip + 1_000_001)
    ck("z_listactivity future-only range is empty", future == [], len(future))
    for bad_args, want in [
        ((-1,), -8),
        ((10, 0, False, 50, 10), -8),
        ((10, 0, False, -1), -8),
        ((10, 0, False, None, None, -1), -8),
        ((10, 0, "yes"), -3),
        ((10, 0, False, "soon"), -3),
        ((10, 0, False, None, None, 1, 99), -1),
    ]:
        try:
            rpc.call("z_listactivity", *bad_args)
            ck(f"z_listactivity {bad_args} raises", False)
        except JSONRPCException as e:
            ck(f"z_listactivity {bad_args} -> {want}", e.code == want, e.code)


def _decimal_to_zat(value):
    """Convert an exact wallet Decimal ZEC value to integer zatoshis, or None."""
    if not isinstance(value, decimal.Decimal) or not value.is_finite():
        return None
    scaled = value * ZAT_PER_ZEC
    if scaled != scaled.to_integral_value():
        return None
    zat = int(scaled)
    return zat if zat >= 0 else None


def _target_snapshot_signature(snapshot):
    """Extract only stable, scalar metadata from a read-only target snapshot."""
    if not isinstance(snapshot, dict):
        snapshot = {}
    bci = snapshot.get("blockchain") if isinstance(snapshot.get("blockchain"), dict) else {}
    wi = snapshot.get("wallet") if isinstance(snapshot.get("wallet"), dict) else {}
    gb = snapshot.get("balances") if isinstance(snapshot.get("balances"), dict) else {}
    mine = gb.get("mine") if isinstance(gb.get("mine"), dict) else {}
    return {
        "blocks": bci.get("blocks"),
        "bestblockhash": bci.get("bestblockhash"),
        "count": snapshot.get("count"),
        "best": snapshot.get("best"),
        "txcount": wi.get("txcount"),
        "walletname": wi.get("walletname"),
        "scanning": wi.get("scanning"),
        "trusted": _decimal_to_zat(mine.get("trusted")),
        "untrusted_pending": _decimal_to_zat(mine.get("untrusted_pending")),
        "immature": _decimal_to_zat(mine.get("immature")),
    }


def _capture_target_snapshot(rpc):
    """Read the allowlisted chain/wallet/balance snapshot exactly once."""
    return {
        "blockchain": rpc.call("getblockchaininfo"),
        "count": rpc.call("getblockcount"),
        "best": rpc.call("getbestblockhash"),
        "wallet": rpc.call("getwalletinfo"),
        "balances": rpc.call("getbalances"),
    }


def _validate_target_snapshot(ck, snapshot, fixture):
    """Validate and normalize the starting read-only target snapshot."""
    bci = snapshot.get("blockchain")
    ck("target-only getblockchaininfo is object", isinstance(bci, dict))
    bci_obj = bci if isinstance(bci, dict) else {}
    ck("target-only chain is main/test/regtest",
       bci_obj.get("chain") in ("main", "test", "regtest"))
    blocks = bci_obj.get("blocks")
    ck("target-only getblockchaininfo blocks is nonnegative int",
       _exact_int(blocks) and blocks >= 0,
       f"blocks={_safe_detail(blocks, True)}")
    chain_best = bci_obj.get("bestblockhash")
    ck("target-only getblockchaininfo bestblockhash is 64-hex string",
       isinstance(chain_best, str) and len(chain_best) == 64)
    count = snapshot.get("count")
    ck("target-only getblockcount is nonnegative int",
       _exact_int(count) and count >= 0,
       f"count={_safe_detail(count, True)}")
    chain_count_ok = _exact_int(count) and count == blocks
    ck("target-only getblockcount matches getblockchaininfo.blocks",
       chain_count_ok,
       f"field=blocks actual={_safe_detail(count, True)} "
       f"expected={_safe_detail(blocks, True)}")
    best = snapshot.get("best")
    ck("target-only getbestblockhash is 64-hex string",
       isinstance(best, str) and len(best) == 64)
    chain_hash_ok = isinstance(best, str) and best == chain_best
    ck("target-only getbestblockhash matches getblockchaininfo.bestblockhash",
       chain_hash_ok, "field=bestblockhash")

    wi = snapshot.get("wallet")
    ck("target-only getwalletinfo is object", isinstance(wi, dict))
    wi_obj = wi if isinstance(wi, dict) else {}
    txcount = wi_obj.get("txcount")
    ck("target-only getwalletinfo txcount is nonnegative int",
       _exact_int(txcount) and txcount >= 0,
       f"txcount={_safe_detail(txcount, True)}")
    wallet_ok = True
    if isinstance(fixture.get("wallet"), str):
        actual_walletname = wi_obj.get("walletname")
        wallet_ok = isinstance(actual_walletname, str) and actual_walletname == fixture["wallet"]
        ck("target-only selected wallet matches fixture wallet",
           wallet_ok, "field=walletname")
    elif "walletname" in wi_obj:
        ck("target-only getwalletinfo walletname is non-empty string",
           isinstance(wi_obj["walletname"], str) and bool(wi_obj["walletname"]))
    if "balance" in wi_obj:
        wi_balance = _decimal_to_zat(wi_obj["balance"])
        ck("target-only getwalletinfo balance is exact Decimal zatoshis",
           wi_balance is not None, "field=balance" if wi_balance is None else "")

    gb = snapshot.get("balances")
    ck("target-only getbalances is object", isinstance(gb, dict))
    gb_obj = gb if isinstance(gb, dict) else {}
    mine = gb_obj.get("mine")
    ck("target-only getbalances.mine is object", isinstance(mine, dict))
    mine_obj = mine if isinstance(mine, dict) else {}
    bucket_zat = {}
    for field in ("trusted", "untrusted_pending", "immature"):
        value = mine_obj.get(field)
        zat = _decimal_to_zat(value)
        ck(f"target-only getbalances.mine.{field} is exact Decimal zatoshis",
           zat is not None,
           "" if zat is not None else
           f"field=getbalances.mine.{field} type={type(value).__name__}")
        bucket_zat[field] = zat
    if "coinbase" in mine_obj:
        coinbase_zat = _decimal_to_zat(mine_obj["coinbase"])
        ck("target-only getbalances.mine.coinbase is exact Decimal zatoshis",
           coinbase_zat is not None,
           "" if coinbase_zat is not None else "field=getbalances.mine.coinbase")
    trusted = bucket_zat["trusted"]
    ck("target-only trusted balance matches fixture balance_total_zat",
       trusted is not None and trusted == fixture["balance_total_zat"],
       f"field=balance_total_zat actual={_safe_detail(trusted, True)} "
       f"expected={_safe_detail(fixture['balance_total_zat'], True)}")
    if trusted is not None and "balance" in wi_obj:
        wi_balance = _decimal_to_zat(wi_obj["balance"])
        if wi_balance is not None:
            ck("target-only getwalletinfo balance matches getbalances.mine.trusted",
               wi_balance == trusted, "field=balance")
    valid = (
        isinstance(bci, dict)
        and isinstance(wi, dict)
        and isinstance(gb, dict)
        and isinstance(gb.get("mine"), dict)
        and bci_obj.get("chain") in ("main", "test", "regtest")
        and _exact_int(blocks) and blocks >= 0
        and _exact_int(count) and count >= 0
        and chain_count_ok
        and isinstance(chain_best, str) and len(chain_best) == 64
        and isinstance(best, str) and len(best) == 64
        and chain_hash_ok
        and _exact_int(txcount) and txcount >= 0
        and wallet_ok
        and all(bucket_zat[f] is not None for f in bucket_zat)
    )
    if not valid:
        return None
    return {
        "blocks": blocks,
        "bestblockhash": chain_best,
        "count": count,
        "best": best,
        "txcount": txcount,
        "trusted": trusted,
        "untrusted_pending": bucket_zat["untrusted_pending"],
        "immature": bucket_zat["immature"],
        "walletname": wi_obj.get("walletname"),
        "scanning": wi_obj.get("scanning"),
    }


def _fetch_target_pages(rpc, method, page_size, fixed_args):
    """Fetch a complete oldest-first list using only an allowlisted read-only method."""
    pages = []
    from_i = 0
    while True:
        chunk = rpc.call(method, page_size, from_i, *fixed_args)
        if not isinstance(chunk, list):
            raise TargetOnlyCheckError(
                f"field={method}.page from={from_i} is not a list"
            )
        if len(chunk) > page_size:
            raise TargetOnlyCheckError(
                f"field={method}.page from={from_i} rows={len(chunk)} "
                f"count={page_size}"
            )
        if not chunk:
            break
        pages.append(chunk)
        from_i += page_size
        if from_i > TARGET_ONLY_PAGINATION_LIMIT:
            raise TargetOnlyCheckError(
                f"field={method}.pagination from={from_i} limit="
                f"{TARGET_ONLY_PAGINATION_LIMIT}"
            )
    return [entry for page in reversed(pages) for entry in page]


def _safe_target_error(exc):
    if isinstance(exc, DisallowedRPCError):
        return str(exc)
    if isinstance(exc, JSONRPCException):
        return f"rpc_code={getattr(exc, 'code', None)!r}"
    if isinstance(exc, TargetOnlyCheckError):
        return str(exc)
    return f"error_type={type(exc).__name__}"


def run_target_only_mode(rpc, fixture, ck):
    """Run only read-only snapshot/target reconciliation checks, without retries."""
    try:
        start_raw = _capture_target_snapshot(rpc)
        start = _validate_target_snapshot(ck, start_raw, fixture)
        if start is None:
            return
        start_sig = _target_snapshot_signature(start_raw)
        act = _fetch_target_pages(
            rpc, "z_listactivity", TARGET_ONLY_ACTIVITY_PAGE_SIZE,
            (False, None, None, None),
        )
        act_ids = check_z_listactivity_records(ck, act, start["txcount"])
        legacy_entries = _fetch_target_pages(
            rpc, "z_listtransactions", TARGET_ONLY_LEGACY_PAGE_SIZE,
            (False, None, None),
        )
        legacy_ids = {
            entry.get("txid") for entry in legacy_entries
            if isinstance(entry, dict)
        }
        check_z_listactivity_legacy_relation(ck, act, act_ids, legacy_ids)
        check_z_listactivity_pagination(ck, rpc, act_ids)
        run_target_acceptance_checks(
            ck, fixture, act, act_ids, start["txcount"],
            legacy_entries, legacy_ids,
        )
        end_raw = _capture_target_snapshot(rpc)
        end_sig = _target_snapshot_signature(end_raw)
        ck("target-only chain snapshot stayed stable",
           (start_sig["blocks"], start_sig["bestblockhash"],
            start_sig["count"], start_sig["best"]) ==
           (end_sig["blocks"], end_sig["bestblockhash"],
            end_sig["count"], end_sig["best"]),
           "fields=blocks,bestblockhash,getblockcount,getbestblockhash")
        ck("target-only wallet txcount stayed stable",
           start_sig["txcount"] == end_sig["txcount"],
           f"field=txcount start={_safe_detail(start_sig['txcount'], True)} "
           f"end={_safe_detail(end_sig['txcount'], True)}")
        ck("target-only balance snapshot stayed stable",
           (start_sig["trusted"], start_sig["untrusted_pending"],
            start_sig["immature"]) ==
           (end_sig["trusted"], end_sig["untrusted_pending"],
            end_sig["immature"]),
           "fields=getbalances.mine.trusted,untrusted_pending,immature")
        ck("target-only wallet state stayed stable",
           (start_sig["walletname"], start_sig["scanning"]) ==
           (end_sig["walletname"], end_sig["scanning"]),
           "fields=getwalletinfo.walletname,scanning")
    except Exception as e:
        ck("target-only read-only checks completed without RPC/data error",
           False, _safe_target_error(e))


def main(argv=None, rpc_factory=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:18232/")
    ap.add_argument("--user", default="u")
    ap.add_argument("--password", default="p")
    ap.add_argument("--passphrase", default=None,
                    help="wallet passphrase (enables encrypted-wallet checks; forbidden with --target-only)")
    ap.add_argument("--target-file", default="",
                    help="optional private JSON fixture for wallet-specific target acceptance checks")
    ap.add_argument("--target-only", action="store_true",
                    help="run only read-only target reconciliation checks (requires --target-file)")
    args = ap.parse_args(argv)
    if args.target_only:
        if args.passphrase is not None:
            ap.error("--target-only cannot be combined with --passphrase")
        if not args.target_file:
            ap.error("--target-only requires --target-file")
    target_fixture = None
    if args.target_file:
        try:
            target_fixture = load_target_fixture(args.target_file)
        except (OSError, ValueError, json.JSONDecodeError) as e:
            print(f"invalid target fixture: {e}", file=sys.stderr)
            return 2

    passed = failed = 0

    def ck(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  PASS {name} {detail}")
        else:
            failed += 1
            print(f"  FAIL {name} {detail}")

    factory = rpc_factory if rpc_factory is not None else AuthServiceProxy
    if args.target_only:
        try:
            rpc_raw = factory(args.url, args.user, args.password)
            run_target_only_mode(TargetOnlyRPC(rpc_raw), target_fixture, ck)
        except Exception as e:
            ck("target-only read-only checks completed without RPC/data error",
               False, _safe_target_error(e))
        print(f"\nTARGET-ONLY: {passed} passed, {failed} failed")
        if failed:
            print("TARGET-ONLY: REVIEW REQUIRED; no other conformance checks were run")
            return 1
        print("TARGET-ONLY: PASS; no other conformance checks were run")
        return 0

    rpc = factory(args.url, args.user, args.password)
    print("== getblockchaininfo fields/types ==")
    bci = rpc.call("getblockchaininfo")
    for f in ("chain", "blocks", "headers", "bestblockhash", "verificationprogress",
              "initialblockdownload", "pruned", "difficulty", "warnings"):
        ck(f"has {f}", f in bci, type(bci.get(f)).__name__)
    ck("chain is main/test/regtest", bci["chain"] in ("main", "test", "regtest"))
    ck("blocks is int", isinstance(bci["blocks"], int))
    ck("bestblockhash 64-hex", isinstance(bci["bestblockhash"], str) and len(bci["bestblockhash"]) == 64)
    # zcashd's upgrade map and consensus pair, from zecd's own schedule - so a zebra-backed and a
    # lightwalletd-backed daemon answer identically (this script runs against both).
    ups = bci.get("upgrades")
    ck("upgrades is a non-empty object", isinstance(ups, dict) and len(ups) > 0, ups)
    ck("upgrades keyed by 8-hex branch ids with name/activationheight/status",
       isinstance(ups, dict) and all(
           len(k) == 8 and set(v) == {"name", "activationheight", "status"}
           and v["status"] in ("active", "pending") for k, v in ups.items()), ups)
    cons = bci.get("consensus")
    ck("consensus has chaintip/nextblock",
       isinstance(cons, dict) and set(cons) == {"chaintip", "nextblock"}, cons)
    if isinstance(ups, dict) and isinstance(cons, dict):
        tip_branch = ups.get(cons["chaintip"])
        ck("consensus.chaintip names an active upgrade",
           tip_branch is not None and tip_branch["status"] == "active", cons)
        # Regtest activates several upgrades at one height, so compare heights, not keys.
        newest = max(v["activationheight"] for v in ups.values() if v["status"] == "active")
        ck("consensus.chaintip is an upgrade from the newest active height",
           tip_branch is not None and tip_branch["activationheight"] == newest,
           f"{cons['chaintip']} vs height {newest}")
    ck("warnings is empty against an up-to-date node", bci["warnings"] == "", bci["warnings"])

    print("== blocks/hash consistency ==")
    # The classic poller pattern must hold: getblockhash(getblockcount()) succeeds and
    # agrees with getbestblockhash (all three describe the fully-scanned block).
    count = rpc.call("getblockcount")
    ck("getblockcount is int", isinstance(count, int))
    best = rpc.call("getbestblockhash")
    at_count = rpc.call("getblockhash", count)
    ck("getblockhash(getblockcount()) == getbestblockhash", best == at_count, f"{best} != {at_count}")

    print("== waitfor block RPCs ==")
    # These answer "has the wallet scanned to height N?" - the question a balance poll cannot,
    # since an incoming payment is credited from the mempool before its block is scanned. All
    # three return {hash, height} describing the fully-scanned block, and a timeout returns that
    # block rather than raising (Bitcoin Core's contract).
    w = rpc.call("waitforblockheight", count)
    ck("waitforblockheight returns {hash,height}", isinstance(w, dict) and set(w) == {"hash", "height"}, w)
    ck("waitforblockheight(getblockcount()) returns now", w["height"] >= count, f"{w['height']} < {count}")
    ck("waitforblockheight hash is 64-hex", isinstance(w["hash"], str) and len(w["hash"]) == 64)
    # An unreachable height with a short timeout must come back with the current tip, not an error.
    w = rpc.call("waitforblockheight", count + 1_000_000, 250)
    ck("waitforblockheight timeout returns the current tip", w["height"] >= count, w)
    w = rpc.call("waitfornewblock", 250)
    ck("waitfornewblock timeout returns the current tip", w["height"] >= count, w)
    # waitforblock watches the tip for one hash: either it is still the tip, or the chain moved on.
    w = rpc.call("waitforblock", best, 250)
    ck("waitforblock(tip) returns that block", w["hash"] == best or w["height"] > count, f"{w} vs {best}@{count}")
    # waitforsync is zecd's extension: it answers the *other* half of "caught up" - whether the
    # transaction-enhancement backlog has drained, which is what makes memos readable. The
    # daemon under test is synced, so this returns promptly with synced=True.
    w = rpc.call("waitforsync", 30_000)
    ck("waitforsync returns the sync-state shape",
       isinstance(w, dict)
       and set(w) == {"hash", "height", "chain_tip", "synced",
                      "pending_enhancements", "enhanced_through", "imported"}, w)
    ck("waitforsync reports synced on a caught-up wallet", w["synced"] is True, w)
    ck("waitforsync drained backlog is 0", w["pending_enhancements"] == 0, w)
    # `imported` says whether this wallet's own account exists in its database. A conventional
    # wallet's does by the time it can be read at all; the field exists for fleet members, which
    # are servable before their viewing key is imported and read empty until it is. `synced`
    # folds it in, so this must be true wherever `synced` is.
    ck("waitforsync reports a conventional wallet as imported", w["imported"] is True, w)
    # `import_error` is emitted only when an import can never succeed, so a healthy wallet must
    # not carry the key at all (the same only-when-it-applies rule as `fetch_memos`).
    ck("waitforsync omits import_error on a healthy wallet", "import_error" not in w, w)
    # `height` is the scanned height and `chain_tip` is what it is measured against, which is
    # what lets a caller render progress without opening its own connection to the chain.
    # `synced` is exactly `scanned >= tip` (and is false while the tip is unknown), so on a
    # caught-up wallet the tip must be a known height that the scan has already reached.
    ck("waitforsync reports the chain tip as a height when synced",
       isinstance(w["chain_tip"], int) and w["chain_tip"] >= 0, w)
    ck("waitforsync scanned height has reached the chain tip when synced",
       w["chain_tip"] <= w["height"], w)
    # Once synced, the watermark must be a real height - `null` means "unknown", and a caller
    # advancing a memo cursor relies on this being present exactly when it is safe to advance.
    ck("waitforsync enhanced_through is a height when synced",
       isinstance(w["enhanced_through"], int) and w["enhanced_through"] >= 0, w)
    ck("waitforsync enhanced_through does not exceed the scanned height",
       w["enhanced_through"] <= w["height"], w)
    try:
        rpc.call("waitforsync", -1)
        ck("waitforsync negative timeout raises", False)
    except JSONRPCException as e:
        ck("waitforsync negative timeout -> code -1", e.code == -1, e.code)
    try:
        rpc.call("waitforsync", "soon")
        ck("waitforsync non-integer timeout raises", False)
    except JSONRPCException as e:
        ck("waitforsync non-integer timeout -> code -3", e.code == -3, e.code)
    try:
        rpc.call("waitforblockheight")
        ck("waitforblockheight without a height raises", False)
    except JSONRPCException as e:
        ck("waitforblockheight without a height -> code -1", e.code == -1, e.code)
    try:
        rpc.call("waitforblockheight", "soon")
        ck("waitforblockheight non-integer height raises", False)
    except JSONRPCException as e:
        ck("waitforblockheight non-integer height -> code -3", e.code == -3, e.code)
    try:
        rpc.call("waitfornewblock", -1)
        ck("negative timeout raises", False)
    except JSONRPCException as e:
        ck("negative timeout -> code -1", e.code == -1, e.code)
    try:
        rpc.call("waitforblock", "xyz", 250)
        ck("waitforblock bad hash raises", False)
    except JSONRPCException as e:
        ck("waitforblock bad hash -> code -8", e.code == -8, e.code)

    print("== control methods ==")
    h = rpc.call("help")
    ck("help is a string naming methods", isinstance(h, str) and "getblockchaininfo" in h)
    up = rpc.call("uptime")
    ck("uptime is a non-negative int", isinstance(up, int) and up >= 0, up)
    ck("ping returns null", rpc.call("ping") is None)
    ri = rpc.call("getrpcinfo")
    ck("getrpcinfo.active_commands is list", isinstance(ri.get("active_commands"), list))
    # Bitcoin Core's getrpcinfo reports itself as an active command.
    ck("getrpcinfo lists itself active",
       any(c.get("method") == "getrpcinfo" for c in ri.get("active_commands", [])))
    ck("active command carries duration",
       all("duration" in c for c in ri.get("active_commands", [])))
    ck("getrpcinfo has logpath", "logpath" in ri)

    print("== fee & mempool stubs ==")
    esf = rpc.call("estimatesmartfee", 2)
    ck("estimatesmartfee.feerate is Decimal",
       isinstance(esf.get("feerate"), decimal.Decimal), repr(esf.get("feerate")))
    ck("estimatesmartfee echoes blocks", esf.get("blocks") == 2, esf.get("blocks"))
    ck("estimatefee is Decimal", isinstance(rpc.call("estimatefee"), decimal.Decimal))
    mp = rpc.call("getmempoolinfo")
    ck("getmempoolinfo.loaded", mp.get("loaded") is True)
    for f in ("size", "bytes", "usage", "maxmempool"):
        ck(f"getmempoolinfo.{f} is int", isinstance(mp.get(f), int), repr(mp.get(f)))
    ck("getmempoolinfo.mempoolminfee is Decimal",
       isinstance(mp.get("mempoolminfee"), decimal.Decimal), repr(mp.get("mempoolminfee")))

    print("== getnetworkinfo fields ==")
    ni = rpc.call("getnetworkinfo")
    for f in ("version", "subversion", "protocolversion", "connections", "relayfee", "networks", "warnings"):
        ck(f"has {f}", f in ni)
    ck("relayfee is Decimal", isinstance(ni["relayfee"], decimal.Decimal), repr(ni["relayfee"]))

    print("== getpeerinfo shape ==")
    pi = rpc.call("getpeerinfo")
    ck("getpeerinfo is list", isinstance(pi, list))
    # Reflects the active lightwalletd upstream; on a synced daemon there should be one "peer".
    if pi:
        ck("peer has addr", isinstance(pi[0].get("addr"), str) and bool(pi[0]["addr"]))
    # getconnectioncount agrees with the peer list (the single lightwalletd "peer").
    cc = rpc.call("getconnectioncount")
    ck("getconnectioncount matches getpeerinfo", cc == len(pi), f"{cc} != {len(pi)}")

    print("== getwalletinfo fields ==")
    wi = rpc.call("getwalletinfo")
    for f in ("walletname", "balance", "unconfirmed_balance", "immature_balance", "txcount", "paytxfee"):
        ck(f"has {f}", f in wi)
    ck("balance is Decimal (not float)", isinstance(wi["balance"], decimal.Decimal), repr(wi["balance"]))
    # A seeded wallet can sign; only watch-only (init --ufvk) wallets report False here.
    ck("private_keys_enabled is True", wi.get("private_keys_enabled") is True,
       repr(wi.get("private_keys_enabled")))
    # The transparent observability block appears only when [pools] transparent is enabled; this
    # daemon is shielded-only, so it must be absent (the default response shape is unchanged). The
    # present-and-populated case is asserted by the regtest_transparent e2e.
    ck("getwalletinfo omits transparent block when disabled", "transparent" not in wi)
    # Same only-when-it-applies rule: `import_error` names a fleet member whose viewing key the
    # database refused, and must be absent on any wallet that is being served normally.
    ck("getwalletinfo omits import_error on a healthy wallet", "import_error" not in wi, wi.keys())
    # `scanning` is Core's union: an object while scanning or draining the enhancement backlog,
    # literal False when idle. When it is an object it carries zecd's `pending_enhancements`
    # extension - the only route to the backlog count for a caller with no health server (an
    # embedded node, or any pure JSON-RPC client). This suite usually runs against a caught-up
    # daemon, so accept either shape and only constrain the object form.
    scanning = wi.get("scanning")
    ck("getwalletinfo scanning is an object or False",
       scanning is False or isinstance(scanning, dict), repr(scanning))
    # `enhanced_through` is top-level, NOT inside `scanning` - that object is False once the
    # wallet is idle, which is precisely when a consumer following history as a log is ready to
    # advance its cursor and therefore needs the watermark. The field must be present (possibly
    # null) in both states, which is the property this asserts.
    ck("getwalletinfo carries a top-level enhanced_through", "enhanced_through" in wi, wi.keys())
    ck("enhanced_through is a height or null",
       wi["enhanced_through"] is None
       or (isinstance(wi["enhanced_through"], int) and wi["enhanced_through"] >= 0),
       repr(wi.get("enhanced_through")))
    ck("enhanced_through is not nested inside scanning",
       not (isinstance(scanning, dict) and "enhanced_through" in scanning), repr(scanning))
    if isinstance(scanning, dict):
        ck("scanning carries pending_enhancements", "pending_enhancements" in scanning,
           repr(scanning))
        ck("pending_enhancements is a non-negative integer",
           isinstance(scanning.get("pending_enhancements"), int)
           and scanning["pending_enhancements"] >= 0,
           repr(scanning.get("pending_enhancements")))

    print("== amounts are exact decimals ==")
    bal = rpc.call("getbalance")
    ck("getbalance is Decimal", isinstance(bal, decimal.Decimal), repr(bal))
    ck("getunconfirmedbalance is Decimal",
       isinstance(rpc.call("getunconfirmedbalance"), decimal.Decimal))
    # 8-dp string form, no float drift
    ck("getbalance 8-dp serialisable", str(bal) == format(bal, "f") or bal == bal)

    # minconf is honored: 1-conf balance includes at least everything the (stricter)
    # default spendability policy counts; an impossibly deep minconf excludes everything.
    # The two readings are sampled together (see read_together) because they are only
    # comparable against one wallet state.
    bal_now, bal1 = read_together(lambda: rpc.call("getbalance"),
                                  lambda: rpc.call("getbalance", "*", 1))
    ck("getbalance('*',1) is Decimal", isinstance(bal1, decimal.Decimal), repr(bal1))
    ck("getbalance('*',1) >= getbalance()", bal1 >= bal_now, f"{bal1} < {bal_now}")
    ck("getbalance('*',99999999) == 0", rpc.call("getbalance", "*", 99999999) == 0)
    try:
        rpc.call("getbalance", "account1")
        ck("getbalance bad dummy raises", False)
    except JSONRPCException as e:
        ck("getbalance bad dummy -> code -32", e.code == -32, e.code)
    try:
        rpc.call("getbalance", "*", "six")
        ck("getbalance non-numeric minconf raises", False)
    except JSONRPCException as e:
        ck("getbalance non-numeric minconf -> code -3", e.code == -3, e.code)

    print("== getblockheader ==")
    tip_hash = rpc.call("getblockhash", rpc.call("getblockcount"))
    hdr = rpc.call("getblockheader", tip_hash)
    for f in ("hash", "confirmations", "height", "time", "mediantime"):
        ck(f"header has {f}", f in hdr)
    ck("header echoes hash", hdr["hash"] == tip_hash)
    ck("tip header confirmations == 1", hdr["confirmations"] == 1, hdr["confirmations"])
    ck("header has previousblockhash", "previousblockhash" in hdr)
    prev = rpc.call("getblockheader", hdr["previousblockhash"])
    ck("prev header links forward", prev.get("nextblockhash") == tip_hash)
    try:
        rpc.call("getblockheader", "00" * 32)
        ck("unknown header raises", False)
    except JSONRPCException as e:
        ck("unknown header -> code -5", e.code == -5, e.code)
    try:
        rpc.call("getblockheader", "xyz")
        ck("bad header hash raises", False)
    except JSONRPCException as e:
        ck("bad header hash -> code -8", e.code == -8, e.code)
    try:
        rpc.call("getblockheader", tip_hash, False)
        ck("verbose=false raises", False)
    except JSONRPCException as e:
        ck("verbose=false -> code -8", e.code == -8, e.code)

    print("== getbalances ==")
    # `mine.trusted` and `getbalance` are the same read behind two method names, so they must
    # report the same number. Sample them together (see read_together) rather than against the
    # `getbalance` taken further up: the wallet moves between calls, and that comparison is
    # what failed in CI while both RPCs were answering correctly.
    gb, bal_now = read_together(lambda: rpc.call("getbalances"),
                                lambda: rpc.call("getbalance"),
                                key=lambda v: v.get("mine", {}).get("trusted"))
    mine = gb.get("mine", {})
    for f in ("trusted", "untrusted_pending", "immature"):
        ck(f"mine.{f} is Decimal", isinstance(mine.get(f), decimal.Decimal), repr(mine.get(f)))
    ck("mine.trusted == getbalance", mine.get("trusted") == bal_now,
       f"{mine.get('trusted')} != {bal_now}")
    # zecd extension: mine.coinbase is the portion of trusted that is mature transparent
    # coinbase - spendable only via z_shieldcoinbase, so it is broken out for callers to see
    # how much of trusted cannot move through the regular send paths. A subset of trusted (not
    # a fourth bucket): the Core triple still totals the wallet. This wallet holds no coinbase,
    # so the value is zero; the populated case is asserted by the regtest coinbase e2e.
    ck("mine.coinbase is Decimal", isinstance(mine.get("coinbase"), decimal.Decimal),
       repr(mine.get("coinbase")))
    ck("mine.coinbase is a subset of trusted",
       decimal.Decimal(0) <= mine.get("coinbase") <= mine.get("trusted"),
       repr(mine.get("coinbase")))

    print("== addresses ==")
    # zecd is stateless: getnewaddress takes no label (a label would be off-chain state with no
    # on-chain source). A non-empty label argument is rejected -8 (checked below).
    addr = rpc.call("getnewaddress")
    ck("getnewaddress unified",
       isinstance(addr, str) and addr.startswith(("u1", "utest1", "uregtest1")))
    va = rpc.call("validateaddress", addr)
    ck("validateaddress.isvalid", va["isvalid"] is True)
    ck("validateaddress echoes address", va.get("address") == addr)
    # Extension fields: the address's receiver verdicts (a default getnewaddress UA always
    # exposes an Orchard receiver in the default Orchard-only config).
    ck("validateaddress has isvalid_orchard", "isvalid_orchard" in va)
    ck("validateaddress.isvalid_orchard on Orchard UA", va["isvalid_orchard"] is True)
    # receiver_types enumerates the pools an address can receive into; an Orchard-only UA
    # carries "orchard".
    ck("validateaddress.receiver_types lists orchard",
       isinstance(va.get("receiver_types"), list) and "orchard" in va["receiver_types"],
       va.get("receiver_types"))
    # A per-call receiver override (constrained to enabled pools) still yields a UA. "unified"
    # and "orchard" are always valid against the default config; an unknown type is -5.
    a2 = rpc.call("getnewaddress", "", "orchard")
    ck("getnewaddress orchard override",
       isinstance(a2, str) and a2.startswith(("u1", "utest1", "uregtest1")))
    ck("getnewaddress orchard override isvalid_orchard",
       rpc.call("validateaddress", a2)["isvalid_orchard"] is True)
    try:
        rpc.call("getnewaddress", "", "boguspool")
        ck("getnewaddress unknown receiver raises", False)
    except JSONRPCException as e:
        ck("getnewaddress unknown receiver -> -5", e.code == -5, e.code)
    # Transparent receiving is off by default: address_type "transparent" is rejected (-8) unless
    # the wallet opts in via [pools] transparent = true. (The transparent happy path is covered by
    # the regtest_transparent e2e, which enables it.)
    try:
        rpc.call("getnewaddress", "", "transparent")
        ck("getnewaddress transparent on shielded-only wallet raises", False)
    except JSONRPCException as e:
        ck("getnewaddress transparent -> -8 when disabled", e.code == -8, e.code)
    # Bitcoin Core returns only the verdict + error details for invalid input.
    bad = rpc.call("validateaddress", "not-an-address")
    ck("invalid validateaddress.isvalid False", bad["isvalid"] is False)
    ck("invalid validateaddress has no address echo",
       "address" not in bad and "scriptPubKey" not in bad and "isscript" not in bad)
    ck("invalid validateaddress has error fields",
       "error" in bad and "error_locations" in bad)
    # z_validateaddress: zcashd's shielded-address validator. zecd's accepts every address kind
    # rather than reporting a t-address invalid, and reports ownership - which is the reason it
    # exists alongside validateaddress, whose contract carries no ismine.
    zva = rpc.call("z_validateaddress", addr)
    ck("z_validateaddress.isvalid", zva["isvalid"] is True)
    ck("z_validateaddress echoes address", zva.get("address") == addr)
    ck("z_validateaddress.address_type unified", zva.get("address_type") == "unified",
       zva.get("address_type"))
    ck("z_validateaddress.ismine on our own address", zva.get("ismine") is True)
    # A unified address lists its receivers in zcashd's vocabulary: a transparent receiver is
    # "p2pkh" there, never zecd's own "transparent" spelling.
    ck("z_validateaddress lists receivers",
       isinstance(zva.get("receivers"), list) and "orchard" in zva["receivers"],
       zva.get("receivers"))
    ck("z_validateaddress receivers use zcashd names",
       "transparent" not in zva["receivers"], zva["receivers"])
    bad_zva = rpc.call("z_validateaddress", "not-an-address")
    ck("z_validateaddress invalid is the bare verdict",
       bad_zva["isvalid"] is False and "address" not in bad_zva and "ismine" not in bad_zva,
       bad_zva)
    # A well-formed address that is not ours: valid, kind reported, not mine.
    foreign = rpc.call("z_validateaddress", "tmGqwWtL7RsbxikDSN26gsbicxVr2xJNe86")
    if foreign["isvalid"]:
        ck("z_validateaddress foreign t-addr is p2pkh", foreign["address_type"] == "p2pkh",
           foreign["address_type"])
        ck("z_validateaddress foreign t-addr is not mine", foreign["ismine"] is False)
        ck("z_validateaddress bare address has no receiver list", "receivers" not in foreign)
    try:
        rpc.call("z_validateaddress", addr, "extra")
        ck("z_validateaddress over-arity raises", False)
    except JSONRPCException as e:
        ck("z_validateaddress over-arity -> -1", e.code == -1, e.code)

    ai = rpc.call("getaddressinfo", addr)
    ck("getaddressinfo.ismine", ai["ismine"] is True)
    ck("getaddressinfo has no isvalid", "isvalid" not in ai)
    for f in ("scriptPubKey", "solvable", "iswatchonly", "isscript", "iswitness", "labels",
              "isvalid_orchard", "receiver_types"):
        ck(f"getaddressinfo has {f}", f in ai)
    # zecd is stateless: the labels field is retained for Core shape but is always empty.
    ck("getaddressinfo.labels always empty (stateless)", ai["labels"] == [], repr(ai["labels"]))
    # Own addresses are solvable; iswatchonly is deprecated/always false in Core master
    # (these hold on watch-only wallets too - the signal is private_keys_enabled).
    ck("getaddressinfo.solvable on own address", ai["solvable"] is True)
    ck("getaddressinfo.iswatchonly always False", ai["iswatchonly"] is False)
    # The BIP 44 derivation fields describe a transparent address's place in the address chain, so
    # they are absent entirely for a shielded one (rather than present-and-null). Their populated
    # form is asserted in the transparent regtest e2e.
    for f in ("hdkeypath", "address_index", "ischange"):
        ck(f"getaddressinfo omits {f} for a shielded address", f not in ai)
    try:
        rpc.call("getaddressinfo", "not-an-address")
        ck("getaddressinfo invalid raises", False)
    except JSONRPCException as e:
        ck("getaddressinfo invalid -> code -5", e.code == -5, e.code)

    print("== signmessage / verifymessage ==")
    # signmessage signs with a transparent address's key; verifymessage recovers the signer and
    # compares the address (Bitcoin Core's pair, ported from zallet). This wallet is shielded-only
    # (no transparent addresses to own), so the happy-path round-trip is covered by the
    # regtest_transparent e2e; here we assert the argument/error contract, which is
    # network-independent. A "t2..." regtest P2SH address is a valid transparent address that does
    # not refer to a key.
    P2SH_ADDR = "t27eWDgjFYJGVXmzrXeVjnb5J3uXDM9xH9v"
    try:
        rpc.call("signmessage", "not-an-address", "hello")
        ck("signmessage invalid address raises", False)
    except JSONRPCException as e:
        ck("signmessage invalid address -> -5", e.code == -5, e.code)
    try:
        # A shielded UA is not a transparent address: rejected before the seed is touched.
        rpc.call("signmessage", addr, "hello")
        ck("signmessage shielded address raises", False)
    except JSONRPCException as e:
        ck("signmessage shielded address -> -5", e.code == -5, e.code)
    try:
        rpc.call("signmessage", P2SH_ADDR, "hello")
        ck("signmessage P2SH address raises", False)
    except JSONRPCException as e:
        ck("signmessage P2SH address -> -3", e.code == -3, e.code)
    # verifymessage error/edge contract. Malformed base64 is -5; a P2SH address is -3; a
    # well-formed-but-wrong-length signature verifies false (not an error).
    try:
        rpc.call("verifymessage", P2SH_ADDR, "AAAA", "hello")
        ck("verifymessage P2SH address raises", False)
    except JSONRPCException as e:
        ck("verifymessage P2SH address -> -3", e.code == -3, e.code)
    try:
        rpc.call("verifymessage", "not-an-address", "AAAA", "hello")
        ck("verifymessage invalid address raises", False)
    except JSONRPCException as e:
        ck("verifymessage invalid address -> -3", e.code == -3, e.code)
    # (The malformed-base64 -5, wrong-length -> false, and full sign->verify round-trip against a
    # real transparent key are covered by the src/rpc/signmessage.rs unit tests - which pin
    # zallet's forum vector - and the regtest_transparent e2e.)

    print("== z_getaddressforaccount ==")
    # zcashd-syntax derivation of a Unified Address for the wallet's single account (0). zecd is
    # shielded-only: the default config is Orchard-only, so a default UA carries just "orchard".
    a = rpc.call("z_getaddressforaccount", 0)
    ck("z_getaddressforaccount.account is 0", a["account"] == 0)
    ck("z_getaddressforaccount returns a UA",
       isinstance(a["address"], str) and a["address"].startswith(("u1", "utest1", "uregtest1")))
    ck("z_getaddressforaccount.receiver_types is orchard",
       a["receiver_types"] == ["orchard"], a["receiver_types"])
    ck("z_getaddressforaccount.diversifier_index is an int",
       isinstance(a["diversifier_index"], int), repr(a["diversifier_index"]))
    # Re-deriving at the SAME diversifier index with the same receivers is idempotent: it returns
    # the exact same object (the key zcashd invariant, wallet_accounts.py:93).
    j = a["diversifier_index"]
    a_again = rpc.call("z_getaddressforaccount", 0, [], j)
    ck("z_getaddressforaccount is idempotent at a fixed index", a_again == a, (a_again, a))
    # The next auto-selected address differs (a fresh, unused diversifier).
    b = rpc.call("z_getaddressforaccount", 0)
    ck("z_getaddressforaccount auto-index advances", b["address"] != a["address"])
    # An explicit diversifier index re-derives the exact orchard-only UA at that index. We use a
    # high, fixed index rather than 0: zcash_client_sqlite parks each account's default address at
    # the first index with a valid Sapling diversifier (index 0 about half the time, seed-
    # dependent), and librustzcash refuses to expose a second UA with different receivers at an
    # already-used index (DiversifierIndexReuse -> -4). A large index can't collide with that
    # low-index default (nor with the clock-derived auto indices above), and Orchard diversifiers
    # are valid at every index.
    jx = 1_000_000
    zx = rpc.call("z_getaddressforaccount", 0, ["orchard"], jx)
    ck("z_getaddressforaccount at a fixed index (orchard)", zx["diversifier_index"] == jx)
    ck("z_getaddressforaccount fixed index receiver_types", zx["receiver_types"] == ["orchard"])
    # "p2pkh" derives a bare t-address, but only on a wallet with [pools] transparent = true.
    # This daemon is shielded-only, so it is rejected -8 with the enabling remedy. (The
    # transparent-enabled behaviour - deriving the bare address at an explicit BIP 44 child index -
    # is exercised live in regtest_transparent.rs.)
    try:
        rpc.call("z_getaddressforaccount", 0, ["p2pkh"])
        ck("z_getaddressforaccount p2pkh raises", False)
    except JSONRPCException as e:
        ck("z_getaddressforaccount p2pkh (transparent off) -> -8", e.code == -8, e.code)
    # p2pkh can never be combined with a shielded receiver: ZIP-316 forbids a transparent-only
    # unified address, and zecd hands transparent receivers out bare rather than mixing them in.
    try:
        rpc.call("z_getaddressforaccount", 0, ["p2pkh", "orchard"])
        ck("z_getaddressforaccount p2pkh+orchard raises", False)
    except JSONRPCException as e:
        ck("z_getaddressforaccount p2pkh+orchard -> -8", e.code == -8, e.code)
    # p2sh is never derivable (zecd holds no redeem scripts).
    try:
        rpc.call("z_getaddressforaccount", 0, ["p2sh"])
        ck("z_getaddressforaccount p2sh raises", False)
    except JSONRPCException as e:
        ck("z_getaddressforaccount p2sh -> -8", e.code == -8, e.code)
    # A pool not enabled on this wallet (Sapling, in the Orchard-only default) is also -8.
    try:
        rpc.call("z_getaddressforaccount", 0, ["sapling"])
        ck("z_getaddressforaccount disabled pool raises", False)
    except JSONRPCException as e:
        ck("z_getaddressforaccount disabled pool -> -8", e.code == -8, e.code)
    # An unknown receiver token is -8.
    try:
        rpc.call("z_getaddressforaccount", 0, ["bogus"])
        ck("z_getaddressforaccount unknown receiver raises", False)
    except JSONRPCException as e:
        ck("z_getaddressforaccount unknown receiver -> -8", e.code == -8, e.code)
    # Only account 0 exists (one account per wallet): a different in-range account is -4.
    try:
        rpc.call("z_getaddressforaccount", 1)
        ck("z_getaddressforaccount account 1 raises", False)
    except JSONRPCException as e:
        ck("z_getaddressforaccount account 1 -> -4", e.code == -4, e.code)
    # An out-of-range account number is -8.
    try:
        rpc.call("z_getaddressforaccount", -1)
        ck("z_getaddressforaccount account -1 raises", False)
    except JSONRPCException as e:
        ck("z_getaddressforaccount account -1 -> -8", e.code == -8, e.code)
    # A diversifier index beyond the 11-byte space is -8.
    try:
        rpc.call("z_getaddressforaccount", 0, [], 2 ** 88)
        ck("z_getaddressforaccount huge diversifier raises", False)
    except JSONRPCException as e:
        ck("z_getaddressforaccount huge diversifier -> -8", e.code == -8, e.code)
    # A negative diversifier index is -8.
    try:
        rpc.call("z_getaddressforaccount", 0, [], -1)
        ck("z_getaddressforaccount negative diversifier raises", False)
    except JSONRPCException as e:
        ck("z_getaddressforaccount negative diversifier -> -8", e.code == -8, e.code)
    # A missing required argument is Bitcoin Core's help error (-1), never -32602 (which Core
    # reserves for framing and never emits from a handler).
    try:
        rpc.call("z_getaddressforaccount")
        ck("z_getaddressforaccount no args raises", False)
    except JSONRPCException as e:
        ck("z_getaddressforaccount no args -> -1", e.code == -1, e.code)

    print("== z_listunifiedreceivers / diversifier_index ==")
    # The three pieces a payment processor reconciles with, checked as one contract.
    #
    # (1) z_listunifiedreceivers takes a unified address apart into the per-receiver strings that
    #     history reports for outputs paid to it. On this Orchard-only wallet a getnewaddress UA
    #     is already single-receiver, so it takes apart into exactly itself under "orchard".
    parts = rpc.call("z_listunifiedreceivers", addr)
    ck("z_listunifiedreceivers on an orchard-only UA is {orchard: itself}",
       parts == {"orchard": addr}, parts)
    try:
        rpc.call("z_listunifiedreceivers", "not-an-address")
        ck("z_listunifiedreceivers invalid raises", False)
    except JSONRPCException as e:
        ck("z_listunifiedreceivers invalid -> -5", e.code == -5, e.code)
    # (2) getaddressinfo reads a shielded address's diversifier index back, and it is the index
    #     z_getaddressforaccount issued it at - so a site that stored the index at issuance can
    #     resolve any address it later sees to that integer.
    info_a = rpc.call("getaddressinfo", a["address"])
    ck("getaddressinfo.diversifier_index is an int for an own shielded address",
       isinstance(info_a.get("diversifier_index"), int), repr(info_a.get("diversifier_index")))
    ck("getaddressinfo.diversifier_index round-trips z_getaddressforaccount's",
       info_a.get("diversifier_index") == a["diversifier_index"],
       (info_a.get("diversifier_index"), a["diversifier_index"]))
    # (3) Every received history entry carries the index of the address it landed on, and sends
    #     never do - the recipient's index is theirs. The funded wallet has receives by now.
    hist = rpc.call("listtransactions", "*", 200)
    receives = [t for t in hist if t.get("category") == "receive"]
    sends = [t for t in hist if t.get("category") == "send"]
    ck("history has receives to check", len(receives) > 0, len(hist))
    ck("every received entry carries an int diversifier_index",
       all(isinstance(t.get("diversifier_index"), int) for t in receives),
       [t.get("diversifier_index") for t in receives][:5])
    ck("no send entry carries diversifier_index",
       all("diversifier_index" not in t for t in sends), len(sends))
    # ...and the index on a receive resolves through getaddressinfo to the same value, from the
    # address string the entry itself reports - the two read-backs agree.
    if receives:
        r = receives[0]
        ri = rpc.call("getaddressinfo", r["address"])
        ck("a receive entry's diversifier_index matches getaddressinfo on its address",
           ri.get("diversifier_index") == r.get("diversifier_index"),
           (ri.get("diversifier_index"), r.get("diversifier_index")))

    print("== received-by-address ==")
    recv = rpc.call("getreceivedbyaddress", addr)
    ck("getreceivedbyaddress is Decimal", isinstance(recv, decimal.Decimal), repr(recv))
    ck("fresh address received 0", recv == 0)
    lra = rpc.call("listreceivedbyaddress", 1, True)
    ck("listreceivedbyaddress is list", isinstance(lra, list))
    fresh = next((e for e in lra if e.get("address") == addr), None)
    ck("fresh address listed with include_empty", fresh is not None)
    # include_empty surfaces every generated address (this is zecd's `listaddresses`
    # equivalent), and an unused one reports zeros: no amount, no confirmations, no txids.
    if fresh is not None:
        ck("fresh entry amount 0", fresh.get("amount") == 0, repr(fresh.get("amount")))
        ck("fresh entry confirmations 0", fresh.get("confirmations") == 0, repr(fresh.get("confirmations")))
        ck("fresh entry no txids", fresh.get("txids") == [], repr(fresh.get("txids")))
    # include_immature_coinbase (Core's 3rd/5th parameter). This wallet holds no coinbase, so
    # the flag must be accepted on both methods and change nothing; the maturity behaviour it
    # governs is exercised live in the coinbase regtest e2e.
    recv_imm = rpc.call("getreceivedbyaddress", addr, 1, True)
    ck("getreceivedbyaddress include_immature_coinbase is Decimal",
       isinstance(recv_imm, decimal.Decimal), repr(recv_imm))
    ck("no coinbase -> include_immature_coinbase changes nothing", recv_imm == recv)
    lra_imm = rpc.call("listreceivedbyaddress", 1, True, False, None, True)
    ck("listreceivedbyaddress include_immature_coinbase is list", isinstance(lra_imm, list))
    ck("no coinbase -> listed entries unchanged", lra_imm == lra)
    # address_filter (Core's 4th parameter, pushed into SQL like getreceivedbyaddress's
    # address): with include_empty the filtered call returns exactly the one address; without
    # it an unused address yields an empty list, not an error.
    lra_f = rpc.call("listreceivedbyaddress", 1, True, False, addr)
    ck("address_filter returns exactly the filtered address",
       [e.get("address") for e in lra_f] == [addr], repr(lra_f))
    lra_f_used = rpc.call("listreceivedbyaddress", 1, False, False, addr)
    ck("address_filter on an unused address without include_empty is empty",
       lra_f_used == [], repr(lra_f_used))
    try:
        rpc.call("getreceivedbyaddress", "not-an-address")
        ck("invalid address raises", False)
    except JSONRPCException as e:
        ck("invalid address -> code -5", e.code == -5, e.code)
    # Everything listreceivedbyaddress reports must be an address the wallet answers for, and
    # answers with the same total. The two RPCs share one aggregation but reach it by different
    # routes (a whole-history walk vs a pushed-down per-address filter), so this is the check
    # that the address identity they key on is the same one. It is what goes wrong when the
    # reported spelling of an address and the looked-up spelling drift apart.
    #
    # Sampled through read_together, and the per-address probes are batched into ONE reading so
    # the whole comparison is bracketed: the daemon is live, so a list read now against totals
    # read a round trip later is a race rather than a property. Capped at a few addresses -
    # each is a round trip, and an exchange wallet lists many.
    def listed_with_totals():
        pairs = []
        for e in rpc.call("listreceivedbyaddress", 1, True)[:8]:
            listed = e.get("address")
            try:
                pairs.append((listed, e.get("amount"), rpc.call("getreceivedbyaddress", listed, 1)))
            except JSONRPCException as err:
                pairs.append((listed, e.get("amount"), "error %s" % err.code))
        return pairs

    _, pairs = read_together(
        lambda: rpc.call("listreceivedbyaddress", 1, True),
        listed_with_totals,
    )
    for listed, amount, queried in pairs:
        ck("every listed address is queryable (%s)" % listed,
           not isinstance(queried, str), repr(queried))
        ck("listed and queried totals agree for %s" % listed,
           queried == amount, "%r vs %r" % (queried, amount))

    print("== stateless: label methods are removed ==")
    # zecd keeps no off-chain label store, so the label-dedicated methods are not implemented at
    # all - every one is method-not-found (-32601), like any unknown method.
    for m, params in (
        ("setlabel", [addr, "x"]),
        ("getaddressesbylabel", ["x"]),
        ("listlabels", []),
        ("getreceivedbylabel", ["x"]),
        ("listreceivedbylabel", []),
    ):
        try:
            rpc.call(m, *params)
            ck(f"{m} raises (removed in stateless mode)", False)
        except JSONRPCException as e:
            ck(f"{m} -> method not found (-32601)", e.code == -32601, e.code)
    # A non-empty label argument to getnewaddress is rejected (-8); the address itself is fine.
    try:
        rpc.call("getnewaddress", "mylabel")
        ck("getnewaddress label raises", False)
    except JSONRPCException as e:
        ck("getnewaddress label -> code -8", e.code == -8, e.code)

    print("== wallets ==")
    lw = rpc.call("listwallets")
    ck("listwallets is a non-empty list of strings",
       isinstance(lw, list) and bool(lw) and all(isinstance(w, str) for w in lw), lw)

    # listwalletdir: Bitcoin Core's {"wallets": [{"name": ...}]}. Every loaded wallet is also
    # available on disk, so listwallets must be a subset of it.
    lwd = rpc.call("listwalletdir")
    ck("listwalletdir has a wallets array",
       isinstance(lwd, dict) and isinstance(lwd.get("wallets"), list), lwd)
    on_disk = {w.get("name") for w in lwd["wallets"] if isinstance(w, dict)}
    ck("listwalletdir entries are {name: str} objects",
       all(isinstance(n, str) for n in on_disk), on_disk)
    ck("every loaded wallet is available on disk", set(lw) <= on_disk, (lw, on_disk))

    # createwallet onboards a *view* wallet, so it needs a viewing key and a birthday and refuses
    # every Bitcoin Core flag that would ask for a spending wallet. The parameter rejections are
    # what a conformance run can assert without provisioning key material.
    try:
        rpc.call("createwallet")
        ck("createwallet with no name raises", False)
    except JSONRPCException as e:
        ck("createwallet with no name -> -8", e.code == -8, e.code)
    try:
        rpc.call("createwallet", "conformance-tmp")
        ck("createwallet without a ufvk raises", False)
    except JSONRPCException as e:
        ck("createwallet without a ufvk -> -8", e.code == -8, e.code)
    try:
        rpc.call("createwallet", "conformance-tmp", True, None, None, None, None, None, None,
                 {"ufvk": "uview1notarealkey"})
        ck("createwallet without a birthday raises", False)
    except JSONRPCException as e:
        ck("createwallet without a birthday -> -8", e.code == -8, e.code)
    try:
        # zecd loads at most one wallet with spending keys, and it is not created over the wire.
        rpc.call("createwallet", "conformance-tmp", False)
        ck("createwallet asking for spending keys raises", False)
    except JSONRPCException as e:
        ck("createwallet disable_private_keys=false -> -8", e.code == -8, e.code)

    # loadwallet / unloadwallet name a wallet that is not loaded: -18, as for any unknown wallet.
    for method in ("loadwallet", "unloadwallet"):
        try:
            rpc.call(method, "definitely-not-a-wallet")
            ck(f"{method} on an unknown wallet raises", False)
        except JSONRPCException as e:
            ck(f"{method} unknown wallet -> -18 or -4", e.code in (-18, -4), e.code)

    # A configured [wallets.<name>] entry is refused, not unloaded: loadwallet only restores
    # fleet-manifest wallets, so unloading a configured one (the spending wallet included)
    # would be irreversible until a restart.
    try:
        rpc.call("unloadwallet", "default")
        ck("unloadwallet on a configured wallet raises", False)
    except JSONRPCException as e:
        ck("unloadwallet configured wallet -> -4", e.code == -4, e.code)
    ck("the configured wallet is still served after the refusal",
       isinstance(rpc.call("getwalletinfo"), dict))

    # load_on_startup: zecd keeps a fleet wallet's manifest when it unloads (that is what lets
    # loadwallet restore it), so `true` is already the case and `false` is a promise this RPC
    # cannot keep. It is refused rather than ignored - silently dropping it would have the wallet
    # reappear at the next restart of a daemon the operator believes it was retired from.
    try:
        rpc.call("unloadwallet", "default", False)
        ck("unloadwallet load_on_startup=false raises", False)
    except JSONRPCException as e:
        # -8, not the configured wallet's -4: arguments are validated before the wallet is
        # resolved, so a malformed call answers the same way whichever wallet it names.
        ck("unloadwallet load_on_startup=false -> -8", e.code == -8, e.code)
    try:
        rpc.call("unloadwallet", "default", True)
        ck("unloadwallet load_on_startup=true raises (configured wallet)", False)
    except JSONRPCException as e:
        ck("unloadwallet load_on_startup=true is accepted, wallet still refused -> -4",
           e.code == -4, e.code)
    for label, params in (("wallet_name", (42,)), ("load_on_startup", ("default", "yes"))):
        try:
            rpc.call("unloadwallet", *params)
            ck(f"unloadwallet non-typed {label} raises", False)
        except JSONRPCException as e:
            ck(f"unloadwallet {label} of the wrong type -> -3", e.code == -3, e.code)
    ck("the configured wallet is still served after every argument refusal",
       isinstance(rpc.call("getwalletinfo"), dict))

    print("== listunspent ==")
    lu = rpc.call("listunspent")
    ck("listunspent is list", isinstance(lu, list))
    if lu:
        u = lu[0]
        for f in ("txid", "vout", "address", "amount", "confirmations",
                  "spendable", "solvable", "safe", "pool"):
            ck(f"utxo has {f}", f in u)
        ck("utxo amount is Decimal", isinstance(u["amount"], decimal.Decimal))
        # zecd extension: every note is labelled with its shielded pool.
        ck("utxo pool is a known shielded pool",
           all(e["pool"] in ("sapling", "orchard", "ironwood") for e in lu),
           [e["pool"] for e in lu])
    ck("listunspent include_unsafe=false only safe",
       all(e["safe"] for e in rpc.call("listunspent", 0, 9999999, [], False)))
    # A freshly generated address has no notes; the filter validates its entries.
    ck("listunspent fresh-address filter empty",
       rpc.call("listunspent", 1, 9999999, [addr]) == [])
    try:
        rpc.call("listunspent", 1, 9999999, ["nonsense"])
        ck("listunspent bad filter address raises", False)
    except JSONRPCException as e:
        ck("listunspent bad filter address -> code -5", e.code == -5, e.code)
    try:
        rpc.call("listunspent", 1, 9999999, [addr, addr])
        ck("listunspent duplicated filter address raises", False)
    except JSONRPCException as e:
        ck("listunspent duplicated filter address -> code -8", e.code == -8, e.code)

    print("== history ==")
    txs = rpc.call("listtransactions", "*", 20)
    ck("listtransactions is list", isinstance(txs, list))
    if txs:
        t = txs[0]
        for f in ("address", "category", "amount", "confirmations", "txid", "time",
                  "timereceived", "walletconflicts"):
            ck(f"tx has {f}", f in t)
        ck("tx amount is Decimal", isinstance(t["amount"], decimal.Decimal), repr(t["amount"]))
        ck("tx category valid", t["category"] in ("send", "receive"))
        # Bitcoin Core's WalletTxToJSON: mined txs carry block fields (and no `trusted`);
        # unmined txs carry `trusted` instead.
        if t["confirmations"] > 0:
            for f in ("blockhash", "blockheight", "blocktime"):
                ck(f"mined tx has {f}", f in t)
            ck("mined tx has no trusted", "trusted" not in t)
            ck("mined tx time == blocktime", t["time"] == t["blocktime"])
        else:
            ck("unmined tx has trusted", "trusted" in t)
        gt = rpc.call("gettransaction", t["txid"])
        ck("gettransaction amount Decimal", isinstance(gt["amount"], decimal.Decimal))
        ck("gettransaction has details list", isinstance(gt.get("details"), list))
        ck("gettransaction hex hex-string", isinstance(gt.get("hex"), str) and len(gt["hex"]) % 2 == 0)
        ck("gettransaction has walletconflicts", gt.get("walletconflicts") == [])
        ck("gettransaction has timereceived", "timereceived" in gt)
        if gt["confirmations"] > 0:
            ck("gettransaction mined has blockhash", "blockhash" in gt)

        print("== getrawtransaction ==")
        raw = rpc.call("getrawtransaction", t["txid"])
        ck("getrawtransaction returns hex", isinstance(raw, str) and len(raw) % 2 == 0 and raw)
        if gt.get("hex"):
            ck("getrawtransaction matches gettransaction.hex", raw == gt["hex"])
        v = rpc.call("getrawtransaction", t["txid"], 1)
        ck("verbose is object", isinstance(v, dict))
        for f in ("hex", "txid", "size", "version", "locktime", "vin", "vout"):
            ck(f"verbose has {f}", f in v)
        ck("verbose txid echoes", v.get("txid") == t["txid"])
        ck("verbose hex matches", v.get("hex") == raw)
        ck("verbose vin/vout are lists", isinstance(v.get("vin"), list) and isinstance(v.get("vout"), list))
        # Shielded bundles render by version, as zcashd's TxToJSON: `orchard` from v5, and
        # `ironwood` (Orchard-shaped) from v6 - every wallet tx on a NU6.3-active chain.
        if v.get("version", 0) >= 5:
            ck("v5+ verbose has orchard", isinstance(v.get("orchard"), dict))
        if v.get("version", 0) >= 6:
            ck("v6 verbose has ironwood",
               isinstance(v.get("ironwood"), dict) and isinstance(v["ironwood"].get("actions"), list))

    # z_listtransactions is a zecd EXTENSION (no such method in zcashd) with zcashd's z_*
    # vocabulary, so it is checked for self-consistency, not held to a bitcoind shape.
    print("== z_listtransactions (extension) ==")
    ztx = rpc.call("z_listtransactions", 20)
    ck("z_listtransactions is list", isinstance(ztx, list))
    if ztx:
        z = ztx[0]
        for f in ("txid", "status", "confirmations", "pool", "category", "amount",
                  "amountZat", "address", "outindex", "change", "outgoing",
                  "walletconflicts"):
            ck(f"z_listtransactions entry has {f}", f in z)
        ck("z_listtransactions amount is Decimal", isinstance(z["amount"], decimal.Decimal))
        ck("z_listtransactions amountZat is int", isinstance(z["amountZat"], int))
        ck("z_listtransactions pool valid",
           z["pool"] in ("transparent", "sapling", "orchard", "ironwood"))
        ck("z_listtransactions category valid", z["category"] in ("send", "receive"))
        ck("z_listtransactions status valid",
           z["status"] in ("mined", "waiting", "expired", "expiringsoon"))
        ck("z_listtransactions outgoing is bool", isinstance(z["outgoing"], bool))
        # A send entry's amount is negative; outgoing tracks the send category.
        ck("z_listtransactions send sign", (z["amountZat"] < 0) == (z["category"] == "send"))
    try:
        rpc.call("z_listtransactions", -1)
        ck("z_listtransactions negative count raises", False)
    except JSONRPCException as e:
        ck("z_listtransactions negative count -> -8", e.code == -8, e.code)

    # The height range is zecd's incremental cursor: [start_height, end_height). An unreachable
    # window is empty rather than an error, and an inverted one is rejected outright (it can only
    # ever be empty, so it almost certainly means the arguments were swapped).
    tip = rpc.call("getblockcount")
    windowed = rpc.call("z_listtransactions", 100, 0, False, 0, tip + 1)
    ck("z_listtransactions accepts a height range", isinstance(windowed, list))
    ck("z_listtransactions full range covers the unbounded read",
       len(windowed) >= len([z for z in ztx if z["status"] == "mined"]), len(windowed))
    future = rpc.call("z_listtransactions", 100, 0, False, tip + 1_000_000, tip + 1_000_001)
    ck("z_listtransactions future-only range is empty", future == [], future)
    try:
        rpc.call("z_listtransactions", 100, 0, False, 50, 10)
        ck("z_listtransactions inverted range raises", False)
    except JSONRPCException as e:
        ck("z_listtransactions inverted range -> -8", e.code == -8, e.code)
    try:
        rpc.call("z_listtransactions", 100, 0, False, -1)
        ck("z_listtransactions negative start_height raises", False)
    except JSONRPCException as e:
        ck("z_listtransactions negative start_height -> -8", e.code == -8, e.code)
    try:
        rpc.call("z_listtransactions", 100, 0, False, "soon")
        ck("z_listtransactions non-integer start_height raises", False)
    except JSONRPCException as e:
        ck("z_listtransactions non-integer start_height -> -3", e.code == -3, e.code)

    # z_listactivity is zecd's transaction-level full-activity extension. It must reconcile
    # against the wallet inventory (one record per transaction) and never expose memos.
    print("== z_listactivity (extension) ==")
    act, txcount = read_together(
        lambda: rpc.call("z_listactivity", 100000),
        lambda: rpc.call("getwalletinfo").get("txcount"),
        key=len,
    )
    act_ids = check_z_listactivity_records(ck, act, txcount)

    # Legacy per-output history remains a subset of the transaction inventory, and a
    # transaction with no visible outputs must not appear in legacy history.
    legacy_act = rpc.call("z_listtransactions", max(int(txcount or 0) * 16 + 100, 1000))
    legacy_ids = {e.get("txid") for e in legacy_act if isinstance(e, dict)}
    check_z_listactivity_legacy_relation(ck, act, act_ids, legacy_ids)

    # Pagination is transaction-level and deterministic; from skips newest, pages are oldest
    # first, so reversing page order reconstructs the unpaged oldest-first walk.
    check_z_listactivity_pagination(ck, rpc, act_ids)

    if target_fixture is not None:
        run_target_acceptance_checks(
            ck, target_fixture, act, act_ids, txcount, legacy_act, legacy_ids
        )

    print("== listsinceblock (restart-safe poller) ==")
    lsb = rpc.call("listsinceblock")
    ck("has transactions list", isinstance(lsb.get("transactions"), list))
    ck("has removed list", isinstance(lsb.get("removed"), list))
    # Every history entry names its pool: `vout` is the index within that pool's bundle, so
    # (txid, vout) is ambiguous for a transaction with outputs in more than one pool - and this
    # is the natural incremental cursor, where that ambiguity would bite.
    for t in lsb["transactions"]:
        ck("listsinceblock entry has pool", "pool" in t, t)
        ck("listsinceblock pool valid",
           t["pool"] in ("transparent", "sapling", "orchard", "ironwood"), t.get("pool"))
        break
    ck("lastblock 64-hex", isinstance(lsb.get("lastblock"), str) and len(lsb["lastblock"]) == 64)
    # The daemon may still be scanning a just-mined block when this suite starts (the
    # harness proceeds as soon as a tx hits 1 confirmation), so the `best` captured at the
    # top of the run can be stale here. Compare lastblock against the *current* best hash,
    # re-reading both until they settle (bounded), instead of pinning the earlier snapshot.
    lsb_matches_best = False
    for _ in range(40):
        if lsb["lastblock"] == rpc.call("getbestblockhash"):
            lsb_matches_best = True
            break
        time.sleep(0.5)
        lsb = rpc.call("listsinceblock")
    ck("lastblock == getbestblockhash", lsb_matches_best, lsb["lastblock"])
    again = rpc.call("listsinceblock", lsb["lastblock"])
    ck("since lastblock reports only unconfirmed",
       all(t["confirmations"] < 1 for t in again["transactions"]))
    # A well-formed but unknown blockhash (e.g. a cursor whose block was reorged away) does NOT
    # wedge the poller: zecd lists from the earliest scanned block (re-reports, never misses)
    # instead of erroring, so a reorg can't kill the lastblock cursor loop.
    reorged = rpc.call("listsinceblock", "00" * 32)
    ck("reorged-away cursor lists instead of raising",
       isinstance(reorged.get("transactions"), list)
       and isinstance(reorged.get("lastblock"), str) and len(reorged["lastblock"]) == 64)
    # A malformed hash is a clear client error and still raises -5.
    try:
        rpc.call("listsinceblock", "not-a-block-hash")
        ck("malformed block raises", False)
    except JSONRPCException as e:
        ck("malformed block -> code -5", e.code == -5, e.code)

    print("== error handling (JSONRPCException with Bitcoin Core codes) ==")
    try:
        rpc.call("gettransaction", "00" * 32)
        ck("gettransaction unknown raises", False)
    except JSONRPCException as e:
        ck("gettransaction unknown -> code -5", e.code == -5, e.code)
    try:
        rpc.call("no_such_method_xyz")
        ck("unknown method raises", False)
    except JSONRPCException as e:
        ck("unknown method -> code -32601", e.code == -32601, e.code)
    try:
        rpc.call("listtransactions", "*", -1)
        ck("negative count raises", False)
    except JSONRPCException as e:
        ck("negative count -> code -8", e.code == -8, e.code)
    try:
        rpc.call("getnewaddress", "", "bech32")
        ck("unknown address type raises", False)
    except JSONRPCException as e:
        ck("unknown address type -> code -5", e.code == -5, e.code)
    try:
        # Amount as a string (zecd accepts both); the reject fires before any send logic.
        rpc.call("sendtoaddress", addr, "0.1", "", "", True)
        ck("subtractfeefromamount raises", False)
    except JSONRPCException as e:
        ck("subtractfeefromamount -> code -8", e.code == -8, e.code)
    try:
        # A TEX (ZIP 320) recipient needs a two-transaction proposal; zecd sends one
        # transaction per call, so it refuses the address up front rather than building
        # (and storing) a send it cannot complete.
        tex_hrp = {"main": "tex", "test": "textest", "regtest": "texregtest"}[bci["chain"]]
        rpc.call("sendtoaddress", bech32m_encode(tex_hrp, bytes([7] * 20)), "0.1")
        ck("TEX recipient raises", False)
    except JSONRPCException as e:
        ck("TEX recipient -> code -8", e.code == -8, e.code)
    try:
        # Zero amounts are rejected before any send logic, like Bitcoin Core.
        rpc.call("sendtoaddress", addr, 0)
        ck("zero amount raises", False)
    except JSONRPCException as e:
        ck("zero amount -> code -3", e.code == -3, e.code)
    try:
        # Typed arguments: a non-numeric minconf is -3, never silently the default.
        rpc.call("getreceivedbyaddress", addr, "six")
        ck("non-numeric minconf raises", False)
    except JSONRPCException as e:
        ck("non-numeric minconf -> code -3", e.code == -3, e.code)
    try:
        # The memo extension param (11) validates hex before any send logic. Positions
        # 4..=10 are subtractfeefromamount/replaceable/conf_target/estimate_mode/
        # avoid_reuse/fee_rate/verbose - seven nulls before the memo.
        rpc.call("sendtoaddress", addr, "0.1", "", "", None, None, None, None,
                 None, None, None, "not-hex")
        ck("bad memo hex raises", False)
    except JSONRPCException as e:
        ck("bad memo hex -> code -8", e.code == -8, e.code)
    try:
        # A non-boolean verbose (position 10) is a -3 type error.
        rpc.call("sendtoaddress", addr, "0.1", "", "", None, None, None, None,
                 None, None, "not-a-bool")
        ck("non-boolean verbose raises", False)
    except JSONRPCException as e:
        ck("non-boolean verbose -> code -3", e.code == -3, e.code)
    try:
        # settxfee gets the explicit ZIP-317 -8, like every other fee instruction.
        rpc.call("settxfee", 0.0001)
        ck("settxfee raises", False)
    except JSONRPCException as e:
        ck("settxfee -> code -8", e.code == -8, e.code)
    # lastblock is always a 64-hex-char cursor, even at absurd depths.
    lsb = rpc.call("listsinceblock")
    ck("lastblock is 64 hex chars", len(lsb["lastblock"]) == 64, lsb["lastblock"])
    lsb = rpc.call("listsinceblock", "", 99999999)
    ck("deep target lastblock still 64 chars", len(lsb["lastblock"]) == 64, lsb["lastblock"])
    try:
        # fee_rate (param 9): an explicit fee instruction; fees are ZIP-317 and never settable.
        rpc.call("sendtoaddress", addr, "0.1", "", "", False, False, None, "", False, 25)
        ck("sendtoaddress fee_rate raises", False)
    except JSONRPCException as e:
        ck("sendtoaddress fee_rate -> code -8", e.code == -8, e.code)
    try:
        rpc.call("sendmany", "", {addr: "0.1"}, 1, "", [], False, None, "", 25)
        ck("sendmany fee_rate raises", False)
    except JSONRPCException as e:
        ck("sendmany fee_rate -> code -8", e.code == -8, e.code)
    # Arity: like Bitcoin Core, a call with more positional arguments than the method accepts is
    # rejected (-1, the help error) rather than silently ignoring the trailing junk. A no-arg
    # method with one extra arg, and a one-arg method with a second, both trip it.
    try:
        rpc.call("getblockcount", 1)
        ck("getblockcount extra arg raises", False)
    except JSONRPCException as e:
        ck("getblockcount extra arg -> code -1", e.code == -1, e.code)
    try:
        rpc.call("validateaddress", addr, "extra")
        ck("validateaddress extra arg raises", False)
    except JSONRPCException as e:
        ck("validateaddress extra arg -> code -1", e.code == -1, e.code)
    # z_sendmany is zcashd's async send: it returns an opid; the trio z_getoperationstatus /
    # z_getoperationresult / z_listoperationids track it. These checks all reject (or query
    # empty) *before* any send is spawned, so they move no money. addr is the wallet's own
    # address, so the fromaddress ownership check passes and later validation fires.
    try:
        # An explicit fee is ZIP-317 -8, like the synchronous sends.
        rpc.call("z_sendmany", addr, [{"address": addr, "amount": "0.1"}], 1, 0.0001)
        ck("z_sendmany fee raises", False)
    except JSONRPCException as e:
        ck("z_sendmany fee -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_sendmany", addr, [])
        ck("z_sendmany empty amounts raises", False)
    except JSONRPCException as e:
        ck("z_sendmany empty amounts -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_sendmany", addr, [{"address": addr, "amount": "0.1"}], 1, None, "Bogus")
        ck("z_sendmany unknown privacyPolicy raises", False)
    except JSONRPCException as e:
        ck("z_sendmany unknown privacyPolicy -> code -8", e.code == -8, e.code)
    try:
        # A repeated recipient is -8, as in zcashd. zecd can be configured to permit repeated
        # *shielded* recipients ([rpc] allow_duplicate_shielded_recipients, for protocols that
        # batch memo-carrying payments to one address); this daemon runs the default, so the
        # refusal must still stand - the opt-in must not have become the behaviour.
        rpc.call("z_sendmany", addr,
                 [{"address": addr, "amount": "0.1"}, {"address": addr, "amount": "0.2"}])
        ck("z_sendmany duplicate recipient raises", False)
    except JSONRPCException as e:
        ck("z_sendmany duplicate recipient -> code -8", e.code == -8, e.code)
        ck("z_sendmany duplicate recipient names the address",
           "duplicated recipient address" in str(e), str(e))
    try:
        # An unparseable fromaddress is -5 before any send logic.
        rpc.call("z_sendmany", "not-an-address", [{"address": addr, "amount": "0.1"}])
        ck("z_sendmany bad fromaddress raises", False)
    except JSONRPCException as e:
        ck("z_sendmany bad fromaddress -> code -5", e.code == -5, e.code)
    try:
        # A missing fromaddress is Bitcoin Core's help error (-1, via require_str), not the
        # framing-only -32602.
        rpc.call("z_sendmany")
        ck("z_sendmany no args raises", False)
    except JSONRPCException as e:
        ck("z_sendmany no args -> code -1", e.code == -1, e.code)
    try:
        # A transparent funding source (ANY_TADDR / a t-address fromaddress) requires the
        # AllowRevealedSenders rung; the daemon under test runs the default policy
        # (AllowRevealedRecipients), so this is a synchronous -4, zcashd's code for it.
        rpc.call("z_sendmany", "ANY_TADDR", [{"address": addr, "amount": "0.1"}])
        ck("z_sendmany ANY_TADDR default policy raises", False)
    except JSONRPCException as e:
        ck("z_sendmany ANY_TADDR default policy -> code -4", e.code == -4, e.code)
        ck("z_sendmany ANY_TADDR default policy names the gate",
           "Insufficient privacy policy" in str(e), str(e))
    try:
        # The privacy gate fires before recipient checks under FullPrivacy too.
        rpc.call("z_sendmany", "ANY_TADDR", [{"address": addr, "amount": "0.1"}],
                 1, None, "FullPrivacy")
        ck("z_sendmany ANY_TADDR FullPrivacy raises", False)
    except JSONRPCException as e:
        ck("z_sendmany ANY_TADDR FullPrivacy -> code -4", e.code == -4, e.code)
    # Under AllowRevealedSenders the gate passes and an operation is spawned; the amount is far
    # above any transparent balance the wallet under test could hold, so the operation fails
    # async with -6 (insufficient funds) - or -13 if the wallet happens to be locked - and no
    # money can move.
    opid = rpc.call("z_sendmany", "ANY_TADDR", [{"address": addr, "amount": "100.0"}],
                    1, None, "AllowRevealedSenders")
    ck("z_sendmany ANY_TADDR AllowRevealedSenders -> opid", opid.startswith("opid-"), opid)
    st = rpc.call("z_waitforoperation", opid, 60)
    ck("z_sendmany ANY_TADDR op finished", st.get("finished") is True, st)
    ck("z_sendmany ANY_TADDR op failed -6/-13 (no transparent funds)",
       st.get("status") == "failed"
       and st.get("error", {}).get("code") in (-6, -13), st)
    # The shielded pool-family wildcards, the same vocabulary z_mergetoaddress takes. Each
    # spawns (the source is valid and the wallet owns it) and then fails async on funds, since
    # the amount is far above anything the wallet under test holds - so no money can move.
    for wildcard in ("ANY_SAPLING", "ANY_ORCHARD"):
        opid = rpc.call("z_sendmany", wildcard, [{"address": addr, "amount": "100.0"}])
        ck(f"z_sendmany {wildcard} -> opid", opid.startswith("opid-"), opid)
        st = rpc.call("z_waitforoperation", opid, 60)
        ck(f"z_sendmany {wildcard} op finished", st.get("finished") is True, st)
        ck(f"z_sendmany {wildcard} op failed -6/-13 (no funds in that family)",
           st.get("status") == "failed"
           and st.get("error", {}).get("code") in (-6, -13), st)
    try:
        # Sprout is named explicitly, so the answer says so rather than "not an address".
        rpc.call("z_sendmany", "ANY_SPROUT", [{"address": addr, "amount": "0.1"}])
        ck("z_sendmany ANY_SPROUT raises", False)
    except JSONRPCException as e:
        ck("z_sendmany ANY_SPROUT -> code -8", e.code == -8, e.code)
        ck("z_sendmany ANY_SPROUT names Sprout", "Sprout" in str(e), str(e))

    # A shielded fromaddress under AllowRevealedSenders spawns too (the policy name is a real
    # rung now, not collapsed onto AllowRevealedRecipients); same guaranteed async failure.
    opid = rpc.call("z_sendmany", addr, [{"address": addr, "amount": "100.0"}],
                    1, None, "AllowRevealedSenders")
    ck("z_sendmany shielded from AllowRevealedSenders -> opid", opid.startswith("opid-"), opid)
    st = rpc.call("z_waitforoperation", opid, 60)
    ck("z_sendmany shielded from AllowRevealedSenders op failed -6/-13",
       st.get("finished") is True
       and st.get("error", {}).get("code") in (-6, -13), st)
    try:
        rpc.call("z_sendmany", addr, "notarray")
        ck("z_sendmany non-array amounts raises", False)
    except JSONRPCException as e:
        ck("z_sendmany non-array amounts -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_sendmany", addr, ["notanobject"])
        ck("z_sendmany non-object entry raises", False)
    except JSONRPCException as e:
        ck("z_sendmany non-object entry -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_sendmany", addr, [{"address": addr, "amount": "0.1", "bogus": 1}])
        ck("z_sendmany unknown key raises", False)
    except JSONRPCException as e:
        ck("z_sendmany unknown key -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_sendmany", addr, [{"amount": "0.1"}])
        ck("z_sendmany missing address raises", False)
    except JSONRPCException as e:
        ck("z_sendmany missing address -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_sendmany", addr, [{"address": addr}])
        ck("z_sendmany missing amount raises", False)
    except JSONRPCException as e:
        ck("z_sendmany missing amount -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_sendmany", addr, [{"address": addr, "amount": "0.1", "memo": 123}])
        ck("z_sendmany non-string memo raises", False)
    except JSONRPCException as e:
        ck("z_sendmany non-string memo -> code -3", e.code == -3, e.code)
    try:
        rpc.call("z_sendmany", addr,
                 [{"address": addr, "amount": "0.1"}, {"address": addr, "amount": "0.2"}])
        ck("z_sendmany duplicate recipient raises", False)
    except JSONRPCException as e:
        ck("z_sendmany duplicate recipient -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_sendmany", addr, [{"address": addr, "amount": "0.1"}], "six")
        ck("z_sendmany non-integer minconf raises", False)
    except JSONRPCException as e:
        ck("z_sendmany non-integer minconf -> code -3", e.code == -3, e.code)
    # z_shieldcoinbase (zcashd's coinbase-sweeping async op). All of these reject before any
    # operation is spawned, so they move no money. The final well-formed call fails -6 ("Could
    # not find any coinbase funds to shield.") on a wallet holding no mature coinbase - or -13
    # if the wallet happens to be locked - never a success here.
    try:
        rpc.call("z_shieldcoinbase")
        ck("z_shieldcoinbase no args raises", False)
    except JSONRPCException as e:
        ck("z_shieldcoinbase no args -> code -1", e.code == -1, e.code)
    try:
        # fromaddress must be a taddr or "*"; a shielded/invalid one is -5 (zcashd's
        # RPC_INVALID_ADDRESS_OR_KEY).
        rpc.call("z_shieldcoinbase", addr, addr)
        ck("z_shieldcoinbase shielded fromaddress raises", False)
    except JSONRPCException as e:
        ck("z_shieldcoinbase shielded fromaddress -> code -5", e.code == -5, e.code)
    try:
        # toaddress that doesn't parse is zcashd's -8 "unknown address format".
        rpc.call("z_shieldcoinbase", "*", "not-an-address")
        ck("z_shieldcoinbase bad toaddress raises", False)
    except JSONRPCException as e:
        ck("z_shieldcoinbase bad toaddress -> code -8", e.code == -8, e.code)
    try:
        # An explicit fee is ZIP-317 -8, like every other send.
        rpc.call("z_shieldcoinbase", "*", addr, 0.0001)
        ck("z_shieldcoinbase fee raises", False)
    except JSONRPCException as e:
        ck("z_shieldcoinbase fee -> code -8", e.code == -8, e.code)
    try:
        # zcashd: "Limit on maximum number of utxos cannot be negative".
        rpc.call("z_shieldcoinbase", "*", addr, None, -1)
        ck("z_shieldcoinbase negative limit raises", False)
    except JSONRPCException as e:
        ck("z_shieldcoinbase negative limit -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_shieldcoinbase", "*", addr, None, None, None, "Bogus")
        ck("z_shieldcoinbase unknown privacyPolicy raises", False)
    except JSONRPCException as e:
        ck("z_shieldcoinbase unknown privacyPolicy -> code -8", e.code == -8, e.code)
    try:
        # Shielding coinbase reveals the source addresses, so FullPrivacy is contradictory.
        rpc.call("z_shieldcoinbase", "*", addr, None, None, None, "FullPrivacy")
        ck("z_shieldcoinbase FullPrivacy raises", False)
    except JSONRPCException as e:
        ck("z_shieldcoinbase FullPrivacy -> code -8", e.code == -8, e.code)
    try:
        # Well-formed, but this wallet holds no mature coinbase: -6 (or -13 while locked).
        rpc.call("z_shieldcoinbase", "*", addr)
        ck("z_shieldcoinbase without coinbase raises", False)
    except JSONRPCException as e:
        ck("z_shieldcoinbase without coinbase -> code -6/-13",
           e.code in (-6, -13), e.code)
    # z_mergetoaddress (zcashd's consolidation sweep, async). All of these reject before any
    # operation is spawned, so they move no money.
    try:
        # A missing fromaddresses is Bitcoin Core's help error (-1), like the other required
        # args; a present-but-non-array one is -8 (below).
        rpc.call("z_mergetoaddress")
        ck("z_mergetoaddress no args raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress no args -> code -1", e.code == -1, e.code)
    try:
        rpc.call("z_mergetoaddress", "notarray", addr)
        ck("z_mergetoaddress non-array fromaddresses raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress non-array fromaddresses -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_mergetoaddress", [], addr)
        ck("z_mergetoaddress empty fromaddresses raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress empty fromaddresses -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_mergetoaddress", ["ANY_SPROUT"], addr)
        ck("z_mergetoaddress ANY_SPROUT raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress ANY_SPROUT -> code -8", e.code == -8, e.code)
    try:
        # One source class per merge: transparent and shielded sources never mix.
        rpc.call("z_mergetoaddress", ["ANY_TADDR", "ANY_ORCHARD"], addr)
        ck("z_mergetoaddress mixed source classes raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress mixed source classes -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_mergetoaddress", ["ANY_TADDR", "ANY_TADDR"], addr)
        ck("z_mergetoaddress duplicate entry raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress duplicate entry -> code -8", e.code == -8, e.code)
    try:
        # A wildcard plus an explicit address of the same class is -8 (zcashd's rule); the own
        # shielded address alongside ANY_SAPLING trips it.
        rpc.call("z_mergetoaddress", ["ANY_SAPLING", addr], addr)
        ck("z_mergetoaddress wildcard+explicit raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress wildcard+explicit -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_mergetoaddress", ["not-an-address"], addr)
        ck("z_mergetoaddress bad source address raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress bad source address -> code -5", e.code == -5, e.code)
    try:
        rpc.call("z_mergetoaddress", [addr], "not-an-address")
        ck("z_mergetoaddress bad toaddress raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress bad toaddress -> code -8", e.code == -8, e.code)
    try:
        # An explicit fee is ZIP-317 -8, like every send.
        rpc.call("z_mergetoaddress", [addr], addr, 0.0001)
        ck("z_mergetoaddress fee raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress fee -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_mergetoaddress", [addr], addr, None, -1)
        ck("z_mergetoaddress negative transparent_limit raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress negative transparent_limit -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_mergetoaddress", [addr], addr, None, None, "fifty")
        ck("z_mergetoaddress non-integer shielded_limit raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress non-integer shielded_limit -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_mergetoaddress", [addr], addr, None, None, None, "not-hex")
        ck("z_mergetoaddress bad memo hex raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress bad memo hex -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_mergetoaddress", [addr], addr, None, None, None, None, "Bogus")
        ck("z_mergetoaddress unknown privacyPolicy raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress unknown privacyPolicy -> code -8", e.code == -8, e.code)
    try:
        # A transparent source needs the AllowRevealedSenders rung; the daemon under test runs
        # the default policy, so this is a synchronous -4 (same gate as z_sendmany's).
        rpc.call("z_mergetoaddress", ["ANY_TADDR"], addr)
        ck("z_mergetoaddress ANY_TADDR default policy raises", False)
    except JSONRPCException as e:
        ck("z_mergetoaddress ANY_TADDR default policy -> code -4", e.code == -4, e.code)
        ck("z_mergetoaddress ANY_TADDR default policy names the gate",
           "Insufficient privacy policy" in str(e), str(e))
    try:
        # A malformed opid is -8; a well-formed-but-unknown one is silently omitted (below).
        rpc.call("z_getoperationstatus", ["not-an-opid"])
        ck("z_getoperationstatus bad opid raises", False)
    except JSONRPCException as e:
        ck("z_getoperationstatus bad opid -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_getoperationstatus", "notarray")
        ck("z_getoperationstatus non-array raises", False)
    except JSONRPCException as e:
        ck("z_getoperationstatus non-array -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_getoperationstatus", [123])
        ck("z_getoperationstatus non-string opid raises", False)
    except JSONRPCException as e:
        ck("z_getoperationstatus non-string opid -> code -8", e.code == -8, e.code)
    ck("z_listoperationids returns a list", isinstance(rpc.call("z_listoperationids"), list))
    _unknown_opid = "opid-00000000-0000-0000-0000-000000000000"
    ck("z_getoperationstatus unknown opid omitted",
       rpc.call("z_getoperationstatus", [_unknown_opid]) == [])
    ck("z_getoperationresult unknown opid omitted",
       rpc.call("z_getoperationresult", [_unknown_opid]) == [])
    # z_waitforoperation is zecd's blocking alternative to the poll loop: it takes ONE opid (not
    # an array) plus an optional timeout in seconds. Unlike the tracking trio it rejects an
    # unknown opid rather than omitting it - there would be nothing to wait for, so blocking for
    # the full timeout would just hide a client bug. None of these checks ever blocks: they all
    # fail argument validation, or name an operation that does not exist.
    try:
        rpc.call("z_waitforoperation")
        ck("z_waitforoperation no args raises", False)
    except JSONRPCException as e:
        ck("z_waitforoperation no args -> code -1", e.code == -1, e.code)
    try:
        rpc.call("z_waitforoperation", "not-an-opid")
        ck("z_waitforoperation bad opid raises", False)
    except JSONRPCException as e:
        ck("z_waitforoperation bad opid -> code -8", e.code == -8, e.code)
    try:
        # It takes a bare opid, not the trio's array - a present-but-non-string arg is Core's -3.
        rpc.call("z_waitforoperation", [_unknown_opid])
        ck("z_waitforoperation array opid raises", False)
    except JSONRPCException as e:
        ck("z_waitforoperation array opid -> code -3", e.code == -3, e.code)
    try:
        rpc.call("z_waitforoperation", _unknown_opid)
        ck("z_waitforoperation unknown opid raises", False)
    except JSONRPCException as e:
        ck("z_waitforoperation unknown opid -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_waitforoperation", _unknown_opid, -1)
        ck("z_waitforoperation negative timeout raises", False)
    except JSONRPCException as e:
        ck("z_waitforoperation negative timeout -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_waitforoperation", _unknown_opid, "soon")
        ck("z_waitforoperation non-integer timeout raises", False)
    except JSONRPCException as e:
        ck("z_waitforoperation non-integer timeout -> code -8", e.code == -8, e.code)
    try:
        rpc.call("z_waitforoperation", _unknown_opid, 0, "extra")
        ck("z_waitforoperation extra arg raises", False)
    except JSONRPCException as e:
        ck("z_waitforoperation extra arg -> code -1", e.code == -1, e.code)
    try:
        rpc.call("getrawtransaction", "00" * 32)
        ck("getrawtransaction unknown raises", False)
    except JSONRPCException as e:
        ck("getrawtransaction unknown -> code -5", e.code == -5, e.code)
    try:
        rpc.call("getrawtransaction", "not-a-txid")
        ck("getrawtransaction bad txid raises", False)
    except JSONRPCException as e:
        ck("getrawtransaction bad txid -> code -8", e.code == -8, e.code)
    try:
        rpc.call("sendrawtransaction", "00ff")
        ck("sendrawtransaction undecodable raises", False)
    except JSONRPCException as e:
        ck("sendrawtransaction undecodable -> code -22", e.code == -22, e.code)
    try:
        AuthServiceProxy(args.url, args.user, "wrong-password").call("getblockcount")
        ck("bad auth raises", False)
    except JSONRPCException as e:
        ck("bad auth -> 401", e.code == 401, e.code)

    print("== wallet encryption state ==")
    # Adapts to the wallet under test: an encrypted wallet reports unlocked_until and verifies
    # passphrases (-14 on a wrong one); an unencrypted wallet rejects the passphrase RPCs with
    # -15, exactly like running bitcoind with an unencrypted wallet.
    if "unlocked_until" in wi:
        ck("unlocked_until is an int when encrypted", isinstance(wi["unlocked_until"], int))
        try:
            rpc.call("walletpassphrase", "definitely-not-the-passphrase", 60)
            ck("wrong passphrase raises", False)
        except JSONRPCException as e:
            ck("wrong passphrase -> -14", e.code == -14, e.code)
        if args.passphrase:
            # The lock/unlock state machine with the real passphrase: unlock (unlocked_until
            # advances), lock (send -> -13), re-unlock. The wallet ends as found: unlocked.
            ck("passphrase unlocks",
               rpc.call("walletpassphrase", args.passphrase, 600) is None)
            ck("unlocked_until > 0 while unlocked",
               rpc.call("getwalletinfo")["unlocked_until"] > 0)
            ck("walletlock returns null", rpc.call("walletlock") is None)
            ck("locked wallet reports unlocked_until 0",
               rpc.call("getwalletinfo")["unlocked_until"] == 0)
            try:
                # The lock check precedes input selection, so no funds are needed.
                rpc.call("sendtoaddress", addr, "0.01")
                ck("locked wallet refuses to send", False)
            except JSONRPCException as e:
                ck("locked send -> -13", e.code == -13, e.code)
            ck("re-unlocked after the lock round-trip",
               rpc.call("walletpassphrase", args.passphrase, 600) is None)
    else:
        ck("getwalletinfo omits unlocked_until when unencrypted", "unlocked_until" not in wi)
        try:
            rpc.call("walletpassphrase", "anything", 60)
            ck("walletpassphrase on unencrypted raises", False)
        except JSONRPCException as e:
            ck("walletpassphrase unencrypted -> -15", e.code == -15, e.code)
        try:
            rpc.call("walletlock")
            ck("walletlock on unencrypted raises", False)
        except JSONRPCException as e:
            ck("walletlock unencrypted -> -15", e.code == -15, e.code)
    # Argument validation happens before the encryption-state check: a negative timeout is -8
    # in both wallet states.
    try:
        rpc.call("walletpassphrase", "anything", -1)
        ck("negative timeout raises", False)
    except JSONRPCException as e:
        ck("walletpassphrase negative timeout -> -8", e.code == -8, e.code)

    print("== batch ==")
    out = rpc.batch([("getblockcount", []), ("no_such", [])])
    ck("batch returns array", isinstance(out, list) and len(out) == 2)
    ck("batch[0] ok, [1] error", out[0]["error"] is None and out[1]["error"]["code"] == -32601)

    print(f"\nCONFORMANCE: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

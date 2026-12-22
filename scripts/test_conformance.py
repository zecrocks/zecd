#!/usr/bin/env python3
"""Deterministic unit tests for scripts/conformance.py target-only mode."""

import contextlib
import copy
import decimal
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import conformance


BEST_HASH = "33" * 32
TARGET_BLOCKHASH = "44" * 32
TARGET_TXID = "22" * 32
LEGACY_TXID = "11" * 32
SENTINEL_ADDRESS = "tmSentinelAddressDoNotPrint"
SENTINEL_MEMO = "SENTINEL_MEMO_DO_NOT_PRINT"
SENTINEL_PASSWORD = "SENTINEL_PASSWORD_DO_NOT_PRINT"
SENTINEL_WALLET_NAME = "SENTINEL_WALLET_NAME_DO_NOT_PRINT"
SENTINEL_RPC_MESSAGE = "SENTINEL_RPC_MESSAGE_DO_NOT_PRINT"


def synthetic_fixture():
    return {
        "wallet": SENTINEL_WALLET_NAME,
        "txid": TARGET_TXID,
        "is_shielding": True,
        "account_balance_delta_zat": -10_000,
        "fee_paid_zat": 10_000,
        "status": "mined",
        "blockheight": 100,
        "blockhash": TARGET_BLOCKHASH,
        "visible_output_count": 0,
        "wallet_transaction_count": 2,
        "legacy_unique_transaction_count": 1,
        "legacy_omitted_transaction_count": 1,
        "legacy_visible_net_zat": 100_000_000,
        "balance_total_zat": 99_990_000,
    }


def synthetic_activity():
    legacy = {
        "txid": LEGACY_TXID,
        "status": "mined",
        "confirmations": 2,
        "blockhash": "55" * 32,
        "blockheight": 99,
        "blockindex": 1,
        "blocktime": 1_700_000_000,
        "walletconflicts": [],
        "time": 1_700_000_000,
        "timereceived": 1_700_000_000,
        "accountBalanceDeltaZat": 100_000_000,
        "totalSpentZat": 0,
        "totalReceivedZat": 100_000_000,
        "hasChange": False,
        "isShielding": False,
        "visibleOutputCount": 1,
        "outputs": [{
            "pool": "transparent",
            "outindex": 0,
            "valueZat": 100_000_000,
            "address": SENTINEL_ADDRESS,
            "fromWallet": False,
            "toWallet": True,
            "isChange": False,
            "recipientKeyScope": 0,
            "isInternal": False,
            "visibleInHistory": True,
        }],
    }
    target = {
        "txid": TARGET_TXID,
        "status": "mined",
        "confirmations": 1,
        "blockhash": TARGET_BLOCKHASH,
        "blockheight": 100,
        "blockindex": 1,
        "blocktime": 1_700_000_060,
        "walletconflicts": [],
        "time": 1_700_000_060,
        "timereceived": 1_700_000_060,
        "accountBalanceDeltaZat": -10_000,
        "totalSpentZat": 100_010_000,
        "totalReceivedZat": 100_000_000,
        "feePaidZat": 10_000,
        "hasChange": True,
        "isShielding": True,
        "visibleOutputCount": 0,
        "outputs": [{
            "pool": "orchard",
            "outindex": 0,
            "valueZat": 100_000_000,
            "address": SENTINEL_ADDRESS,
            "fromWallet": True,
            "toWallet": True,
            "isChange": True,
            "recipientKeyScope": None,
            "isInternal": True,
            "visibleInHistory": False,
        }],
    }
    return [legacy, target]


def synthetic_legacy_entries():
    return [{
        "txid": LEGACY_TXID,
        "amountZat": 100_000_000,
        "address": SENTINEL_ADDRESS,
        "memo": SENTINEL_MEMO,
        "category": "receive",
    }]


class CountingFactory:
    def __init__(self, transport):
        self.calls = 0
        self.transport = transport

    def __call__(self, url, user, password):
        self.calls += 1
        return self.transport


class MockRPC:
    def __init__(self, *, mutate_end=False, fail_on=None):
        self.calls = []
        self.activity = copy.deepcopy(synthetic_activity())
        self.legacy_entries = copy.deepcopy(synthetic_legacy_entries())
        self.mutate_end = mutate_end
        self.fail_on = fail_on or {}
        self.snapshot_calls = {
            "getblockchaininfo": 0,
            "getblockcount": 0,
            "getbestblockhash": 0,
            "getwalletinfo": 0,
            "getbalances": 0,
        }

    def _mutating(self, method):
        if not self.mutate_end:
            return False
        count = self.snapshot_calls.get(method, 0)
        if method == "getblockcount":
            return count >= 3
        return count >= 2

    def call(self, method, *params):
        self.calls.append((method, params))
        if method in self.fail_on:
            raise conformance.JSONRPCException({
                "code": self.fail_on[method],
                "message": SENTINEL_RPC_MESSAGE,
            })
        if method in self.snapshot_calls:
            self.snapshot_calls[method] += 1
        if method == "getblockchaininfo":
            blocks = 101 if self._mutating(method) else 100
            return {
                "chain": "regtest",
                "blocks": blocks,
                "headers": blocks,
                "bestblockhash": BEST_HASH,
                "verificationprogress": decimal.Decimal("1"),
                "initialblockdownload": False,
                "pruned": False,
                "difficulty": decimal.Decimal("1"),
                "warnings": "",
                "upgrades": {},
                "consensus": {},
            }
        if method == "getblockcount":
            return 101 if self._mutating(method) else 100
        if method == "getbestblockhash":
            return BEST_HASH
        if method == "getwalletinfo":
            txcount = 3 if self._mutating(method) else len(self.activity)
            return {
                "walletname": SENTINEL_WALLET_NAME,
                "txcount": txcount,
                "balance": decimal.Decimal("0.9999"),
                "scanning": False,
            }
        if method == "getbalances":
            trusted = decimal.Decimal("1.0") if self._mutating(method) else decimal.Decimal("0.9999")
            return {"mine": {
                "trusted": trusted,
                "untrusted_pending": decimal.Decimal("0"),
                "immature": decimal.Decimal("0"),
                "coinbase": decimal.Decimal("0"),
            }}
        if method == "z_listactivity":
            return self._activity(params)
        if method == "z_listtransactions":
            return self._legacy(params)
        raise AssertionError(f"unexpected mock RPC method: {method}")

    def _activity(self, params):
        if not params or len(params) > 6:
            raise conformance.JSONRPCException({"code": -1, "message": "arity"})
        count = params[0]
        from_i = params[1] if len(params) > 1 else 0
        if not conformance._exact_int(count) or count < 0:
            raise conformance.JSONRPCException({"code": -8, "message": "count"})
        if len(params) > 2 and not isinstance(params[2], bool):
            raise conformance.JSONRPCException({"code": -3, "message": "watchonly"})
        start = params[3] if len(params) > 3 else None
        end = params[4] if len(params) > 4 else None
        minconf = params[5] if len(params) > 5 else None
        for value in (start, end):
            if value is not None and not conformance._exact_int(value):
                raise conformance.JSONRPCException({"code": -3, "message": "height"})
        if (start is not None and start < 0) or (end is not None and end < 0):
            raise conformance.JSONRPCException({"code": -8, "message": "negative height"})
        if start is not None and end is not None and start > end:
            raise conformance.JSONRPCException({"code": -8, "message": "inverted height"})
        if minconf is not None:
            if not conformance._exact_int(minconf):
                raise conformance.JSONRPCException({"code": -3, "message": "minconf"})
            if minconf < 0:
                raise conformance.JSONRPCException({"code": -8, "message": "negative minconf"})
        records = list(self.activity)
        if start is not None or end is not None:
            records = [
                rec for rec in records
                if rec.get("status") == "mined"
                and (start is None or rec.get("blockheight", 0) >= start)
                and (end is None or rec.get("blockheight", 0) < end)
            ]
        newest = list(reversed(records))
        window = newest[from_i:from_i + count] if count else []
        return list(reversed(window))

    def _legacy(self, params):
        if not params or len(params) > 5:
            raise conformance.JSONRPCException({"code": -1, "message": "arity"})
        count = params[0]
        from_i = params[1] if len(params) > 1 else 0
        if not conformance._exact_int(count) or count < 0:
            raise conformance.JSONRPCException({"code": -8, "message": "count"})
        newest = list(reversed(self.legacy_entries))
        window = newest[from_i:from_i + count] if count else []
        return list(reversed(window))


class FullPathReached(Exception):
    pass


class FullPathProbeRPC:
    def __init__(self):
        self.calls = []

    def call(self, method, *params):
        self.calls.append(method)
        if method == "getblockchaininfo":
            return {
                "chain": "regtest",
                "blocks": 100,
                "headers": 100,
                "bestblockhash": BEST_HASH,
                "verificationprogress": decimal.Decimal("1"),
                "initialblockdownload": False,
                "pruned": False,
                "difficulty": decimal.Decimal("1"),
                "warnings": "",
                "upgrades": {
                    "00000000": {
                        "name": "TestUpgrade",
                        "activationheight": 1,
                        "status": "active",
                    },
                },
                "consensus": {"chaintip": "00000000", "nextblock": "00000001"},
            }
        if method == "getblockcount":
            return 100
        if method == "getbestblockhash":
            return BEST_HASH
        if method == "getblockhash":
            raise FullPathReached()
        raise AssertionError(f"unexpected full-suite probe method: {method}")


class ConformanceTargetOnlyTests(unittest.TestCase):
    def write_fixture(self, obj):
        fd, path = tempfile.mkstemp(prefix="zecd-target-", suffix=".json")
        os.close(fd)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f)
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        return path

    def run_main(self, argv, factory):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = conformance.main(argv, rpc_factory=factory)
        return rc, out.getvalue(), err.getvalue()

    def assert_allowlisted(self, mock):
        methods = {method for method, _ in mock.calls}
        self.assertTrue(
            methods <= conformance.TARGET_ONLY_RPC_METHODS,
            f"non-allowlisted RPC methods: {methods - conformance.TARGET_ONLY_RPC_METHODS}",
        )
        self.assertFalse(methods & {
            "getnewaddress", "createwallet", "sendtoaddress", "sendmany",
            "z_sendmany", "z_shieldcoinbase", "z_mergetoaddress", "settxfee",
            "walletpassphrase", "walletlock", "importwallet", "rescan",
        })

    def assert_no_sensitive_logs(self, *streams):
        joined = "\n".join(streams)
        for sentinel in (
            SENTINEL_ADDRESS, SENTINEL_MEMO, SENTINEL_PASSWORD,
            SENTINEL_WALLET_NAME, TARGET_TXID, LEGACY_TXID,
        ):
            self.assertNotIn(sentinel, joined)
        self.assertNotIn(SENTINEL_RPC_MESSAGE, joined)
        self.assertNotIn('"outputs":', joined)

    def test_target_only_without_target_file_fails_before_rpc(self):
        mock = MockRPC()
        factory = CountingFactory(mock)
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as cm:
                conformance.main(["--target-only"], rpc_factory=factory)
        self.assertEqual(cm.exception.code, 2)
        self.assertEqual(factory.calls, 0)
        self.assertEqual(mock.calls, [])
        self.assertIn("--target-only requires --target-file", err.getvalue())
        self.assertNotIn(SENTINEL_PASSWORD, err.getvalue())

    def test_target_only_with_passphrase_rejected_before_rpc(self):
        fixture_path = self.write_fixture(synthetic_fixture())
        mock = MockRPC()
        factory = CountingFactory(mock)
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as cm:
                conformance.main(
                    ["--target-only", "--target-file", fixture_path,
                     "--passphrase", SENTINEL_PASSWORD],
                    rpc_factory=factory,
                )
        self.assertEqual(cm.exception.code, 2)
        self.assertEqual(factory.calls, 0)
        self.assertEqual(mock.calls, [])
        self.assertIn("--target-only cannot be combined with --passphrase", err.getvalue())
        self.assertNotIn(SENTINEL_PASSWORD, err.getvalue())

    def test_target_only_success_allowlist_immediate_return_and_redaction(self):
        fixture_path = self.write_fixture(synthetic_fixture())
        mock = MockRPC()
        factory = CountingFactory(mock)
        rc, out, err = self.run_main(
            ["--target-only", "--target-file", fixture_path,
             "--user", "u", "--password", SENTINEL_PASSWORD],
            factory,
        )
        self.assertEqual(rc, 0)
        self.assertIn("TARGET-ONLY: PASS; no other conformance checks were run", out)
        self.assertNotIn("TARGET-ONLY: REVIEW REQUIRED", out)
        self.assertEqual(err, "")
        self.assertEqual(factory.calls, 1)
        self.assert_allowlisted(mock)
        methods = [method for method, _ in mock.calls]
        self.assertEqual(
            methods[:5],
            ["getblockchaininfo", "getblockcount", "getbestblockhash",
             "getwalletinfo", "getbalances"],
        )
        self.assertEqual(
            methods[-5:],
            ["getblockchaininfo", "getblockcount", "getbestblockhash",
             "getwalletinfo", "getbalances"],
        )
        self.assertNotIn("listsinceblock", methods)
        self.assertNotIn("getblockhash", methods)
        self.assertNotIn("validateaddress", methods)
        self.assertNotIn("walletpassphrase", methods)
        self.assertNotIn("getnewaddress", methods)
        # Full z_listactivity and z_listtransactions pagination were exercised.
        activity_calls = [params for method, params in mock.calls
                          if method == "z_listactivity"]
        self.assertEqual(activity_calls[0][0], conformance.TARGET_ONLY_ACTIVITY_PAGE_SIZE)
        self.assertEqual(activity_calls[0][1], 0)
        self.assertTrue(any(params[1] == conformance.TARGET_ONLY_ACTIVITY_PAGE_SIZE
                            for params in activity_calls))
        legacy_calls = [params for method, params in mock.calls
                        if method == "z_listtransactions"]
        self.assertEqual(legacy_calls[0][0], conformance.TARGET_ONLY_LEGACY_PAGE_SIZE)
        self.assertEqual(legacy_calls[0][1], 0)
        self.assertTrue(any(params[1] == conformance.TARGET_ONLY_LEGACY_PAGE_SIZE
                            for params in legacy_calls))
        # Existing target fixture exact arithmetic and classification checks stay intact.
        for check in (
            "PASS target isShielding matches fixture",
            "PASS target accountBalanceDeltaZat matches fixture",
            "PASS target feePaidZat matches fixture",
            "PASS legacy visible net plus target delta equals balance total",
            "PASS arithmetic residual is zero",
            "PASS fee is included in accountBalanceDeltaZat and not subtracted twice",
            "PASS target transaction is omitted by legacy history",
        ):
            self.assertIn(check, out)
        self.assert_no_sensitive_logs(out, err)

    def test_target_only_failure_returns_review_required_only_after_allowlisted_calls(self):
        bad_fixture = synthetic_fixture()
        bad_fixture["account_balance_delta_zat"] = -9_999
        fixture_path = self.write_fixture(bad_fixture)
        mock = MockRPC()
        factory = CountingFactory(mock)
        rc, out, err = self.run_main(
            ["--target-only", "--target-file", fixture_path,
             "--password", SENTINEL_PASSWORD],
            factory,
        )
        self.assertEqual(rc, 1)
        self.assertIn("TARGET-ONLY: REVIEW REQUIRED; no other conformance checks were run", out)
        self.assertNotIn("CONFORMANCE:", out)
        self.assertIn("FAIL target accountBalanceDeltaZat matches fixture", out)
        self.assert_allowlisted(mock)
        methods = [method for method, _ in mock.calls]
        self.assertNotIn("listsinceblock", methods)
        self.assertEqual(methods.count("z_listtransactions"), 2)
        self.assert_no_sensitive_logs(out, err)

    def test_target_only_failure_after_rpc_error_does_not_retry_or_leak_message(self):
        fixture_path = self.write_fixture(synthetic_fixture())
        mock = MockRPC(fail_on={"z_listtransactions": -5})
        factory = CountingFactory(mock)
        rc, out, err = self.run_main(
            ["--target-only", "--target-file", fixture_path],
            factory,
        )
        self.assertEqual(rc, 1)
        self.assertIn("TARGET-ONLY: REVIEW REQUIRED", out)
        self.assertIn("FAIL target-only read-only checks completed without RPC/data error", out)
        self.assertIn("rpc_code=-5", out)
        self.assertEqual([m for m, _ in mock.calls].count("z_listtransactions"), 1)
        self.assert_allowlisted(mock)
        self.assert_no_sensitive_logs(out, err)

    def test_target_only_does_not_retry_on_snapshot_or_balance_change(self):
        fixture_path = self.write_fixture(synthetic_fixture())
        mock = MockRPC(mutate_end=True)
        factory = CountingFactory(mock)
        rc, out, err = self.run_main(
            ["--target-only", "--target-file", fixture_path],
            factory,
        )
        self.assertEqual(rc, 1)
        for check in (
            "FAIL target-only chain snapshot stayed stable",
            "FAIL target-only wallet txcount stayed stable",
            "FAIL target-only balance snapshot stayed stable",
        ):
            self.assertIn(check, out)
        self.assert_allowlisted(mock)
        self.assertEqual(mock.snapshot_calls["getblockchaininfo"], 2)
        self.assertEqual(mock.snapshot_calls["getblockcount"], 3)
        self.assertEqual(mock.snapshot_calls["getbestblockhash"], 2)
        self.assertEqual(mock.snapshot_calls["getwalletinfo"], 2)
        self.assertEqual(mock.snapshot_calls["getbalances"], 2)
        self.assert_no_sensitive_logs(out, err)

    def test_allowlist_guard_blocks_disallowed_calls_before_transport(self):
        mock = MockRPC()
        guarded = conformance.TargetOnlyRPC(mock)
        with self.assertRaises(conformance.DisallowedRPCError):
            guarded.call("getnewaddress")
        with self.assertRaises(conformance.DisallowedRPCError):
            guarded.batch([("getblockcount", [])])
        self.assertEqual(mock.calls, [])

    def test_target_file_alone_still_enters_full_suite(self):
        fixture_path = self.write_fixture(synthetic_fixture())
        probe = FullPathProbeRPC()
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(FullPathReached):
                conformance.main(["--target-file", fixture_path],
                                 rpc_factory=lambda *_: probe)
        self.assertIn("getblockchaininfo", probe.calls)
        self.assertIn("getblockhash", probe.calls)
        self.assertNotIn("TARGET-ONLY:", out.getvalue())

    def test_existing_target_fee_double_subtraction_guard_still_fails(self):
        fixture = synthetic_fixture()
        fixture["balance_total_zat"] = 99_980_000
        fixture_path = self.write_fixture(fixture)
        mock = MockRPC()
        rc, out, err = self.run_main(
            ["--target-only", "--target-file", fixture_path],
            CountingFactory(mock),
        )
        self.assertEqual(rc, 1)
        self.assertIn(
            "FAIL fee is included in accountBalanceDeltaZat and not subtracted twice",
            out,
        )
        self.assert_allowlisted(mock)
        self.assert_no_sensitive_logs(out, err)


if __name__ == "__main__":
    unittest.main()

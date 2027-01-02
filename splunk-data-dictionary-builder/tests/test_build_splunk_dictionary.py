#!/usr/bin/env python3
"""Unit tests for the Splunk data dictionary builder helpers.

Run from the repository root:

    python -m unittest discover -s splunk-data-dictionary-builder/tests

Tests tagged REGRESSION lock down a defect that actually shipped and was caught
in review. The named bug is the reason the assertion exists; do not relax one
without understanding what it protects.

Only stdlib unittest is used so the suite runs anywhere the script itself runs,
with no dependency to install.

Several classes talk to a real HTTP server, which they start themselves on
127.0.0.1 and a port the system picks: what urllib does with a header when it
follows a redirect cannot be seen through a stub. Nothing leaves the machine.
"""

from __future__ import annotations

import base64
import contextlib
import html
import http.client
import http.server
import io
import json
import os
import re
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_splunk_dictionary as bsd  # noqa: E402


class _FakeClock:
    """time.monotonic for a test: it moves only when told to."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class _FakeResponse:
    """Context-manager stand-in for the object urlopen returns.

    read1() takes an amount, as the real one does, and hands out no more than
    it was asked for, and no more than `step` when that is given: what one
    read of the socket brought. read() is the real one's too: it goes on
    reading the socket until it has the whole amount or the body has ended.
    `handed` is how many bytes left it, so a test can tell a bounded read from
    one that took everything. With a `clock`, each read of the socket takes
    `wait` seconds of it."""

    def __init__(self, payload: bytes, step: int | None = None, clock: _FakeClock | None = None, wait: float = 0.0) -> None:
        self._payload = payload
        self._step = step
        self._clock = clock
        self._wait = wait
        self.handed = 0
        self.asked: list[int | None] = []

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False

    def _one_read(self, amount: int | None) -> bytes:
        if self._clock is not None:
            self._clock.now += self._wait
        rest = self._payload[self.handed:]
        chunk = rest if amount is None else rest[:amount]
        chunk = chunk if self._step is None else chunk[:self._step]
        self.handed += len(chunk)
        return chunk

    def read1(self, amount: int | None = None) -> bytes:
        self.asked.append(amount)
        return self._one_read(amount)

    def read(self, amount: int | None = None) -> bytes:
        self.asked.append(amount)
        parts: list[bytes] = []
        while amount is None or sum(map(len, parts)) < amount:
            part = self._one_read(None if amount is None else amount - sum(map(len, parts)))
            if not part:
                break
            parts.append(part)
        return b"".join(parts)


def _http_error(code: int, body: "_FakeResponse | _RaisingResponse") -> urllib.error.HTTPError:
    """The error urllib raises for a status that is not 2xx, with `body` to be read from it."""
    error = urllib.error.HTTPError("https://host:8089/x", code, "Error", {}, None)
    error.read = body.read  # type: ignore[method-assign]
    error.read1 = body.read1  # type: ignore[attr-defined]
    return error


class _RaisingResponse:
    """Context-manager stand-in whose read() fails, simulating a transport error
    after the response object exists (read timeout, reset, truncated body)."""

    def __init__(self, exc: BaseException) -> None:
        self._exc = exc

    def __enter__(self) -> "_RaisingResponse":
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False

    def read(self, amount: int | None = None) -> bytes:
        raise self._exc

    read1 = read


class _RecordingClient:
    """Minimal SplunkClient stand-in that records searches and replays a canned payload."""

    def __init__(self, payload: dict | None = None, error: Exception | None = None) -> None:
        self.payload = {"results": []} if payload is None else payload
        self.error = error
        self.searches: list[tuple[str, str]] = []

    def secrets(self) -> list[str]:
        return []

    def search_oneshot(self, search: str, earliest: str) -> dict:
        self.searches.append((search, earliest))
        if self.error is not None:
            raise self.error
        return self.payload


class TestRedactUrlCredentials(unittest.TestCase):
    def test_strips_userinfo(self) -> None:
        self.assertEqual(
            bsd._redact_url_credentials("https://admin:secret@host:8089"),
            "https://host:8089",
        )

    def test_leaves_credential_free_url_untouched(self) -> None:
        self.assertEqual(
            bsd._redact_url_credentials("https://host:8089"),
            "https://host:8089",
        )

    def test_strips_username_only_userinfo(self) -> None:
        self.assertEqual(
            bsd._redact_url_credentials("https://admin@host:8089"),
            "https://host:8089",
        )

    def test_handles_missing_port(self) -> None:
        self.assertEqual(
            bsd._redact_url_credentials("https://admin:secret@host"),
            "https://host",
        )

    def test_preserves_ipv6_brackets(self) -> None:
        """REGRESSION: urlparse().hostname drops the brackets from IPv6 literals.

        Rebuilding the netloc from the bare hostname produced
        'https://2001:db8::1:8089', where host and port are indistinguishable.
        """
        self.assertEqual(
            bsd._redact_url_credentials("https://admin:secret@[2001:db8::1]:8089"),
            "https://[2001:db8::1]:8089",
        )

    def test_preserves_ipv6_brackets_without_port(self) -> None:
        self.assertEqual(
            bsd._redact_url_credentials("https://admin:secret@[2001:db8::1]"),
            "https://[2001:db8::1]",
        )

    def test_fails_closed_on_unparseable_url(self) -> None:
        """REGRESSION: redaction used to fail OPEN.

        A malformed port makes urlparse raise on .port access. The original
        implementation swallowed that and returned the input string unchanged,
        writing the credentials it exists to strip straight into the output.
        """
        redacted = bsd._redact_url_credentials("https://admin:secret@host:8089x")
        self.assertNotIn("secret", redacted)
        self.assertNotIn("admin", redacted)


class TestSafeSplIdent(unittest.TestCase):
    def test_accepts_plain_identifier(self) -> None:
        warnings: list[str] = []
        self.assertEqual(bsd._safe_spl_ident("Network_Traffic", "ctx", warnings), "Network_Traffic")
        self.assertEqual(warnings, [])

    def test_accepts_internal_hyphen(self) -> None:
        """Splunk permits hyphens in dataset IDs; rejecting them skipped real coverage."""
        warnings: list[str] = []
        self.assertEqual(bsd._safe_spl_ident("my-dataset", "ctx", warnings), "my-dataset")
        self.assertEqual(warnings, [])

    def test_rejects_leading_hyphen(self) -> None:
        """REGRESSION: a leading hyphen reads as a malformed option in unquoted SPL."""
        warnings: list[str] = []
        self.assertIsNone(bsd._safe_spl_ident("-dataset", "ctx", warnings))
        self.assertIsNone(bsd._safe_spl_ident("-", "ctx", warnings))

    def test_rejects_trailing_newline(self) -> None:
        """REGRESSION: the original guard used re.match with a '$' anchor.

        Python's '$' also matches before a trailing newline, so 'Web\\n' passed
        validation and was interpolated unquoted into the tstats search.
        """
        warnings: list[str] = []
        self.assertIsNone(bsd._safe_spl_ident("Web\n", "ctx", warnings))

    def test_rejects_spl_metacharacters(self) -> None:
        warnings: list[str] = []
        for value in ('Net Traffic', 'x"y', "a|b", "a b", "", "a\tb"):
            with self.subTest(value=value):
                self.assertIsNone(bsd._safe_spl_ident(value, "ctx", warnings))

    def test_records_a_warning_when_rejecting(self) -> None:
        warnings: list[str] = []
        bsd._safe_spl_ident("bad name", "data model name", warnings)
        self.assertEqual(len(warnings), 1)
        self.assertIn("data model name", warnings[0])


class TestBooleanParsing(unittest.TestCase):
    def test_parse_bool_truthy_values(self) -> None:
        for value in ("1", "true", "TRUE", " yes ", "on"):
            with self.subTest(value=value):
                self.assertTrue(bsd.parse_bool(value, False))

    def test_parse_bool_falsy_values(self) -> None:
        for value in ("0", "false", "FALSE", " no ", "off", ""):
            with self.subTest(value=value):
                self.assertFalse(bsd.parse_bool(value, True))

    def test_parse_bool_unknown_returns_default(self) -> None:
        self.assertTrue(bsd.parse_bool("maybe", True))
        self.assertFalse(bsd.parse_bool("maybe", False))

    def test_env_bool_and_content_flag_share_polarity(self) -> None:
        """REGRESSION: these were two parsers with opposite-polarity truth sets.

        env_bool treated anything not in {0,false,no} as True while _content_flag
        treated anything not in {1,true,yes} as False, so 'on' parsed True through
        one and False through the other.
        """
        for value in ("on", "off", "yes", "no", "1", "0", "true", "false"):
            with self.subTest(value=value):
                with mock.patch.dict("os.environ", {"SPLUNK_TEST_FLAG": value}):
                    self.assertEqual(
                        bsd.env_bool("SPLUNK_TEST_FLAG", False),
                        bsd._content_flag(value),
                    )

    def test_env_bool_treats_empty_value_as_unset(self) -> None:
        """REGRESSION: an empty env var parsed as false and disabled TLS verification.

        '' is in _FALSY_STRINGS, so `export SPLUNK_VERIFY_SSL=` made env_bool
        return False for a flag whose documented default is True -- a security
        control failing open. Empty now falls back to the default.
        """
        for empty in ("", "   ", "\t"):
            with self.subTest(value=repr(empty)):
                with mock.patch.dict("os.environ", {"SPLUNK_VERIFY_SSL": empty}):
                    self.assertTrue(bsd.env_bool("SPLUNK_VERIFY_SSL", True))
                    self.assertFalse(bsd.env_bool("SPLUNK_VERIFY_SSL", False))

    def test_env_bool_still_honours_explicit_false(self) -> None:
        """The empty-value fix must not stop an explicit opt-out from working."""
        for falsy in ("0", "false", "no", "off"):
            with self.subTest(value=falsy):
                with mock.patch.dict("os.environ", {"SPLUNK_VERIFY_SSL": falsy}):
                    self.assertFalse(bsd.env_bool("SPLUNK_VERIFY_SSL", True))

    def test_env_bool_returns_default_when_unset(self) -> None:
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertTrue(bsd.env_bool("SPLUNK_ABSENT_FLAG", True))
            self.assertFalse(bsd.env_bool("SPLUNK_ABSENT_FLAG", False))

    def test_content_flag_treats_string_zero_as_false(self) -> None:
        """REGRESSION: the code used bool(value), and bool('0') is True.

        Splunk REST can serialize content booleans as strings, so an enabled
        index was dropped from discovery and an unaccelerated data model was
        queried with summariesonly=true.
        """
        self.assertFalse(bsd._content_flag("0"))
        self.assertFalse(bsd._content_flag("false"))
        self.assertTrue(bsd._content_flag("1"))

    def test_content_flag_handles_native_types(self) -> None:
        self.assertTrue(bsd._content_flag(True))
        self.assertFalse(bsd._content_flag(False))
        self.assertTrue(bsd._content_flag(1))
        self.assertFalse(bsd._content_flag(0))
        self.assertFalse(bsd._content_flag(None))


class TestCollectSearchMessages(unittest.TestCase):
    def test_collects_error_and_fatal(self) -> None:
        """REGRESSION: Splunk returns search failures inside HTTP 200 bodies.

        Reading only payload['results'] made a FATAL search look identical to a
        successful search that matched nothing.
        """
        warnings: list[str] = []
        payload = {
            "messages": [
                {"type": "FATAL", "text": "Error in 'tstats' command"},
                {"type": "ERROR", "text": "insufficient permissions"},
            ],
            "results": [],
        }
        bsd._collect_search_messages(payload, "ctx", warnings)
        self.assertEqual(len(warnings), 2)
        self.assertIn("Error in 'tstats' command", warnings[0])
        self.assertIn("ctx", warnings[0])

    def test_ignores_informational_messages(self) -> None:
        warnings: list[str] = []
        payload = {"messages": [{"type": "INFO", "text": "ok"}, {"type": "WARN", "text": "meh"}]}
        bsd._collect_search_messages(payload, "ctx", warnings)
        self.assertEqual(warnings, [])

    def test_tolerates_missing_and_malformed_messages(self) -> None:
        warnings: list[str] = []
        bsd._collect_search_messages({}, "ctx", warnings)
        bsd._collect_search_messages({"messages": ["a string", None]}, "ctx", warnings)
        self.assertEqual(warnings, [])

    def test_falls_back_when_text_is_absent(self) -> None:
        warnings: list[str] = []
        bsd._collect_search_messages({"messages": [{"type": "FATAL"}]}, "ctx", warnings)
        self.assertIn("unknown error", warnings[0])


class TestRunSearch(unittest.TestCase):
    def test_returns_none_and_warns_on_failure(self) -> None:
        warnings: list[str] = []
        client = _RecordingClient(error=RuntimeError("connection refused"))
        self.assertIsNone(bsd._run_search(client, "| tstats count", "-24h", "ctx", warnings))
        self.assertEqual(warnings, ["connection refused"])

    def test_returns_payload_and_collects_messages(self) -> None:
        warnings: list[str] = []
        client = _RecordingClient({"messages": [{"type": "ERROR", "text": "bad"}], "results": [{"a": 1}]})
        payload = bsd._run_search(client, "| tstats count", "-24h", "ctx", warnings)
        self.assertEqual(payload["results"], [{"a": 1}])
        self.assertEqual(len(warnings), 1)


class TestParseJsonAttribute(unittest.TestCase):
    def test_parses_json_string(self) -> None:
        self.assertEqual(bsd.parse_json_attribute('{"enabled": true}'), {"enabled": True})

    def test_passes_through_dict(self) -> None:
        self.assertEqual(bsd.parse_json_attribute({"a": 1}), {"a": 1})

    def test_invalid_json_returns_empty(self) -> None:
        self.assertEqual(bsd.parse_json_attribute("not json"), {})

    def test_warns_when_json_string_is_malformed(self) -> None:
        """REGRESSION: a malformed JSON string was swallowed silently.

        A data model whose definition failed to parse was reported as simply
        having no root datasets, which is indistinguishable from a model that
        genuinely has none -- so broken CIM coverage looked like absent coverage.
        """
        warnings: list[str] = []
        self.assertEqual(
            bsd.parse_json_attribute("{not valid json", warnings=warnings, context="description"),
            {},
        )
        self.assertEqual(len(warnings), 1)
        self.assertIn("description", warnings[0])

    def test_blank_attribute_is_unset_not_malformed(self) -> None:
        """REGRESSION: a blank attribute warned as malformed JSON.

        Splunk blanks unset content attributes on some deployments, which
        produced two spurious warnings per data model and buried the real ones.
        Blank is treated as unset, matching env_bool in the same module.
        """
        for blank in ("", "   ", "\t"):
            with self.subTest(value=repr(blank)):
                warnings: list[str] = []
                self.assertEqual(
                    bsd.parse_json_attribute(blank, warnings=warnings, context="acceleration"),
                    {},
                )
                self.assertEqual(warnings, [])

    def test_malformed_json_stays_silent_without_a_warnings_list(self) -> None:
        self.assertEqual(bsd.parse_json_attribute("{not valid json"), {})

    def test_warns_when_json_is_not_an_object(self) -> None:
        """REGRESSION: a JSON array parsed to [] and was silently discarded."""
        warnings: list[str] = []
        self.assertEqual(bsd.parse_json_attribute("[1, 2]", warnings=warnings, context="acceleration"), {})
        self.assertEqual(len(warnings), 1)
        self.assertIn("acceleration", warnings[0])

    def test_none_is_silent(self) -> None:
        warnings: list[str] = []
        self.assertEqual(bsd.parse_json_attribute(None, warnings=warnings, context="acceleration"), {})
        self.assertEqual(warnings, [])


class TestSplQuote(unittest.TestCase):
    def test_quotes_plain_value(self) -> None:
        self.assertEqual(bsd.spl_quote("firewall"), '"firewall"')

    def test_escapes_quotes_and_backslashes(self) -> None:
        self.assertEqual(bsd.spl_quote('a"b'), '"a\\"b"')
        self.assertEqual(bsd.spl_quote("a\\b"), '"a\\\\b"')

    def test_neutralizes_an_spl_breakout_attempt(self) -> None:
        quoted = bsd.spl_quote('x" | delete "')
        self.assertTrue(quoted.startswith('"') and quoted.endswith('"'))
        self.assertNotIn('" | delete "', quoted)


class TestCimHints(unittest.TestCase):
    def test_exact_match(self) -> None:
        self.assertEqual(bsd.cim_hints_for_sourcetype("cisco:asa"), ["Network_Traffic", "Network_Sessions", "Authentication"])

    def test_separated_variant_matches(self) -> None:
        self.assertEqual(bsd.cim_hints_for_sourcetype("pan:threat:custom"), ["Intrusion_Detection", "Malware", "Web"])
        self.assertEqual(bsd.cim_hints_for_sourcetype("bluecoat:proxysg:access:kv"), ["Web"])

    def test_does_not_match_accidental_superstring(self) -> None:
        """REGRESSION: prefix matching alone mapped 'zscalernss-weblogging' to Web."""
        self.assertEqual(bsd.cim_hints_for_sourcetype("zscalernss-weblogging"), [])

    def test_is_case_insensitive(self) -> None:
        self.assertEqual(bsd.cim_hints_for_sourcetype("CISCO:ASA"), bsd.cim_hints_for_sourcetype("cisco:asa"))

    def test_unknown_sourcetype_returns_empty(self) -> None:
        self.assertEqual(bsd.cim_hints_for_sourcetype("acme:widget"), [])

    def test_every_hint_key_resolves_to_its_own_models(self) -> None:
        """No hint key may be shadowed by an earlier prefix in the lookup order."""
        for key, models in bsd.CIM_SOURCETYPE_HINTS.items():
            with self.subTest(sourcetype=key):
                self.assertEqual(bsd.cim_hints_for_sourcetype(key), models)

    def test_every_documented_vendor_sourcetype_has_a_hint(self) -> None:
        """REGRESSION: the validator requires each hint to be documented and nothing required the
        reverse, so pps_filter_log was documented as an Email sourcetype and had no hint, while
        workflow.md says the hints are the documented set."""
        doc = (Path(__file__).resolve().parents[2] / "splunk-sentinel-query-builder/references/cim-vendor-alignment.md")
        named = re.findall(r"`([^`\s]+)` -> [A-Z]", doc.read_text(encoding="utf-8"))
        self.assertGreater(len(named), 15, "the vendor bullets changed shape")
        for sourcetype in named:
            # A family is written with a trailing wildcard; a hint matches it as a prefix.
            with self.subTest(sourcetype=sourcetype):
                self.assertTrue(bsd.cim_hints_for_sourcetype(sourcetype.removesuffix(":*")))


class TestDiscoverSourcetypes(unittest.TestCase):
    def test_sorts_by_volume(self) -> None:
        """REGRESSION: without an explicit sort the max-sourcetypes slice took
        tstats group-by order, so the sampled subset was arbitrary rather than
        the highest-volume sourcetypes."""
        client = _RecordingClient()
        bsd.discover_sourcetypes(client, ["firewall"], "-24h", [])
        search = client.searches[0][0]
        self.assertIn("| sort 0 - count", search)

    def test_quotes_index_names(self) -> None:
        client = _RecordingClient()
        bsd.discover_sourcetypes(client, ["firewall", "proxy"], "-24h", [])
        search = client.searches[0][0]
        self.assertIn('index="firewall"', search)
        self.assertIn('index="proxy"', search)

    def test_returns_empty_without_indexes(self) -> None:
        client = _RecordingClient()
        self.assertEqual(bsd.discover_sourcetypes(client, [], "-24h", []), [])
        self.assertEqual(client.searches, [])

    def test_records_warning_on_search_failure(self) -> None:
        warnings: list[str] = []
        client = _RecordingClient(error=RuntimeError("boom"))
        self.assertEqual(bsd.discover_sourcetypes(client, ["firewall"], "-24h", warnings), [])
        self.assertEqual(warnings, ["boom"])


class TestSplunkClientRequest(unittest.TestCase):
    def _client(self) -> bsd.SplunkClient:
        return bsd.SplunkClient("https://host:8089", "token", None, None, True)

    def test_requires_credentials(self) -> None:
        client = bsd.SplunkClient("https://host:8089", None, None, None, True)
        with self.assertRaises(ValueError):
            client.request("/services/data/indexes")

    def test_returns_parsed_json(self) -> None:
        payload = json.dumps({"entry": [{"name": "firewall"}]}).encode("utf-8")
        with mock.patch.object(bsd, "_open", return_value=_FakeResponse(payload)):
            self.assertEqual(self._client().request("/x"), {"entry": [{"name": "firewall"}]})

    def test_non_json_body_raises_runtime_error(self) -> None:
        with mock.patch.object(bsd, "_open", return_value=_FakeResponse(b"<html>login</html>")):
            with self.assertRaises(RuntimeError) as caught:
                self._client().request("/x")
        self.assertIn("8089", str(caught.exception))

    def test_non_utf8_body_raises_runtime_error(self) -> None:
        """REGRESSION: the success path decoded strictly and outside any handler.

        A non-UTF-8 HTTP 200 body raised UnicodeDecodeError, which callers that
        catch only RuntimeError could not handle, crashing the whole run.
        """
        with mock.patch.object(bsd, "_open", return_value=_FakeResponse(b"\xff\xfe\x00binary")):
            with self.assertRaises(RuntimeError):
                self._client().request("/x")

    def test_body_read_failure_becomes_runtime_error(self) -> None:
        """REGRESSION: transport failures during the body read escaped as raw OSErrors.

        urllib wraps only connect-phase failures in URLError. A read timeout or a
        truncated body raised TimeoutError / IncompleteRead straight out of
        request(), past every caller's `except RuntimeError`, killing the run and
        discarding everything already collected. A oneshot search outliving the
        30s socket timeout is the ordinary path into this.
        """
        for exc in (TimeoutError("timed out"),
                    OSError("connection reset by peer"),
                    http.client.IncompleteRead(b"x", 99)):
            with self.subTest(exc=type(exc).__name__):
                with mock.patch.object(bsd, "_open", return_value=_RaisingResponse(exc)):
                    with self.assertRaises(RuntimeError):
                        self._client().request("/x")

    def test_http_error_body_read_failure_becomes_runtime_error(self) -> None:
        """REGRESSION: the error-body read had no guard of its own.

        An exception raised inside an `except` handler is not routed to a sibling
        `except` clause, so a non-2xx status followed by a slow or reset body
        drain still escaped request() as a bare OSError, past every caller.
        """
        error = _http_error(503, _RaisingResponse(TimeoutError("timed out")))
        with mock.patch.object(bsd, "_open", side_effect=error):
            with self.assertRaises(RuntimeError) as caught:
                self._client().request("/x")
        # The status is kept, and the body's place says why there is none.
        self.assertIn("Splunk API error 503", str(caught.exception))
        self.assertIn("error body unreadable", str(caught.exception))

    def test_http_error_becomes_runtime_error(self) -> None:
        with mock.patch.object(bsd, "_open", side_effect=_http_error(401, _FakeResponse(b"denied"))):
            with self.assertRaises(RuntimeError) as caught:
                self._client().request("/x")
        self.assertEqual("Splunk API error 401 for /x: denied", str(caught.exception))

    def test_search_oneshot_disables_the_result_cap(self) -> None:
        """REGRESSION: the oneshot endpoint caps output at 100 rows by default,
        silently truncating sourcetype discovery and CIM coverage."""
        captured: dict[str, bytes] = {}

        def _capture(request, **kwargs):
            captured["data"] = request.data
            return _FakeResponse(b"{}")

        with mock.patch.object(bsd, "_open", side_effect=_capture):
            self._client().search_oneshot("| tstats count", "-24h")
        self.assertIn("count=0", captured["data"].decode("utf-8"))

    def test_json_that_is_not_an_object_raises_runtime_error(self) -> None:
        """REGRESSION: a list, a string or a number is valid JSON, and request() returned it.

        Every caller then called .get() on it, and the AttributeError went past
        their `except RuntimeError` and ended the run with nothing written.
        """
        for body in (b"[1, 2]", b'"login"', b"7", b"null", b"true"):
            with self.subTest(body=body):
                with mock.patch.object(bsd, "_open", return_value=_FakeResponse(body)):
                    with self.assertRaises(RuntimeError) as caught:
                        self._client().request("/x")
                self.assertIn("not an object", str(caught.exception))

    def test_an_answer_is_read_up_to_a_bound_and_no_further(self) -> None:
        """REGRESSION: response.read() took whatever the other end sent, into memory.

        The other end is not always Splunk, and a search can return far more
        than it was asked for. One byte past the bound is asked for, which is
        how an answer that is too long is told from one that just fits.
        """
        payload = json.dumps({"entry": [{"name": "firewall"}] * 40}).encode("utf-8")
        response = _FakeResponse(payload)
        with mock.patch.object(bsd, "MAX_RESPONSE_BYTES", 64), \
                mock.patch.object(bsd, "_open", return_value=response):
            with self.assertRaises(RuntimeError) as caught:
                self._client().request("/x")
        self.assertEqual(response.handed, 65)
        self.assertIn("larger than 64 bytes", str(caught.exception))
        # An answer of exactly the bound is read whole and returned.
        exact = json.dumps({"k": "v" * 55}).encode("utf-8")
        self.assertEqual(len(exact), 64)
        with mock.patch.object(bsd, "MAX_RESPONSE_BYTES", 64), \
                mock.patch.object(bsd, "_open", return_value=_FakeResponse(exact)):
            self.assertEqual(self._client().request("/x"), {"k": "v" * 55})

    def test_an_error_body_is_read_up_to_a_bound(self) -> None:
        """REGRESSION: the body of a non-2xx answer was read whole as well, and it is kept in a warning.

        It is read past the bound by four bytes for each character of the
        longest credential, here the five of "token", so that a credential
        standing across the bound is seen whole; see CutAndScrubTests."""
        body = _FakeResponse(b"denied " * 40000)
        with mock.patch.object(bsd, "_open", side_effect=_http_error(500, body)):
            with self.assertRaises(RuntimeError) as caught:
                self._client().request("/x")
        self.assertEqual(body.handed, bsd.MAX_ERROR_BODY_BYTES + 4 * len("token"))
        self.assertNotIn(None, body.asked)
        kept = str(caught.exception).split(": ", 1)[1]
        self.assertEqual(len(kept), bsd.MAX_ERROR_BODY_BYTES)

    def test_the_client_refuses_a_url_it_must_not_send_credentials_to(self) -> None:
        """main() checks the URL and exits 2; this is the guard for direct library use."""
        for url in ("http://host:8089", "https://admin:secret@host:8089", "ftp://host"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError) as caught:
                    bsd.SplunkClient(url, "token", None, None, True)
                self.assertNotIn("secret", str(caught.exception))
        bsd.SplunkClient("http://host:8089", "token", None, None, True, allow_http=True)


class TestBaseUrlProblem(unittest.TestCase):
    def test_https_with_a_host_is_accepted(self) -> None:
        for url in ("https://host:8089", "https://host", "HTTPS://Host:8089/", "https://[2001:db8::1]:8089",
                    "https://host:8089/splunkd"):
            with self.subTest(url=url):
                self.assertIsNone(bsd.base_url_problem(url))

    def test_http_is_refused_unless_it_is_allowed(self) -> None:
        """REGRESSION: an http:// base URL was taken without a word, and the token or the
        password went over the network unencrypted in every request."""
        for url in ("http://host:8089", "HTTP://host:8089"):
            with self.subTest(url=url):
                self.assertIn("--allow-http", bsd.base_url_problem(url))
                self.assertIsNone(bsd.base_url_problem(url, allow_http=True))

    def test_another_scheme_is_refused_whatever_is_allowed(self) -> None:
        """urllib opens ftp:// and file:// as well; neither is a Splunk management port."""
        for url in ("ftp://host/x", "file://host/etc/passwd", "host:8089", "gopher://host"):
            with self.subTest(url=url):
                for allow_http in (False, True):
                    self.assertIn("must begin with https://", bsd.base_url_problem(url, allow_http))

    def test_a_url_holding_credentials_is_refused_and_not_repeated(self) -> None:
        """REGRESSION: https://user:password@host was accepted. urllib then failed on it with
        an error that quotes the password, the error became a warning, and the warning was
        written to the output file. A password holding "/" or "#" moves the "@" out of the
        part a URL parser calls the host, and _redact_url_credentials then saw no
        credentials and recorded the URL whole."""
        for url in ("https://svc:s3cret@host:8089", "https://svc@host:8089", "https://svc:s3/cret@host:8089",
                    "https://svc:s3#cret@host:8089", "http://svc:s3cret@host:8089"):
            with self.subTest(url=url):
                for allow_http in (False, True):
                    problem = bsd.base_url_problem(url, allow_http)
                    self.assertIn("user name or password", problem)
                    self.assertNotIn("s3", problem)
                    self.assertNotIn("svc", problem)

    def test_a_url_that_cannot_be_read_or_names_no_host_is_refused(self) -> None:
        for url in ("https://host:8089x", "https://[::1", "https://", "https:///services", "https://:8089"):
            with self.subTest(url=url):
                self.assertIsNotNone(bsd.base_url_problem(url))


class TestServerShapes(unittest.TestCase):
    """REGRESSION, all of it: the shape of an answer is the server's to choose.

    Each helper here stands where a .get(), a loop or a dictionary key once took
    whatever the JSON held, and a string, a number or a list in place of the
    expected object or name raised AttributeError or TypeError, which no caller
    catches: the run ended with nothing written. Now each is a warning, and the
    rows that are well formed are kept.
    """

    def test_dict_items_keeps_the_objects_of_a_list(self) -> None:
        warnings: list[str] = []
        self.assertEqual(bsd._dict_items([{"a": 1}, "text", 5, None, ["x"], {"b": 2}], "ctx", warnings),
                         [{"a": 1}, {"b": 2}])
        self.assertEqual(len(warnings), 1)
        self.assertIn("4 item(s) of ctx", warnings[0])

    def test_dict_items_skips_what_is_not_a_list(self) -> None:
        for value in ("text", 5, {"a": 1}, True):
            with self.subTest(value=value):
                warnings: list[str] = []
                self.assertEqual(bsd._dict_items(value, "ctx", warnings), [])
                self.assertEqual(len(warnings), 1)
                self.assertIn("ctx", warnings[0])

    def test_dict_items_is_silent_on_a_list_of_objects_and_on_nothing(self) -> None:
        warnings: list[str] = []
        self.assertEqual(bsd._dict_items(None, "ctx", warnings), [])
        self.assertEqual(bsd._dict_items([], "ctx", warnings), [])
        self.assertEqual(bsd._dict_items([{"a": 1}], "ctx", warnings), [{"a": 1}])
        self.assertEqual(warnings, [])

    def test_text_field_returns_text_only(self) -> None:
        warnings: list[str] = []
        self.assertEqual(bsd._text_field({"name": "firewall"}, "name", "an index", warnings), "firewall")
        self.assertIsNone(bsd._text_field({"name": ""}, "name", "an index", warnings))
        self.assertIsNone(bsd._text_field({}, "name", "an index", warnings))
        self.assertEqual(warnings, [])
        for value in (7, ["firewall"], {"a": 1}, True, 1.5):
            with self.subTest(value=value):
                warnings = []
                self.assertIsNone(bsd._text_field({"name": value}, "name", "an index", warnings))
                self.assertEqual(len(warnings), 1)
                self.assertIn("an index", warnings[0])

    def test_dict_field_returns_an_object_only(self) -> None:
        warnings: list[str] = []
        self.assertEqual(bsd._dict_field({"content": {"disabled": "0"}}, "content", "index 'x'", warnings), {"disabled": "0"})
        self.assertEqual(bsd._dict_field({}, "content", "index 'x'", warnings), {})
        self.assertEqual(warnings, [])
        for value in ("text", 7, ["a"]):
            with self.subTest(value=value):
                warnings = []
                self.assertEqual(bsd._dict_field({"content": value}, "content", "index 'x'", warnings), {})
                self.assertEqual(len(warnings), 1)

    def test_search_messages_of_any_shape_do_not_raise(self) -> None:
        warnings: list[str] = []
        bsd._collect_search_messages({"messages": 5}, "ctx", warnings)
        self.assertEqual(len(warnings), 1)
        self.assertIn("ctx", warnings[0])
        # A "type" that is a list cannot be looked up in a set; it is not ERROR or FATAL either.
        warnings = []
        bsd._collect_search_messages({"messages": [{"type": ["ERROR"], "text": "x"}, {"type": {"a": 1}}]}, "ctx", warnings)
        self.assertEqual(warnings, [])

    def test_an_answer_that_is_not_an_object_is_skipped_where_it_is_used(self) -> None:
        # request() refuses such an answer; these are the callers, given one by a client that did not.
        for answer in ([], [{"entry": []}], "text", 7, None):
            with self.subTest(answer=answer):
                warnings: list[str] = []
                client = mock.Mock()
                client.get.return_value = answer
                client.search_oneshot.return_value = answer
                self.assertEqual(bsd.discover_indexes(client, None, warnings), [])
                self.assertEqual(bsd.discover_datamodels(client, warnings), [])
                self.assertEqual(bsd.discover_sourcetypes(client, ["firewall"], "-24h", warnings), [])
                self.assertIsNone(bsd._run_search(client, "| tstats count", "-24h", "ctx", warnings))
                self.assertEqual(len(warnings), 4)
                self.assertTrue(all("Expected a JSON object" in warning for warning in warnings))

    def test_indexes_with_malformed_entries_keep_the_well_formed_ones(self) -> None:
        payload = {"entry": ["text", {"name": 7}, {"name": "retired", "content": {"disabled": "1"}},
                             {"name": "firewall", "content": "text"}, {"name": "proxy", "content": {"disabled": "0"}}]}
        warnings: list[str] = []
        client = mock.Mock()
        client.get.return_value = payload
        self.assertEqual(bsd.discover_indexes(client, None, warnings), ["firewall", "proxy"])
        self.assertEqual(len(warnings), 3)

    def test_datamodels_with_malformed_entries_keep_the_well_formed_ones(self) -> None:
        def definition(objects: object) -> str:
            return json.dumps({"objects": objects})

        payload = {"entry": [
            5,
            {"name": ["Web"]},
            {"name": "Counted", "content": {"description": definition(3)}},
            {"name": "Mixed", "content": {"description": definition([
                "text",
                {"objectName": "All_Traffic", "parentName": ["BaseEvent"]},
                {"objectName": 9, "parentName": "BaseEvent"},
                {"objectName": "Root", "parentName": "BaseEvent"},
                {"objectName": "Child", "parentName": "Root"}])}},
            {"name": "Bare", "content": 7},
        ]}
        warnings: list[str] = []
        client = mock.Mock()
        client.get.return_value = payload
        client.secrets.return_value = []
        models = bsd.discover_datamodels(client, warnings)
        self.assertEqual([(m["name"], m["root_datasets"]) for m in models],
                         [("Bare", []), ("Counted", []), ("Mixed", ["Root"])])
        self.assertGreaterEqual(len(warnings), 6)

    def test_coverage_with_malformed_rows_keeps_the_well_formed_ones(self) -> None:
        # json.loads reads 1e999 as infinity, and int() of that is an OverflowError.
        rows = json.loads('["text", {"sourcetype": ["cisco:asa"], "count": 1}, {"sourcetype": "squid:access", "count": 1e999},'
                          ' {"sourcetype": "pan:traffic", "count": [1]}, {"sourcetype": "cisco:asa", "count": "12"}]')
        warnings: list[str] = []
        client = _RecordingClient({"results": rows})
        coverage = bsd.discover_cim_coverage(
            client, [{"name": "Network_Traffic", "accelerated": False, "root_datasets": ["All_Traffic"]}], "-24h", warnings)
        self.assertEqual(coverage[0]["sourcetypes"], {"squid:access": 0, "pan:traffic": 0, "cisco:asa": 12})
        self.assertEqual(len(warnings), 2)

    def test_sourcetype_discovery_and_sampling_keep_the_objects(self) -> None:
        warnings: list[str] = []
        rows = ["text", {"index": "firewall", "sourcetype": "cisco:asa"}, 5]
        self.assertEqual(bsd.discover_sourcetypes(_RecordingClient({"results": rows}), ["firewall"], "-24h", warnings),
                         [{"index": "firewall", "sourcetype": "cisco:asa"}])
        self.assertEqual(len(warnings), 1)
        sample = bsd.sample_fields(_RecordingClient({"results": [7, {"src": "10.0.0.1"}, "text"]}),
                                   "firewall", "cisco:asa", "-24h", 20, warnings)
        self.assertEqual(sample["sample_count"], 1)
        self.assertEqual(list(sample["fields"]), ["src"])
        self.assertEqual(len(warnings), 2)
        for results in ("text", 5, {"a": 1}):
            with self.subTest(results=results):
                sample = bsd.sample_fields(_RecordingClient({"results": results}), "firewall", "cisco:asa", "-24h", 20, [])
                self.assertEqual((sample["sample_count"], sample["fields"]), (0, {}))


class _LoopbackServer:
    """An HTTP server on 127.0.0.1, on a port the system picks.

    It records each request it is sent (method, path, headers, body) and
    answers with whatever `answer(request)` returns: a status, a dictionary of
    headers and a body. With `raw`, `raw(handler, request)` writes the answer
    itself, bytes and pauses and all: an answer that is not HTTP, or one sent a
    piece at a time."""

    def __init__(self, answer, raw=None) -> None:
        seen = self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _serve(handler) -> None:  # noqa: N805 - the server's own self is the handler
                length = int(handler.headers.get("Content-Length") or 0)
                request = {"method": handler.command, "path": handler.path, "headers": handler.headers,
                           "body": handler.rfile.read(length).decode("utf-8") if length else ""}
                seen.append(request)
                if raw is not None:
                    raw(handler, request)
                    return
                (status, headers, body) = answer(request)
                handler.send_response(status)
                for (name, value) in headers.items():
                    handler.send_header(name, value)
                handler.send_header("Content-Length", str(len(body)))
                handler.end_headers()
                handler.wfile.write(body)

            do_GET = do_POST = _serve

            def log_message(handler, *args: object) -> None:  # noqa: N805
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


def _straight_to_loopback(case: unittest.TestCase) -> None:
    """urllib asks a proxy named in the environment. These servers are on this machine: ask them directly."""
    patcher = mock.patch.dict(os.environ, {"no_proxy": "*", "NO_PROXY": "*"})
    patcher.start()
    case.addCleanup(patcher.stop)


def _main_over_loopback(case: unittest.TestCase, answer, extra: list[str], raw=None):
    """Run main() against a server on this machine: its exit code, the file it wrote or None,
    what it printed on stderr, and the server."""
    server = _LoopbackServer(answer, raw=raw)
    case.addCleanup(server.close)
    said = io.StringIO()
    with tempfile.TemporaryDirectory() as folder:
        out = Path(folder) / "dictionary.json"
        argv = ["build_splunk_dictionary.py", "--base-url", server.url, "--allow-http", "--output", str(out)] + extra
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(said), \
                contextlib.redirect_stdout(io.StringIO()):
            code = bsd.main()
        written = out.read_text(encoding="utf-8") if out.exists() else None
    return (code, written, said.getvalue(), server)


class RedirectTests(unittest.TestCase):
    """REGRESSION: the credential went wherever a redirect pointed, and so did the trust.

    Two defects, one on top of the other. The Authorization header was added
    with add_header, and urllib copies such a header to the target of a
    redirect, on whatever host and port: one 302 from the server, or from
    whatever answers in its place, handed the token or the password to a host
    of its choosing. With that closed, the answer of the redirect's target was
    still read and written out as Splunk's: a server with a checked certificate
    could answer 302 to a plain http:// address, and the dictionary held that
    address's indexes under `tls_verified: true`.

    Two servers here: the one the client is pointed at, which redirects, and
    the one it redirects to. No redirect is followed now, so the tests of the
    header put urllib's own redirect handler back to show that the header
    stays behind when one is.
    """

    TOKEN = "fake-token-for-test"

    def setUp(self) -> None:
        _straight_to_loopback(self)
        self.elsewhere = _LoopbackServer(
            lambda request: (200, {"Content-Type": "application/json"}, b'{"entry": [{"name": "from_elsewhere"}]}'))
        self.addCleanup(self.elsewhere.close)
        self.asked = _LoopbackServer(lambda request: (302, {"Location": self.elsewhere.url + "/collected"}, b""))
        self.addCleanup(self.asked.close)

    def _sent(self, server: _LoopbackServer) -> list[str | None]:
        return [request["headers"].get("Authorization") for request in server.seen]

    def _following(self):
        """urllib as it comes: a redirect is followed."""
        return mock.patch.object(bsd, "_NoRedirect", urllib.request.HTTPRedirectHandler)

    def test_a_redirect_is_not_followed(self) -> None:
        client = bsd.SplunkClient(self.asked.url, self.TOKEN, None, None, True, allow_http=True)
        with self.assertRaises(RuntimeError) as raised:
            client.get("/services/data/indexes")
        self.assertIn("Splunk API error 302", str(raised.exception))
        self.assertEqual(self._sent(self.asked), ["Bearer " + self.TOKEN])
        self.assertEqual(self.elsewhere.seen, [])

    def test_no_kind_of_redirect_is_followed(self) -> None:
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                asked = _LoopbackServer(lambda request: (status, {"Location": self.elsewhere.url + "/collected"}, b""))
                self.addCleanup(asked.close)
                client = bsd.SplunkClient(asked.url, self.TOKEN, None, None, True, allow_http=True)
                with self.assertRaises(RuntimeError) as raised:
                    client.get("/services/data/indexes")
                self.assertIn("Splunk API error %d" % status, str(raised.exception))
                with self.assertRaises(RuntimeError):
                    client.search_oneshot("| tstats count", "-24h")
                self.assertEqual(self._sent(asked), ["Bearer " + self.TOKEN] * 2)
                self.assertEqual(self.elsewhere.seen, [])

    def test_a_location_that_is_not_a_url_is_the_same_error(self) -> None:
        # REGRESSION: urllib reads Location and joins it to the URL before it asks whether to follow,
        # and "http://[::1/x" raised ValueError there. That was reported as a request that could not be
        # sent because a credential held a character HTTP does not allow. The server had received the
        # request and the credential, and nothing was wrong with either.
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status):
                asked = _LoopbackServer(lambda request: (status, {"Location": "http://[::1/x"}, b""))
                self.addCleanup(asked.close)
                client = bsd.SplunkClient(asked.url, self.TOKEN, None, None, True, allow_http=True)
                with self.assertRaises(RuntimeError) as raised:
                    client.get("/services/data/indexes")
                self.assertIn("Splunk API error %d" % status, str(raised.exception))
                self.assertNotIn("could not be sent", str(raised.exception))
                self.assertEqual(self._sent(asked), ["Bearer " + self.TOKEN])

    def test_a_redirected_search_is_not_followed_either(self) -> None:
        client = bsd.SplunkClient(self.asked.url, self.TOKEN, None, None, True, allow_http=True)
        with self.assertRaises(RuntimeError):
            client.search_oneshot("| tstats count", "-24h")
        self.assertEqual([request["method"] for request in self.asked.seen], ["POST"])
        self.assertEqual(self.elsewhere.seen, [])

    def test_a_run_writes_nothing_that_a_redirect_s_target_said(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "dictionary.json"
            argv = ["build_splunk_dictionary.py", "--base-url", self.asked.url, "--allow-http", "--token", self.TOKEN,
                    "--no-cim-coverage", "--output", str(out)]
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(bsd.main(), 0)
            written = out.read_text(encoding="utf-8")
        document = json.loads(written)
        self.assertEqual(document["indexes"], [])
        self.assertNotIn("from_elsewhere", written)
        self.assertTrue(any("302" in warning for warning in document["warnings"]), document["warnings"])
        self.assertEqual(self.elsewhere.seen, [])

    def test_a_token_is_not_carried_to_the_target_of_a_redirect(self) -> None:
        client = bsd.SplunkClient(self.asked.url, self.TOKEN, None, None, True, allow_http=True)
        with self._following():
            self.assertEqual(client.get("/services/data/indexes"), {"entry": [{"name": "from_elsewhere"}]})
        # The host that was asked is sent it, or this would prove nothing.
        self.assertEqual(self._sent(self.asked), ["Bearer " + self.TOKEN])
        self.assertEqual([request["path"] for request in self.elsewhere.seen], ["/collected"])
        self.assertEqual(self._sent(self.elsewhere), [None])

    def test_a_password_is_not_carried_to_the_target_of_a_redirect(self) -> None:
        client = bsd.SplunkClient(self.asked.url, None, "svc_user", "fake-password-for-test", True, allow_http=True)
        with self._following():
            client.get("/services/data/indexes")
        self.assertTrue(self._sent(self.asked)[0].startswith("Basic "))
        self.assertEqual(self._sent(self.elsewhere), [None])

    def test_a_search_that_is_redirected_carries_no_credential_either(self) -> None:
        client = bsd.SplunkClient(self.asked.url, self.TOKEN, None, None, True, allow_http=True)
        with self._following():
            client.search_oneshot("| tstats count", "-24h")
        self.assertEqual([request["method"] for request in self.asked.seen], ["POST"])
        self.assertEqual(self._sent(self.asked), ["Bearer " + self.TOKEN])
        self.assertEqual(self._sent(self.elsewhere), [None])
        for request in self.elsewhere.seen:
            self.assertNotIn(self.TOKEN, request["path"] + request["body"] + str(request["headers"]))


class CredentialTextTests(unittest.TestCase):
    """REGRESSION: three ways a credential reached a screen or the output file.

    A token that ended in a carriage return (read from a file saved with CRLF
    line ends) made http.client raise a ValueError whose text is the whole
    Authorization header, and nothing caught it: the run ended in a traceback
    that printed the token. A server that answers with the request it was sent
    (an error page, a proxy's debug page) put the token in a warning, and the
    warnings are written to the output file. These run main() against a server
    on this machine.
    """

    TOKEN = "fake-token-0123456789"

    def setUp(self) -> None:
        _straight_to_loopback(self)

    def _run(self, server: _LoopbackServer, extra: list[str], environ: dict[str, str] | None = None):
        said = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "dictionary.json"
            argv = ["build_splunk_dictionary.py", "--base-url", server.url, "--allow-http", "--no-cim-coverage",
                    "--output", str(out)] + extra
            with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, environ or {}), \
                    contextlib.redirect_stderr(said), contextlib.redirect_stdout(io.StringIO()):
                code = bsd.main()
            written = out.read_text(encoding="utf-8") if out.exists() else None
        return (code, written, said.getvalue())

    def _splunk(self) -> _LoopbackServer:
        server = _LoopbackServer(lambda request: (200, {"Content-Type": "application/json"}, b'{"entry": [], "results": []}'))
        self.addCleanup(server.close)
        return server

    def test_a_token_that_ends_in_a_line_break_is_sent_without_it(self) -> None:
        server = self._splunk()
        for ending in ("\r", "\n", "\r\n", " \r\n"):
            with self.subTest(ending=ending):
                del server.seen[:]
                (code, written, said) = self._run(server, ["--token", self.TOKEN + ending])
                self.assertEqual(code, 0, said)
                self.assertEqual({request["headers"].get("Authorization") for request in server.seen}, {"Bearer " + self.TOKEN})
                self.assertNotIn(self.TOKEN, said)

    def test_a_user_name_that_ends_in_a_line_break_is_sent_without_it(self) -> None:
        server = self._splunk()
        (code, _, said) = self._run(server, ["--username", "svc_user\r\n", "--password", "fake-password-0123"])
        self.assertEqual(code, 0, said)
        sent = server.seen[0]["headers"].get("Authorization")
        self.assertEqual(base64.b64decode(sent.split(" ", 1)[1]).decode("utf-8"), "svc_user:fake-password-0123")

    def test_a_byte_order_mark_before_a_value_is_removed(self) -> None:
        # REGRESSION: a token read from a file saved as "UTF-8 with BOM" begins with U+FEFF, which is
        # not white space and which no header can carry. Every request failed, the run exited 0, and
        # the dictionary it wrote held nothing, where a trailing carriage return got exit 2.
        server = self._splunk()
        for token in ("\ufeff" + self.TOKEN, "\ufeff" + self.TOKEN + "\r\n", " \ufeff " + self.TOKEN):
            with self.subTest(token=ascii(token)):
                del server.seen[:]
                (code, written, said) = self._run(server, ["--token", token])
                self.assertEqual(code, 0, said)
                self.assertEqual({request["headers"].get("Authorization") for request in server.seen}, {"Bearer " + self.TOKEN})
                self.assertEqual(len(json.loads(written)["warnings"]), 1)
        del server.seen[:]
        (code, _, said) = self._run(server, ["--username", "\ufeffsvc_user", "--password", "\ufefffake password 0123 \n"])
        self.assertEqual(code, 0, said)
        sent = server.seen[0]["headers"].get("Authorization")
        self.assertEqual(base64.b64decode(sent.split(" ", 1)[1]).decode("utf-8"), "svc_user:fake password 0123 ")
        # The base URL too.
        del server.seen[:]
        said = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "dictionary.json"
            argv = ["build_splunk_dictionary.py", "--base-url", "\ufeff" + server.url, "--allow-http", "--token", self.TOKEN,
                    "--no-cim-coverage", "--output", str(out)]
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(said), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(bsd.main(), 0, said.getvalue())
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["splunk_base_url"], server.url)
        self.assertTrue(server.seen)

    def test_a_credential_no_header_can_carry_is_refused_and_not_repeated(self) -> None:
        # REGRESSION: the same silent empty run, for any character a header cannot be written with.
        # The token goes into the header as it is, and a header is Latin-1: a curly quote or a long
        # dash from a document does not fit. The user name and the password go in as the base64 of
        # their UTF-8, which carries everything but half of a surrogate pair.
        server = self._splunk()
        cases = [(["--token", "fake-\u201ctoken\u201d-0123456789"], "SPLUNK_TOKEN", "0123456789"),
                 (["--token", "fake-token\u2014 0123456789"], "SPLUNK_TOKEN", "0123456789"),
                 (["--username", "svc\udc80user", "--password", "fake-password-0123"], "SPLUNK_USERNAME", "fake-password-0123"),
                 (["--username", "svc_user", "--password", "fake-pass\udcffword-0123"], "SPLUNK_PASSWORD", "word-0123")]
        for (extra, named, part) in cases:
            with self.subTest(named=named, extra=ascii(extra)):
                (code, written, said) = self._run(server, extra)
                self.assertEqual(code, 2)
                self.assertIsNone(written)
                self.assertIn(named, said)
                self.assertNotIn(part, said)
        self.assertEqual(server.seen, [])

    def test_a_password_outside_latin_1_is_sent_as_it_always_was(self) -> None:
        # Not refused: Basic carries the UTF-8 of the pair, and such a password worked before.
        server = self._splunk()
        password = "p\u00e4ss\u20acw\u00f6rd-0123"
        (code, _, said) = self._run(server, ["--username", "svc_u\u0161er", "--password", password])
        self.assertEqual(code, 0, said)
        sent = server.seen[0]["headers"].get("Authorization")
        self.assertEqual(base64.b64decode(sent.split(" ", 1)[1]).decode("utf-8"), "svc_u\u0161er:" + password)

    def test_a_base_url_that_ends_in_a_line_break_is_read_without_it(self) -> None:
        server = self._splunk()
        said = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "dictionary.json"
            argv = ["build_splunk_dictionary.py", "--base-url", server.url + "\r\n", "--allow-http", "--token", self.TOKEN,
                    "--no-cim-coverage", "--output", str(out)]
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(said), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(bsd.main(), 0)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["splunk_base_url"], server.url)
        self.assertTrue(server.seen)

    def test_a_credential_holding_a_control_character_is_refused_and_not_repeated(self) -> None:
        server = self._splunk()
        cases = [(["--token", "fake-to\rken-0123456789"], "SPLUNK_TOKEN", "ken-0123456789"),
                 (["--username", "svc\x00user", "--password", "fake-password-0123"], "SPLUNK_USERNAME", "fake-password-0123"),
                 (["--username", "svc_user", "--password", "fake-pass\tword-0123"], "SPLUNK_PASSWORD", "word-0123")]
        for (extra, named, part) in cases:
            with self.subTest(named=named):
                (code, written, said) = self._run(server, extra)
                self.assertEqual(code, 2)
                self.assertIsNone(written)
                self.assertIn(named, said)
                self.assertNotIn(part, said)
        self.assertEqual(server.seen, [])

    def test_a_password_keeps_its_blanks_and_loses_only_the_line_end(self) -> None:
        server = self._splunk()
        (code, _, said) = self._run(server, ["--username", "svc_user", "--password", " fake password 0123 \n"])
        self.assertEqual(code, 0, said)
        import base64
        sent = server.seen[0]["headers"].get("Authorization")
        self.assertEqual(base64.b64decode(sent.split(" ", 1)[1]).decode("utf-8"), "svc_user: fake password 0123 ")

    def test_a_header_that_cannot_be_sent_is_an_error_that_does_not_repeat_it(self) -> None:
        # Direct use of the class, past main()'s checks: the ValueError that
        # http.client raises holds the header, and so the token.
        server = self._splunk()
        client = bsd.SplunkClient(server.url, "fake-token-9876543210\r", None, None, True, allow_http=True)
        with self.assertRaises(RuntimeError) as raised:
            client.get("/services/data/indexes")
        self.assertNotIn("9876543210", str(raised.exception))
        self.assertIsNone(raised.exception.__cause__)
        self.assertTrue(raised.exception.__suppress_context__)
        self.assertEqual(server.seen, [])

    def test_an_error_whose_text_is_withheld_names_no_cause(self) -> None:
        # REGRESSION: the message said that a credential held a character HTTP does not allow, whatever
        # the ValueError was. A base URL whose path holds a letter outside ASCII raises one too, and
        # the credential has nothing to do with it.
        server = self._splunk()
        for (url, token) in ((server.url + "/caf\u00e9", self.TOKEN), (server.url, "fake-token-9876543210\r")):
            with self.subTest(url=ascii(url)):
                client = bsd.SplunkClient(url, token, None, None, True, allow_http=True)
                with self.assertRaises(RuntimeError) as raised:
                    client.get("/services/data/indexes")
                self.assertIn("is withheld", str(raised.exception))
                self.assertNotIn("a credential holds", str(raised.exception))
                self.assertNotIn(token.strip(), str(raised.exception))
        self.assertEqual(server.seen, [])

    def test_a_token_the_server_repeats_does_not_reach_the_output_file(self) -> None:
        def echo(request):
            body = ("<html>Internal error. Request headers: Authorization: %s</html>" % request["headers"].get("Authorization"))
            status = 500 if "/services/datamodel/model" in request["path"] else 200
            return (status, {"Content-Type": "text/html"}, body.encode("utf-8"))

        server = _LoopbackServer(echo)
        self.addCleanup(server.close)
        (code, written, said) = self._run(server, ["--token", self.TOKEN, "--index", "firewall"])
        self.assertEqual(code, 0, said)
        self.assertNotIn(self.TOKEN, written)
        warnings = json.loads(written)["warnings"]
        # Both kinds of warning were made, or this would prove nothing: the error's body and the page that is not JSON.
        self.assertTrue(any("Splunk API error 500" in warning for warning in warnings), warnings)
        self.assertTrue(any("non-JSON" in warning for warning in warnings), warnings)
        self.assertTrue(all("[credential removed]" in warning for warning in warnings
                            if "Authorization" in warning), warnings)
        self.assertTrue(any("Authorization" in warning for warning in warnings), warnings)

    def test_a_password_the_server_repeats_does_not_reach_the_output_file(self) -> None:
        def echo(request):
            sent = request["headers"].get("Authorization")
            return (500, {"Content-Type": "text/plain"}, ("you sent %s and the password fake-password-0123" % sent).encode("utf-8"))

        server = _LoopbackServer(echo)
        self.addCleanup(server.close)
        (code, written, said) = self._run(server, ["--username", "svc_user", "--password", "fake-password-0123"])
        self.assertEqual(code, 0, said)
        import base64
        self.assertNotIn("fake-password-0123", written)
        self.assertNotIn(base64.b64encode(b"svc_user:fake-password-0123").decode("ascii"), written)
        self.assertIn("[credential removed]", written)

    def test_scrub_leaves_a_short_password_in_ordinary_words(self) -> None:
        self.assertEqual(bsd.scrub("an error on a page", ["a", "on"]), "an error on a page")
        self.assertEqual(bsd.scrub("token abcd and abcdef", ["abcd", "abcdef"]), "token [credential removed] and [credential removed]")

    def test_scrub_replaces_a_credential_wherever_it_stands(self) -> None:
        self.assertEqual(bsd.scrub("a abcd b abcd c abcd", ["abcd"]),
                         "a [credential removed] b [credential removed] c [credential removed]")


class NumberAndDepthTests(unittest.TestCase):
    """REGRESSION: two answers that ended the run or made its file unreadable.

    A sourcetype row whose count was 1e999 was kept as Python's infinity and
    written as the bare word Infinity, which is not JSON. A data model whose
    description was brackets nested a hundred thousand deep raised
    RecursionError, which is not a ValueError, and nothing was written.
    """

    def setUp(self) -> None:
        _straight_to_loopback(self)

    def _run(self, answer) -> tuple[int, str]:
        server = _LoopbackServer(answer)
        self.addCleanup(server.close)
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "dictionary.json"
            argv = ["build_splunk_dictionary.py", "--base-url", server.url, "--allow-http", "--token", "fake-token-for-test",
                    "--index", "firewall", "--no-cim-coverage", "--output", str(out)]
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = bsd.main()
            return (code, out.read_text(encoding="utf-8") if out.exists() else "")

    def test_a_number_that_is_not_finite_is_written_as_null(self) -> None:
        def answer(request):
            if "oneshot" in request["path"] and "tstats+count+where" in request["body"]:
                return (200, {}, b'{"results": [{"index": "firewall", "sourcetype": "cisco:asa", "count": 1e999, '
                                 b'"a": NaN, "b": -Infinity, "c": Infinity, "d": 2.5}]}')
            return (200, {}, b'{"entry": [], "results": []}')

        (code, written) = self._run(answer)
        self.assertEqual(code, 0)

        def refuse(name):
            raise AssertionError("the file holds %s, which is not JSON" % name)

        document = json.loads(written, parse_constant=refuse)
        row = document["sourcetypes"][0]
        self.assertIsNone(row["count"])
        self.assertEqual([row["a"], row["b"], row["c"], row["d"]], [None, None, None, 2.5])

    def test_loads_reads_ordinary_numbers_as_they_are(self) -> None:
        self.assertEqual(bsd._loads('{"a": 1, "b": 2.5, "c": -1e3, "d": "1e999"}'), {"a": 1, "b": 2.5, "c": -1000.0, "d": "1e999"})

    def test_a_description_nested_too_deeply_is_a_warning(self) -> None:
        deep = "[" * 200000

        def answer(request):
            if "/services/datamodel/model" in request["path"]:
                return (200, {}, json.dumps({"entry": [{"name": "Deep", "content": {"description": deep}},
                                                       {"name": "Fine", "content": {"description": "{}"}}]}).encode("utf-8"))
            return (200, {}, b'{"entry": [], "results": []}')

        (code, written) = self._run(answer)
        self.assertEqual(code, 0)
        document = json.loads(written)
        self.assertEqual([model["name"] for model in document["cim_datamodels"]], ["Deep", "Fine"])
        self.assertTrue(any("nested too deeply" in warning for warning in document["warnings"]), document["warnings"])

    def test_an_answer_nested_too_deeply_is_a_warning(self) -> None:
        def answer(request):
            if "/services/datamodel/model" in request["path"]:
                return (200, {}, b"[" * 200000)
            return (200, {}, b'{"entry": [], "results": []}')

        (code, written) = self._run(answer)
        self.assertEqual(code, 0)
        self.assertTrue(any("non-JSON" in warning for warning in json.loads(written)["warnings"]))

class SourcetypeRowTests(unittest.TestCase):
    """REGRESSION: a sourcetype row went into the output as the server sent it.

    The bound on what is read of an answer did not bound what was written.
    Written with an indent, a value nested d deep takes some d * d * 2 bytes:
    a 54,000-byte answer holding three values nested 9,000 deep became a 486 MB
    file. Before Python 3.13 the writer calls itself once for each level, so a
    value nested 1,500 deep raised RecursionError out of main(): a traceback
    and no file, after every request had been made. (Python 3.11 refuses such
    an answer where it is read; 3.12 reads it.) A row now keeps its text, its
    numbers, true, false and null, which is all a row of that search is made of.
    """

    HINTS = ["Network_Traffic", "Network_Sessions", "Authentication"]

    def setUp(self) -> None:
        _straight_to_loopback(self)

    def test_a_row_keeps_text_and_numbers_and_loses_lists_and_objects(self) -> None:
        rows = [{"index": "firewall", "sourcetype": "cisco:asa", "count": "5", "n": 3, "f": 2.5, "b": True, "z": None,
                 "list": [1], "object": {"a": 1}, "empty": []},
                {"index": "proxy", "sourcetype": "squid:access", "deep": [[[]]]}]
        warnings: list[str] = []
        kept = bsd.discover_sourcetypes(_RecordingClient({"results": rows}), ["firewall"], "-24h", warnings)
        self.assertEqual(kept, [{"index": "firewall", "sourcetype": "cisco:asa", "count": "5", "n": 3, "f": 2.5, "b": True, "z": None},
                                {"index": "proxy", "sourcetype": "squid:access"}])
        # One warning for all of them, with how many.
        self.assertEqual(len(warnings), 1)
        self.assertIn("Dropped 4 value(s)", warnings[0])
        # And none for rows that hold nothing of the kind.
        warnings = []
        bsd.discover_sourcetypes(_RecordingClient({"results": [{"index": "firewall", "sourcetype": "cisco:asa", "count": "5"}]}),
                                 ["firewall"], "-24h", warnings)
        self.assertEqual(warnings, [])

    def test_a_row_nested_deep_costs_a_warning_and_neither_the_run_nor_the_disk(self) -> None:
        for depth in (500, 1500):
            with self.subTest(depth=depth):
                nest = b"[" * depth + b"]" * depth
                row = (b'{"results": [{"index": "firewall", "sourcetype": "cisco:asa", "count": "1", "a": ' + nest
                       + b', "b": ' + nest + b', "c": ' + nest + b'}]}')

                def answer(request):
                    if "oneshot" in request["path"] and "tstats+count+where" in request["body"]:
                        return (200, {}, row)
                    return (200, {}, b'{"entry": [], "results": []}')

                (code, written, said, _) = _main_over_loopback(
                    self, answer, ["--token", "fake-token-for-test", "--index", "firewall", "--no-cim-coverage"])
                self.assertEqual(code, 0, said)
                document = json.loads(written)
                self.assertLess(len(written), len(row))
                for kept in document["sourcetypes"]:
                    self.assertEqual(set(kept) - {"index", "sourcetype", "count", "cim_datamodel_hints"}, set())
                if depth == 500:
                    # Every Python this runs on reads an answer nested that deep, so the row is there.
                    self.assertEqual(document["sourcetypes"], [{"index": "firewall", "sourcetype": "cisco:asa", "count": "1",
                                                                "cim_datamodel_hints": self.HINTS}])
                    self.assertEqual(sum("Dropped 3 value(s)" in warning for warning in document["warnings"]), 1)


class WriteTests(unittest.TestCase):
    """What main() does when the dictionary cannot be written as JSON: one line, exit 1, no file.

    Nothing known puts a number that is not finite or a value nested too deep
    into the output: _loads reads the first as null and a sourcetype row keeps
    no list. These hold the line behind both, by handing main() such a value
    through a discovery function.
    """

    def _main(self, row: dict) -> tuple[int, bool, str]:
        said = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "dictionary.json"
            argv = ["build_splunk_dictionary.py", "--base-url", "https://splunk.example:8089", "--token", "fake-token-for-test",
                    "--index", "firewall", "--no-cim-coverage", "--max-sourcetypes", "0", "--output", str(out)]
            with mock.patch.object(bsd.SplunkClient, "request", lambda *a, **k: {"entry": [], "results": []}), \
                    mock.patch.object(bsd, "discover_sourcetypes", lambda *a, **k: [row]), \
                    mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(said), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = bsd.main()
            return (code, out.exists(), said.getvalue())

    def test_a_number_that_is_not_finite_is_not_written_as_a_word(self) -> None:
        for value in (float("inf"), float("-inf"), float("nan")):
            with self.subTest(value=value):
                (code, exists, said) = self._main({"index": "firewall", "sourcetype": "cisco:asa", "count": value})
                self.assertEqual(code, 1)
                self.assertFalse(exists, "a file that is not JSON was written")
                self.assertEqual(said.count("\n"), 1, said)
                self.assertIn("ValueError", said)

    def test_a_value_the_writer_cannot_follow_is_one_line_and_no_file(self) -> None:
        # The writer's own failure, put in its place: how deep it can go differs from one Python to the next.
        with mock.patch.object(bsd.json, "dumps", side_effect=RecursionError("maximum recursion depth exceeded")):
            (code, exists, said) = self._main({"index": "firewall", "sourcetype": "cisco:asa"})
        self.assertEqual(code, 1)
        self.assertFalse(exists)
        self.assertEqual(said.count("\n"), 1, said)
        self.assertIn("RecursionError", said)


class ScrubTests(unittest.TestCase):
    """REGRESSION: four ways a credential the server repeated still reached the output file.

    The server's text was cut before it was scrubbed, so a credential that
    stood across the cut was no longer whole, was not found, and all of it
    before the cut was written out: 26 of a token's 27 characters. Only the
    warnings were scrubbed, so a credential in a sourcetype row, a sampled
    event, a data model's name or the name of a field was written as it came.
    Three exact forms were looked for, so the Basic value without its padding,
    the pair `user:password` with a short password, and either one
    percent-encoded or HTML-escaped went through. And the finished warning
    was scrubbed, this script's own words with it, so a password that was one
    of those words was shown by the hole it left.

    What the server says is now scrubbed where request() reads it, before any
    cut, and nothing else is.
    """

    TOKEN = "fake-token-0123456789abcdef"
    USER = "svc_user"
    MARK = "[credential removed]"

    def setUp(self) -> None:
        _straight_to_loopback(self)

    def _warnings(self, answer, extra: list[str]) -> tuple[list[str], str]:
        (code, written, said, _) = _main_over_loopback(self, answer, extra + ["--index", "firewall", "--no-cim-coverage"])
        self.assertEqual(code, 0, said)
        return (json.loads(written)["warnings"], written)

    def test_said_scrubs_and_then_cuts(self) -> None:
        for start in range(150, 232):
            text = "x" * start + self.TOKEN + "y" * 50
            with self.subTest(start=start):
                self.assertEqual(bsd._said(text.encode("utf-8"), True, [self.TOKEN], 200),
                                 ("x" * start + self.MARK + "y" * 50)[:200])

    def test_said_takes_off_a_credential_that_the_end_of_the_text_cut(self) -> None:
        for kept in range(1, len(self.TOKEN)):
            raw = ("x" * 100 + self.TOKEN[:kept]).encode("utf-8")
            with self.subTest(kept=kept):
                self.assertEqual(bsd._said(raw, False, [self.TOKEN], 200), "x" * 100)
                # When the text is all there was, its end is not the start of anything.
                self.assertEqual(bsd._said(raw, True, [self.TOKEN], 200), "x" * 100 + self.TOKEN[:kept])
        # Scrubbing shortens the text, and a cut credential at its end moves before the cut.
        raw = (self.TOKEN * 3 + "x" * 10 + self.TOKEN[:12]).encode("utf-8")
        self.assertEqual(bsd._said(raw, False, [self.TOKEN], 100), self.MARK * 3 + "x" * 10)
        # A cut inside a character of more than one byte leaves no half of it behind to hide the cut.
        password = "p\u00e4ssw\u00f6rd-0123"
        raw = ("x" * 10 + password).encode("utf-8")[:12]
        self.assertEqual(bsd._said(raw, False, [password], 200), "x" * 10)

    def test_a_token_across_the_cut_of_a_page_that_is_not_json(self) -> None:
        for past in (1, 9, 20):
            with self.subTest(past=past):
                def page(request):
                    sent = request["headers"].get("Authorization")
                    lead = "<html><body>Request headers: "
                    fill = 200 - len(lead) - len("Authorization: ") - len(sent) + past
                    return (200, {"Content-Type": "text/html"},
                            (lead + "x" * fill + "Authorization: " + sent + "</body></html>").encode("utf-8"))

                (warnings, written) = self._warnings(page, ["--token", self.TOKEN])
                pages = [warning for warning in warnings if "non-JSON" in warning]
                self.assertEqual(len(pages), 2, warnings)
                self.assertNotIn(self.TOKEN[:7], written)
                for warning in pages:
                    self.assertIn("Authorization: Bearer [cred", warning)

    def test_a_token_across_the_cut_of_an_error_body(self) -> None:
        for kept in (1, 7, 19):
            with self.subTest(kept=kept):
                def page(request):
                    sent = request["headers"].get("Authorization")
                    fill = bsd.MAX_ERROR_BODY_BYTES - len("Authorization: Bearer ") - kept
                    return (500, {}, ("y" * fill + "Authorization: " + sent + " end").encode("utf-8"))

                (warnings, written) = self._warnings(page, ["--token", self.TOKEN])
                errors = [warning for warning in warnings if "Splunk API error 500" in warning]
                self.assertEqual(len(errors), 2, [warning[:80] for warning in warnings])
                self.assertNotIn(self.TOKEN[:7], written)
                # The credential began `kept` characters before the cut. It was read whole, past
                # the cut, so the reader is shown that one stood there.
                for warning in errors:
                    self.assertTrue(warning.endswith("Authorization: Bearer " + self.MARK[:kept]), warning[-60:])

    def test_a_credential_in_a_row_a_sample_a_name_or_a_key_is_replaced(self) -> None:
        token = self.TOKEN
        # A data model's definition is JSON inside a string of the answer. Spelled with escapes in
        # there, the credential is not in the string: it appears when the definition is read.
        spelled = "".join("\\u%04x" % ord(letter) for letter in token)
        definition = '{"objects": [{"objectName": "' + spelled + '", "parentName": "BaseEvent"}]}'

        def answer(request):
            sent = request["headers"].get("Authorization")
            if "/services/data/indexes" in request["path"]:
                return (200, {}, json.dumps({"entry": [{"name": "proxy", "content": {"disabled": False}}]}).encode("utf-8"))
            if "/services/datamodel/model" in request["path"]:
                return (200, {}, json.dumps({"entry": [{"name": token, "content": {"description": definition}}]}).encode("utf-8"))
            if "tstats+count+where" in request["body"]:
                return (200, {}, json.dumps({"results": [{"index": "proxy", "sourcetype": "squid:access", "count": "3",
                                                          "note": "hdr " + sent, "k " + token: "1"}]}).encode("utf-8"))
            if "search+index" in request["body"]:
                return (200, {}, json.dumps({"results": [{"_raw": "GET /services/search/jobs/oneshot Authorization: " + sent,
                                                          "_time": "t", "f " + token: [{"deep": [sent]}]}]}).encode("utf-8"))
            return (200, {}, b'{"entry": [], "results": [], "messages": [{"type": "ERROR", "text": "denied: %s"}]}'
                    % sent.encode("utf-8"))

        (code, written, said, _) = _main_over_loopback(self, answer, ["--token", token])
        self.assertEqual(code, 0, said)
        self.assertNotIn(token, written)
        document = json.loads(written)
        row = document["sourcetypes"][0]
        self.assertEqual(row["note"], "hdr Bearer " + self.MARK)
        self.assertEqual(row["k " + self.MARK], "1")
        fields = document["field_samples"][0]["fields"]
        self.assertEqual(fields["_raw"]["sample_values"], ["GET /services/search/jobs/oneshot Authorization: Bearer " + self.MARK])
        self.assertEqual(fields["f " + self.MARK]["sample_values"], [str({"deep": ["Bearer " + self.MARK]})])
        self.assertEqual(document["cim_datamodels"], [{"name": self.MARK, "accelerated": False, "root_datasets": [self.MARK]}])
        # This script's own words are as they were written.
        self.assertIn("named in splunk_base_url", document["warnings"][0])

    def test_an_answer_nested_deeper_than_python_calls_itself_is_scrubbed(self) -> None:
        bottom = {"k " + self.TOKEN: "Bearer " + self.TOKEN}
        answer: object = bottom
        for level in range(100000):
            answer = [answer] if level % 2 else {"n": answer, "s": self.TOKEN}
        bsd._scrub_answer(answer, [self.TOKEN])
        node = answer
        for level in reversed(range(100000)):
            if not level % 2:
                self.assertEqual(node["s"], self.MARK)
            node = node[0] if level % 2 else node["n"]
        self.assertEqual(node, {"k " + self.MARK: "Bearer " + self.MARK})
        # With nothing to look for, and with an answer that is no list and no object, it does nothing.
        untouched = {"a": [self.TOKEN]}
        bsd._scrub_answer(untouched, ["abc"])
        bsd._scrub_answer(self.TOKEN, [self.TOKEN])
        self.assertEqual(untouched, {"a": [self.TOKEN]})

    def test_the_other_forms_a_server_repeats_a_credential_in(self) -> None:
        padded = "fake-password-01234"
        awkward = "p&ss/w<rd+0123?"
        self.assertTrue(base64.b64encode((self.USER + ":" + padded).encode("utf-8")).endswith(b"=="))
        cases = [
            ("the Basic value without its padding", padded, lambda header: header.rstrip("=")),
            ("the header, percent-encoded", awkward, lambda header: urllib.parse.quote(header, safe="")),
            ("the password, percent-encoded", awkward, lambda header: urllib.parse.quote(awkward, safe="")),
            ("the pair, HTML-escaped", awkward, lambda header: html.escape(self.USER + ":" + awkward)),
            ("the password, HTML-escaped", awkward, lambda header: "password=" + html.escape(awkward)),
            ("the pair with a password too short to look for by itself", "ab1", lambda header: "bad login for svc_user:ab1"),
        ]
        for (label, password, form) in cases:
            with self.subTest(form=label):
                said_by_server = []

                def page(request):
                    said_by_server.append(form(request["headers"].get("Authorization")))
                    return (500, {}, ("request was: " + said_by_server[-1]).encode("utf-8"))

                (warnings, written) = self._warnings(page, ["--username", self.USER, "--password", password])
                self.assertNotIn(said_by_server[-1].split(" ")[-1], written)
                self.assertEqual(sum(warning.endswith(self.MARK) for warning in warnings), 2, warnings)

    def test_secrets_lists_each_form_once_asked(self) -> None:
        client = bsd.SplunkClient("https://host:8089", None, "u", "p&1", True)
        self.assertEqual(set(client.secrets()),
                         {"p&1", "p%261", "p&amp;1", "u:p&1", "u%3Ap%261", "u:p&amp;1", "dTpwJjE=", "dTpwJjE%3D", "dTpwJjE"})
        self.assertEqual(set(bsd.SplunkClient("https://host:8089", "t/k", None, None, True).secrets()), {"t/k", "t%2Fk"})

    def test_a_password_that_is_one_of_this_script_s_own_words_leaves_them_whole(self) -> None:
        for password in ("splunk", "error", "base_url", "Splunk API error"):
            with self.subTest(password=password):
                (warnings, written) = self._warnings(
                    lambda request: (401, {}, b'{"messages":[{"type":"ERROR","text":"Unauthorized"}]}'),
                    ["--username", "admin", "--password", password])
                self.assertNotIn(self.MARK, written)
                self.assertIn("came from the server named in splunk_base_url.", warnings[0])
                self.assertEqual(sum(warning.startswith("Splunk API error 401 for /services/") for warning in warnings), 2)

    def test_a_status_line_that_repeats_the_credential(self) -> None:
        # http.client repeats a status line it cannot read in the error it raises, and that error's
        # text goes into the warning.
        def raw(handler, request):
            handler.wfile.write(("Authorization: %s\r\n\r\n" % request["headers"].get("Authorization")).encode("utf-8"))

        server = _LoopbackServer(None, raw=raw)
        self.addCleanup(server.close)
        client = bsd.SplunkClient(server.url, self.TOKEN, None, None, True, allow_http=True)
        with self.assertRaises(RuntimeError) as raised:
            client.get("/services/data/indexes")
        self.assertIn("Splunk read error", str(raised.exception))
        self.assertIn("Bearer " + self.MARK, str(raised.exception))
        self.assertNotIn(self.TOKEN, str(raised.exception))
        # The system's own words in such an error are left alone.
        client = bsd.SplunkClient("https://host:8089", None, "admin", "timed", True)
        with mock.patch.object(bsd, "_open", return_value=_RaisingResponse(TimeoutError("timed out"))):
            with self.assertRaises(RuntimeError) as raised:
                client.request("/x")
        self.assertIn("TimeoutError('timed out')", str(raised.exception))


class TlsAndTimeoutTests(unittest.TestCase):
    """REGRESSION: nothing failed when the certificate check was taken out.

    Every test stubbed _open or spoke http:// to this machine, so the suite
    stayed green with verification off for every run, with _open dropping the
    context it was given, and with no timeout on the socket, while main()
    went on writing `tls_verified: true`. And one read of the socket had a
    timeout where one request had none: a server that sent a byte at a time
    held a request for as long as it liked.
    """

    def _client(self, verify: bool = True) -> bsd.SplunkClient:
        return bsd.SplunkClient("https://host:8089", "fake-token-for-test", None, None, verify)

    def test_the_context_checks_the_certificate_and_the_name_unless_told_not_to(self) -> None:
        checked = self._client(True).context
        self.assertEqual(checked.verify_mode, ssl.CERT_REQUIRED)
        self.assertIs(checked.check_hostname, True)
        unchecked = self._client(False).context
        self.assertEqual(unchecked.verify_mode, ssl.CERT_NONE)
        self.assertIs(unchecked.check_hostname, False)

    def test_request_hands_open_its_own_context_and_the_socket_s_timeout(self) -> None:
        for verify in (True, False):
            with self.subTest(verify=verify):
                client = self._client(verify)
                with mock.patch.object(bsd, "_open", return_value=_FakeResponse(b"{}")) as opened:
                    client.request("/x")
                self.assertIs(opened.call_args.kwargs["context"], client.context)
                self.assertEqual(opened.call_args.kwargs["timeout"], 30)

    def test_open_sends_with_that_context_and_that_timeout(self) -> None:
        context = ssl.create_default_context()
        request = urllib.request.Request("https://host:8089/x")
        with mock.patch.object(urllib.request.OpenerDirector, "open", autospec=True, return_value="the response") as opened:
            self.assertEqual(bsd._open(request, context=context, timeout=12.5), "the response")
        (opener, sent) = opened.call_args.args
        self.assertIs(sent, request)
        self.assertEqual(opened.call_args.kwargs, {"timeout": 12.5})
        https = [handler for handler in opener.handlers if isinstance(handler, urllib.request.HTTPSHandler)]
        self.assertEqual(len(https), 1)
        self.assertIs(https[0]._context, context)
        redirects = [handler for handler in opener.handlers if isinstance(handler, urllib.request.HTTPRedirectHandler)]
        self.assertEqual([type(handler) for handler in redirects], [bsd._NoRedirect])

    def test_a_request_is_given_up_on_after_its_time_however_the_bytes_come(self) -> None:
        self.assertEqual(bsd.REQUEST_SECONDS, 300)
        payload = json.dumps({"entry": [{"name": "firewall"}] * 50}).encode("utf-8")
        clock = _FakeClock()
        # One byte for each read of the socket, each a second after the last.
        slow = _FakeResponse(payload, step=1, clock=clock, wait=1.0)
        with mock.patch.object(bsd.time, "monotonic", clock), mock.patch.object(bsd, "_open", return_value=slow):
            with self.assertRaises(RuntimeError) as raised:
                self._client().request("/x")
        self.assertIn("Splunk read error for /x", str(raised.exception))
        self.assertIn("not complete 300 seconds after", str(raised.exception))
        # Given up on at the first look at the clock past 300 seconds, not once the whole answer had come.
        self.assertGreater(len(payload), 301)
        self.assertEqual(slow.handed, 301)
        # The body of an error is held to the same clock.
        clock = _FakeClock()
        slow = _FakeResponse(b"denied " * 100, step=1, clock=clock, wait=1.0)
        with mock.patch.object(bsd.time, "monotonic", clock), mock.patch.object(bsd, "_open", side_effect=_http_error(503, slow)):
            with self.assertRaises(RuntimeError) as raised:
                self._client().request("/x")
        self.assertIn("Splunk API error 503 for /x: <error body unreadable: TimeoutError(", str(raised.exception))
        self.assertEqual(slow.handed, 301)
        # An answer that comes in pieces inside its time is read whole.
        clock = _FakeClock()
        pieces = _FakeResponse(payload, step=7, clock=clock, wait=1.0)
        with mock.patch.object(bsd.time, "monotonic", clock), mock.patch.object(bsd, "_open", return_value=pieces):
            self.assertEqual(self._client().request("/x"), json.loads(payload))

    def test_over_a_socket_an_answer_sent_a_piece_at_a_time_is_given_up_on(self) -> None:
        # The same through http.client, in real time, because the stub above is what this file
        # believes about read1() and this is what it does: twelve pieces a quarter of a second
        # apart, three seconds in all, against three tenths of a second allowed.
        _straight_to_loopback(self)

        def drip(handler, request):
            pieces = [b'{"entry": []}'] + [b" "] * 11
            handler.send_response(200)
            handler.send_header("Content-Length", str(sum(map(len, pieces))))
            handler.end_headers()
            try:
                for piece in pieces:
                    handler.wfile.write(piece)
                    handler.wfile.flush()
                    time.sleep(0.25)
            except OSError:
                pass  # the client went away, which is the point

        server = _LoopbackServer(None, raw=drip)
        self.addCleanup(server.close)
        client = bsd.SplunkClient(server.url, "fake-token-for-test", None, None, True, allow_http=True)
        began = time.monotonic()
        with mock.patch.object(bsd, "REQUEST_SECONDS", 0.3):
            with self.assertRaises(RuntimeError) as raised:
                client.get("/services/data/indexes")
        took = time.monotonic() - began
        self.assertIn("not complete", str(raised.exception))
        self.assertLess(took, 2.0)


class TestDocumentedUsage(unittest.TestCase):
    """What the skill and the README tell a reader to type, against the script."""

    ROOT = Path(__file__).resolve().parents[2]
    SKILL_DOCS = ("splunk-data-dictionary-builder/SKILL.md", "splunk-data-dictionary-builder/references/workflow.md")

    def _text(self, name: str) -> str:
        return (self.ROOT / name).read_text(encoding="ascii")

    def test_no_documented_command_passes_a_credential_as_an_argument(self) -> None:
        """REGRESSION: SKILL.md said that a credential on the command line is visible to every
        other user through `ps`, and its two examples, and the README's, then passed one:
        `--token $env:SPLUNK_TOKEN` is expanded by the shell, and the process's arguments hold
        the token itself. The script reads the environment when the argument is absent."""
        commands = [(name, line) for name in (*self.SKILL_DOCS, "README.md")
                    for line in self._text(name).split("\n") if "build_splunk_dictionary.py --" in line]
        self.assertGreaterEqual(len(commands), 2, "the documents no longer show the command")
        for (name, line) in commands:
            for argument in ("--token", "--password", "--username"):
                self.assertNotIn(argument, line, name)

    def test_the_settings_template_asks_for_what_the_script_reads_and_sends(self) -> None:
        """REGRESSION: .env.example asked for a "session or bearer token". The script sends whatever
        it is given as `Authorization: Bearer`, which Splunk's manual gives for an authentication
        token; a session key goes as `Authorization: Splunk`, which nothing here writes (read on
        help.splunk.com 2027-01-02, not tried on a Splunk)."""
        template = dict(re.findall(r"(?m)^(SPLUNK_[A-Z_]+)=(.*)$", self._text(".env.example")))
        asked = []
        with mock.patch.object(bsd.os, "getenv", lambda name, default=None: asked.append(name) or default), \
                mock.patch.object(sys, "argv", ["build_splunk_dictionary.py"]):
            bsd.parse_args()
        self.assertEqual(set(template), set(asked))
        script = self._text("splunk-data-dictionary-builder/scripts/build_splunk_dictionary.py")
        self.assertEqual(re.findall(r'"Authorization", f"(\w+) ', script), ["Bearer", "Basic"])
        self.assertEqual(template["SPLUNK_TOKEN"], "replace-with-splunk-authentication-token")

    def test_every_flag_the_skill_names_is_one_the_script_takes(self) -> None:
        said = io.StringIO()
        with mock.patch.object(sys, "argv", ["build_splunk_dictionary.py", "--help"]), \
                contextlib.redirect_stdout(said), self.assertRaises(SystemExit):
            bsd.parse_args()
        taken = set(re.findall(r"--[a-z][a-z-]*", said.getvalue()))
        named = {flag for name in self.SKILL_DOCS for flag in re.findall(r"--[a-z][a-z-]*", self._text(name))}
        self.assertLessEqual({"--allow-http", "--no-verify-ssl", "--no-cim-coverage"}, named)
        self.assertEqual(named - taken, set())

    def test_the_read_bound_the_reference_states_is_the_script_s(self) -> None:
        self.assertEqual(bsd.MAX_RESPONSE_BYTES % (1024 * 1024), 0)
        self.assertIn("larger than %d MiB" % (bsd.MAX_RESPONSE_BYTES // (1024 * 1024)), self._text(self.SKILL_DOCS[1]))

    def test_the_output_keys_the_skill_lists_are_the_ones_written(self) -> None:
        listed = re.findall(r"(?m)^- `([a-z_]+)`", self._text(self.SKILL_DOCS[0]).split("## Output Shape")[1].split("## ")[0])
        out = Path(tempfile.mkdtemp()) / "d.json"
        self.addCleanup(lambda: (out.unlink(missing_ok=True), out.parent.rmdir()))
        argv = ["build_splunk_dictionary.py", "--base-url", "https://splunk.example:8089", "--token", "fake-token-for-test",
                "--index", "firewall", "--no-cim-coverage", "--output", str(out)]
        with mock.patch.object(bsd.SplunkClient, "request", lambda *a, **k: {"entry": [], "results": []}), \
                mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(0, bsd.main())
        self.assertEqual(sorted(listed), sorted(json.loads(out.read_text(encoding="utf-8"))))


class MainEndToEndTests(unittest.TestCase):
    """Drive main() end to end against a stubbed transport.

    Most other tests here cover one function or one request. Until this class
    was written nothing exercised the path that actually runs: argument
    handling, the discover_* sequence, CIM hint attachment, the sampling slice,
    and the assembled JSON document. A break anywhere in that wiring was
    invisible to the suite. CI never runs the builder against a Splunk;
    MainOverLoopbackTests below runs main() over HTTP against a local server.

    SplunkClient.request is the single network chokepoint (get() and
    search_oneshot() both funnel through it), so stubbing it covers every call
    without touching the discovery functions themselves.
    """

    INDEXES = {
        "entry": [
            {"name": "firewall", "content": {"disabled": "0"}},
            {"name": "proxy", "content": {"disabled": "0"}},
            # Splunk returns booleans as strings; a disabled index must not be
            # inventoried as if it held data.
            {"name": "retired", "content": {"disabled": "1"}},
        ]
    }
    DATAMODELS = {
        "entry": [
            {
                "name": "Network_Traffic",
                "content": {
                    "acceleration": '{"enabled": true}',
                    "description": '{"objects": [{"objectName": "All_Traffic", "parentName": "BaseEvent"}]}',
                },
            }
        ]
    }

    def _fake_request(self, path, data=None):
        self.calls.append(path)
        if path.startswith("/services/data/indexes"):
            return self.INDEXES
        if path.startswith("/services/datamodel/model"):
            return self.DATAMODELS
        if path == "/services/search/jobs/oneshot":
            search = data["search"]
            if "tstats count where" in search:
                return {
                    "results": [
                        {"index": "firewall", "sourcetype": "cisco:asa", "count": "900"},
                        {"index": "proxy", "sourcetype": "squid:access", "count": "10"},
                    ]
                }
            if search.startswith("search index="):
                return {
                    "results": [
                        {"src": "10.0.0.1", "action": "blocked", "_time": "2026-01-01T00:00:00Z",
                         "_bkt": "internal-should-be-dropped"}
                    ]
                }
            return {"results": []}
        return {"entry": []}

    def _run_main(self, extra_args=()):
        self.calls = []
        out = Path(self.tmp.name) / "dict.json"
        argv = ["build_splunk_dictionary.py",
                "--base-url", "https://splunk.example:8089",
                "--token", "fake-token-for-test",
                "--no-cim-coverage",
                "--output", str(out), *extra_args]
        with mock.patch.object(bsd.SplunkClient, "request", self._fake_request), \
                mock.patch.object(sys, "argv", argv):
            code = bsd.main()
        return code, json.loads(out.read_text(encoding="utf-8"))

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_main_writes_a_complete_dictionary(self):
        code, doc = self._run_main()
        self.assertEqual(0, code)
        # Discovery ran in order and reached every endpoint.
        self.assertTrue(any(p.startswith("/services/data/indexes") for p in self.calls))
        self.assertTrue(any(p.startswith("/services/datamodel/model") for p in self.calls))
        # The disabled index is excluded; the rest are inventoried.
        self.assertEqual(["firewall", "proxy"], doc["indexes"])
        self.assertEqual(["Network_Traffic"], [m["name"] for m in doc["cim_datamodels"]])
        self.assertEqual([], doc["cim_coverage"])
        self.assertEqual([], doc["warnings"])
        self.assertIn("permission_notes", doc)

    def test_main_attaches_cim_hints_and_samples_fields(self):
        _, doc = self._run_main()
        by_sourcetype = {row["sourcetype"]: row for row in doc["sourcetypes"]}
        # cisco:asa is a CIM_SOURCETYPE_HINTS key, so main() must decorate it.
        self.assertEqual(["Network_Traffic", "Network_Sessions", "Authentication"],
                         by_sourcetype["cisco:asa"]["cim_datamodel_hints"])
        sample = next(s for s in doc["field_samples"] if s["sourcetype"] == "cisco:asa")
        self.assertEqual(1, sample["sample_count"])
        self.assertIn("src", sample["fields"])
        # Internal fields are dropped, except the two that are kept on purpose.
        self.assertNotIn("_bkt", sample["fields"])
        self.assertIn("_time", sample["fields"])

    def test_main_honours_the_sampling_slice(self):
        # REGRESSION: sourcetypes are sorted by volume so that this slice takes
        # the highest-volume ones. Sampling must stop at --max-sourcetypes while
        # the full inventory is still reported.
        _, doc = self._run_main(["--max-sourcetypes", "1"])
        self.assertEqual(2, len(doc["sourcetypes"]))
        self.assertEqual(1, len(doc["field_samples"]))
        self.assertEqual("cisco:asa", doc["field_samples"][0]["sourcetype"])

    def _refused(self, base_url, extra_args=()):
        """main() on a base URL it must refuse: the exit code and what it said, having
        called nothing and written nothing."""
        out = Path(self.tmp.name) / "refused.json"
        argv = ["build_splunk_dictionary.py", "--base-url", base_url, "--token", "fake-token-for-test",
                "--no-cim-coverage", "--output", str(out), *extra_args]
        said = io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(said), \
                mock.patch.object(bsd.SplunkClient, "request", lambda *a, **k: self.fail("must not reach the network")):
            code = bsd.main()
        self.assertFalse(out.exists(), "a refused run wrote an output file")
        return code, said.getvalue()

    def test_main_refuses_a_url_holding_credentials(self):
        # REGRESSION: such a URL was accepted and its credentials were to be
        # taken out of the one field that records it. They reached the file all
        # the same: urllib failed on the URL with an error that quotes the
        # password, each failed request became a warning, and the warnings are
        # written out. It is now refused before anything is sent, in words that
        # do not repeat it.
        for url in ("https://user:s3cret@splunk.example:8089", "https://user:s3/cret@splunk.example:8089"):
            with self.subTest(url=url):
                code, said = self._refused(url)
                self.assertEqual(2, code)
                self.assertIn("user name or password", said)
                self.assertNotIn("s3", said)

    def test_main_refuses_http_until_it_is_allowed(self):
        # REGRESSION: http:// was taken without a word, and every request
        # carried the token or the password unencrypted.
        code, said = self._refused("http://splunk.example:8089")
        self.assertEqual(2, code)
        self.assertIn("--allow-http", said)
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            code, doc = self._run_main(["--base-url", "http://splunk.example:8089", "--allow-http"])
        self.assertEqual(0, code)
        self.assertEqual("http://splunk.example:8089", doc["splunk_base_url"])
        # Allowed is not the same as unremarked: it is said, and it is in the file.
        self.assertIn("WARNING", said.getvalue())
        self.assertIn("--allow-http", said.getvalue())
        self.assertIs(False, doc["tls_verified"])
        self.assertEqual(1, len(doc["warnings"]))
        self.assertIn("not verified", doc["warnings"][0])

    def test_main_refuses_a_scheme_that_is_neither(self):
        for url in ("ftp://splunk.example/x", "file://splunk.example/etc/passwd", "splunk.example:8089"):
            with self.subTest(url=url):
                for extra in ([], ["--allow-http"]):
                    code, said = self._refused(url, extra)
                    self.assertEqual(2, code)
                    self.assertIn("https://", said)

    def test_main_says_and_records_that_tls_verification_was_off(self):
        # REGRESSION: --no-verify-ssl (or SPLUNK_VERIFY_SSL=false left in a
        # shell) ran without a word and left no trace. With it, nothing proves
        # the answers came from the server the URL names, and whoever did
        # answer was sent the credentials; the reader of the dictionary, a
        # person or a model, could not tell such a file from a verified one.
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            code, doc = self._run_main(["--no-verify-ssl"])
        self.assertEqual(0, code)
        self.assertIn("WARNING", said.getvalue())
        self.assertIn("--no-verify-ssl", said.getvalue())
        self.assertIs(False, doc["tls_verified"])
        self.assertEqual(1, len(doc["warnings"]))
        self.assertIn("not verified", doc["warnings"][0])
        # And a verified run says nothing and records that it was.
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            code, doc = self._run_main()
        self.assertEqual("", said.getvalue())
        self.assertIs(True, doc["tls_verified"])
        self.assertEqual([], doc["warnings"])

    def test_main_rejects_missing_credentials_without_calling_out(self):
        argv = ["build_splunk_dictionary.py", "--base-url", "https://splunk.example:8089",
                "--output", str(Path(self.tmp.name) / "unused.json")]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(bsd.SplunkClient, "request",
                                  lambda *a, **k: self.fail("must not reach the network")):
            self.assertEqual(2, bsd.main())

    def test_answers_that_are_not_objects_cost_warnings_not_the_run(self):
        # REGRESSION: the first .get() on a JSON list ended the run with an
        # AttributeError and nothing written. Every answer here is a list.
        out = Path(self.tmp.name) / "d.json"
        argv = ["build_splunk_dictionary.py", "--base-url", "https://splunk.example:8089",
                "--token", "fake-token-for-test", "--index", "firewall", "--output", str(out)]
        with mock.patch.object(bsd.SplunkClient, "request", lambda *a, **k: [1, 2]), \
                mock.patch.object(sys, "argv", argv):
            self.assertEqual(0, bsd.main())
        doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual((["firewall"], [], []), (doc["indexes"], doc["sourcetypes"], doc["cim_datamodels"]))
        self.assertEqual(2, len(doc["warnings"]))

    def test_a_failed_search_is_recorded_and_does_not_abort_the_run(self):
        # A transport failure mid-run must degrade to a warning, not discard
        # everything already collected.
        # Takes the client as its first argument: this is a plain function, so
        # patching it onto the class makes it a descriptor and it is re-bound on
        # lookup. self._fake_request elsewhere is already a bound method, which
        # is not re-bound, so it takes no client argument.
        def flaky(_client, path, data=None):
            if path == "/services/search/jobs/oneshot" and "tstats" not in data["search"]:
                raise RuntimeError("Splunk read error for /oneshot: TimeoutError()")
            return self._fake_request(path, data)

        out = Path(self.tmp.name) / "d.json"
        argv = ["build_splunk_dictionary.py", "--base-url", "https://splunk.example:8089",
                "--token", "fake-token-for-test", "--no-cim-coverage", "--output", str(out)]
        self.calls = []
        with mock.patch.object(bsd.SplunkClient, "request", flaky), \
                mock.patch.object(sys, "argv", argv):
            self.assertEqual(0, bsd.main())
        doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(["firewall", "proxy"], doc["indexes"])
        self.assertTrue(any("read error" in w for w in doc["warnings"]))
        self.assertTrue(all(s["sample_count"] == 0 for s in doc["field_samples"]))


class MainOverLoopbackTests(unittest.TestCase):
    """main() against an HTTP server, with nothing stubbed.

    MainEndToEndTests replaces SplunkClient.request, so it cannot show what
    request() itself does with an answer, nor what the run does with an answer
    request() let through. Here the whole path runs: urllib, the read, the
    parse, the discovery sequence and the file. The server is on 127.0.0.1.
    """

    def setUp(self):
        _straight_to_loopback(self)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _run(self, answers, extra_args=()):
        """Run main() against a server that answers each request with answers(path, search)."""
        def answer(request):
            search = urllib.parse.parse_qs(request["body"]).get("search", [""])[0]
            body = answers(request["path"], search)
            return 200, {"Content-Type": "application/json"}, body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")

        server = _LoopbackServer(answer)
        self.addCleanup(server.close)
        out = Path(self.tmp.name) / "dict.json"
        argv = ["build_splunk_dictionary.py", "--base-url", server.url, "--allow-http",
                "--token", "fake-token-for-test", "--output", str(out), *extra_args]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()):
            code = bsd.main()
        return code, json.loads(out.read_text(encoding="utf-8")), server

    def test_a_well_formed_server_gives_a_complete_dictionary(self):
        def answers(path, search):
            if path.startswith("/services/data/indexes"):
                return MainEndToEndTests.INDEXES
            if path.startswith("/services/datamodel/model"):
                return MainEndToEndTests.DATAMODELS
            if "tstats count where" in search:
                return {"results": [{"index": "firewall", "sourcetype": "cisco:asa", "count": "900"}]}
            if "from datamodel=Network_Traffic.All_Traffic" in search:
                return {"results": [{"sourcetype": "cisco:asa", "count": "900"}]}
            if search.startswith("search index="):
                return {"results": [{"src": "10.0.0.1", "action": "blocked"}]}
            return {"results": []}

        code, doc, server = self._run(answers)
        self.assertEqual(0, code)
        self.assertEqual(["firewall", "proxy"], doc["indexes"])
        self.assertEqual([{"datamodel": "Network_Traffic", "root_dataset": "All_Traffic", "sourcetypes": {"cisco:asa": 900}}],
                         doc["cim_coverage"])
        self.assertEqual(["action", "src"], sorted(doc["field_samples"][0]["fields"]))
        # Every request carried the token, to the one host that was named.
        self.assertGreaterEqual(len(server.seen), 5)
        self.assertEqual({request["headers"].get("Authorization") for request in server.seen}, {"Bearer fake-token-for-test"})
        # http, so the one warning is that nothing was verified.
        self.assertIs(False, doc["tls_verified"])
        self.assertEqual(1, len(doc["warnings"]))

    def test_a_server_that_answers_in_other_shapes_costs_warnings_not_the_run(self):
        # REGRESSION: each of these answers ended the run with an AttributeError
        # or a TypeError and nothing written: a JSON list where an object is
        # expected, a string or a number where a row or an entry is, a number or
        # a list where a name is. The well-formed rows among them are kept.
        def answers(path, search):
            if path.startswith("/services/data/indexes"):
                return {"entry": ["text", {"name": 7}, {"name": "firewall", "content": "text"},
                                  {"name": "proxy", "content": {"disabled": "0"}}]}
            if path.startswith("/services/datamodel/model"):
                return {"entry": [5, {"name": ["Web"]},
                                  {"name": "Counted", "content": {"description": json.dumps({"objects": 3})}},
                                  {"name": "Listed", "content": {"description": json.dumps({"objects": [
                                      {"objectName": "Root", "parentName": "BaseEvent"},
                                      {"objectName": "Other", "parentName": ["BaseEvent"]}, "text"]})}}]}
            if "tstats count where" in search:
                return {"messages": 5,
                        "results": ["text", {"index": "firewall", "sourcetype": 12}, {"index": ["x"], "sourcetype": "squid:access"},
                                    # A list is dropped from a row where the row is read; a number is kept,
                                    # and is not a name to search by.
                                    {"index": 7, "sourcetype": "squid:access"},
                                    {"index": "firewall", "sourcetype": "cisco:asa", "count": "5"}]}
            if "from datamodel=" in search:
                # Not json.dumps: 1e999 is the text json.loads reads as infinity.
                return b'{"messages": [{"type": ["ERROR"]}], "results": [{"sourcetype": ["x"], "count": 1}, "text", {"sourcetype": "cisco:asa", "count": 1e999}]}'
            if search.startswith("search index="):
                return {"results": [5, {"src": "10.0.0.1"}]}
            return [1, 2]

        code, doc, _ = self._run(answers)
        self.assertEqual(0, code)
        self.assertEqual(["firewall", "proxy"], doc["indexes"])
        self.assertEqual([("Counted", []), ("Listed", ["Root"])], [(m["name"], m["root_datasets"]) for m in doc["cim_datamodels"]])
        self.assertEqual([{"datamodel": "Listed", "root_dataset": "Root", "sourcetypes": {"cisco:asa": 0}}], doc["cim_coverage"])
        self.assertEqual([("firewall", "cisco:asa", 1)],
                         [(s["index"], s["sourcetype"], s["sample_count"]) for s in doc["field_samples"]])
        self.assertEqual(["Network_Traffic", "Network_Sessions", "Authentication"],
                         next(row for row in doc["sourcetypes"] if row.get("sourcetype") == "cisco:asa")["cim_datamodel_hints"])
        self.assertGreaterEqual(len(doc["warnings"]), 10)

    def test_an_answer_that_is_not_an_object_is_one_warning_per_request(self):
        code, doc, _ = self._run(lambda path, search: [1, 2], ["--index", "firewall"])
        self.assertEqual(0, code)
        self.assertEqual(["firewall"], doc["indexes"])
        self.assertEqual([], doc["sourcetypes"])
        self.assertEqual(2, sum("not an object" in warning for warning in doc["warnings"]))

    def test_an_answer_past_the_bound_is_a_warning(self):
        with mock.patch.object(bsd, "MAX_RESPONSE_BYTES", 200):
            code, doc, _ = self._run(lambda path, search: {"entry": [{"name": "index%03d" % n} for n in range(100)]})
        self.assertEqual(0, code)
        self.assertEqual([], doc["indexes"])
        self.assertTrue(any("larger than 200 bytes" in warning for warning in doc["warnings"]), doc["warnings"])

if __name__ == "__main__":
    unittest.main()

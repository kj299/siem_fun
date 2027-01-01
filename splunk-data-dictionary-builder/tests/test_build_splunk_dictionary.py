#!/usr/bin/env python3
"""Unit tests for the Splunk data dictionary builder helpers.

Run from the repository root:

    python -m unittest discover -s splunk-data-dictionary-builder/tests

Tests tagged REGRESSION lock down a defect that actually shipped and was caught
in review. The named bug is the reason the assertion exists; do not relax one
without understanding what it protects.

Only stdlib unittest is used so the suite runs anywhere the script itself runs,
with no dependency to install.

Two classes talk to a real HTTP server, which they start themselves on
127.0.0.1 and a port the system picks: what urllib does with a header when it
follows a redirect cannot be seen through a stub. Nothing leaves the machine.
"""

from __future__ import annotations

import contextlib
import http.client
import http.server
import io
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_splunk_dictionary as bsd  # noqa: E402


class _FakeResponse:
    """Context-manager stand-in for the object urlopen returns.

    read() takes an amount, as the real one does, and hands out no more than it
    was asked for; `handed` is how many bytes left it, so a test can tell a
    bounded read from one that took everything."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self.handed = 0

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False

    def read(self, amount: int | None = None) -> bytes:
        rest = self._payload[self.handed:]
        chunk = rest if amount is None else rest[:amount]
        self.handed += len(chunk)
        return chunk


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


class _RecordingClient:
    """Minimal SplunkClient stand-in that records searches and replays a canned payload."""

    def __init__(self, payload: dict | None = None, error: Exception | None = None) -> None:
        self.payload = {"results": []} if payload is None else payload
        self.error = error
        self.searches: list[tuple[str, str]] = []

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
        error = urllib.error.HTTPError("https://host:8089/x", 503, "Busy", {}, None)
        error.read = lambda *_: (_ for _ in ()).throw(TimeoutError("timed out"))  # type: ignore[method-assign]
        with mock.patch.object(bsd, "_open", side_effect=error):
            with self.assertRaises(RuntimeError):
                self._client().request("/x")

    def test_http_error_becomes_runtime_error(self) -> None:
        error = urllib.error.HTTPError("https://host:8089/x", 401, "Unauthorized", {}, None)
        error.read = lambda *_: b"denied"  # type: ignore[method-assign]
        with mock.patch.object(bsd, "_open", side_effect=error):
            with self.assertRaises(RuntimeError) as caught:
                self._client().request("/x")
        self.assertIn("401", str(caught.exception))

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
        """REGRESSION: the body of a non-2xx answer was read whole as well, and it is kept in a warning."""
        asked: list[int | None] = []

        def _read(amount: int | None = None) -> bytes:
            asked.append(amount)
            return b"denied"

        error = urllib.error.HTTPError("https://host:8089/x", 500, "Error", {}, None)
        error.read = _read  # type: ignore[method-assign]
        with mock.patch.object(bsd, "_open", side_effect=error):
            with self.assertRaises(RuntimeError):
                self._client().request("/x")
        self.assertEqual(asked, [bsd.MAX_ERROR_BODY_BYTES])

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
    headers and a body."""

    def __init__(self, answer) -> None:
        seen = self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _serve(handler) -> None:  # noqa: N805 - the server's own self is the handler
                length = int(handler.headers.get("Content-Length") or 0)
                request = {"method": handler.command, "path": handler.path, "headers": handler.headers,
                           "body": handler.rfile.read(length).decode("utf-8") if length else ""}
                seen.append(request)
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
                                 b'"other": [NaN, -Infinity, Infinity, 2.5]}]}')
            return (200, {}, b'{"entry": [], "results": []}')

        (code, written) = self._run(answer)
        self.assertEqual(code, 0)

        def refuse(name):
            raise AssertionError("the file holds %s, which is not JSON" % name)

        document = json.loads(written, parse_constant=refuse)
        row = document["sourcetypes"][0]
        self.assertIsNone(row["count"])
        self.assertEqual(row["other"], [None, None, None, 2.5])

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

    Every other test here covers a parser in isolation. Nothing exercised the
    path that actually runs: argument handling, the discover_* sequence, CIM
    hint attachment, the sampling slice, and the assembled JSON document. A
    break anywhere in that wiring was invisible to the suite, and the builder
    is never executed in CI either -- it is only byte-compiled.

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

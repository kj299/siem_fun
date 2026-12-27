#!/usr/bin/env python3
"""Unit tests for the Splunk data dictionary builder helpers.

Run from the repository root:

    python -m unittest discover -s splunk-data-dictionary-builder/tests

Tests tagged REGRESSION lock down a defect that actually shipped and was caught
in review. The named bug is the reason the assertion exists; do not relax one
without understanding what it protects.

Only stdlib unittest is used so the suite runs anywhere the script itself runs,
with no dependency to install.
"""

from __future__ import annotations

import http.client
import json
import re
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_splunk_dictionary as bsd  # noqa: E402


class _FakeResponse:
    """Context-manager stand-in for the object urlopen returns."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False

    def read(self) -> bytes:
        return self._payload


class _RaisingResponse:
    """Context-manager stand-in whose read() fails, simulating a transport error
    after the response object exists (read timeout, reset, truncated body)."""

    def __init__(self, exc: BaseException) -> None:
        self._exc = exc

    def __enter__(self) -> "_RaisingResponse":
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False

    def read(self) -> bytes:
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
        with mock.patch.object(urllib.request, "urlopen", return_value=_FakeResponse(payload)):
            self.assertEqual(self._client().request("/x"), {"entry": [{"name": "firewall"}]})

    def test_non_json_body_raises_runtime_error(self) -> None:
        with mock.patch.object(urllib.request, "urlopen", return_value=_FakeResponse(b"<html>login</html>")):
            with self.assertRaises(RuntimeError) as caught:
                self._client().request("/x")
        self.assertIn("8089", str(caught.exception))

    def test_non_utf8_body_raises_runtime_error(self) -> None:
        """REGRESSION: the success path decoded strictly and outside any handler.

        A non-UTF-8 HTTP 200 body raised UnicodeDecodeError, which callers that
        catch only RuntimeError could not handle, crashing the whole run.
        """
        with mock.patch.object(urllib.request, "urlopen", return_value=_FakeResponse(b"\xff\xfe\x00binary")):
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
                with mock.patch.object(urllib.request, "urlopen", return_value=_RaisingResponse(exc)):
                    with self.assertRaises(RuntimeError):
                        self._client().request("/x")

    def test_http_error_body_read_failure_becomes_runtime_error(self) -> None:
        """REGRESSION: the error-body read had no guard of its own.

        An exception raised inside an `except` handler is not routed to a sibling
        `except` clause, so a non-2xx status followed by a slow or reset body
        drain still escaped request() as a bare OSError, past every caller.
        """
        error = urllib.error.HTTPError("https://host:8089/x", 503, "Busy", {}, None)
        error.read = lambda: (_ for _ in ()).throw(TimeoutError("timed out"))  # type: ignore[method-assign]
        with mock.patch.object(urllib.request, "urlopen", side_effect=error):
            with self.assertRaises(RuntimeError):
                self._client().request("/x")

    def test_http_error_becomes_runtime_error(self) -> None:
        error = urllib.error.HTTPError("https://host:8089/x", 401, "Unauthorized", {}, None)
        error.read = lambda: b"denied"  # type: ignore[method-assign]
        with mock.patch.object(urllib.request, "urlopen", side_effect=error):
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

        with mock.patch.object(urllib.request, "urlopen", side_effect=_capture):
            self._client().search_oneshot("| tstats count", "-24h")
        self.assertIn("count=0", captured["data"].decode("utf-8"))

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

    def test_main_redacts_credentials_from_the_recorded_url(self):
        self.calls = []
        out = Path(self.tmp.name) / "d.json"
        argv = ["build_splunk_dictionary.py",
                "--base-url", "https://user:secret@splunk.example:8089",
                "--token", "fake-token-for-test", "--no-cim-coverage",
                "--output", str(out)]
        with mock.patch.object(bsd.SplunkClient, "request", self._fake_request), \
                mock.patch.object(sys, "argv", argv):
            self.assertEqual(0, bsd.main())
        doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertNotIn("secret", doc["splunk_base_url"])

    def test_main_rejects_missing_credentials_without_calling_out(self):
        argv = ["build_splunk_dictionary.py", "--base-url", "https://splunk.example:8089",
                "--output", str(Path(self.tmp.name) / "unused.json")]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(bsd.SplunkClient, "request",
                                  lambda *a, **k: self.fail("must not reach the network")):
            self.assertEqual(2, bsd.main())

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

if __name__ == "__main__":
    unittest.main()

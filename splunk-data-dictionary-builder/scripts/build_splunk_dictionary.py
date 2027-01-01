#!/usr/bin/env python3
"""Build a lightweight Splunk data dictionary using the management API."""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import math
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# fullmatch with no anchors: '$' would also match before a trailing newline.
# Hyphens are permitted in Splunk dataset IDs and cannot break out of an
# unquoted SPL token, so they are safe to allow -- but not in the leading
# position, where a bare '-' would read as a malformed option/negative value.
_SAFE_IDENT_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*")

_CREDENTIALS_MESSAGE = "Provide SPLUNK_TOKEN or SPLUNK_USERNAME/SPLUNK_PASSWORD."

# The most that is read of one answer. Splunk's own answers to these calls are
# far smaller: the largest is the data model list, a few megabytes. The bound is
# there so that an endpoint that is not Splunk, or a search that returns far
# more than it was asked for, becomes one warning and not a full memory.
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
# An error's body is kept for the warning it becomes. Splunk's are a few hundred bytes.
MAX_ERROR_BODY_BYTES = 64 * 1024

# A character no HTTP header and no URL may hold. A token copied out of a file saved with CRLF line ends
# carries a carriage return, and http.client then raises an error whose text is the header, token and all.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
# Shorter than this, a password is not looked for in the warnings: it would be found in ordinary words.
_MIN_SCRUBBED = 4
_REMOVED = "[credential removed]"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Follow no redirect: a 3xx becomes the error any other status is.

    The credential was already kept from the target of a redirect. Its answer
    was still read, though, and written out as Splunk's: a server with a
    checked certificate could answer 302 to a plain http:// address, and the
    dictionary then held that address's indexes under `tls_verified: true`.
    Splunk's management API redirects none of these calls.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102 - the signature is urllib's
        return None


def _open(request: urllib.request.Request, context: ssl.SSLContext, timeout: float):
    """Send one request and return the response. The one place a connection is made."""
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=context))
    return opener.open(request, timeout=timeout)


def _finite(text: str) -> float | None:
    value = float(text)
    return value if math.isfinite(value) else None


def _not_a_number(name: str) -> None:
    return None


def _loads(text: str) -> Any:
    """json.loads for an answer from the network, with a number that is not finite read as null.

    Python's reader takes NaN, Infinity and a number like 1e999, and its
    writer writes each back as bare `Infinity` or `NaN`, which is not JSON: a
    row holding one made the dictionary a file a strict reader refuses whole.
    """
    return json.loads(text, parse_float=_finite, parse_constant=_not_a_number)


def credential_problem(token: str | None, username: str | None, password: str | None) -> str | None:
    """Why a credential cannot be sent, or None. No message repeats a value."""
    for (name, value) in (("SPLUNK_TOKEN", token), ("SPLUNK_USERNAME", username), ("SPLUNK_PASSWORD", password)):
        if value and _CONTROL_RE.search(value):
            return (f"{name} holds a line break or another control character, which no HTTP header can carry. "
                    "A value read from a file often ends in one; remove it.")
    return None


def scrub(text: str, secrets: list[str]) -> str:
    """`text` with each credential in `secrets` replaced.

    A warning repeats what the server said, and a server that answers with the
    request it was sent (an error page, a proxy's debug page) said the
    credential. The warning is written to the output file, which is meant to
    be passed on.
    """
    for secret in sorted(set(secrets), key=len, reverse=True):
        if len(secret) >= _MIN_SCRUBBED:
            text = text.replace(secret, _REMOVED)
    return text


_TRUTHY_STRINGS = {"1", "true", "yes", "on"}
_FALSY_STRINGS = {"0", "false", "no", "off", ""}


def parse_bool(value: str, default: bool) -> bool:
    """Parse a boolean-ish string with one canonical truthy/falsy set; unknown values return default."""
    normalized = value.strip().lower()
    if normalized in _TRUTHY_STRINGS:
        return True
    if normalized in _FALSY_STRINGS:
        return False
    return default


def env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    # An unset OR empty/whitespace-only value is not a meaningful setting. Empty
    # must fall back to the default rather than parsing as false: SPLUNK_VERIFY_SSL
    # defaults to True, and an accidentally-empty export ("export SPLUNK_VERIFY_SSL=")
    # would otherwise silently disable TLS certificate verification.
    if value is None or not value.strip():
        return default
    return parse_bool(value, default)


def base_url_problem(base_url: str, allow_http: bool = False) -> str | None:
    """Why this base URL is refused, or None when it is not.

    Every request carries the token or the password, so where it goes is
    checked before the first one is made. No message repeats the URL: the URL
    is the thing that may hold a password.
    """
    if "@" in base_url:
        # Anywhere, not only before the host: a password holding "/" or "#"
        # moves the "@" into what a URL parser calls the path or the fragment.
        # Such a URL reached error messages, and through them the output file,
        # with its password in it.
        return ("The base URL holds a user name or password (the part before an @). Remove it: "
                "credentials are read from SPLUNK_TOKEN or SPLUNK_USERNAME/SPLUNK_PASSWORD, "
                "and the URL is written to the output file.")
    try:
        parts = urllib.parse.urlsplit(base_url)
        parts.port  # noqa: B018 - raises ValueError on a port that is not a number
    except ValueError:
        return "The base URL could not be read as a URL. Expected https://host:8089."
    if parts.scheme not in ("https", "http"):
        return "The base URL must begin with https:// (for example https://host:8089)."
    if not parts.hostname:
        return "The base URL names no host. Expected https://host:8089."
    if parts.scheme == "http" and not allow_http:
        return ("Refusing an http:// base URL: the token or password would be sent unencrypted. "
                "Use https://, or add --allow-http to send them in the clear all the same.")
    return None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build a Splunk data dictionary.")
    parser.add_argument("--base-url", default=os.getenv("SPLUNK_BASE_URL"), help="Splunk management URL, e.g. https://host:8089")
    parser.add_argument("--username", default=os.getenv("SPLUNK_USERNAME"))
    parser.add_argument("--password", default=os.getenv("SPLUNK_PASSWORD"))
    parser.add_argument("--token", default=os.getenv("SPLUNK_TOKEN"))
    parser.add_argument("--verify-ssl", action=argparse.BooleanOptionalAction, default=env_bool("SPLUNK_VERIFY_SSL", True))
    parser.add_argument("--allow-http", action="store_true",
                        help="Accept an http:// base URL. Refused without this: the token or password would be sent unencrypted.")
    parser.add_argument("--index", action="append", dest="indexes", help="Index to inspect. May be repeated.")
    parser.add_argument("--earliest", default="-24h", help="Earliest time for sampling searches.")
    parser.add_argument("--sample-size", type=int, default=20, help="Events to sample per sourcetype.")
    parser.add_argument("--max-sourcetypes", type=int, default=50, help="Maximum sourcetypes to sample.")
    parser.add_argument("--cim-coverage", action=argparse.BooleanOptionalAction, default=True, help="Query live CIM data model coverage by sourcetype.")
    parser.add_argument("--output", default=os.getenv("SPLUNK_DICTIONARY_OUTPUT", "./out/splunk-data-dictionary.json"))
    return parser.parse_args()


class SplunkClient:
    def __init__(self, base_url: str, token: str | None, username: str | None, password: str | None, verify_ssl: bool,
                 allow_http: bool = False) -> None:
        # main() checks the URL up front and exits 2; this guards direct library use.
        problem = base_url_problem(base_url, allow_http)
        if problem:
            raise ValueError(problem)
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.username = username
        self.password = password
        self.context = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()

    def request(self, path: str, data: dict[str, str] | None = None) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        encoded_data = None
        if data is not None:
            encoded_data = urllib.parse.urlencode(data).encode("utf-8")
        request = urllib.request.Request(url, data=encoded_data)
        request.add_header("Accept", "application/json")
        # Unredirected, both of them. urllib copies a request's ordinary headers
        # to wherever a redirect points, on whatever host, and this header is
        # the credential: one 302 from the server, or from whatever answers in
        # its place, handed the token or the password to a host of its choosing.
        # A header added this way goes to the host that was asked and no further.
        if self.token:
            request.add_unredirected_header("Authorization", f"Bearer {self.token}")
        elif self.username and self.password:
            raw = f"{self.username}:{self.password}".encode("utf-8")
            request.add_unredirected_header("Authorization", f"Basic {base64.b64encode(raw).decode('ascii')}")
        else:
            # main() validates credentials up front; this guards direct library use.
            raise ValueError(_CREDENTIALS_MESSAGE)
        try:
            try:
                response = _open(request, context=self.context, timeout=30)
            except ValueError:
                # http.client refuses a header holding a control character
                # with a ValueError whose text is the whole header, and for the
                # Authorization header that is the credential. The text is not
                # repeated, and the error is not chained to this one. Only the
                # sending is covered: a ValueError from reading the answer is
                # another matter and has its own handling below.
                raise RuntimeError(
                    f"The request for {path} could not be sent: a credential holds a character HTTP does not allow"
                ) from None
            with response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise RuntimeError(
                    f"Splunk's answer for {path} is larger than {MAX_RESPONSE_BYTES} bytes and was not read; "
                    "narrow the request with --index, --earliest or --sample-size"
                )
            try:
                body = raw.decode("utf-8")
                payload = _loads(body)
            except (UnicodeDecodeError, ValueError, RecursionError) as error:
                preview = raw.decode("utf-8", errors="replace")[:200]
                raise RuntimeError(
                    f"Splunk returned non-JSON for {path} (is this the management port, usually 8089?): {preview}"
                ) from error
            # Every caller reads the answer as a JSON object. A list, a string or
            # a number is valid JSON too, and each crashed the run at its first
            # .get(); as a RuntimeError it becomes a warning like any other
            # failed request.
            if not isinstance(payload, dict):
                raise RuntimeError(
                    f"Splunk returned JSON that is not an object for {path} (a {type(payload).__name__}); "
                    "is this the management port, usually 8089?"
                )
            return payload
        except urllib.error.HTTPError as error:
            # An exception raised inside an except handler is NOT routed to a
            # sibling clause, so this read needs its own guard: a 503 followed by
            # a slow body drain would otherwise escape as a bare OSError.
            try:
                body = error.read(MAX_ERROR_BODY_BYTES).decode("utf-8", errors="replace")
            except (OSError, http.client.HTTPException) as read_error:
                body = f"<error body unreadable: {read_error!r}>"
            raise RuntimeError(f"Splunk API error {error.code} for {path}: {body}") from error
        except urllib.error.URLError as error:
            raise RuntimeError(f"Splunk connection error for {path}: {error.reason}") from error
        except (OSError, http.client.HTTPException) as error:
            # urllib only wraps connect-phase failures in URLError. Reading the
            # response body (and awaiting headers) can still raise a bare
            # TimeoutError/OSError or an IncompleteRead, which callers that catch
            # RuntimeError would miss -- killing the run and discarding everything
            # already collected. A oneshot search that outlives the socket timeout
            # is the common path here. HTTPError and URLError must stay above this
            # clause: both subclass OSError.
            raise RuntimeError(f"Splunk read error for {path}: {error!r}") from error

    def secrets(self) -> list[str]:
        """Each form in which a credential of this client can be read back out of what a server says."""
        found = [value for value in (self.token, self.password) if value]
        if self.username and self.password:
            raw = f"{self.username}:{self.password}".encode("utf-8")
            found.append(base64.b64encode(raw).decode("ascii"))
        return found

    def get(self, endpoint: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        query = {"output_mode": "json"}
        if params:
            query.update(params)
        return self.request(f"{endpoint}?{urllib.parse.urlencode(query)}")

    def search_oneshot(self, search: str, earliest: str) -> dict[str, Any]:
        return self.request(
            "/services/search/jobs/oneshot",
            {
                "output_mode": "json",
                "search": search,
                "earliest_time": earliest,
                # Without count=0 the oneshot endpoint caps output at 100 rows
                # and silently truncates larger result sets.
                "count": "0",
            },
        )


def _dict_items(value: Any, context: str, warnings: list[str]) -> list[dict[str, Any]]:
    """The JSON objects in a list the server sent.

    The shape of an answer is the server's to choose, and not everything that
    answers on this port is Splunk. A value that is not a list, and an item
    that is not an object, are each reported once and left out, so a malformed
    answer costs its own rows and not the run: every one of these crashed it.
    """
    if value is None:
        return []
    if not isinstance(value, list):
        warnings.append(f"Expected a list for {context}, got a {type(value).__name__}; skipped")
        return []
    kept = [item for item in value if isinstance(item, dict)]
    if len(kept) != len(value):
        warnings.append(f"Skipped {len(value) - len(kept)} item(s) of {context} that were not JSON objects")
    return kept


def _text_field(row: dict[str, Any], key: str, context: str, warnings: list[str]) -> str | None:
    """row[key] when it is text and not empty. Anything else is None, with a
    warning when a value of another type stands there: names go into searches
    and dictionary keys, where a number or a list raised."""
    value = row.get(key)
    if isinstance(value, str):
        return value or None
    if value is not None:
        warnings.append(f"Skipped {context}: its {key!r} is a {type(value).__name__}, not text")
    return None


def _dict_field(row: dict[str, Any], key: str, context: str, warnings: list[str]) -> dict[str, Any]:
    """row[key] when it is a JSON object, else an empty one, with a warning when something else stands there."""
    value = row.get(key)
    if isinstance(value, dict):
        return value
    if value is not None:
        warnings.append(f"Ignored the {key!r} of {context}: a {type(value).__name__}, not a JSON object")
    return {}


def _not_an_object(payload: Any, context: str, warnings: list[str]) -> bool:
    """True, with a warning, when an answer is not a JSON object.

    request() refuses such an answer itself. This is the same rule where the
    answer is used, so that it holds for a client that is not SplunkClient too.
    """
    if isinstance(payload, dict):
        return False
    warnings.append(f"Expected a JSON object for {context}, got a {type(payload).__name__}; skipped")
    return True


def entries(payload: Any, context: str, warnings: list[str]) -> list[dict[str, Any]]:
    if _not_an_object(payload, context, warnings):
        return []
    return _dict_items(payload.get("entry"), context, warnings)


def spl_quote(value: str) -> str:
    """Quote a value for safe interpolation into an SPL search string."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _safe_spl_ident(value: str, context: str, warnings: list[str]) -> str | None:
    """Return value if it is safe as an unquoted SPL data-model identifier, else warn and return None."""
    if _SAFE_IDENT_RE.fullmatch(value):
        return value
    warnings.append(f"Skipping unsafe SPL identifier for {context}: {value!r}")
    return None


def _redact_url_credentials(url: str) -> str:
    """Strip userinfo from a URL so credentials are never written to the output file."""
    try:
        parsed = urllib.parse.urlparse(url)
        if not (parsed.username or parsed.password):
            return url
        host = parsed.hostname or ""
        if ":" in host:
            # urlparse strips the brackets from IPv6 literals; restore them so
            # the rebuilt netloc stays a valid URL.
            host = f"[{host}]"
        netloc = f"{host}:{parsed.port}" if parsed.port else host
        return urllib.parse.urlunparse(parsed._replace(netloc=netloc))
    except Exception:
        # Redaction must fail closed: an unparseable URL may still carry
        # credentials, so never fall back to the original string.
        return "<redacted-unparseable-url>"


def _content_flag(value: Any) -> bool:
    """Normalize a REST content boolean that may arrive as bool, int, or the strings '0'/'1'/'true'/'false'."""
    if isinstance(value, str):
        return parse_bool(value, False)
    return bool(value)


def _collect_search_messages(payload: dict[str, Any], context: str, warnings: list[str]) -> None:
    """Surface ERROR/FATAL messages that Splunk returns inside an HTTP 200 search response."""
    messages = payload.get("messages")
    if messages is None:
        return
    if not isinstance(messages, list):
        warnings.append(f"Ignored the search messages for {context}: a {type(messages).__name__}, not a list")
        return
    for message in messages:
        # A tuple, not a set: a "type" that is a list cannot be looked up in a set.
        if isinstance(message, dict) and message.get("type") in ("ERROR", "FATAL"):
            warnings.append(f"Splunk search message for {context}: {message.get('text', 'unknown error')}")


def _run_search(client: SplunkClient, search: str, earliest: str, context: str, warnings: list[str]) -> dict[str, Any] | None:
    """Run a oneshot search, recording failures and in-band error messages; None on failure."""
    try:
        payload = client.search_oneshot(search, earliest)
    except RuntimeError as error:
        warnings.append(str(error))
        return None
    if _not_an_object(payload, context, warnings):
        return None
    _collect_search_messages(payload, context, warnings)
    return payload


# Sourcetype prefixes produced by common Splunkbase add-ons, mapped to the CIM
# data models they are tagged for. These are offline fallback hints only;
# cim_coverage (queried from the live instance) is the ground truth and also
# captures mappings the prefixes cannot express, such as the on-host Windows
# Defender path (XmlWinEventLog matched by source rather than sourcetype).
# Every key here must be documented in cim-vendor-alignment.md; the validator
# enforces that.
CIM_SOURCETYPE_HINTS: dict[str, list[str]] = {
    "zscalernss-web": ["Web"],
    "zscalernss-fw": ["Network_Traffic"],
    "zscalernss-dns": ["Network_Resolution"],
    "zscalerlss-zpa-app": ["Network_Sessions", "Web"],
    "akamaisiem": ["Web", "Intrusion_Detection"],
    "ms:defender:atp:alerts": ["Alerts", "Malware", "Endpoint"],
    "crowdstrike:events:sensor": ["Endpoint"],
    # Matching lowercases the sourcetype, so this key is the lowercase form of
    # the Event Streams TA's CrowdStrike:Event:Streams:JSON.
    "crowdstrike:event:streams:json": ["Alerts"],
    "cloudflare:json": ["Web", "Intrusion_Detection", "Network_Resolution"],
    "proofpoint_tap_siem": ["Email", "Malware"],
    "pps_messagelog": ["Email"],
    "pps_filter_log": ["Email"],
    "bluecoat:proxysg:access": ["Web"],
    "squid:access": ["Web"],
    "cisco:asa": ["Network_Traffic", "Network_Sessions", "Authentication"],
    "cisco:estreamer:data": ["Intrusion_Detection", "Network_Traffic"],
    "cisco:umbrella:dns": ["Network_Resolution"],
    "cisco:ise:syslog": ["Authentication", "Network_Sessions"],
    "pan:traffic": ["Network_Traffic"],
    "pan:threat": ["Intrusion_Detection", "Malware", "Web"],
    "pan:globalprotect": ["Authentication", "Network_Sessions"],
}


def cim_hints_for_sourcetype(sourcetype: str) -> list[str]:
    key = sourcetype.lower()
    for prefix, models in CIM_SOURCETYPE_HINTS.items():
        # Match the exact sourcetype or a separated variant (pan:threat:custom,
        # bluecoat:proxysg:access:proxy) but not accidental superstrings such
        # as zscalernss-weblogging.
        if key == prefix or (key.startswith(prefix) and key[len(prefix)] in ":-_"):
            return models
    return []


# Parents that mark a dataset as a root dataset in a data model definition.
BASE_DATASET_PARENTS = {"BaseEvent", "BaseTransaction", "BaseSearch"}


def parse_json_attribute(value: Any, warnings: list[str] | None = None, context: str = "") -> dict[str, Any]:
    """Normalize a Splunk REST content attribute that may be a JSON string or a dict."""
    if isinstance(value, str):
        if not value.strip():
            # Blank means the attribute is unset, not malformed. Warning here
            # would emit two spurious entries per data model on deployments that
            # blank unset content attributes, burying the real warnings.
            return {}
        try:
            value = _loads(value)
        except RecursionError:
            # A definition nested a hundred thousand brackets deep is not one. It ended the run with nothing written.
            if warnings is not None:
                warnings.append(f"Could not parse JSON for {context!r}: it is nested too deeply to read; skipping")
            return {}
        except ValueError as error:
            # Report rather than swallow: an unparsable definition makes a data
            # model look like it has no root datasets, which reads identically to
            # a model that genuinely has none.
            if warnings is not None:
                warnings.append(f"Could not parse JSON for {context!r}: {error}; skipping")
            return {}
    if isinstance(value, dict):
        return value
    if value is not None and warnings is not None:
        warnings.append(f"Expected a JSON object for {context!r}, got {type(value).__name__!r}; skipping")
    return {}


def discover_datamodels(client: SplunkClient, warnings: list[str]) -> list[dict[str, Any]]:
    try:
        payload = client.get("/services/datamodel/model", {"count": "0"})
    except RuntimeError as error:
        warnings.append(str(error))
        return []
    models = []
    for entry in entries(payload, "the data model list", warnings):
        name = _text_field(entry, "name", "a data model", warnings)
        if not name:
            continue
        content = _dict_field(entry, "content", f"data model {name!r}", warnings)
        acceleration = parse_json_attribute(content.get("acceleration"), warnings=warnings, context="acceleration")
        # The model definition (objects, fields) is carried in the
        # "description" content attribute as a JSON document.
        definition = parse_json_attribute(content.get("description"), warnings=warnings, context="description")
        root_datasets = []
        for obj in _dict_items(definition.get("objects"), f"the objects of data model {name!r}", warnings):
            object_name = _text_field(obj, "objectName", f"a dataset of data model {name!r}", warnings)
            parent = _text_field(obj, "parentName", f"a dataset of data model {name!r}", warnings)
            if object_name and parent in BASE_DATASET_PARENTS:
                root_datasets.append(object_name)
        models.append(
            {
                "name": name,
                "accelerated": _content_flag(acceleration.get("enabled", False)),
                "root_datasets": root_datasets,
            }
        )
    return sorted(models, key=lambda model: model["name"])


def discover_cim_coverage(client: SplunkClient, datamodels: list[dict[str, Any]], earliest: str, warnings: list[str]) -> list[dict[str, Any]]:
    """Query which sourcetypes actually feed each data model root dataset."""
    coverage = []
    for model in datamodels:
        summaries = "summariesonly=true " if model["accelerated"] else ""
        for root in model["root_datasets"]:
            model_name = _safe_spl_ident(model["name"], "data model name", warnings)
            root_name = _safe_spl_ident(root, "root dataset", warnings)
            if model_name is None or root_name is None:
                continue
            search = f"| tstats {summaries}count from datamodel={model_name}.{root_name} by sourcetype"
            payload = _run_search(client, search, earliest, f"cim_coverage {model_name}.{root_name}", warnings)
            if payload is None:
                continue
            sourcetypes: dict[str, int] = {}
            context = f"cim_coverage {model_name}.{root_name}"
            for row in _dict_items(payload.get("results"), f"the results of {context}", warnings):
                name = _text_field(row, "sourcetype", f"a row of {context}", warnings)
                if not name:
                    continue
                try:
                    sourcetypes[name] = int(row.get("count", 0))
                except (TypeError, ValueError, OverflowError):
                    # TypeError: _loads reads a number that is not finite as null.
                    sourcetypes[name] = 0
            coverage.append(
                {
                    "datamodel": model["name"],
                    "root_dataset": root,
                    "sourcetypes": sourcetypes,
                }
            )
    return coverage


def discover_indexes(client: SplunkClient, requested: list[str] | None, warnings: list[str]) -> list[str]:
    if requested:
        return requested
    try:
        payload = client.get("/services/data/indexes", {"count": "0"})
    except RuntimeError as error:
        warnings.append(str(error))
        return []
    names = []
    for entry in entries(payload, "the index list", warnings):
        name = _text_field(entry, "name", "an index", warnings)
        if not name:
            continue
        content = _dict_field(entry, "content", f"index {name!r}", warnings)
        if not _content_flag(content.get("disabled", False)):
            names.append(name)
    return sorted(set(names))


def discover_sourcetypes(client: SplunkClient, indexes: list[str], earliest: str, warnings: list[str]) -> list[dict[str, Any]]:
    if not indexes:
        return []
    index_filter = " OR ".join(f"index={spl_quote(index)}" for index in indexes)
    # Sort by volume so the full inventory is ordered and the
    # [:max_sourcetypes] sampling slice takes the highest-volume sourcetypes
    # rather than tstats group-by order.
    search = f"| tstats count where ({index_filter}) by index, sourcetype | sort 0 - count"
    payload = _run_search(client, search, earliest, "sourcetype discovery", warnings)
    if payload is None:
        return []
    return _dict_items(payload.get("results"), "the results of sourcetype discovery", warnings)


def sample_fields(client: SplunkClient, index: str, sourcetype: str, earliest: str, sample_size: int, warnings: list[str]) -> dict[str, Any]:
    search = f"search index={spl_quote(index)} sourcetype={spl_quote(sourcetype)} | head {sample_size} | fields *"
    payload = _run_search(client, search, earliest, f"field sampling {index}/{sourcetype}", warnings)
    if payload is None:
        return {"index": index, "sourcetype": sourcetype, "fields": {}, "sample_count": 0}

    fields: dict[str, dict[str, Any]] = {}
    results = _dict_items(payload.get("results"), f"the results of field sampling {index}/{sourcetype}", warnings)
    for event in results:
        for key, value in event.items():
            if key.startswith("_") and key not in {"_time", "_raw"}:
                continue
            field = fields.setdefault(key, {"sample_values": [], "observed_types": []})
            values = value if isinstance(value, list) else [value]
            for item in values:
                kind = type(item).__name__
                if kind not in field["observed_types"]:
                    field["observed_types"].append(kind)
                text = str(item)
                if len(text) > 160:
                    text = text[:157] + "..."
                if text not in field["sample_values"] and len(field["sample_values"]) < 5:
                    field["sample_values"].append(text)
    return {"index": index, "sourcetype": sourcetype, "fields": fields, "sample_count": len(results)}


def main() -> int:
    args = parse_args()
    if not args.base_url:
        print("Missing --base-url or SPLUNK_BASE_URL.", file=sys.stderr)
        return 2
    # White space around a value is not part of it: a URL or a token read from a file ends in a line
    # break. A password keeps its blanks, which may be meant, and loses only the line ends.
    args.base_url = args.base_url.strip()
    args.token = args.token.strip() if args.token else args.token
    args.username = args.username.strip() if args.username else args.username
    args.password = args.password.strip("\r\n") if args.password else args.password
    problem = base_url_problem(args.base_url, args.allow_http)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    if not args.token and not (args.username and args.password):
        print(_CREDENTIALS_MESSAGE, file=sys.stderr)
        return 2
    problem = credential_problem(args.token, args.username, args.password)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    if args.sample_size < 1:
        print("--sample-size must be at least 1.", file=sys.stderr)
        return 2
    if args.max_sourcetypes < 0:
        print("--max-sourcetypes must not be negative.", file=sys.stderr)
        return 2

    warnings: list[str] = []
    # Said on stderr when it happens and kept in the output, where whoever reads
    # the dictionary later finds it: with no verified TLS, nothing proves that
    # the answers came from the server the URL names, and whoever did answer
    # was sent the credentials.
    tls_verified = args.verify_ssl and urllib.parse.urlsplit(args.base_url).scheme == "https"
    if not tls_verified:
        how = ("TLS certificate verification is off (--no-verify-ssl or SPLUNK_VERIFY_SSL)" if not args.verify_ssl
               else "the base URL is http:// (--allow-http)")
        print(f"WARNING: {how}: the server is not authenticated, and whoever answers receives the credentials.",
              file=sys.stderr)
        warnings.append(f"The connection was not verified: {how}. Nothing proves that this dictionary "
                        "came from the server named in splunk_base_url.")
    client = SplunkClient(args.base_url, args.token, args.username, args.password, args.verify_ssl, args.allow_http)

    indexes = discover_indexes(client, args.indexes, warnings)
    sourcetypes = discover_sourcetypes(client, indexes, args.earliest, warnings)
    datamodels = discover_datamodels(client, warnings)
    cim_coverage = discover_cim_coverage(client, datamodels, args.earliest, warnings) if args.cim_coverage else []
    samples = []
    for row in sourcetypes:
        sourcetype = row.get("sourcetype")
        if isinstance(sourcetype, str) and sourcetype:
            hints = cim_hints_for_sourcetype(sourcetype)
            if hints:
                row["cim_datamodel_hints"] = hints
    for row in sourcetypes[: args.max_sourcetypes]:
        index = _text_field(row, "index", "a sourcetype row", warnings)
        sourcetype = _text_field(row, "sourcetype", "a sourcetype row", warnings)
        if index and sourcetype:
            samples.append(sample_fields(client, index, sourcetype, args.earliest, args.sample_size, warnings))

    output = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "splunk_base_url": _redact_url_credentials(args.base_url),
        "tls_verified": tls_verified,
        "indexes": indexes,
        "sourcetypes": sourcetypes,
        "cim_datamodels": datamodels,
        "cim_coverage": cim_coverage,
        "field_samples": samples,
        "warnings": [scrub(warning, client.secrets()) for warning in warnings],
        "permission_notes": [
            "Missing indexes, sourcetypes, or fields may reflect role permissions rather than true absence."
        ],
    }

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    # allow_nan=False: every number here came through _loads, so none is NaN or infinite, and if one
    # ever is the run says so and does not write a file that is not JSON.
    output_path.write_text(json.dumps(output, indent=2, allow_nan=False), encoding="utf-8")
    print(f"Wrote {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

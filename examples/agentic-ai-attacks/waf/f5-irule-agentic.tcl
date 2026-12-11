# f5-irule-agentic.tcl - edge filter for agentic attack frameworks (ARTEX, CAIRN and kin).
#
# Rule IDs (W-AGT-nnn) and the evidence behind each are in README.md next to this file.
# Needs the data groups in f5-data-groups.tmsh. Attach to the HTTP virtual server.
#
# Status: needs_validation. Command usage (class match, call/proc, HTTP::collect,
# HTTP::respond with noserver, HTTP::header values) was checked against F5's iRules
# reference on clouddocs.f5.com on 2026-11-24, and the rule's logic was executed against
# its data groups in a Tcl stand-in for the iRule runtime (README.md, "What was executed").
# It has not been loaded on a live device. Start with agt_log_only 1, read /var/log/ltm
# for "agt_waf", then switch.
#
# What this does NOT do: rate limiting and brute-force control. Use Advanced WAF
# brute-force protection, Bot Defense and session tracking for those (README.md, tier 3);
# a table-based counter in an iRule is per-TMM-cheap to write and expensive to run.

when RULE_INIT {
    # 1 = log only, 0 = respond 403. Flip per rule class below if you want a mixed mode.
    set static::agt_log_only 1
    # Bytes of request body inspected. A longer body has its first agt_max_body bytes
    # inspected; the rest goes through unread.
    set static::agt_max_body 65536
    # 1 = refuse source maps, API specs and Swagger UI to clients outside agt_internal_nets
    # (W-AGT-020). Leave 0 if you publish your OpenAPI document on purpose.
    set static::agt_block_specs 0
    # 1 = refuse management endpoints (Spring Boot Actuator, Go pprof) to clients outside
    # agt_internal_nets (W-AGT-021). /actuator/health stays open for load balancers.
    set static::agt_block_mgmt 1
    # W-AGT-016: markers CyberStrike's inject-probe writes into its payloads; see the rule
    # below. Kept here so the URI test and the body test cannot drift apart. Matched on
    # lower-cased, percent-decoded text. Tcl has no \b for a word boundary, so the end of the
    # nonce is written out.
    set static::agt_probe_rx {data-p=m[0-9a-f]{10}($|[^0-9a-z])|(lert|'ert'\]|confirm|print|prompt)\)?(\(|&#40;)(unescape\()?[`/]?m[0-9a-f]{10}($|[^0-9a-z])|crlfm[0-9a-f]{10}=1|cs_upm[0-9a-f]{10}|7919\*6841|7919191\|add:6841}
}

proc agt_act { rule detail enforce } {
    # The detail is attacker-controlled text: cap it and keep it on one line.
    set d [string range [string map [list "\r" " " "\n" " "] $detail] 0 160]
    log local0.warn "agt_waf rule=$rule client=[IP::client_addr] host=[HTTP::host] detail=\"$d\""
    if { $enforce && !$static::agt_log_only } {
        HTTP::respond 403 content "Forbidden" noserver "Connection" "close"
        return 1
    }
    return 0
}

when HTTP_REQUEST {
    # "HTTP::header value" returns only the LAST header of a name, so a client that sends
    # the header twice chooses which one is read. Join every value instead. (F5 notes that
    # "HTTP::header values" can drop colons from what it returns; nothing matched here has one.)
    set agt_ua [string tolower [join [HTTP::header values "User-Agent"] " "]]
    # HTTP::path is the path as sent: still percent-encoded and still carrying ;parameters.
    # Decode it, or /%61ctuator/env and /.%65nv walk past the path rules below.
    set agt_path [string tolower [URI::decode [HTTP::path]]]
    set agt_uri_raw [HTTP::uri]
    # "+" is a space in a query string and URI::decode leaves it alone: map it first, or
    # artex'+union+select is not the artex' union select that W-AGT-006 looks for.
    set agt_uri [string tolower [URI::decode [string map {+ " "} $agt_uri_raw]]]
    set agt_auth [join [HTTP::header values "Authorization"] " "]

    # W-AGT-010: verified hostile infrastructure (block-action IPv4 rows of iocs.csv).
    # If a CDN or proxy sits in front, match the trusted client-IP header instead.
    if { [class match -- [IP::client_addr] equals agt_ip_block] } {
        if { [call agt_act "W-AGT-010" "ioc-ip" 1] } { return }
    }

    # W-AGT-015: the request method CSPROBE. CyberStrike (github.com/CyberStrikeus/CyberStrike,
    # a different project from CyberStrikeAI) replays a request as HEAD, OPTIONS, GET and this
    # one made-up method: a literal in tool/inject-probe/probe/verb.ts, read 2026-12-10.
    if { [HTTP::method] eq "CSPROBE" } {
        if { [call agt_act "W-AGT-015" "method-csprobe" 1] } { return }
    }
    # W-AGT-016 in a header: the same tool's host-header probe sets ma<nonce>.poison.test in
    # these six headers (tool/inject-probe/probe/host-header.ts). The nonce is m and ten hex.
    foreach agt_h {X-Forwarded-Host X-Forwarded-Server X-Host X-Original-Host X-HTTP-Host-Override Forwarded} {
        if { [regexp {mam[0-9a-f]{10}\.poison\.test} [string tolower [join [HTTP::header values $agt_h] " "]]] } {
            if { [call agt_act "W-AGT-016" "host-header-marker" 1] } { return }
        }
    }

    # W-AGT-001: user-agents compiled into the frameworks (default builds only), and the
    # framework's own name at the start of a word. F5 Labs (2026-11-23) lists 46 user-agents
    # it tied to ARTEX; the agent makes them up per task and 44 carry the name. Matched as a
    # word: not after a letter (SmartExchange), and followed by the end, a non-letter, or
    # one of the two suffixes in F5's list, probe and bot (so ArtExpo is not a hit).
    # The agent changes the header when blocked.
    if { $agt_ua ne "" && ([class match -- $agt_ua contains agt_ua_block] || [regexp {(^|[^a-z])artex($|[^a-z]|probe|bot)} $agt_ua]) } {
        # A request from the CyberStrikeAI web-shell manager means a shell may already
        # be on this server: page someone, do not just block.
        if { $agt_ua contains "cyberstrikeai-webshell" } {
            log local0.crit "agt_waf rule=W-AGT-002 client=[IP::client_addr] host=[HTTP::host] path=[HTTP::path] webshell-manager-inbound"
        }
        if { [call agt_act "W-AGT-001" $agt_ua 1] } { return }
    }
    # W-AGT-011: shell command syntax inside the User-Agent (Microsoft 2026-11-05: exploitation
    # "by embedded shell commands in a user agent"). No browser sends these characters.
    if { [regexp {(\$\(|`|;\s*(curl|wget|bash|sh|nc|python[0-9.]*)\s|\|\s*(sh|bash)($|\s))} $agt_ua] } {
        if { [call agt_act "W-AGT-011" $agt_ua 1] } { return }
    }
    # W-AGT-013: One API family auth-bypass header (Amazon). Log only: only LLM gateways care.
    if { [HTTP::header exists "isCliRequest"] } {
        call agt_act "W-AGT-013" "iscli-header" 0
    }
    # W-AGT-003: agent-adjacent tooling with legitimate users. Never enforced here. Norma is
    # also matched at any version at the start of the header: Microsoft (2026-11-25) lists it
    # as norma/*, and agt_ua_alert carries only the norma/0. that was seen.
    if { $agt_ua ne "" && ([class match -- $agt_ua contains agt_ua_alert] || $agt_ua starts_with "norma/") } {
        call agt_act "W-AGT-003" $agt_ua 0
    }

    # W-AGT-017: a browser's User-Agent on a request with a script client's headers. Never
    # enforced. ARTEX (FailSafe distribution) now draws its User-Agent from twenty browser
    # strings, and nothing else in its requests changes: sent here on 2026-12-10 the way its
    # code builds them, urllib sent "Accept-Encoding: identity" and no Accept, and Go's
    # net/http sent "Accept-Encoding: gzip" and no Accept. Chromium 158 sent Accept on every
    # request. Firefox and Safari were not checked. "compatible;" declares a crawler.
    if { $agt_ua starts_with "mozilla/5.0 (" && !($agt_ua contains "compatible;") && ![HTTP::header exists "Accept"] } {
        set agt_ae [string tolower [string trim [join [HTTP::header values "Accept-Encoding"] ","]]]
        if { $agt_ae eq "identity" || $agt_ae eq "gzip" } {
            call agt_act "W-AGT-017" "browser-ua-script-headers" 0
        }
    }

    # W-AGT-004: canary probes, OAuth junk state, metadata-service SSRF, in path or query.
    # _i<counter>_probe_missing (an SSRF canary path in the Bitrise incident, Wiz's Black
    # October list) needs a pattern, so it is matched here rather than in the data group.
    if { [class match -- $agt_uri contains agt_canary_strings] || [regexp {_i[0-9]{2,7}_probe_missing} $agt_uri] } {
        if { [call agt_act "W-AGT-004" $agt_uri 1] } { return }
    }

    # W-AGT-005: unsigned JWT (header alg none). Base64 is case-sensitive: no tolower.
    if { [class match -- $agt_auth contains agt_jwt_none] || [class match -- $agt_uri_raw contains agt_jwt_none] || [class match -- [join [HTTP::header values "Cookie"] ";"] contains agt_jwt_none] } {
        if { [call agt_act "W-AGT-005" "jwt-alg-none" 1] } { return }
    }

    # W-AGT-006: ARTEX-tagged SQL injection probe (S-RM).
    if { [regexp {artex'\s*(/\*|--|#|union\s|and\s|or\s)} $agt_uri] } {
        if { [call agt_act "W-AGT-006" $agt_uri 1] } { return }
    }

    # W-AGT-007: probe-account naming, i<intent>probe<unix-time>@ (Okta). The intent counter
    # is the one Wiz (2026-11-25) saw from i49 to i808807, so two to seven digits.
    if { [regexp {i[0-9]{2,7}probe[0-9]{10}@} $agt_uri] } {
        if { [call agt_act "W-AGT-007" $agt_uri 1] } { return }
    }

    # W-AGT-016: CyberStrike inject-probe markers in the path or query: the reflection tag
    # attribute data-p=<nonce>, a script call carrying the nonce, the response-splitting
    # cookie crlf<nonce>=1, the upload name cs_up<nonce> fetched back, and the two
    # template-arithmetic probes. The pattern is static::agt_probe_rx, set in RULE_INIT.
    if { [regexp $static::agt_probe_rx $agt_uri] } {
        if { [call agt_act "W-AGT-016" $agt_uri 1] } { return }
    }

    # W-AGT-008: request for a script named like an agent task artifact, i<number>.<ext>.
    # The name may be followed by path info or a ;parameter: both still run the script.
    # Three to seven digits: Wiz (2026-11-25) saw the counter from i49 to i808807, but a
    # two-digit name such as i18.php is likelier in a real application than in a deny rule's
    # target. That floor is this pack's choice; the hunts match two digits up.
    if { [regexp {/i[0-9]{3,7}\.(asp|aspx|ashx|jsp|jspx|php)($|[/;])} $agt_path] } {
        if { [call agt_act "W-AGT-008" $agt_path 1] } { return }
    }

    # W-AGT-008 (second shape): JSP shells GTIG saw written by MySQL log poisoning
    # (cl1217.jsp, f1219a.jsp, z1219.jsp): 1-2 letters, 4 digits, optional letter.
    if { [regexp {/[a-z]{1,2}[0-9]{4}[a-z]?\.jspx?($|[/;])} $agt_path] } {
        if { [call agt_act "W-AGT-008" $agt_path 1] } { return }
    }

    # W-AGT-014: path traversal in the path or query. Checked on the raw URI (lower-cased)
    # for the encoded forms and on the decoded one for the plain forms. A browser resolves
    # dot-segments before it sends a request, so ../ in a path is never typed by a person.
    # Amazon 2026-11-20: Cairn agents found traversal in a filename parameter in 11 minutes.
    # "..;" is tested on the path alone: Tomcat and Spring resolve it as "..", and in a
    # query string two dots and a semicolon are ordinary text.
    if { [class match -- [string tolower $agt_uri_raw] contains agt_traversal] || [class match -- $agt_uri contains agt_traversal] || $agt_path contains "..;" } {
        if { [call agt_act "W-AGT-014" $agt_uri 1] } { return }
    }

    # W-AGT-021: files and endpoints that should never be served to the internet.
    # Secret files (.env, .git) are refused to everyone; management endpoints to outsiders.
    # Anchored on purpose: a plain "contains /.env" also refuses /docs/.environment-setup,
    # and "contains /actuator" refuses /actuators-catalogue. ";" counts as a boundary
    # because Tomcat and Spring drop ;parameters (/actuator;x/env is /actuator/env).
    if { [regexp {/\.env([.;]|$)|/\.git([/;]|$)} $agt_path] } {
        if { [call agt_act "W-AGT-021" $agt_path 1] } { return }
    }
    # /actuator/health and its probe groups stay open for load balancers. The exemption
    # accepts plain path segments only, so /actuator/health/..;/env does not ride through,
    # and it must be the FIRST /actuator in the path, so
    # /actuator/jolokia/exec/x/actuator/health does not either.
    if { $static::agt_block_mgmt && [regexp {/actuator([/;]|$)|/debug/pprof} $agt_path] && ![regexp {^(/(?!actuator([/;]|$))[^/]*)*/actuator/health(/[a-z0-9_-]+)*/?$} $agt_path] && ![class match -- [IP::client_addr] equals agt_internal_nets] } {
        if { [call agt_act "W-AGT-021" $agt_path 1] } { return }
    }

    # W-AGT-020: source maps, API specs and Swagger UI to outside clients (exposure reduction).
    # Tested on the path with any ;parameters removed, since ends_with would miss them.
    regsub -all {;[^/]*} $agt_path "" agt_path_bare
    if { $static::agt_block_specs && ([class match -- $agt_path_bare ends_with agt_spec_paths] || $agt_path_bare contains "/swagger-ui") && ![class match -- [IP::client_addr] equals agt_internal_nets] } {
        if { [call agt_act "W-AGT-020" $agt_path 1] } { return }
    }

    # Inspect form/JSON/XML bodies for the same strings (logins, sign-up, recovery).
    # Collect the declared length, capped at agt_max_body. A chunked body declares none, so
    # ask for the cap, and test for chunked FIRST: it overrides Content-Length, and a
    # request carrying "Content-Length: 0" beside it would otherwise go uninspected.
    # The cap is a limit, not a fix: only the first agt_max_body bytes are read, so a
    # payload behind that much padding is still unseen. Raise the cap, or use Advanced WAF,
    # where whole bodies matter.
    set agt_len 0
    set agt_cl [string trim [HTTP::header value "Content-Length"]]
    # Every Transfer-Encoding header, for the reason given at agt_ua: with only the last one
    # read, "chunked" followed by a second Transfer-Encoding header looked unchunked.
    set agt_te [string tolower [join [HTTP::header values "Transfer-Encoding"] ","]]
    if { $agt_te contains "chunked" } {
        set agt_len $static::agt_max_body
    } elseif { [regexp {^[0-9]{1,15}$} $agt_cl] } {
        # scan reads decimal. Used as a number directly, "029" is an invalid octal and "035"
        # is 29, and "string is integer" rejects the first: either way the body was skipped.
        scan $agt_cl %ld agt_len
        if { $agt_len > $static::agt_max_body } { set agt_len $static::agt_max_body }
    }
    if { [HTTP::method] eq "POST" || [HTTP::method] eq "PUT" || [HTTP::method] eq "PATCH" } {
        if { $agt_len > 0 } {
            HTTP::collect $agt_len
        }
    }
}

when HTTP_REQUEST_DATA {
    set agt_body_raw [HTTP::payload]
    # "+" is a space in a form body; see the note on agt_uri above.
    set agt_body [string tolower [URI::decode [string map {+ " "} $agt_body_raw]]]
    # Media types are case-insensitive and the "contains" operator is not.
    set agt_ctype [string tolower [join [HTTP::header values "Content-Type"] " "]]

    if { [class match -- $agt_body contains agt_canary_strings] || [regexp {_i[0-9]{2,7}_probe_missing} $agt_body] } {
        if { [call agt_act "W-AGT-004" "body-canary" 1] } { return }
    }
    if { [class match -- $agt_body_raw contains agt_jwt_none] } {
        if { [call agt_act "W-AGT-005" "body-jwt-alg-none" 1] } { return }
    }
    if { [regexp {artex'\s*(/\*|--|#|union\s|and\s|or\s)} $agt_body] } {
        if { [call agt_act "W-AGT-006" "body-sqli-tag" 1] } { return }
    }
    if { [regexp {i[0-9]{2,7}probe[0-9]{10}@} $agt_body] } {
        if { [call agt_act "W-AGT-007" "body-probe-account" 1] } { return }
    }
    # W-AGT-016 in a body, which includes a multipart file name (cs_up<nonce>.<ext>).
    if { [regexp $static::agt_probe_rx $agt_body] } {
        if { [call agt_act "W-AGT-016" "body-probe-marker" 1] } { return }
    }
    # W-AGT-014 in a form body: a parameter value that climbs directories. Form bodies only;
    # JSON and XML carry ../ legitimately too often (relative links, import paths).
    if { $agt_ctype starts_with "application/x-www-form-urlencoded" && [regexp {(^|[=&])[^&]*\.\.[/\\]} $agt_body] } {
        if { [call agt_act "W-AGT-014" "body-traversal" 1] } { return }
    }
    # W-AGT-008 in an upload: multipart filename shaped like an agent task artifact.
    if { [regexp {filename="?i[0-9]{3,7}\.(asp|aspx|ashx|jsp|jspx|php)} $agt_body] } {
        if { [call agt_act "W-AGT-008" "upload-task-artifact" 1] } { return }
    }
    # W-AGT-012: upload filename that climbs out of the upload directory, or names a Python
    # auto-import file (Amazon 2026-11-20: Cairn agents wrote sitecustomize.py this way).
    if { [regexp {filename="?[^"\r\n]*(\.\./|\.\.\\|sitecustomize\.py|usercustomize\.py)} $agt_body] } {
        if { [call agt_act "W-AGT-012" "upload-traversal" 1] } { return }
    }
    # W-AGT-009: inline DTD in an XML body (the XXE half of the SAML chain, CrowdStrike).
    # A base64 SAMLResponse hides this from the edge: the fix for that is in the IdP/SP.
    if { $agt_ctype contains "xml" && ($agt_body contains "<!doctype" || $agt_body contains "<!entity") } {
        if { [call agt_act "W-AGT-009" "xml-dtd" 1] } { return }
    }
    HTTP::release
}

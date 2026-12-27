# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-28

### Added

- PTR lookup with forward confirmation (FCrDNS) for IPv4 addresses and
  prefixes, explicit IPv6 addresses and sparse sampling of IPv6 `/64`s.
- Classification: `ok`, `multiple-ptr`, `no-ptr`, `fcrdns-mismatch`,
  `ptr-nxdomain-forward`, `timeout`, `servfail`, `error`.
- `generic-name` flag (embedded address and dynamic-style keyword
  heuristics, extensible with `--generic-regex`) and `outside-suffix` flag
  for `--expect-suffix`.
- Reverse-zone delegation check for `/24` in-addr.arpa zones, RFC 2317
  classless zones found through CNAMEs and IPv6 nibble zones: NS sets, lame
  servers (REFUSED, SERVFAIL, no AA bit), unresolvable server names, SOA
  serial drift, single-server zones and undelegated names.
- `--generate-zone` draft BIND output with templates such as
  `{ip-dashed}.example.net.`, honouring RFC 2317 CNAMEs, with optional
  forward records.
- Text, JSON and CSV output; rate limiting, concurrency, retries with
  resolver rotation and TCP fallback.
- Go package `github.com/thanhan92f1/ptr-audit` with reverse-name helpers
  (`ReverseName`, `ReverseZone`, `RFC2317Owner`, `ParseReverseName`).

[Unreleased]: https://github.com/thanhan92f1/ptr-audit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/ptr-audit/releases/tag/v0.1.0

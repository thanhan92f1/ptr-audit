// Package ptraudit audits reverse DNS for IP ranges an operator controls.
//
// For every address it looks up the PTR record, resolves each PTR name
// forward (A for IPv4, AAAA for IPv6) and checks that the original address
// is among the answers, the check known as forward-confirmed reverse DNS
// (FCrDNS). Results are classified (ok, no-ptr, multiple-ptr,
// fcrdns-mismatch, ptr-nxdomain-forward, timeout, servfail, error) and
// flagged when a name looks generic or falls outside the operator's
// expected domains.
//
// The package also inspects the delegation of the reverse zones involved:
// the NS set of each /24 in-addr.arpa zone, RFC 2317 classless zones found
// through CNAMEs and IPv6 nibble zones, with hints about lame servers. A
// draft BIND zone with PTR records for unnamed addresses can be generated
// from a host name template.
//
// IPv6 prefixes are never enumerated. Callers list IPv6 addresses
// explicitly or sample a few /64 networks with SampleV6.
package ptraudit

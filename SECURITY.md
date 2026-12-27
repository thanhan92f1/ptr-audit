# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please report security problems privately through GitHub's
"Report a vulnerability" button on the repository's Security tab
(private vulnerability reporting). Do not open a public issue.

Include the version, the command line used and, if possible, a minimal DNS
setup that triggers the problem. You should get a reply within a week.

## Scope

`ptr-audit` sends DNS queries to the resolvers and name servers it is
pointed at and parses their answers. Crashes or excessive resource use
caused by malicious DNS answers are in scope. Findings about the DNS
configuration of third parties are not.

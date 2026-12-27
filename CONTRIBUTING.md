# Contributing

Thanks for taking the time to improve `ptr-audit`.

1. Open an issue first for larger changes so the approach can be agreed on.
2. Keep pull requests focused. Add or update tests for every behaviour change;
   the test suite runs a small in-process DNS server, so new classifications
   or delegation cases should get records in `audit_test.go`.
3. Run the checks locally before pushing:

   ```sh
   gofmt -l .
   go vet ./...
   go test -race ./...
   golangci-lint run
   ```

4. Use documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
   2001:db8::/32) and `example.com` / `example.net` / `.test` names in tests,
   docs and examples.
5. Describe user-visible changes in `CHANGELOG.md` under `Unreleased`.

By contributing you agree that your contributions are licensed under the
Apache License 2.0.

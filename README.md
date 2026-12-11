# TLSWarden

A fast TLS auditor written in Go, using only the standard library.

## Features

- Probes TLS 1.0 to 1.3 separately and flags deprecated versions
- Checks expiry, host name, chain of trust, key size and signature algorithm
- Audits many servers at the same time and keeps the output in order
- JSON output and exit codes for CI and cron jobs

## Usage

Requires Go 1.22 or later.

```sh
go build -o tlswarden .
./tlswarden example.com mail.example.com:993
./tlswarden -json -days 30 example.com > report.json
```

| Option | Default | Meaning |
| --- | --- | --- |
| `-days` | 21 | Warn when a certificate expires within this many days |
| `-timeout` | 5s | Timeout per connection |
| `-workers` | 8 | Servers audited at the same time |
| `-json` | off | Print JSON |

Exit codes: `0` ok, `1` critical finding, `2` error.

## Design notes

Probes turn off automatic certificate verification on purpose. Otherwise a
broken certificate would abort the handshake before it could be examined. The
chain is then verified explicitly, and no application data is ever sent.

## Limitations

- Reports the cipher suite that was negotiated, not every suite the server accepts
- Cannot test SSLv3, which Go does not implement
- Does not check revocation (OCSP or CRL) or speak STARTTLS

## Tests

```sh
go test ./...
```

The tests start local TLS servers and need no internet access.

## License

MIT

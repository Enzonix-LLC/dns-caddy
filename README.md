# Enzonix DNS provider for Caddy

`dns.providers.enzonix` is a [Caddy](https://caddyserver.com) module that solves ACME DNS-01 challenges with the [Enzonix DNS API](https://my.enzonix.com/docs/domains/dns-api), so Caddy can get certificates for your domains, including wildcards like `*.example.com`.

It also implements the [libdns](https://github.com/libdns/libdns) interfaces (`GetRecords`, `AppendRecords`, `SetRecords`, `DeleteRecords`, `ListZones`), so you can use it as a Go library to manage records.

It works for domains registered with Enzonix that use **Premium DNS** (nameservers `gns1.enzonix.com` and `gns2.enzonix.com`).

## Installation

Build Caddy with the Enzonix provider:

```bash
xcaddy build --with github.com/Enzonix-LLC/dns-caddy/v2
```

## Create a token

1. In the Enzonix dashboard, open **Domains** and click **DNS API**.
2. Under **Permission**, choose **Certificates only**. Caddy only needs to add and remove `_acme-challenge` TXT records, and a Certificates-only token can't change anything else in your DNS.
3. If you want, limit the token to the domains this server uses, and give it an expiry date.
4. Copy the token (it starts with `dns_`). It's shown only once.

Give each server its own token. Then you can delete one without breaking the others.

## Configuration

### Caddyfile

```caddyfile
example.com, *.example.com {
	tls {
		dns enzonix {env.ENZONIX_DNS_TOKEN}
	}
}
```

Or set it once for every site, in the global options:

```caddyfile
{
	acme_dns enzonix {env.ENZONIX_DNS_TOKEN}
}
```

All options:

```caddyfile
dns enzonix {
	api_token {env.ENZONIX_DNS_TOKEN}
	endpoint  https://dns.enzonix.com/v1
	timeout   30s
}
```

| Option | Required | Description |
| --- | --- | --- |
| `api_token` | Yes | Enzonix DNS API token (`dns_…`). It can also be given inline: `dns enzonix <token>`. |
| `endpoint` | No | API base URL. Default `https://dns.enzonix.com/v1`. |
| `timeout` | No | HTTP timeout for each API request. Default `30s`. |

### JSON

```json
{
  "module": "acme",
  "challenges": {
    "dns": {
      "provider": {
        "name": "enzonix",
        "api_token": "{env.ENZONIX_DNS_TOKEN}"
      }
    }
  }
}
```

## How it works

- **ACME challenges** (TXT records named `_acme-challenge` or `_acme-challenge.<subdomain>`) are added and removed with `POST /acme/present` and `POST /acme/cleanup`. Cleanup removes only the record with that exact value, so challenges running at the same time don't interfere. These calls work with **Certificates only** and **Read & write** tokens.
- **Other record changes** (used only when you call the libdns methods yourself) need a **Read & write** token. They're sent as one request to `POST /zones/{zone}/records/batch`, so each call either fully succeeds or changes nothing. A single batch can hold up to 500 changes; larger calls are split into several batches.
- **Rate limits.** If the API answers `429`, the provider waits for the time in `Retry-After` and tries again. It also retries temporary `502 upstream_error` responses. A request is tried at most 4 times.
- **Errors** carry the API's error code, for example `enzonix: HTTP 403 insufficient_scope: …`. In Go, declare `var apiErr *enzonix.APIError`, call `errors.As(err, &apiErr)`, then check `apiErr.Code()`.

### Using it as a libdns provider

```go
import (
	"context"
	"os"

	enzonix "github.com/Enzonix-LLC/dns-caddy/v2"
)

p := &enzonix.Provider{APIToken: os.Getenv("ENZONIX_DNS_TOKEN")}
records, err := p.GetRecords(context.Background(), "example.com.")
```

The records it returns are typed libdns records (`libdns.Address`, `libdns.MX`, `libdns.SRV`, `libdns.CAA`, …). Their `ProviderData` field holds an `enzonix.RecordInfo` with the record ID, and whether the record is `Editable`, `Disabled`, its `Comment` and routing `Weight`. Record types libdns has no struct for (`PTR`, `TLSA`, `Redirect`) are returned as `libdns.RR`.

Some things to know:

- SOA and apex NS records are managed by Enzonix, so they aren't listed and can't be changed.
- Records that can't be changed through the API (`editable: false`, such as CDN records) are skipped by `DeleteRecords`.
- A TTL of 0 means the API default of 3600 seconds. The lowest TTL is 15 seconds. ACME challenge records always get a 60-second TTL.

## Upgrading from v1

v2 uses the new Enzonix DNS API at `https://dns.enzonix.com/v1`. Tokens from the old API don't work with it.

1. Create a new token as described in [Create a token](#create-a-token).
2. Change the build to the `/v2` module path: `xcaddy build --with github.com/Enzonix-LLC/dns-caddy/v2`.
3. Rename `api_key` to `api_token` in your config. `api_key` still works for now but logs a deprecation warning.
4. Remove any `endpoint` setting that points to the old API (`https://api.enzonix.com/v1/dns`).

The Caddy module ID is still `dns.providers.enzonix`, so the rest of your config stays the same.

## Development

```bash
go test -race ./...
```

The tests run against an in-memory fake of the API and need no network access or token.

## License

MIT © Enzonix

# 0047: Resolve keys with historical and network bounds

Status: Accepted

## Context

A current HTTPS snapshot has a freshness bound under
[RFC 9111](https://www.rfc-editor.org/rfc/rfc9111.html). Applications may need
to use only that cached snapshot or to evaluate older trust from their own
key history.

## Decision

A pinned directory carries public keys with unique IDs, unique
[RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) thumbprints and
half-open validity windows. Both endpoints of the caller's evaluation
interval must fit the window. A supplied embedded key must also match
the pin's restrictions.

Cache resolution with `fetch: false` reads a fresh snapshot without starting
or joining a fetch. Expiry and removal still apply. Literal address checks
use the HTTPS discovery policy without DNS or connection setup.

A source using `address_order: :lowest` admits every address first, then
attempts only the minimum address in Erlang tuple order. TLS authenticates
the configured hostname. The selected peer is recorded through cache hits
and conditional revalidation.

## Consequences

Callers supply trusted evaluation times and maintain pinned key history.
Cache-only callers own refresh scheduling. The selected address must
respond for single-address discovery to succeed.

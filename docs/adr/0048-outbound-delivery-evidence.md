# 0048: Classify outbound delivery from transport evidence

Status: Accepted

## Context

A caller can lose the response after the origin processes a request. An
intermediary can return a gateway error while the origin's outcome is still
unknown. [RFC 9110 Section 9.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2)
limits automatic retries of non-idempotent requests. Sections
[15.6.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.6.3) and
[15.6.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.6.5) describe
the 502 and 504 gateway responses.

## Decision

A response answers the call unless the status belongs to the caller's
unknown set, which always includes 502 and 504. Req's own transport errors
describe only the final attempt. Req refuses based on a first-attempt
adapter error or attachment failure. Its single-attempt transport classifies
the exact Finch request before converting any error to Req's error shape.

Finch can prove an HTTP/1 failure happened during connection setup.
[RFC 9113 Section 8.7](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.7)
defines HTTP/2 evidence that a peer did not process a stream. Finch may
rerun a partially streamed upload after a connection starts draining.
A stream or pool refusal therefore proves non-processing only for a nil
body, which cannot go through that partial-upload rerun path.

## Consequences

The journal hook writes the signed attempt before transport and can refuse
dispatch. Journal callers classify the attempt after transport. Callers
recover an unknown outcome under the receiver's idempotency contract.

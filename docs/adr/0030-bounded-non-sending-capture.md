<!--
SPDX-FileCopyrightText: 2027 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# 0030 Bounded capture with caller-owned responses

Plug applications need the original request content for signature verification
and control over the response when capture refuses. This record describes the
library and adapter boundaries.

## Decision

`RequestSeal.Capture.capture/2` reads through the public Plug connection API.
It applies an inclusive retained-byte limit and one monotonic budget across
reads. Only a clean completion within that budget installs replay. The existing
capture plug keeps its single-read policy and sends and halts on refusal.

Both entries prepare and retain the same message and use one Delivery adapter.
After the function refuses a read, the returned adapter refuses later body reads
and delegates response operations. Applications use that connection only to
finish the request.

## Adapter boundaries

The adapter can send an informational 100 Continue while reading. The application
owns the final response. A read already in progress can return after the
deadline. The adapter owns wire buffering, including HTTP/2 coalescing, and can
return more content than the requested read length.

The application can close HTTP/1 connections through the response. HTTP/2 stream
cleanup belongs to the server. Fatal transport and framing exceptions follow
the server's handling. These boundaries follow
[RFC 9110 Section 10.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.1),
[RFC 9112 Section 9.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.3), and
[RFC 9113 Section 8.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1).

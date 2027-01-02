# Source provenance

Published test material extracted from [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.txt), A.2.6. Promoted from existing fixtures without byte changes. Test keys are never operational credentials.

`upstream-SHA256SUMS` files are historical copies from the original fixture
layout and are not checkable in place. The local `SHA256SUMS` and corpus index
verify this directory layout.

`ecdsa-public-vectors.json` records the public coordinates and the signature integers for the
message `sample` with SHA-256 on P-256 and SHA-384 on P-384. The coordinates are written as SEC 1
uncompressed points. The two integers are concatenated at the curve's width. The inputs come from
[RFC 6979 A.2.5](https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.5) and
[A.2.6](https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.6).

---
tags:
  - sdd
  - delta
created: 2026-12-06
status: merged
related:
  - "[[024-encrypted-archive-support/spec]]"
---

# Delta: 7z KDF budget source and per-pair charge (#1385)

> [!info] Merged into `spec.md` at spec sync of this change.

## ADDED

### FR-049

Admission and decoding share the header's KDF budget; each distinct (power, salt) pair is charged once (A-B-A included), the header pair is prepaid, a refused charge is sticky, and a block's AES coders are admitted in listed order.

## MODIFIED

### Accounting of `max_kdf_work`

Old: pairs charged once, header pair reserved at 2^24. New: also when a pair returns after another; a header-pair-only archive needs just the reservation.

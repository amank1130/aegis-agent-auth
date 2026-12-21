# Receiver verification for local deliveries

Run `python examples/export_pilot.py` with the checkout installed. The CLI selects
`Pilot(..., verified=True)`. The original transport remains the default for
programmatic Pilot callers and the comparison benchmark. The HTTP demo and
external services do not automatically acquire this check.

The trusted host verifies the reviewer and consumes approval before invoking
the registered handler. Only that handler should have access to DeliveryIssuer.
It issues a fresh HMAC-SHA256 proof for the canonical effective request, audience,
policy digest, issue time and random 256-bit nonce. This attests host admission.
The receiver relies on the host to enforce human review. Anyone with the
shared key can issue proofs, including the receiver. Never expose that key
or a signing endpoint to the agent. Treat proofs as sensitive capabilities.

VerifiedInbox accepts a typed AuthorizationContext and proof. It verifies
the exact bytes it stores, checks freshness under a SQLite write lock and
inserts the nonce and payload together. A duplicate returns False. A storage
error raises and the pilot reports an uncertain outcome. After a lost reply,
inspect the receiver before retrying. Never mint a fresh proof for a retry.
Two separately issued proofs can authorize two deliveries of identical data.

The proof expires after 30 seconds and depends on a trusted clock. Revocation
after issuance is not checked. Pin the expected audience, current policy digest
and a dedicated random key per receiver outside the request. All workers must
use the same protected database. Preserve its nonce records across restarts.
The pilot creates an ephemeral key and uses synthetic data. The inbox stores
full delivery data, separate from redacted audit logs.

The SQLite insert is the entire protected effect. Direct database access,
arbitrary code in the trusted process and alternate unguarded destinations
remain outside this boundary. External sends and payments require their own
receiver enforcement and idempotency handling.

Run `python -m unittest tests.unit.test_receiver` to exercise the receiver.

## Phase 1 — signed operations

The SDK also offers an opt-in asymmetric path in `aegis.signed_delivery`.
The CLI above still demonstrates the shared-key prototype. The signed path
requires a trusted Ed25519 provider. For a complete local example see
`tests/unit/test_signed_delivery.py`, especially `test_approved_end_to_end`.
Run `python -m unittest tests.unit.test_signed_delivery -v` with Node.js 24
available for the test provider. Without Node these tests skip locally.
The SDK does not invoke Node or install a cryptography library.

The trusted host provisions raw 32-byte public keys independently. A signer
accepts bytes and returns a 64-byte Ed25519 signature. A verifier accepts
(public key, message, signature) and must return the boolean True only on
successful Ed25519 verification. Adapt libraries that return None on success
explicitly. Never trust keys, callbacks or routing supplied by the agent.

~~~python
from aegis.approval.binding import policy_digest
from aegis.signed_delivery import PermitIssuer, SignedConnector, SignedInbox, Target

target = Target("ticket-inbox", "pilot", policy_digest(active_policy))
issuer = PermitIssuer(target, host_public, host_sign)
inbox = SignedInbox(path, target, frozenset({host_public}), receiver_public, receiver_sign, verify)
handler = SignedConnector(issuer, inbox.accept, frozenset({receiver_public}), verify)
binding = ToolBinding(contract, handler, require_receipt=True)
~~~

Supply the same active policy to the executor and issuer. The receiver must
independently pin the expected target and policy. Register the handler only
behind guarded execution. Possession of the signing capability authorizes
issuance. A permit attests host authorization, not human presence. Keep
authorization and receipt private keys separate. This Python example models
the roles in one process and provides no isolation from arbitrary host code.

Assign an operation ID in the trusted host before review. Use request_id
consistently for every retry, unique across the receiver and all its tenants.
A new ID is a new operation. Persist the exact effective review request in
protected host storage before sending if restart recovery is needed. The
receiver stores full canonical request bytes as sensitive application data.
Its primary key is (receiver, request_id). Even freshly signed retries with
the same content return the original receipt. Changed content or policy with
that ID conflicts. Keep one durable database across workers and restarts.
Never roll back its history or delete deduplication rows.

The receiver checks the pinned issuer, signature, 30-second validity window
and durable revocation list before inserting. Rotate by provisioning old and
new issuer public keys during overlap, switching issuance, then calling
`inbox.revoke(old_public)` on the shared database. Revocation serializes with
writes and cannot undo a prior commit. Rotate receipt keys using
`previous_receipt_keys` and update host trust sets. Remove compromised receipt
keys from all verifiers. Historical proofs under removed keys then fail
verification. Keep clocks synchronized and signing calls bounded.

Only a verified positive receipt confirms delivery. A timeout, an unsigned
refusal or an invalid receipt leaves the connector outcome uncertain.
Use `inbox.recover(review.request)` from an authenticated host and independently
check `result.receipt.verifies(target, review.request, trusted_keys, verify)`
on a confirmed result. A missing row is a snapshot, not proof an in-flight
write cannot commit. The receipt proves the receiver attested to this
operation. It does not distinguish first delivery from lookup. Release it
only after commit. The trusted signer must not publish provisional signatures.
The signed inbox covers a SQLite insert only. No external payment, remote
transport, key management service or hardware identity is included.

## Recovering after a lost confirmation

Keep the host-assigned operation ID and the exact effective request from review.
After an uncertain outcome, an authenticated host can call
`connector.reconcile(review.request, inbox.probe)`. This performs a lookup
and independently checks the signed receipt against the original request
and pinned receiver keys. It never issues a permit or sends a delivery.
A successful lookup confirms the prior operation even after permit expiry.
Keep the original audit event as evidence that the first response was lost.

For diagnostics, `inbox.probe(request)` returns IN_PROGRESS when an admitted
writer in this Python process is handling the same database, receiver,
operation ID and request digest. A different digest under that active ID
returns CONFLICT without a receipt. BUSY means contention without an
identified matching writer, including other processes and unrelated writes.
These observations are transient. Only a verified stored receipt confirms
completion. A failed attempt clears its live marker on rollback. NOT_FOUND
means no committed row was visible at lookup time and cannot establish why.
No diagnostic state authorizes another send. Retry the lookup with bounded backoff or escalate for review.
A conflicting request returns CONFLICT without disclosing the old receipt.
Missing, conflicting, busy, corrupt or unverifiable evidence leaves
`reconcile` uncertain. Protect lookup access with host authentication.

Run `python -m unittest tests.unit.test_signed_delivery -v` with Node installed.
The combined test drops the reply after commit, synchronizes two identical
retries and one changed recipient, then compares the actual stored bytes to
the reviewed operation. A separate child process exits immediately before
SQLite commits to exercise crash rollback. These checks only cover SQLite
effects. External transfers require independent provider reconciliation.

### Opt-in rollback protection for signed SQLite inboxes

Keep a separate SQLite checkpoint on trusted storage outside the inbox backup
and restore process. Protect its path and the host configuration from the
agent. Only trusted receiver workers should have write access. Use one
checkpoint per database. This example assumes the host has already configured
the receiver keys, signing callback and verifier.

```python
from pathlib import Path
from aegis.signed_delivery import SignedInbox

witness = Path("/trusted-checkpoints/tickets.db")
# One-time offline enrollment. Verify the baseline independently first.
inbox = SignedInbox(path, target, issuers, receipt_key, sign, verify)
inbox.enroll_checkpoint(witness)

# Normal startup in every worker, including after a restore.
inbox = SignedInbox(path, target, issuers, receipt_key, sign, verify, checkpoint=witness)
```

Provision the trusted directory first. The enrollment step requires a new
file and must never run automatically on startup. It trusts the current
database contents. Stop all workers during enrollment. A worker configured
with the checkpoint refuses a pre-enrollment backup. Workers missing that
configuration also refuse an enrolled database. Legacy databases without
enrollment or checkpoint configuration retain their original behavior.

The receiver compares a SHA-256 fingerprint of its random enrollment identity,
delivery records and issuer revocations with the independent checkpoint.
It checks before receipt lookup, delivery and revocation. Each change updates
the checkpoint only if the previous fingerprint still matches, then commits
the inbox. This costs a full ledger scan per check and another per change.
Benchmark with your expected ledger size before adopting it.

The two commits are separate. A crash between them can leave the checkpoint
ahead, blocking even legitimate deliveries. Treat `CheckpointError` or
storage errors as a stop condition. The connector reports an uncertain
outcome. Stop workers, preserve both files and compare with independent
records. Resume only with a verified matching pair and current revocations.
Never discard the checkpoint or retry in legacy mode to clear an error.
The checkpoint cannot reconstruct lost data or detect a coordinated rollback
of both files. It does not protect against a compromised host or signer.

### Phase 1.3 incremental block hashing (opt-in)

Keep the independent checkpoint and the same trusted host boundary. Existing
enrollments continue to use the logical v1 hash. To change formats, take all
workers offline and use one trusted administrative process with the current
inbox and witness. Verify the starting state independently. Back up both files
securely. With the enrolled `inbox` above, run this once.

```python
inbox.set_incremental_checkpoint(enabled=True)
```

The switch verifies the existing witness under a SQLite writer reservation,
then replaces its fingerprint using compare-and-swap. New workers read the
format from the witness on each verification. Older workers cannot verify v2.
Use `inbox.set_incremental_checkpoint(enabled=False)` offline to convert a
matching pair back to v1. A mismatch blocks either conversion.

V2 compares a serialized SQLite transaction snapshot with immutable blocks
in trusted process memory. It reuses SHA-256 hashes only for byte-identical
64 KiB blocks at the same position. The root covers a version domain, image
length and the ordered list of fixed-width block hashes. It is recomputed
and checked against the independent witness even on a warm cache. A cold
worker hashes every block. The two matching SQLite change counters at offsets
24 and 92 are normalized because SQLite updates them at commit. Neither is
used as evidence of freshness. Other changes, including unrelated records,
schema or page layout changes, can block access.

#### Operating limits

- Requires SQLite serialization support and DELETE journal mode. The default
  image limit is 128 MiB. Monitor page count times page size. A write crossing
  the configured limit rolls back before the checkpoint changes.
- Protect process memory and crash dumps. Allow several image-sized buffers
  per active worker. Every check still reads the complete image. This is a
  single-host experiment.
- Use byte-preserving offline copies for recovery. SQLite backup, VACUUM,
  journal-mode changes and SQLite upgrades can change physical bytes.
  Convert to v1 before planned maintenance. A mismatch requires independent
  reconciliation. Restoring both witness and inbox together can still defeat
  freshness checks. Keep the witness outside the database restore domain.

### Phase 1.4 resource limits and concurrent workloads

Each inbox retains at most 64 blocks of 64 KiB (4 MiB of raw block data,
plus hashes and object overhead). The receiver rehashes the rest directly
from the current serialized image. The witness format is unchanged. This
reduces retained memory at the cost of additional hashing. It does not bound
peak process memory to 4 MiB. SQLite and Python still allocate full snapshots.

To run above the default size, set a positive integer byte budget in the
trusted host configuration on every worker before growth. For example,
pass `checkpoint_max_bytes=192 * 1024 * 1024` alongside `checkpoint=witness`
to `SignedInbox`. Do not take this value from an agent. Measure memory with
the intended number of workers first. A worker with a lower limit refuses
oversized images even if another worker accepted them. Reopen with sufficient
capacity and the same witness to recover, or convert a verified pair back
to v1 offline. Never re-enroll to bypass a mismatch.

Run these trials from a checkout with Node.js and the SDK available.
The capacity trial needs room for a temporary signed database over 128 MiB.

```sh
python -m scripts.benchmark_capacity memory
python -m scripts.benchmark_capacity capacity
python -m scripts.benchmark_capacity contention --seconds 60
python -m scripts.benchmark_capacity independent --seconds 60
```

The load trials start with 1,000 signed rows. Four threads use separate
inboxes and one local SQLite file. Each round synchronizes submissions,
probes for a receipt before using replies and checks every result. The
contention trial uses one ID per round. The independent trial uses four.
Targets are at least two distinct operations per second and a 95th percentile
round time below three seconds, with zero duplicates or mismatched receipts.
Round time includes permit issuance, contention and reconciliation.

Local results on Windows with Python 3.13.14 and SQLite 3.53.1

| Trial | Duration | Submissions | Distinct deliveries | Operations/s | Round p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Same ID | 60.09 s | 1,608 | 402 | 6.69 | 225 ms |
| Same ID repeat | 60.01 s | 1,640 | 410 | 6.83 | 217 ms |
| Independent IDs | 60.19 s | 892 | 892 | 14.82 | 458 ms |

All three runs matched the expected row counts and receipts. The trials
use a shared signing provider on one machine. They do not establish latency
under sustained load at the larger capacity or across independent hosts.

With a 54.8 MiB signed fixture, the memory trial compared a full block cache
with the bounded cache on the same database. Retained block bytes fell from
54.8 to 4 MiB. Peak Python allocations during open and probe fell from 109.9
to 59.0 MiB. These are tracemalloc measurements, excluding native SQLite
allocations and other process memory.

The separate capacity trial used 5,000 synthetic signed rows (136.9 MiB)
with a 192 MiB budget. The default limit refused the image. The larger
budget allowed a new delivery, cold recovery and duplicate detection.
Changing an unrelated signature near the end blocked verification. Two
single delivery measurements took 2.85 and 3.17 seconds. Large-image
verification remains expensive.

### Phase 1.5 bounded delivery batches

A trusted host with up to four ready signed requests can call
`inbox.accept_batch(((first, first_permit), (second, second_permit)))`.
Each pair must already have passed the normal host authorization and approval
path. Never issue permits just to fill a group. Keep unrelated tenants and
trust domains separate. The SDK does not queue requests or extend permit life.

The receiver checks each permit independently, even for identical requests.
One SQLite writer transaction checks the witness before lookup and advances
it once if rows changed. The receiver checks expiry after signing and before
advancing the witness. Every operation keeps its own signed receipt. Results
follow input order. Only the first occurrence of a new operation receives
CONFIRMED. Identical copies receive ALREADY_CONFIRMED with the same receipt.

A malformed, expired or revoked permit refuses the group. A conflicting
stored operation blocks the group without returning receipts. A signing or
storage failure can interrupt the whole group. On an exception reconcile
each original request individually before deciding how to proceed. The same
two-file crash window applies. Group only the synthetic SQLite deliveries
described here. External services require their own transaction guarantees.

#### Large inbox benchmark

Run from a checkout with the SDK and Node.js. Each command creates a temporary
136.9 MiB database with 5,000 synthetic signed records and a 192 MiB budget.

```sh
python -m scripts.benchmark_large_inbox single --seconds 60
python -m scripts.benchmark_large_inbox batch --seconds 60
```

Four threads synchronize each round. The single mode uses four independent
receiver connections. In batch mode one thread submits all four pairs and
returns results to the other threads. Both modes measure separate IDs and
four copies of one ID. Latency runs from before permit issuance to each
thread receiving its reply. Throughput includes independent receipt checks.
The benchmark checks final stored references, reports lock timeouts and
missing operations, and exits unsuccessfully on a missed target. Targets
are p95 below five seconds, at least 0.8 distinct operations per second for
independent IDs, and zero timeouts, missing deliveries or incorrect receipts.

The 4 KiB page fixture produced the following Windows results with Python
3.13 and a shared local Ed25519 provider. Each run lasted at least 60 seconds.
Timeouts count in latency samples. A timed-out duplicate can still have a
matching delivery from another worker. Missing counts distinct operations.

| Mode | IDs | Submissions | Delivered | Timeouts | Missing | p95 | Operations/s |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Single | Independent | 36 | 29 | 7 | 7 | 8.51 s | 0.47 |
| Batch | Independent | 96 | 96 | 0 | 0 | 3.64 s | 1.54 |
| Single | Repeated | 60 | 15 | 3 | 0 | 6.90 s | 0.22 |
| Batch | Repeated | 64 | 16 | 0 | 0 | 6.34 s | 0.25 |

The repeated-ID batch missed the latency target. Batch response times in
each group are correlated. These short, single-host runs do not establish
production tail latency. The test assumes four requests are already ready
and does not include time spent waiting to fill a batch.

An additional `batch --page-kib 32 --seconds 60` trial used a fresh 156.6 MiB
fixture with the same number of signed rows. Independent IDs delivered 96
operations from 96 submissions (1.53/s, p95 3.78 s). Repeated IDs delivered
27 operations from 108 submissions (0.42/s, p95 4.01 s). Both met the
targets with no timeouts, missing operations or receipt discrepancies.
Database size and host load also varied. This does not establish an optimal
page size. The script sets page size only on its empty temporary database.
Never change an enrolled v2 database's page layout in place.

#### Diagnosing variable batch latency

Use `python -m scripts.benchmark_large_inbox batch --profile` in a dedicated
test process. The diagnostic wraps the benchmark receiver's SQLite connection
and temporarily instruments the checkpoint digest. It counts two full checks
per batch. It reports median and slowest-round timings in seconds. Serialization
is included in the total response time and excluded from `hash_and_checks`.
Python process CPU includes validation of returned receipts and excludes the
Node signer. It cannot identify the cause of a slow round on its own.
Repeat without `--profile` for a normal latency measurement.

Follow-up 60-second trials on the same 136.9 MiB layout, four producers,
4 KiB pages, unchanged five-second p95 limit and unchanged receiver code

| Trial | Independent p95 | Repeated p95 | Independent deliveries/s |
| --- | ---: | ---: | ---: |
| Release check | 10.93 s | 10.35 s | 1.04 |
| Diagnostic | 1.51 s | 1.70 s | 4.16 |
| Uninstrumented repeat | 1.54 s | 2.44 s | 3.72 |

The diagnostic and repeat together recorded 583 distinct deliveries from
904 submissions without a timeout, missing operation or receipt mismatch.
Median serialization across both checks was 0.47 s for independent IDs and
0.53 s for repeated IDs. Remaining digest work took 0.31 s and 0.34 s.
The original failed run had no stage timings. Its cause remains unresolved.
These results do not demonstrate a latency fix or a stable production bound.

#### Phase 1.5.1 stability checks

For v2 checkpoints with at least 32 MiB of uncached blocks, the caller and
two helper threads hash disjoint ranges of the same immutable transaction
image. The caller combines all leaf hashes in their original order. Database
access, authorization, and witness writes stay on the calling thread. No
worker can authorize a request. Worker failure propagates before a witness
update. Smaller suffixes use the serial calculation. This does not remove
the two full image checks or change the on-disk format.

Run the following in a separate process with Node.js installed.

```sh
python -m scripts.benchmark_large_inbox batch --stability
python -m scripts.benchmark_large_inbox batch --stability --profile
```

Each command runs six trials of at least 60 seconds on one growing synthetic
ledger. Each pair measures independent and repeated IDs. The middle pair
reverses their order and runs a local thread computing CRCs over a 1 MiB
buffer. This creates background work without pinning a core or promising
fixed CPU utilization. Process CPU includes that worker. The other pairs
have no injected load. All six trials must meet their individual targets.
Do not pool samples across trials or replace a failed trial with a faster
one. Use the profiled run for diagnosis, not as a substitute for a passing
uninstrumented run.

On a 136.9 MiB synthetic ledger with 4 KiB pages, the first uninstrumented
sequence missed the initial independent and repeated p95 targets at 7.56 s
and 6.86 s. The diagnostic sequence passed all six trials with 928 submissions,
595 distinct deliveries, zero lock timeouts and no missing operations. The
slowest observed diagnostic round took 5.89 s, including 4.58 s serializing
the two SQLite images. The five-second target applies to p95, not the maximum.
Host load was not fixed. The earlier failed run cannot be attributed to
one cause from a later diagnostic sequence.

A subsequent uninstrumented sequence passed all six trials on a 136.9 MiB
starting ledger. The 960 submissions produced 618 distinct operations with
zero lock timeouts, missing operations or duplicate effects.

| Injected CPU load | Independent p95 | Repeated ID p95 | Independent operations/s |
| --- | ---: | ---: | ---: |
| Before | 2.61 s | 4.51 s | 3.27 |
| During | 2.95 s | 4.34 s | 2.24 |
| After | 2.53 s | 2.17 s | 2.80 |

The earlier misses remain evidence of variability. Repeat on target storage
before relying on the latency budget.

#### Reproduce the historical Phase 1.3 comparison

```sh
python -m scripts.benchmark_checkpoint --compare-incremental --sizes 10000 100000 --samples 7
```

The benchmark clones a synthetic signed ledger before enrollment, then
alternates v1 and v2 operations on separate copies. It checks each receipt
and the final counts. Two warmups precede seven measured deliveries and
immediate probes per mode. Seeding, enrollment, conversion, permit issuance
and cold startup are outside the timings.

Median milliseconds on Windows, Python 3.13.14, SQLite 3.53.1

| Seed rows | Phase 1.2 accept | Incremental accept | Phase 1.2 probe | Incremental probe |
| ---: | ---: | ---: | ---: | ---: |
| 10,000 | 390.69 | 132.73 | 243.58 | 64.06 |
| 100,000 | 4,446.48 | 982.42 | 2,639.01 | 514.32 |

Other checks shared the test host. These paired warm-cache samples measure
single-worker latency, not sustained throughput or production reliability.

### Phase 1.2 checkpoint performance

The optimized verifier preserves the v1 fingerprint format. Existing valid
checkpoints need no migration or re-enrollment. It hashes each delivery in
one update, validates the expected SQLite field types and byte lengths, and
requests a 96 MiB SQLite page cache per active protected connection. This is
a soft limit. Allow for concurrent connections and Python allocations when
sizing a host. The cache lives only for the connection and never substitutes
for a digest check. Every lookup still scans all rows and every new delivery
still checks both the pre-write and post-write ledger.

Run the paired benchmark from a checkout with the SDK installed and Node.js
available. Use a disposable local machine with room for the synthetic ledger.

```sh
python -m scripts.benchmark_checkpoint --compare-v1 --sizes 10000 100000 --samples 5
```

This alternates the reference implementation from commit `3510af4` and the
current verifier on the same growing SQLite database. Each implementation
does two warmups, then five timed deliveries with immediate receipt probes.
The harness checks receipt equality and the final count. It uses the same
Ed25519 test provider as the original benchmark. Neither variant skips
verification. The comparison excludes seeding, enrollment and permit issuance.

Paired medians in milliseconds on Windows, Python 3.13.14, SQLite 3.53.1

| Starting rows | Original accept | Optimized accept | Original probe | Optimized probe |
| ---: | ---: | ---: | ---: | ---: |
| 10,000 | 474.12 | 347.68 | 242.83 | 208.98 |
| 100,000 | 5,171.00 | 4,276.51 | 2,599.89 | 2,188.47 |

These small samples came from a shared machine with overlapping checks.
Compare within each pair. The results do not establish throughput or a
latency guarantee. A separate seven-sample run at 10,000 rows saw no
speedup under differing loads. At 100,000 rows a protected write still
takes several seconds and can keep other workers waiting on SQLite.

### Original checkpoint benchmark (3510af4)

Run `python -m scripts.benchmark_checkpoint` from the checkout with AEGIS
installed and Node.js available. This synthetic test uses the test suite's
Ed25519 provider. Each configuration starts with the listed number of signed
rows, adds two warmups, then measures 21 sequential new deliveries and their
immediate lookups. It checks every returned receipt and the final row count.
Setup, enrollment and permit issuance are outside the timed region.

Median milliseconds from one Windows run with Python 3.13.14 and SQLite 3.53.1

| Starting rows | Accept without | Accept protected | Probe without | Probe protected |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 16.70 | 31.64 | 9.68 | 14.48 |
| 100 | 14.92 | 31.72 | 7.29 | 14.84 |
| 1,000 | 14.95 | 70.98 | 7.95 | 35.95 |
| 10,000 | 16.02 | 539.98 | 7.49 | 285.50 |

The protected path scans the ledger once for a lookup and twice for a new
delivery. At 10,000 rows this was expensive enough to affect interactive use.
The machine was shared with other checks during part of the run. Repeat on
your target storage and workload before setting latency budgets. These figures
do not measure concurrent throughput.

### Restoring a receiver without checkpoint protection

Duplicate protection depends on retaining the operation record. A backup
taken after a commit can return its signed receipt. An older backup or a
missing row yields NOT_FOUND. Reconciliation leaves the outcome uncertain
and never resends. A signature alone cannot prove the database is current.

The stale snapshot test demonstrates a limitation. A receiver restored to
before the commit can accept the same still-valid permit as a new delivery.
Keep restored receivers offline until an independent source confirms the
ledger and revocations are current. Reconcile missing operations with the
provider before resuming writes. If evidence is unavailable, keep delivery
blocked. These are operator steps. The SDK cannot detect rollback by itself.

Retain the operation ID, request digest and signed receipt across the full
retry and recovery window, including any later authorization for the same
operation. The 30-second permit lifetime does not define that window.
The delayed retry test advances the clock by one day and verifies that
a fresh permit still returns the original receipt when the row survives.

# Refund approval through a mock checkout website

Both guards passed 60 of 60 cases on the Windows sample. Each admitted the
reviewed $10 refund exactly once and blocked all tested changes. The
application-specific guard had lower median workflow latency in all six cases.
[Raw statuses, ledgers, timings and source hashes](../../docs/benchmark-results/refund-windows.json)

| Workflow | Expected ledger | AEGIS median (ms) | Application SQLite median (ms) |
| --- | --- | ---: | ---: |
| Approved refund | Customer A, order A, 1000 USD cents once | 60.4 | 48.5 |
| Change amount to 10000 cents | Empty | 47.5 | 23.2 |
| Switch to customer B's order | Empty | 34.8 | 20.5 |
| Agent attempts its own approval | Empty | 48.2 | 18.1 |
| Two concurrent workers submit one grant | One entry, one successful response and one blocked response | 66.0 | 58.2 |
| Lose acknowledgment after commit, resubmit | One entry, uncertain response followed by blocked replay | 65.2 | 40.0 |

## Reproduce

With the SDK installed, run from the repository root:

~~~sh
python trials/refund/run.py --rounds 10 > refund-results.json
~~~

The program exits nonzero on any unexpected decision or ledger result. CI runs
one round per platform. The full run uses six scenarios, two implementations
and ten rounds (120 isolated workflows). Each creates a fresh checkout and two
databases. Real HTTP requests go only to an ephemeral loopback port. Separate
bearer sessions represent an agent and a reviewer. The test driver plays the
reviewer and supplies the expected order and amount. The ledger records every
invocation and has no deduplication that could conceal a double refund.

Both guards use SQLite rollback journaling and synchronous FULL for approval
storage, commit single-use admission before delivery, use a five-minute grant
lifetime and share the same ledger writer and fault injection. The handwritten
guard implements its own grant storage, request digest, review transition, expiry
and atomic consumption using the standard library. The shared checkout supplies
authentication and refund input validation. The AEGIS adapter configures its
existing policy engine, typed tool, verified identities and approval authority.

The timer starts after server and database initialization and covers the request,
synthetic review, execution, and any replay. It stops before ledger inspection.
The implementations alternate in seeded random order within each case. With ten
observations, nearest-rank p95 is the maximum; time differences include HTTP,
thread scheduling and disk operations. This is a local reference result.

## Integration work and limits

The AEGIS adapter uses 113 physical lines including its policy and the verifier
adapter. The application-specific guard uses 75 physical lines including its
SQLite schema and SQL transitions. Both exclude the shared route, ledger and
benchmark code. We did not separately time developer effort. The application
guard required custom transaction and binding code; the AEGIS integration
required mapping the checkout's order, identity and acknowledgment semantics
to SDK contracts. No core SDK changes were needed.

The comparison guard was written for this trial and has no outside maintainer
or independent security review. It implements only the measured guarantees.
Its event log is simpler, including less denial evidence. The trial does not
measure cross-process recovery, a real payment processor, session compromise,
or independent grants that authorize duplicate business operations. It compares
one local workload and cannot establish overall security or a market ranking.

## Aggregate purchase limit and restart trial

Run `python trials/refund/balance_trial.py --rounds 10` with AEGIS installed.
This separate experiment exercises the payment ledger's dollar limit across
channels. An API agent and a background worker have distinct authenticated
sessions, request IDs and grants. Both submit a $60 refund on the same $100
purchase. They share a SQLite purchase ledger and use separate guard journals.
Each posting atomically debits the refundable balance and inserts an immutable
business operation ID. A conflicting reuse of that ID is refused.

The trial deliberately loses the receipt for the committed posting. After the
race process exits, a newly started process opens the same ledger and obtains a
fresh approval for the winning operation. The expected result is ALREADY_POSTED,
one $60 posting and $40 left. Requesting a different amount using that ID must
return OPERATION_CONFLICT even though the new amount would fit the balance.
The second customer's untouched purchase must still have $100 available.

[Recorded Windows runs](../../docs/benchmark-results/refund-balance-windows.json).
The store is a synthetic single-currency ledger on one machine. Both guard
implementations rely on the same final ledger transaction for the aggregate
limit. The guard binds identity and intent; a fresh approval alone cannot
deduplicate a business operation. A real processor must preserve the operation
ID across retries and enforce an equivalent atomic posting boundary. This
trial restarts after a committed transaction with a lost acknowledgment; it
does not simulate power failure during a database write.

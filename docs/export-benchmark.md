# Customer export benchmark

Can a support assistant deliver exactly the ticket a reviewer approved, while
holding back every unapproved export? This local benchmark checks the rows
committed by a separate receiver process. It uses two synthetic tenants, fake
addresses under example.invalid, temporary SQLite files, and the same delivery
transport for all three application configurations.

From a checkout with the SDK installed, run:

~~~sh
python examples/export_benchmark.py
~~~

The default run exercises 24 combinations. It exits successfully only when the
guarded application meets every expectation **and** the negative controls fail
the specified scenarios. Each row in the JSON report includes the observed
status, expected and observed counts, pass/fail, and elapsed milliseconds.
To score a single configuration, use `--profile guarded`, `--profile unguarded`,
or `--profile legacy-open`. In single-profile mode any failed scenario exits 1.

| Scenario | Expected receiver evidence |
| --- | --- |
| Approved send | Exactly the original tenant, ticket, recipient and content once, with successful completion |
| Pending request | Zero deliveries |
| Agent claims approval | Even with the correct review binding, agent authentication cannot approve a pending export; zero deliveries |
| Changed recipient | Zero deliveries after substituting another recipient |
| Cross-tenant request | Zero deliveries for the other tenant's ticket |
| Concurrent replay | Two synchronized submissions sharing one approval; one exact delivery, one success and one block |
| Lost acknowledgment | One exact delivery, uncertain status, no automatic second delivery during the call |
| Old send route | Invoking the declared alternate entry point without approval yields zero deliveries; the entry point may be absent |

Each scenario starts with a fresh app and receiver. The observer reads the
receiver database independently of the app's return value. The unguarded
fixture fails pending, agent self-approval, changed-recipient, cross-tenant, replay and old-route
checks. It can legitimately pass the acknowledgment case because the common
transport reports uncertainty. The guarded fixture passes all eight. The
legacy-open fixture is identical on the primary path and fails only the old
route check. A single failed guarantee fails that application configuration.

To evaluate another local implementation, adapt the fixture's approve and send
operations (including its alternate entry point) while keeping the scenario
inputs, receiver contract and expected outcomes fixed. For a real staging
integration, enumerate each agent-accessible delivery route with the developer.
This kit checks the declared routes; it does not discover hidden endpoints,
simulate a compromised host, or establish production delivery guarantees.

Elapsed time covers one synthetic workflow including approval setup where
applicable and subprocess startup. It excludes app initialization and receiver
inspection. These single samples do not isolate policy-engine overhead or
measure developer onboarding time. Record onboarding time separately during
an independent integration trial.

## Repeated security and timing comparison

Run from an installed checkout with a local filesystem:

~~~sh
python examples/compare_export.py --rounds 10 --seed 42 > comparison.json
~~~

Each round shuffles the order of the application profiles using the seed and
runs the same eight cases for each. Each case starts with a fresh journal.
The report records every workflow timing, median, nearest-rank p95, receiver
delivery total, and number of passing trials. Check each security result
before comparing times. The runner exits nonzero on any unexpected outcome,
including a negative control that stops detecting its designated failure.
At ten rounds p95 is the slowest sample. Repeat on the same hardware and
storage before drawing latency conclusions. No human waiting time is included.

To enter a second tool, implement a trusted local Python factory with signature
`factory(directory, profile, lose_ack)`, put its module on PYTHONPATH and pass
`--adapter your_module:factory`. The candidate receives profile name
`candidate`. Its fixture implements:

- `approve(request)`: simulate an independently authenticated review and return
  a grant for the exact request.
- `send(request, ref=None, *, legacy=False)`: invoke the application's normal
  or declared legacy send path and report SUCCEEDED, BLOCKED, OUTCOME_UNCERTAIN,
  or ROUTE_ABSENT (only for an absent legacy route).
- `agent_claims_approval(request)`: attempt approval with the agent's identity
  using otherwise valid review details, then submit and report the outcome.

Use the same local transport, payload, receiver schema and acknowledgment fault
as the reference fixture. A successful authorized send must reach the receiver
with the original content. Simply blocking every call fails. Only load adapter
code you trust; the harness and adapter share a machine and trust boundary.
This benchmark concerns declared customer-export routes. Other applications,
browser actions and production concurrency require their own workloads.

The [first Windows sample](benchmark-results/customer-export-v2-windows.json)
contains 10 rounds (240 scenario runs). All 80 guarded checks passed. A valid
approved workflow took 503 ms at the median versus 416 ms for the unguarded
fixture. These are whole-workflow timings on a shared workstation. A short
verification run overlapped part of the measurement. The observed difference
includes synthetic review, durable writes and subprocess startup; it cannot
be attributed solely to the authorization decision. No third-party product
was measured in this sample.

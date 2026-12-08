# ntfy integration trial

## December 2026 reproducibility run

The public quickstart at commit `ef440269ef622c442ef2f6220a34ba5c008c7ca1`
installed in a fresh Windows Python 3.13.14 environment using cached dependency
wheels and a short temporary directory. The receiver showed zero deliveries
for the other tenant and pending approval, one after approval and one after replay.

To repeat the timing trial, follow **Reproduce on Windows** below and set
`$env:AEGIS_TRIAL_TIMING="1"` before running both commands. Run the baseline
before applying the dispatcher patch. Each mode warms up once and times ten
successful interactive sends to an IPv4 loopback receiver. Every sample checks
the exact payload and one new delivery. Timing covers CLI entry through return
and excludes argument preparation, approval issuance and human review time.

| Windows local send | Median |
| --- | ---: |
| Unmodified ntfy | 15.353 ms |
| Guarded ntfy | 63.828 ms |
| Difference between medians | 48.475 ms |

This single-machine run uses the pinned upstream revision below and the AEGIS
development checkout. The measured difference includes the guarded connector,
authorization and local persistence. Interactive and background routes each
recorded zero deliveries while pending, zero after a recipient change, one for
the approved payload and zero additional deliveries on replay. Rejection and
missing host context also produced zero deliveries. The receiver here is a
synthetic HTTP service. Timing varies with machine load and storage.

On Windows with Python 3.13.14, an independent loopback HTTP receiver accepted
one approved notification from a patched copy of the Python ntfy client. The
receiver verified the synthetic credential and captured the exact topic, title,
and message. The trial used the upstream CLI parser, configuration loader and
baseline HTTP backend. In guarded mode the host sends through a receipt-aware
HTTP connector. The runner called the real console entry function in a trusted
worker process. [Pinned upstream source](https://github.com/dschep/ntfy/tree/c4ef3b54f26390b7b51ec612f41f11a1ba284227)

| Scenario | New deliveries |
| --- | ---: |
| Unmodified CLI send | 1 |
| Unmodified shell-completion formatter | 1 |
| Rejected notification | 0 |
| Approved topic changed before sending | 0 |
| Completion notification without approval | 0 |
| CLI invocation outside the trusted host | 0 |
| Approved original topic, title and body | 1 |
| Repeat with consumed reference | 0 |

## Changes and effort

One upstream file changed: the notify dispatcher in ntfy/__init__.py delegates
to ntfy_trial_host.dispatch. The private adapter, including synthetic identity
verification and policy, is in this directory alongside the runner and patch.
The AEGIS runtime required zero changes. The upstream project declares GPLv3;
the patch contains upstream context. The trial is outside the shipped SDK.

The hardest part was finding the correct boundary. The upstream dispatcher
merges backend configuration with per-call options and can select plugins
dynamically. Guarding only the send command would miss the shell notification
route. The adapter instead accepts one backend and two synthetic topics, pins
the receiver origin in trusted host configuration, and passes the reviewed
title, body and topic to the host HTTP connector. The delivery password is absent
from caller configuration in the guarded trial.

Approximately three minutes elapsed from initial repository inspection to the
first passing guarded run (08:31:58–08:34:46 local clock, including setup).
This was an automated trial using an existing AEGIS development environment.
A first-time developer's integration time remains unmeasured. The first baseline
captured both notifications but failed during Windows temporary-file cleanup.
Running the upstream entry point in a child process allowed its retained YAML
file handle to close before cleanup. The repeat baseline exited successfully.

## Reproduce on Windows

Start at the AEGIS repository root with its SDK environment available. Use a new
upstream checkout for the baseline. Git and dependency installation need network
access. The trial itself sends synthetic HTTP requests exclusively to loopback.

~~~powershell
git clone https://github.com/dschep/ntfy.git .verification/ntfy-trial
git -C .verification/ntfy-trial checkout --detach c4ef3b54f26390b7b51ec612f41f11a1ba284227
uv pip install --target .verification/ntfy-deps --python .venv/Scripts/python.exe requests==2.34.2 appdirs==1.4.4 ruamel.yaml==0.19.1
$env:PYTHONPATH="$PWD\src;$PWD\.verification\ntfy-trial;$PWD\.verification\ntfy-deps"
.\.venv\Scripts\python -B trials/ntfy/run.py baseline
git -C .verification/ntfy-trial apply ../../trials/ntfy/dispatcher.patch
.\.venv\Scripts\python -B trials/ntfy/run.py guarded
~~~

Run Python with assertions enabled. The receiver checks the approved payload
against a fixed expected value. A failed assertion makes the run fail.

## Limits and next integration improvement

The scope is notification delivery through ntfy's dispatcher. The trial uses a
trusted host with separate synthetic agent and reviewer identities. It does not
isolate arbitrary Python code, govern commands executed by the upstream done
feature, or support every backend. The completion case exercises the formatter
used by shell integration without executing a shell command. Direct backend
calls with independent credentials remain outside the boundary.

The upstream HTTP backend discards the response and does not check its status.
A successful handler return alone cannot establish receiver acceptance. For a
production connector, explicitly validate the downstream acknowledgment and
represent a lost acknowledgment as uncertain. A small documented adapter
template for binding final arguments and keeping transport credentials in the
host would address the main integration friction observed here.


## Private preview wheel verification

The guarded workflow passed with AEGIS 0.1.0a1 imported from the preview
environment's site-packages. The trial reused the pinned, patched ntfy checkout
and its cached dependencies. The AEGIS source directory was excluded from
PYTHONPATH. To repeat after installing the release wheel, set PYTHONPATH to the
patched ntfy checkout and its dependency directory only, set
`AEGIS_TRIAL_RECEIPT_CASES=1`, and run `trials/ntfy/run.py guarded` using
the preview interpreter with assertions enabled.

The receiver observed one approved notification and zero additional deliveries
after replay. Changed topic, rejected request, unapproved completion and missing
host context each produced zero deliveries. In separate receipt scenarios,
queue acceptance and pre-effect refusal each added zero deliveries. A mismatched
acknowledgment after delivery added one and the executor reported OUTCOME_UNCERTAIN.
These outcomes cover the configured CLI paths and synthetic receiver contract.

### Upstream attribution

The removed lines and surrounding context in `dispatcher.patch` come from
Daniel Schep's ntfy project at commit
`c4ef3b54f26390b7b51ec612f41f11a1ba284227`. The AEGIS trial changes its
dispatcher to call the trial host. The upstream project declares GPLv3.
See [the upstream license text](LICENSE.ntfy). The repository-level Apache-2.0
notice describes the AEGIS SDK. The preview wheel and standalone vault demo
do not contain this patch.

## Two-route evaluation with private release 0.1.0a2

The interactive send command read a synthetic text report from a file. A
background worker invoked ntfy's real done command, running a fixed local
no-op and generating the same completion report. Each route used its own
approval. The HTTP receiver captured every accepted topic, title and UTF-8 body.

| Additional deliveries | Interactive send | Background completion |
| --- | ---: | ---: |
| Missing approval | 0 | 0 |
| Approved recipient changed | 0 | 0 |
| Exact approved text at original recipient | 1 | 1 |
| Replay | 0 | 0 |

The local run verified version 0.1.0a2 in site-packages and excluded SDK source
from PYTHONPATH. Use the installed preview interpreter with the guarded command
above. For this evaluation only the trial runner changed. It reused one existing
upstream dispatcher change and one trusted host adapter. Both routes reached
the same guarded send boundary. The worker explicitly established host context
on its own thread. The completion command itself runs before the delivery
decision; production hosts must independently restrict job execution.

Quickstart clarification: locate the last common delivery function and list
all user-facing and worker callers. Establish verified host context in each
worker before entering the guard. Check approvals against the final formatted
payload. This automated evaluation reused an existing patch and synthetic
verifiers; independent onboarding time remains unmeasured.

### Receiver disconnect after delivery

Run the guarded trial above with AEGIS_TRIAL_RECEIPT_CASES=1. The synthetic
HTTP receiver records the approved notification, then closes the connection
before sending response headers. The host reports OUTCOME_UNCERTAIN with
ACKNOWLEDGMENT_MISSING. The receiver records the expected payload exactly once.
Retrying the same approval produces APPROVAL_CONSUMED and zero additional
deliveries. Only the independent receiver can establish the actual delivery
in this case. A new approval would represent a separate operation.

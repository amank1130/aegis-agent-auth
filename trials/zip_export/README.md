# Private preview integration rehearsal

We connected CPython's existing ZIP document extraction function to the
released AEGIS 0.1.0a2 wheel. The standard-library CLI normally opens the
source ZIP and calls `ZipFile.extractall(destination)`. The adapter keeps that
function and registers it behind the host's approved export tool. Source code
for CPython and the AEGIS SDK needed zero edits. This is local file delivery
into synthetic inboxes, with no external service, authentication provider or
network dependency.

## Result

| Submitted operation | Review room | Archive |
| --- | ---: | ---: |
| Pending approval followed by changed recipient | 0 files | 0 files |
| Original request with matching approval | 1 exact document | 0 files |
| Replay of consumed approval | 0 additional files | 0 files |

The receiver check compared the complete file bytes. Each connector invocation
that reaches extraction uses a new delivery directory so a duplicate write
cannot silently overwrite the first file. The test ran outside the checkout in
isolated Python mode and checked the installed SDK version and import location.

## Integration effort and limits

The connector is in connector.py. The executable acceptance test is in run.py.
The measured interval from inspecting CPython's extraction call to the first
successful isolated run was 71 seconds. This excludes initial project discovery
and uses an existing release environment and the bundled synthetic vault host.
An independent developer's first-time integration time remains unmeasured.

The quickstart leaves one application-specific decision to the developer:
which bytes constitute the version under review? Here the approval binds the
SHA-256 digest of the complete ZIP. The connector hashes the bytes it opens,
accepts exactly one fixed member and extracts from those same in-memory bytes.
Repacking a ZIP changes its version even if the document text stays identical.

The guarded host exposes one export route. CPython's original CLI, direct
Python calls and filesystem write access remain independent routes for a caller
with local OS privileges. A deployment must give write access to the trusted
host and restrict the agent to the guarded interface. This rehearsal did not
test OS isolation, untrusted archive size handling, or a background job.

## Repeat

Install the a2 wheel and unpack vault-preview.zip as described in the release.
Copy connector.py and run.py to a separate directory. From that directory run
the preview environment's Python interpreter with
`-I run.py /absolute/path/to/unpacked/app`. A passing run prints the three
receiver counts and exits successfully.

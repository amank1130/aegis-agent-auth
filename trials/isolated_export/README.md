# Isolated document export trial

On a non-root Linux Docker host using ordinary host UID mapping, install AEGIS
in the host interpreter. From the repository root run:

~~~sh
docker pull python:3.12-slim
python -m trials.isolated_export.run
~~~

The local service owns a mode-0700 directory, a randomly generated document,
two receiver directories and the approval journal. The agent runs as UID 65534
with no network or capabilities and a read-only root filesystem. To actually
exercise file permissions, the test deliberately exposes the protected directory
as a writable bind mount. The agent must receive a permission error opening the
document and creating a file in either inbox. Missing files do not count as a pass.

The agent can submit operations over a Unix socket. The service checks the
kernel-provided peer UID before mapping it to the fixture identity. A separate
trusted reviewer fixture preapproves one document digest and destination.
The verifier compares all receiver files with the original random bytes after
every request. The approval journal and source contents stay with the service.

After the approved delivery and replay check, the runner closes the host
listener and launches a worker with the same container restrictions. The worker
must observe a refused connection at the previously working socket. The runner
checks that the one approved file still has its original bytes and the archive
is empty. This covers an outage before admission. A disconnect after admission
would require a separate outcome-reconciliation test.

Run `python -m trials.isolated_export.run --lost-reply` to exercise a
worker disconnect after completed delivery. The host closes the socket after
confirming the file and reading its committed admission and receipt events.
The worker reports an uncertain outcome on EOF, then retries the same approval.
The host checks that the retry cannot invoke the tool and that the receiver
still holds exactly one file with the expected name and bytes. This exercises
loss of the host-to-worker reply after the receiver has acknowledged delivery.

This is a single-tenant fixture using local filesystem permissions as delivery
authority. It does not test cloud credentials, host compromise, multi-tenant
revocation or untrusted code running within the trusted service. Run only on
a trusted Docker host. The untrusted agent receives no Docker control socket.

## Deployment permission check

On the Linux reference host, run `python -m trials.isolated_export.run`.
The first agent container reads one byte of a disposable canary and attempts to
create a small marker in each inbox. It reports successful accesses as JSON
with the effective UID, operation and path. Canary contents never appear in
the report. Exit 0 requires a clean probe and all guarded delivery assertions.
Exit 2 with a findings report means a direct path was reachable. A missing
file, container error or missing report is an incomplete check.

To exercise the broken configurations independently, append
`--configuration readable-source` or `--configuration writable-archive`.
Both must exit 2. Run `python -m trials.isolated_export.negative_controls` to
verify both exit codes and exact findings. Each run uses new temporary paths.
The probe and the subsequent guarded agent use the same image, UID, mounts and
privilege settings. Results apply only to these paths and this configuration.

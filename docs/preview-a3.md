# Evaluate the private AEGIS 0.1.0a3 candidate

Download the wheel and vault-preview.zip from the private release into an empty
directory. Use an ordinary non-root Linux account (UID other than 65534) on a
trusted Docker host with standard host UID mapping, Python 3.12+ and venv.
Setup needs access to the wheel dependencies and container registry unless cached.

~~~sh
python3 -m venv consumer
consumer/bin/python -m pip install ./aegis_agent_auth-0.1.0a3-py3-none-any.whl
consumer/bin/python -m zipfile -e vault-preview.zip app
docker pull python:3.12-slim
~~~

Run the evaluation from that directory with one command:

~~~sh
consumer/bin/python -I app/verify.py
~~~

Expect nine named tests, receiver counts, and a final isolated-export PASS line.
A nonzero exit means the evaluation failed. The final check runs synthetic agent
code as UID 65534 without networking, Linux capabilities or a Docker control socket.
The test requires permission errors on real direct read/write attempts and
checks every delivered file against the original bytes.

## Deployment responsibilities

- Give the trusted sender and agent separate OS identities. Only the sender
  should have vault and receiver permissions and delivery credentials.
- Authenticate the agent and reviewer independently. Derive tenant storage
  paths and recipient mappings from verified identity in the trusted host.
- Store a reviewed document digest; hash and send the same byte buffer.
- Consult shared session state when admitting work. In this single-machine
  fixture the SQLite access lock spans execution. Revocation waits for an
  admitted export to finish and blocks later admissions, including after a
  worker restart. Long operations delay revocation.
- The tests exercise OS isolation, tenant routing and revocation in separate
  fixtures. Production identity integration and multi-machine ordering still
  need deployment-specific verification.

The v0.1.0a2 release retains its own five-test bundle and quickstart.

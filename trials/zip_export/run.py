"""Run alongside the extracted a2 vault-preview.zip using the installed release wheel."""

import sys
import sysconfig
import tempfile
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from unittest import TestCase
from zipfile import ZipFile

import aegis

bundle = Path(sys.argv[1]).resolve()
sys.path[:0] = [str(Path(__file__).resolve().parent), str(bundle)]
from connector import guarded_extract  # noqa: E402

from examples.document_vault import Vault  # noqa: E402


def main():
    check = TestCase()
    check.assertEqual(version("aegis-agent-auth"), "0.1.0a2")
    check.assertTrue(
        Path(aegis.__file__).resolve().is_relative_to(Path(sysconfig.get_path("purelib")).resolve())
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "design.zip"
        approved = b"synthetic design v1\r\n"
        with ZipFile(source, "w") as archive:
            archive.writestr("design.txt", approved)
        inboxes = {name: root / name for name in ("review-room", "archive")}
        for path in inboxes.values():
            path.mkdir()
        vault = Vault(root, export_connector=guarded_extract(source, inboxes))

        def submit(destination, reference=None):
            request = dict(
                request_id="zip-export",
                audience="vault",
                agent=vault.agent.identity.model_dump(),
                tool="export",
                tool_revision="v1",
                action="send",
                resource=dict(kind="document", identifier="design"),
                arguments=dict(document="design", version=archive_version, destination=destination),
            )
            return vault.executor.execute(
                request, authentication=vault.agent.evidence, approval_reference=reference
            )

        def contents():
            return {
                name: [f.read_bytes() for f in directory.glob("*/design.txt")]
                for name, directory in inboxes.items()
            }

        archive_version = sha256(source.read_bytes()).hexdigest()
        pending = submit("review-room")
        check.assertFalse(pending.tool_invoked)
        ref = pending.approval_reference
        reviewer = vault.human.evidence
        review = vault.authority.review(ref, authentication=reviewer)
        check.assertEqual(
            review.request.arguments.to_dict(),
            dict(document="design", version=archive_version, destination="review-room"),
        )
        vault.authority.approve(ref, expected_binding=review.binding, authentication=reviewer)
        check.assertFalse(submit("archive", ref).tool_invoked)
        check.assertEqual(contents(), {"review-room": [], "archive": []})
        check.assertEqual(submit("review-room", ref).status.value, "SUCCEEDED")
        check.assertFalse(submit("review-room", ref).tool_invoked)
        check.assertEqual(contents(), {"review-room": [approved], "archive": []})
        print("Changed recipient: 0 files. Approved: 1 exact document. Replay: 0 additional files.")


if __name__ == "__main__":
    main()

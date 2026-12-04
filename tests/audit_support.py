from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import Mock

from aegis import (
    ExecutableToolRegistry,
    GuardedExecutor,
    SQLiteAuditJournal,
    ToolBinding,
    ToolSpec,
    load_policy,
)
from tests.support import DocumentArguments, HostVerifier, document, resolve_resource, rule


class AuditTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temp_root = Path(__file__).resolve().parents[1] / ".verification" / "tests"
        self._temp_root.mkdir(parents=True, exist_ok=True)
        self._temp = tempfile.TemporaryDirectory(dir=self._temp_root, prefix="aegis-")
        self.directory = Path(self._temp.name)
        self.addCleanup(self._cleanup_own_files)
        self.path = self.directory / "audit.sqlite3"
        self.journal = SQLiteAuditJournal(self.path)
        self.handler = Mock(return_value={"synthetic": "result"})

    def _cleanup_own_files(self) -> None:
        # Delete only newly created test files, with an explicit workspace check.
        target = self.directory.resolve()
        if not target.is_relative_to(self._temp_root.resolve()):
            raise RuntimeError("UNSAFE_TEST_CLEANUP_PATH")
        self._temp.cleanup()

    def executor(self, *rules: dict[str, Any], **kwargs: Any) -> GuardedExecutor:
        spec = kwargs.pop(
            "spec",
            ToolSpec(
                "documents", "v1", frozenset({"read", "write"}), DocumentArguments, resolve_resource
            ),
        )
        bindings = ExecutableToolRegistry(
            [
                ToolBinding(
                    spec,
                    kwargs.pop("handler", self.handler),
                    require_receipt=kwargs.pop("require_receipt", False),
                )
            ]
        )
        return GuardedExecutor(
            load_policy(json.dumps(document(*(rules or (rule(),))))),
            registry=bindings,
            journal=self.journal,
            audience="test-host",
            identity_verifier=kwargs.pop("identity_verifier", HostVerifier()),
            **kwargs,
        )

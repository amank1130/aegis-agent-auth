"""Independent SQLite witness for the signed inbox. Both files are host-controlled."""

import hashlib
import secrets
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path


class CheckpointError(RuntimeError):
    """The inbox and the trusted checkpoint cannot be reconciled automatically."""


_BLOCK = 65536
DEFAULT_IMAGE_LIMIT = 128 * 1024 * 1024
_CACHED_BLOCKS = (4 * 1024 * 1024) // _BLOCK
_V2 = b"AEGIS2:"
_PARALLEL_THRESHOLD = 32 * 1024 * 1024


def _leaf_hashes(view: memoryview) -> bytes:
    return b"".join(
        hashlib.sha256(view[offset : offset + _BLOCK]).digest()
        for offset in range(0, len(view), _BLOCK)
    )


def _suffix_hashes(view: memoryview) -> bytes:
    """Hash disjoint, block-aligned spans of the same immutable snapshot."""
    if len(view) < _PARALLEL_THRESHOLD:
        return _leaf_hashes(view)
    span = ((len(view) + 3 * _BLOCK - 1) // (3 * _BLOCK)) * _BLOCK
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(_leaf_hashes, view[:span])
        second = pool.submit(_leaf_hashes, view[span : 2 * span])
        last = _leaf_hashes(view[2 * span :])
        # Preserve v2 block order regardless of completion order. Propagate
        # worker failures before any witness write, even if other spans finished.
        return first.result() + second.result() + last


class BlockCache:
    """Immutable blocks in trusted process memory. Always check the witness."""

    def __init__(self, max_bytes: int = DEFAULT_IMAGE_LIMIT) -> None:
        if type(max_bytes) is not int or max_bytes < 1:
            raise ValueError("Expected a positive SQLite image byte limit")
        self.max_bytes = max_bytes
        self._blocks: tuple[tuple[bytes, bytes], ...] = ()

    def digest(self, db: sqlite3.Connection) -> bytes:
        if not db.in_transaction or not hasattr(db, "serialize"):
            raise CheckpointError("SQLite transaction and serialization required")
        if db.execute("PRAGMA main.journal_mode").fetchone() != ("delete",):
            raise CheckpointError("Incremental checkpoints require DELETE journal mode")
        size = db.execute("PRAGMA main.page_size").fetchone()[0]
        pages = db.execute("PRAGMA main.page_count").fetchone()[0]
        if not 0 < size * pages <= self.max_bytes:
            raise CheckpointError("Incremental checkpoint image size out of range")
        image = db.serialize()
        if len(image) != size * pages or image[24:28] != image[92:96]:
            raise CheckpointError("Inconsistent SQLite image")
        # SQLite updates these two equal change counters at COMMIT. They
        # are not freshness evidence. Bind every other byte, including schema.
        old = self._blocks
        blocks = []
        root = hashlib.sha256(b"aegis-image-v2" + len(image).to_bytes(8, "big"))
        view = memoryview(image)
        prefix = max(1, _CACHED_BLOCKS) * _BLOCK
        for index, offset in enumerate(range(0, min(prefix, len(image)), _BLOCK)):
            data = image[offset : offset + _BLOCK]
            if not offset:
                data = data[:24] + bytes(4) + data[28:92] + bytes(4) + data[96:]
            if index < len(old) and old[index][0] == data:
                entry = old[index]
            else:
                entry = (data, hashlib.sha256(data).digest())
            if index < _CACHED_BLOCKS:
                blocks.append(entry)
            root.update(entry[1])
        if len(image) > prefix:
            root.update(_suffix_hashes(view[prefix:]))
        self._blocks = tuple(blocks)
        return _V2 + root.digest()


def _digest(db: sqlite3.Connection) -> bytes:
    # Keep the pre- and post-write scans on the same connection's page cache.
    # This is a soft ceiling in KiB, not an allocation or a trust cache.
    db.execute("PRAGMA main.cache_size=-98304")
    h = hashlib.sha256(b"aegis-inbox-v1")
    for query in (
        "SELECT identity FROM inbox_enrollment",
        "SELECT key FROM revoked_issuers ORDER BY key",
    ):
        h.update(b"T")
        for row in db.execute(query):
            h.update(b"R")
            for value in row:
                if isinstance(value, str):
                    h.update(b"S")
                    data = value.encode()
                elif isinstance(value, bytes):
                    h.update(b"B")
                    data = value
                else:
                    raise CheckpointError("Invalid inbox record")
                h.update(len(data).to_bytes(8, "big"))
                h.update(data)
    # Same v1 framing, one hash update per delivery. Check storage types and
    # fixed widths before using precomputed headers. Never pad or truncate.
    h.update(b"T")
    text64 = b"S" + (64).to_bytes(8, "big")
    blob32 = b"B" + (32).to_bytes(8, "big")
    blob64 = b"B" + (64).to_bytes(8, "big")
    rows = db.execute(
        "SELECT receiver,op,body,digest,key,ref,sig FROM signed_deliveries ORDER BY receiver,op"
    )
    for receiver, op, body, digest, key, ref, sig in rows:
        if (
            type(receiver) is not str
            or type(op) is not str
            or type(body) is not bytes
            or type(digest) is not str
            or type(key) is not bytes
            or type(ref) is not str
            or type(sig) is not bytes
        ):
            raise CheckpointError("Invalid inbox record")
        name, operation = receiver.encode(), op.encode()
        fingerprint, reference = digest.encode(), ref.encode()
        if len(fingerprint) != 64 or len(key) != 32 or len(reference) != 64 or len(sig) != 64:
            raise CheckpointError("Invalid inbox record length")
        h.update(
            b"".join(
                (
                    b"RS",
                    len(name).to_bytes(8, "big"),
                    name,
                    b"S",
                    len(operation).to_bytes(8, "big"),
                    operation,
                    b"B",
                    len(body).to_bytes(8, "big"),
                    body,
                    text64,
                    fingerprint,
                    blob32,
                    key,
                    text64,
                    reference,
                    blob64,
                    sig,
                )
            )
        )
    return h.digest()


def enroll(db: sqlite3.Connection, path: Path) -> None:
    db.execute("CREATE TABLE inbox_enrollment (identity BLOB NOT NULL)")
    db.execute("INSERT INTO inbox_enrollment VALUES (?)", (secrets.token_bytes(32),))
    digest = _digest(db)
    # Never create a replacement witness during normal startup or recovery.
    with path.open("xb"):
        pass
    with closing(_connect(path)) as witness, witness:
        witness.execute("CREATE TABLE checkpoint (id INTEGER PRIMARY KEY, digest BLOB NOT NULL)")
        witness.execute("INSERT INTO checkpoint VALUES (1, ?)", (digest,))


def _connect(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)


def verify(
    db: sqlite3.Connection, path: Path | None, cache: BlockCache | None = None
) -> bytes | None:
    enrolled = db.execute("SELECT 1 FROM sqlite_master WHERE name='inbox_enrollment'").fetchone()
    if path is None and not enrolled:
        return None
    if path is None or not enrolled:
        raise CheckpointError("Inbox checkpoint configuration mismatch")
    with closing(_connect(path)) as witness:
        rows = witness.execute("SELECT id,digest FROM checkpoint LIMIT 2").fetchall()
    if len(rows) != 1 or rows[0][0] != 1 or type(rows[0][1]) is not bytes:
        raise CheckpointError("Invalid checkpoint")
    saved = rows[0][1]
    if len(saved) == 32:
        digest = _digest(db)
    elif cache is not None and saved.startswith(_V2) and len(saved) == len(_V2) + 32:
        digest = cache.digest(db)
    else:
        raise CheckpointError("Unknown checkpoint format")
    if saved != digest:
        raise CheckpointError("Inbox checkpoint mismatch")
    return digest


def advance(
    db: sqlite3.Connection,
    path: Path | None,
    previous: bytes | None,
    cache: BlockCache,
    *,
    incremental: bool | None = None,
) -> None:
    if path is None and previous is None:
        return
    if path is None or previous is None:
        raise CheckpointError("Missing checkpoint")
    if incremental is None:
        incremental = len(previous) != 32
    current = cache.digest(db) if incremental else _digest(db)
    # Commit first. A crash before the inbox commits must block further operations.
    with closing(_connect(path)) as witness, witness:
        witness.execute("PRAGMA synchronous=FULL")
        changed = witness.execute(
            "UPDATE checkpoint SET digest=? WHERE id=1 AND digest=?", (current, previous)
        )
        if changed.rowcount != 1:
            raise CheckpointError("Checkpoint changed during delivery")

"""Guard the single-document export path from Python's zipfile CLI."""

from hashlib import sha256
from io import BytesIO
from uuid import uuid4
from zipfile import ZipFile

from aegis import ConnectorReceipt, ReceiptCode


def guarded_extract(source, inboxes):
    def send(request):
        args = request.arguments
        # The host owns the input path and both receiver directories.
        data = source.read_bytes()
        if sha256(data).hexdigest() != args["version"]:
            return ConnectorReceipt(
                operation_id=request.request_id, code=ReceiptCode.VERSION_UNAVAILABLE
            )
        with ZipFile(BytesIO(data)) as archive:
            if archive.namelist() != ["design.txt"]:
                return ConnectorReceipt(operation_id=request.request_id, code=ReceiptCode.REFUSED)
            receipt = uuid4().hex
            target = inboxes[args["destination"]] / receipt
            target.mkdir()
            archive.extractall(target)
        return ConnectorReceipt(
            operation_id=request.request_id, code=ReceiptCode.CONFIRMED, provider_reference=receipt
        )

    return send

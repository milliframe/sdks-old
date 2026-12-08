"""A transfer may take longer than a request may wait for its answer, and a Cloud call drops no setting in silence.

Loopback only: the storage stand-in below reads an upload slowly on purpose.
"""

from __future__ import annotations

import json
import socket
import threading
import time
import unittest

from milliframe import Client, ValidationError

BODY_BYTES = 12 * 1024 * 1024
#: The stand-in takes 512 KiB every 0.1 s: about 2.4 s for the body, three times the client's 0.8 s.
READ_BYTES, READ_EVERY_S, CLIENT_TIMEOUT_S = 512 * 1024, 0.1, 0.8


class SlowStorage:
    """One PUT, read at a steady slow pace into a small buffer, then answered 200."""

    def __init__(self) -> None:
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.url = f"http://127.0.0.1:{self.listener.getsockname()[1]}"
        self.received = 0
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self) -> None:
        connection, _ = self.listener.accept()
        with connection:
            head = b""
            while b"\r\n\r\n" not in head:
                head += connection.recv(4096)
            head, _, rest = head.partition(b"\r\n\r\n")
            length = int([line.split(b":")[1] for line in head.split(b"\r\n") if line.lower().startswith(b"content-length")][0])
            self.received = len(rest)
            while self.received < length:
                time.sleep(READ_EVERY_S)
                self.received += len(connection.recv(READ_BYTES))
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    def close(self) -> None:
        self.listener.close()
        self.thread.join(timeout=5)


class Api:
    """POST /v1/uploads answers with a link to the slow storage; nothing else is asked of it."""

    def __init__(self, storage_url: str) -> None:
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.url = f"http://127.0.0.1:{self.listener.getsockname()[1]}"
        self.storage_url, self.asked = storage_url, []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += connection.recv(65536)
                head, _, body = data.partition(b"\r\n\r\n")
                length = int(([line.split(b":")[1] for line in head.split(b"\r\n") if line.lower().startswith(b"content-length")] or [b"0"])[0])
                while len(body) < length:
                    body += connection.recv(65536)
                self.asked.append(head.split(b"\r\n")[0].decode())
                sent = json.loads(body) if body else {}
                answer = json.dumps({
                    "upload_id": "upl_01SLOWUPLOAD1", "upload_url": f"{self.storage_url}/bucket/clip.mp4?sig=abc", "upload_method": "PUT",
                    "upload_headers": {"Content-Length": str(sent.get("size_bytes", 0)), "Content-Type": "video/mp4"},
                    "upload_expires_in_sec": 900, "source_uri": "r2://scratch/org/uploads/clip.mp4",
                }).encode()  # fmt: skip
                connection.sendall(b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " + str(len(answer)).encode() + b"\r\n\r\n" + answer)

    def close(self) -> None:
        self.listener.close()
        self.thread.join(timeout=5)


class TransferTest(unittest.TestCase):
    def test_an_upload_that_outlasts_the_request_timeout_still_arrives_whole(self) -> None:
        storage = SlowStorage()
        api = Api(storage.url)
        try:
            client = Client(api_key="test-key", base_url=api.url, timeout=CLIENT_TIMEOUT_S, max_retries=0)
            started = time.monotonic()
            target = client.upload_file(bytes(BODY_BYTES), filename="clip.mp4", content_type="video/mp4")
            took = time.monotonic() - started
        finally:
            api.close()
            storage.close()
        self.assertEqual(target.source_uri, "r2://scratch/org/uploads/clip.mp4")
        self.assertEqual(storage.received, BODY_BYTES)
        self.assertGreater(took, CLIENT_TIMEOUT_S, "the upload did take longer than one request may wait")

    def test_the_cloud_refuses_a_self_hosted_setting_before_anything_is_sent(self) -> None:
        api = Api("http://127.0.0.1:9")
        try:
            client = Client(api_key="test-key", base_url=api.url, max_retries=0)
            for setting in ({"mode": "shadow"}, {"session_id": "s-1"}):
                with self.assertRaises(ValidationError) as raised:
                    client.analyze(file=b"0123", filename="clip.mp4", model="pii-video", **setting)
                self.assertIn("self-hosted", str(raised.exception))
        finally:
            api.close()
        self.assertEqual(api.asked, [], "no upload was made for a call that was refused")


if __name__ == "__main__":
    unittest.main()

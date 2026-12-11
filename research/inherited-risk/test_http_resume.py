import io
import tempfile
import unittest
from unittest import mock
from urllib.error import HTTPError

import pilot

URL = "https://api.securityscorecards.dev/projects/github.com/a/b"


class Response:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        return b'{"ok": true}'


class ResumeRetryTests(unittest.TestCase):
    def test_transient_failure_is_retried_on_resume(self):
        calls = {"n": 0}

        def fake_urlopen(request, timeout=30):
            calls["n"] += 1
            if calls["n"] <= 3:
                raise HTTPError(request.full_url, 503, "unavailable", {}, io.BytesIO(b"busy"))
            return Response()

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(pilot, "urlopen", fake_urlopen), \
                mock.patch.object(pilot.time, "sleep"):
            self.assertEqual(pilot.HTTP(tmp).json(URL)["status"], "error")
            self.assertEqual(pilot.HTTP(tmp).json(URL)["status"], "ok")

    def test_definitive_404_is_still_cached(self):
        calls = {"n": 0}

        def fake_urlopen(request, timeout=30):
            calls["n"] += 1
            raise HTTPError(request.full_url, 404, "not found", {}, io.BytesIO(b"{}"))

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(pilot, "urlopen", fake_urlopen), \
                mock.patch.object(pilot.time, "sleep"):
            pilot.HTTP(tmp).json(URL)
            pilot.HTTP(tmp).json(URL)
        self.assertEqual(calls["n"], 1)


if __name__ == "__main__":
    unittest.main()
"""Tests hors ligne de l'étape 2 (aucun appel réseau : requests est simulé)."""
import unittest
from unittest import mock

import requests

from cisco_audit_tool.config import Platform
from cisco_audit_tool.dnac import DnacClient
from cisco_audit_tool.http import ApiError, ReadOnlySession, ReadOnlyViolation
from cisco_audit_tool.ise import IseClient

P_DNAC = Platform("Catalyst Center", "https://dnac.example.com", "user", "S3cret!")
P_ISE = Platform("ISE", "https://ise.example.com", "user", "S3cret!")


def resp(status=200, json=None, url="https://x/y"):
    r = requests.Response()
    r.status_code = status
    r.url = url
    r._content = (__import__("json").dumps(json or {})).encode()
    return r


class ReadOnlyGuard(unittest.TestCase):
    def test_write_methods_blocked(self):
        s = ReadOnlySession(None, 5)
        for m in ("PUT", "DELETE", "PATCH", "POST"):
            with self.assertRaises(ReadOnlyViolation):
                s.request(m, "https://dnac.example.com/dna/intent/api/v1/network-device")

    def test_auth_post_allowed_only_on_listed_path(self):
        s = ReadOnlySession(None, 5, auth_post_paths=("/auth/token",))
        with mock.patch.object(requests.Session, "request", return_value=resp()) as m:
            s.request("POST", "https://h/dna/system/api/v1/auth/token")
            m.assert_called_once()
        with self.assertRaises(ReadOnlyViolation):
            s.request("POST", "https://h/dna/intent/api/v1/template")

    def test_http_refused_and_verify_cannot_be_disabled(self):
        s = ReadOnlySession(None, 5)
        with self.assertRaises(ApiError):
            s.request("GET", "http://h/x")
        with mock.patch.object(requests.Session, "request", return_value=resp()) as m:
            s.request("GET", "https://h/x", verify=False)
            self.assertNotIn("verify", m.call_args.kwargs)
            self.assertEqual(m.call_args.kwargs["timeout"], 5)


class Secrets(unittest.TestCase):
    def test_password_never_printed(self):
        self.assertNotIn("S3cret", str(P_DNAC))
        self.assertNotIn("S3cret", repr(P_DNAC))

    def test_missing_credentials(self):
        with self.assertRaises(ApiError):
            DnacClient(Platform("Catalyst Center", "https://h", "", ""))
        with self.assertRaises(ApiError):
            IseClient(Platform("ISE", "https://", "u", "p"))

    def test_error_message_has_no_secret(self):
        c = DnacClient(P_DNAC)
        with mock.patch.object(requests.Session, "request", return_value=resp(401)):
            with self.assertRaises(ApiError) as e:
                c.ping()
        self.assertIn("401", str(e.exception))
        self.assertNotIn("S3cret", str(e.exception))


class Dnac(unittest.TestCase):
    def test_token_then_get_and_retry_on_401(self):
        c = DnacClient(P_DNAC)
        seq = [resp(json={"Token": "T1"}), resp(401), resp(json={"Token": "T2"}), resp(json={"response": 12})]
        with mock.patch.object(requests.Session, "request", side_effect=seq):
            self.assertEqual(c.ping()["devices"], 12)
        self.assertEqual(c._s.headers["X-Auth-Token"], "T2")

    def test_pagination(self):
        c = DnacClient(P_DNAC)
        pages = [resp(json={"Token": "T"}), resp(json={"response": [{"i": 1}, {"i": 2}]}), resp(json={"response": [{"i": 3}]})]
        with mock.patch.object(requests.Session, "request", side_effect=pages) as m:
            items = list(c.get_paged("/dna/intent/api/v1/network-device", limit=2))
        self.assertEqual([x["i"] for x in items], [1, 2, 3])
        self.assertEqual(m.call_args_list[2].kwargs["params"]["offset"], 3)


class Ise(unittest.TestCase):
    def test_ping_falls_back_to_ers(self):
        c = IseClient(P_ISE)
        seq = [resp(404), resp(json={"OperationResult": {"resultValue": [{"value": "3.3"}]}})]
        with mock.patch.object(requests.Session, "request", side_effect=seq):
            self.assertEqual(c.ping()["api"], "ERS")


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Exercise only local Flask policy decisions with isolated SQLite and fixture files."""
import os
from pathlib import Path
import runpy
import secrets
import sys
import tempfile
import unittest
from unittest.mock import patch

BACKEND = Path(__file__).resolve().parents[1] / "backend"
MAC = "02:00:00:00:00:01"


class PortalAccess(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.password = secrets.token_urlsafe(24)
        self.enterContext(patch.dict(os.environ, DATA_DIR=str(root), DATABASE=str(root/"fixture.db"),
                                     NEIGHBOR_NODES="", ADMIN_USERNAME="owner",
                                     ADMIN_PASSWORD=self.password, SECRET_KEY=secrets.token_urlsafe(32)))
        self.enterContext(patch.object(sys, "path", [str(BACKEND), *sys.path]))
        module = runpy.run_path(str(BACKEND/"app.py"))
        self.app = module["app"]
        self.app.config.update(TESTING=True)
        module["init_db"]()
        self.get_db = module["get_db"]
        self.mounted = self.enterContext(patch.object(module["federation"], "get_status",
                                                      return_value={"is_mounted": True}))
        (root/"secure_store"/"reading.txt").write_text("sample", encoding="utf8")
        self.client = self.app.test_client()
        self.admin = self.app.test_client()

    def register(self):
        response = self.client.post("/portal/register", headers={"X-Client-MAC": MAC},
                                    data={"username": "student", "password": self.password})
        self.assertTrue(response.location.endswith("/dashboard"))

    def sign_in_admin(self):
        result = self.admin.post("/portal/login", data={"username": "owner", "password": self.password},
                                 headers={"X-Client-MAC": "02:00:00:00:00:02"})
        self.assertTrue(result.location.endswith("/admin"))

    def actions(self):
        with self.app.app_context():
            return [r[0] for r in self.get_db().execute(
                "SELECT action FROM access_log WHERE device_mac=? ORDER BY rowid", (MAC,))]

    def assert_access(self, code):
        for path in ("/api/files", "/api/files/reading.txt"):
            with self.client.get(path, headers={"X-Client-MAC": MAC}) as response:
                self.assertEqual(response.status_code, code)
                if code == 200 and path.endswith(".txt"):
                    self.assertEqual(response.data, b"sample")

    def test_guest_and_logout(self):
        self.assert_access(302)
        self.register()
        self.client.get("/logout")
        self.assert_access(302)

    def test_authorized_read_and_log(self):
        self.register()
        self.assert_access(200)
        self.assertEqual(self.actions(), ["register", "secure_list", "secure_download"])

    def test_unmounted(self):
        self.register()
        self.mounted.return_value = {"is_mounted": False}
        self.assert_access(503)
        self.assertEqual(self.actions(), ["register"])

    def test_device_lifecycle(self):
        self.register()
        self.sign_in_admin()
        route = f"/admin/devices/{MAC}/"
        self.assertEqual(self.admin.post(route+"revoke").status_code, 200)
        self.assert_access(403)
        self.assertEqual(self.actions(), ["register"])
        self.assertEqual(self.admin.post(route+"authorize").status_code, 200)
        self.assert_access(200)

    def test_non_admin_cannot_revoke(self):
        self.register()
        response = self.client.post(f"/admin/devices/{MAC}/revoke")
        self.assertEqual(response.status_code, 302)
        self.assert_access(200)

    def test_inactive_account(self):
        self.register()
        self.sign_in_admin()
        with self.app.app_context():
            user = self.get_db().execute("SELECT id FROM users WHERE username=?", ("student",)).fetchone()
        result = self.admin.post(f"/admin/users/{user[0]}/toggle")
        self.assertEqual(result.get_json()["is_active"], 0)
        self.assert_access(403)

    def test_revocation_survives_new_login(self):
        self.register()
        self.sign_in_admin()
        self.admin.post(f"/admin/devices/{MAC}/revoke")
        self.client.get("/logout")
        self.client.post("/portal/login",data={"username":"student","password":self.password},
                         headers={"X-Client-MAC":MAC})
        self.assert_access(403)

    def test_file_response_is_private(self):
        self.register()
        with self.client.get("/api/files/reading.txt",headers={"X-Client-MAC":MAC}) as response:
            self.assertTrue(response.cache_control.no_store)

    def test_device_ownership_is_stable(self):
        self.register()
        other = self.app.test_client()
        result = other.post("/portal/register",headers={"X-Client-MAC":MAC},
                            data={"username":"other","password":self.password})
        self.assertTrue(result.location.endswith("/portal"))
        self.assert_access(200)

    def test_inactive_admin_session_loses_privilege(self):
        self.sign_in_admin()
        with self.app.app_context():
            db = self.get_db()
            db.execute("UPDATE users SET is_active=0 WHERE username='owner'")
            db.commit()
        self.assertEqual(self.admin.get("/admin").status_code,302)

    def test_account_device_match(self):
        self.register()
        result = self.client.get("/api/files",headers={"X-Client-MAC":"02:00:00:00:00:03"})
        self.assertEqual(result.status_code,403)

"""Offline tests. Only generated synthetic cookies enter this fixture."""
import copy
import json
import os
import unittest
from unittest.mock import patch, MagicMock
import lambda_function as app
from test_content_hub_handler import FakeStore, encoded_config, event, body


class DeviceStore(FakeStore):
    def __init__(self):
        super().__init__()
        self.devices = {}
        self.verified = 1000
        self.user = {}
        self.actor_session = {}

    def get_auth_session(self, key):
        session = super().get_auth_session(key)
        if session:
            session.update(createdAt=1000, blogMfaAt=self.verified)
            session.update(self.actor_session)
        return session

    def get_auth_user(self, pk, sk):
        user = super().get_auth_user(pk, sk)
        if user:
            user.update(self.user)
        return user

    def get_blog_device(self, pk, sk):
        return copy.deepcopy(self.devices.get((pk, sk)))

    def save_blog_device(self, item, *, previous, now):
        existing = self.get_blog_device(item["pk"], item["sk"])
        if existing and (existing.get("revokedAt") or previous != existing.get("grantHash") or existing["expiresAt"] <= now):
            raise app.ContentHubConflict()
        self.devices[(item["pk"], item["sk"])] = copy.deepcopy(item)

    def list_blog_devices(self, pk):
        return [entry for (key, _), entry in self.devices.items() if key == pk]

    def revoke_blog_device(self, item, now):
        self.devices[(item["pk"], item["sk"])]["revokedAt"] = now


class Devices(unittest.TestCase):
    def setUp(self):
        self.store = DeviceStore()
        self.clock = 1010
        app._CONFIG_CACHE.clear()
        self.addCleanup(app._CONFIG_CACHE.clear)
        for replacement in (patch.dict(os.environ, {"CONTENT_HUB_ENVIRONMENT":"test",
                "CONTENT_HUB_CONFIG_JSON_BASE64":encoded_config(), "LOG_LEVEL":"ERROR"}, clear=True),
                patch.object(app, "_store", return_value=self.store),
                patch.object(app, "_now_epoch", side_effect=lambda: self.clock)):
            replacement.start()
            self.addCleanup(replacement.stop)

    def request(self, op, jar=None, *, overrides=None, params=None, read=None):
        headers = {"x-zlp-blog-device":"editorial" if read else "manage",
                   "origin":"https://test.zoolandingpage.com.mx"}
        payload = {"domain":"zoositioweb.com.mx", "blogDevice":op}
        if read:
            payload = {"domain":payload["domain"],"input":{"contentHub":{"hubId":"zoosite-main","read":read}}}
        payload.update(params or {})
        if jar:
            headers["x-zlp-csrf"] = jar[app._BLOG_CSRF]
        headers.update(overrides or {})
        req = event("/features/content-hub/" + ("read" if read else "action"), payload,
                    headers=headers, cookies=[f"{k}={v}" for k,v in jar.items()] if jar is not None else None)
        return app.lambda_handler(req, None)

    def cookies(self, response):
        self.assertEqual(response["statusCode"], 200)
        fields = response["cookies"]
        self.assertEqual(len(fields), 3)
        self.assertTrue(all("Secure" in c and "Path=/" in c and "SameSite=Strict" in c for c in fields))
        self.assertEqual(sum("HttpOnly" in c for c in fields), 2)
        jar = dict(x.split(";",1)[0].split("=",1) for x in fields)
        self.assertNotIn(app.SESSION_COOKIE_NAME, jar)
        public = response["body"] + json.dumps(self.store.objects)
        for value in jar.values():
            self.assertFalse(value in public or value in str(self.store.devices))
        self.assertFalse("admin-sub" in public)
        return jar

    def test_activation_rotation_editorial_read_and_local_revocation(self):
        first = self.request("enroll")
        jar = self.cookies(first)
        self.assertEqual(self.request("enroll")["statusCode"],409)
        self.assertTrue(body(self.request("status",jar))["data"]["accessValid"])
        self.assertEqual(self.request("",jar,read="articleList")["statusCode"],200)
        self.clock += app._BLOG_LIFETIME
        self.assertFalse(body(self.request("status",jar))["data"]["accessValid"])
        self.assertEqual(self.request("",jar,read="articleList")["statusCode"],401)
        renewed = self.cookies(self.request("renew",jar))
        self.assertEqual(self.request("renew",jar)["statusCode"],401)
        self.assertEqual(self.request("",renewed,read="articleList")["statusCode"],200)
        self.assertEqual(self.request("forget",renewed)["statusCode"],200)
        for op in ["renew","status"]:
            self.assertEqual(self.request(op,renewed)["statusCode"],401)
        self.assertEqual(self.request("",renewed,read="articleList")["statusCode"],401)

    def test_single_device_revocation_keeps_sibling(self):
        first = self.request("enroll")
        jar = self.cookies(first)
        self.store.actor_session["sessionIdHash"] = app._sha256("another session")
        second = self.cookies(self.request("enroll"))
        devices = body(self.request("list"))["data"]["devices"]
        self.assertEqual(len(devices),2)
        self.assertEqual(self.request("revoke",params={"deviceId":body(first)["data"]["deviceId"]})["statusCode"],200)
        self.assertEqual(self.request("renew",jar)["statusCode"],401)
        self.assertEqual(self.request("status",second)["statusCode"],200)
        self.assertEqual(len(body(self.request("list"))["data"]["devices"]),1)

    def test_proof_expired_missing_future_and_noninteractive(self):
        for when in (0,990,1100):
            self.store.verified = when
            self.assertEqual(self.request("enroll")["statusCode"],403)
        self.store.verified = 1000
        self.clock = 1301
        self.assertEqual(self.request("enroll")["statusCode"],403)
        self.clock = 1010
        self.assertEqual(self.request("enroll",{})["statusCode"],401)
        self.assertEqual(self.request("enroll",overrides={"x-zlp-csrf":"invalid"})["statusCode"],403)
        self.assertFalse(self.store.devices)

    def test_grant_never_becomes_admin_and_exact_csrf_origin_hub(self):
        jar = self.cookies(self.request("enroll"))
        for op in ("enroll","list","revoke"):
            self.assertEqual(self.request(op,jar,params={"deviceId":"a"*32} if op=="revoke" else {})["statusCode"],401)
        for change in ({"origin":"https://zoositioweb.com.mx"},{"origin":""},{"x-zlp-content-hub-id":"other"},
                       {"x-zlp-csrf":"wrong"},{"x-zlp-auth-profile-id":"other"}):
            self.assertEqual(self.request("renew",jar,overrides=change)["statusCode"],403)
        self.assertEqual(self.request("renew",jar,params={"foo":"bar"})["statusCode"],403)
        self.assertEqual(self.request("",jar,read="articleList",overrides={"x-zlp-blog-device":""})["statusCode"],401)
        cross = dict(jar)
        cross[app._BLOG_ACCESS] = jar[app._BLOG_GRANT]
        self.assertEqual(self.request("",cross,read="articleList")["statusCode"],401)

    def test_rechecks_revocation_roles_user_state_and_idle(self):
        jar = self.cookies(self.request("enroll"))
        for user in ({"sessionVersion":2},{"enabled":False},{"approvalStatus":"pending"},{"roles":[]},{"roles":["other"]}):
            self.store.user = user
            self.assertEqual(self.request("status",jar)["statusCode"],403)
            self.assertEqual(self.request("renew",jar)["statusCode"],403)
            self.assertEqual(self.request("",jar,read="articleList")["statusCode"],403)
        self.store.user = {}
        self.clock += app._BLOG_IDLE
        self.assertEqual(self.request("renew",jar)["statusCode"],401)

    def test_store_guards_old_version_and_revocation(self):
        store = object.__new__(app.DynamoContentHubStore)
        store.metadata_table_name = "synthetic"
        table = MagicMock()
        store.table = MagicMock(return_value=table)
        store.get_blog_device("pk","sk")
        self.assertIs(table.get_item.call_args.kwargs["ConsistentRead"], True)
        store.save_blog_device({},previous=None,now=1)
        self.assertEqual(table.put_item.call_args.kwargs["ConditionExpression"],"attribute_not_exists(pk)")
        store.save_blog_device({},previous="old",now=1)
        condition = table.put_item.call_args.kwargs["ConditionExpression"]
        for check in ("attribute_not_exists(revokedAt)","grantHash = :old","expiresAt > :now"):
            self.assertIn(check,condition)

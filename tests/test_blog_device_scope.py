"""Synthetic editorial requests and in-memory checks of transactional scope."""
import copy
import os
import unittest
from unittest.mock import Mock, patch

import lambda_function as app
from test_content_hub_handler import FakeStore, SESSION_HASH, encoded_config, event, body


SITE = "zooberiahsystems.com"
OTHER = "zoositioweb.com.mx"
DRAFT = {
    "articleId": "art_demo", "language": "es", "title": "Demo", "summary": "Ejemplo",
    "path": "/blog/web/demo", "category": "web", "slug": "demo", "primarySite": SITE,
    "articleContent": {"ops": [{"insert": "Ejemplo\n"}]},
}
ARTICLE = ("HUB#zoosite-main", "ARTICLE#art_demo")


class ScopeStore(FakeStore):
    metadata_table_name = "offline"
    create_blog_article = app.DynamoContentHubStore.create_blog_article
    commit_blog_transition = app.DynamoContentHubStore.commit_blog_transition
    before_write = None

    def _write_blog_metadata(self, operations):
        if self.before_write:
            self.before_write()
        staged = copy.deepcopy(self.metadata)
        for operation in operations:
            if "Put" in operation:
                put = operation["Put"]
                data = put["Item"]
                key = data["pk"], data["sk"]
                self._check_put(put, staged.get(key))
                staged[key] = dict(data)
            else:
                update = operation["Update"]
                item = staged[update["Key"]["pk"], update["Key"]["sk"]]
                values = update["ExpressionAttributeValues"]
                assert "publishedPrimarySite = :site" in update["ConditionExpression"]
                if item.get("publishedPrimarySite", SITE) != values[":site"]:
                    raise app.ContentHubConflict()
                for symbol, field in update["ExpressionAttributeNames"].items():
                    value = values[":" + symbol[1:]]
                    if symbol.startswith("#old"):
                        assert f"{symbol} = :{symbol[1:]}" in update["ConditionExpression"]
                        if item.get(field) != value:
                            raise app.ContentHubConflict()
                    else:
                        assert f"{symbol} = :{symbol[1:]}" in update["UpdateExpression"]
                        item[field] = value
        self.metadata = staged

    @staticmethod
    def _check_put(put, current):
        if put["Item"]["itemFamily"] != "SLUG":
            assert put["ConditionExpression"] == "attribute_not_exists(pk)"
            if current:
                raise app.ContentHubConflict()
        else:
            assert "hubId = :hub AND articleId = :article" in put["ConditionExpression"]
            values = put["ExpressionAttributeValues"]
            if current and (current["hubId"] != values[":hub"] or current["articleId"] != values[":article"]):
                raise app.ContentHubConflict()


class DeviceScope(unittest.TestCase):
    def setUp(self):
        self.store = ScopeStore()
        app._CONFIG_CACHE.clear()
        self.addCleanup(app._CONFIG_CACHE.clear)
        for replacement in (
            patch.dict(os.environ, {"CONTENT_HUB_ENVIRONMENT": "test",
                       "CONTENT_HUB_CONFIG_JSON_BASE64": encoded_config(), "LOG_LEVEL": "ERROR"}, clear=True),
            patch.object(app, "_store", return_value=self.store),
            patch.object(app, "_blog_authorize", side_effect=lambda *args, **kwargs: {
                **self.store.get_auth_session(SESSION_HASH), "blogDevice": True,
            }),
        ):
            replacement.start()
            self.addCleanup(replacement.stop)

    def request(self, operation, fields=None, *, binding=None, extra=None, expected=200):
        kind = "read" if operation in app.READ_CAPABILITIES else "action"
        payload = {
            "domain": OTHER, "pageId": "admin-blog-articulos",
            "sourceId" if kind == "read" else "actionId": "zooblog_" + operation,
            "input": {"contentHub": {"hubId": "zoosite-main", kind: operation, **(binding or {})},
                      **(fields or {})}, **(extra or {}),
        }
        req = event("/features/content-hub/" + kind, payload, headers={
            "x-zlp-blog-device": "editorial", "origin": "https://test.zoolandingpage.com.mx",
        }, cookies=[])
        response = app.lambda_handler(req, None)
        self.assertEqual(response["statusCode"], expected, (operation, body(response)))
        return body(response).get("data")

    def prepare(self):
        self.request("createArticle", DRAFT)
        target = {"articleId": DRAFT["articleId"]}
        self.assertTrue(self.request("validate", target)["valid"])
        self.request("submitReview", target)
        self.request("approveArticle", target)
        return {**target, "revisionId": self.store.metadata[ARTICLE]["latestRevisionId"],
                "language": DRAFT["language"], "path": DRAFT["path"]}

    def test_cli_can_complete_only_the_owned_workflow(self):
        publish = self.prepare()
        self.assertEqual(self.request("publish", publish)["revisionId"], publish["revisionId"])
        article = self.store.metadata[ARTICLE]
        self.assertEqual(article["publishedPrimarySite"], SITE)
        self.assertEqual(self.store.objects[article["publishedBundleKey"]]["revisionId"], publish["revisionId"])
        self.assertFalse(any(sk.startswith("TAXONOMY#") for pk, sk in self.store.metadata))
        for key, site in (("alien", OTHER), ("legacy", None)):
            self.store.metadata[ARTICLE[0], "ARTICLE#" + key] = dict(article, articleId=key, primarySite=site)
            self.request("articleDetail", {"articleId": key}, expected=404)
        self.assertEqual([x["articleId"] for x in self.request("articleList")["items"]], [DRAFT["articleId"]])
        self.assertEqual(self.request("articleDetail", {"articleId": DRAFT["articleId"]})["item"]["primarySite"], SITE)

    def test_metadata_cannot_be_retargeted_or_recreated(self):
        publish = self.prepare()
        self.store.metadata[ARTICLE]["primarySite"] = OTHER
        before = copy.deepcopy(self.store.metadata)
        for op in ("validate", "submitReview", "approveArticle", "articleDetail"):
            self.request(op, {"articleId": DRAFT["articleId"]}, expected=404)
        self.request("publish", publish, expected=404)
        self.request("createArticle", DRAFT, expected=409)
        self.assertEqual(before, self.store.metadata)

    def test_cannot_publish_or_view_inconsistent_package(self):
        publish = self.prepare()
        revision = self.store.metadata["ARTICLE#art_demo", "REVISION#" + publish["revisionId"]]
        revision["hubId"] = "other"
        self.request("articleDetail", {"articleId": DRAFT["articleId"]}, expected=404)
        self.request("publish", publish, expected=404)
        revision["hubId"] = "zoosite-main"
        self.store.objects[revision["packageKey"]]["primarySite"] = OTHER
        self.request("articleDetail", {"articleId": DRAFT["articleId"]}, expected=404)
        self.request("publish", publish, expected=404)

    def test_standard_editor_draft_and_publication_remain_readable(self):
        def standard(op, fields):
            payload = {"domain": OTHER, "input": {**fields, "contentHub": {"action": op, "hubId": "zoosite-main"}}}
            result = app.lambda_handler(event("/features/content-hub/action", payload), None)
            self.assertEqual(result["statusCode"], 200, body(result))

        target = {"articleId": DRAFT["articleId"]}
        standard("createArticle", {k: v for k, v in DRAFT.items() if k != "primarySite"})
        self.assertEqual(self.request("articleDetail", target)["item"]["status"], "draft")
        standard("submitReview", target)
        standard("approveArticle", target)
        standard("publish", target)
        self.assertEqual(self.request("articleDetail", target)["item"]["status"], "published")

    def test_rejects_alternative_selectors_and_unrelated_capabilities(self):
        for op in set(app.READ_CAPABILITIES) | set(app.ACTION_CAPABILITIES):
            if op not in {"articleList", "articleDetail", "createArticle", "validate",
                          "submitReview", "approveArticle", "publish"}:
                self.request(op, expected=403)
        self.request("articleList", binding={"articleId": "other"}, expected=403)
        self.request("articleList", extra={"articleId": "other"}, expected=403)
        self.request("articleList", binding={"action": "publish"}, expected=403)
        for override in ({"primarySite": OTHER}, {"path": "/blog/web/other"},
                         {"renderDomain": OTHER}, {"revisionId": "rev_custom"}, {"metadata": {}}):
            self.request("createArticle", {**DRAFT, **override}, expected=403)
        self.assertFalse(self.store.metadata)

    def test_publication_pins_revision_locale_and_path_and_preserves_permissions(self):
        publish = self.prepare()
        for change in ({"revisionId": "rev_wrong"}, {"language": "en"}, {"path": "/blog/web/other"}):
            self.request("publish", {**publish, **change}, expected=409)
        self.store.roles = ["zoosite-blog-editor"]
        self.request("publish", publish, expected=403)

    def test_concurrent_create_cannot_replace_another_site(self):
        self.store.before_write = lambda: self.store.metadata.update({ARTICLE: {"primarySite": OTHER}})
        self.request("createArticle", DRAFT, expected=409)
        self.assertEqual(self.store.metadata, {ARTICLE: {"primarySite": OTHER}})

    def test_review_and_publication_compare_and_swap(self):
        self.request("createArticle", DRAFT)
        self.store.before_write = lambda: self.store.metadata[ARTICLE].update(primarySite=OTHER)
        self.request("submitReview", {"articleId": DRAFT["articleId"]}, expected=409)
        self.assertEqual(self.store.metadata[ARTICLE]["status"], "draft")

    def test_publication_cannot_race_ownership_approval_or_slug(self):
        publish = self.prepare()
        before = copy.deepcopy(self.store.metadata)
        pointer = ("SLUG#test#zoositioweb.com.mx#es", "PATH#/blog/web/demo")
        for field in ("primarySite", "publishedPrimarySite", "status", "latestRevisionId", "path", "ownerDraftDomain"):
            self.store.metadata = copy.deepcopy(before)
            self.store.before_write = lambda: self.store.metadata[ARTICLE].update({field: "changed"})
            self.request("publish", publish, expected=409)
            self.assertNotIn(pointer, self.store.metadata)
            self.assertNotIn("publishedBundleKey", self.store.metadata[ARTICLE])
        self.store.metadata = copy.deepcopy(before)
        self.store.before_write = lambda: self.store.metadata.update({
            pointer: {"hubId": "zoosite-main", "articleId": "other"},
        })
        self.request("publish", publish, expected=409)
        self.assertEqual(self.store.metadata[ARTICLE], before[ARTICLE])
        self.assertEqual(self.store.metadata[pointer]["articleId"], "other")

    def test_only_zoosite_article_ownership_uses_strong_reads(self):
        store = app.DynamoContentHubStore.__new__(app.DynamoContentHubStore)
        store.metadata_table_name = "offline"
        table = Mock()
        table.get_item.return_value = {}
        table.query.return_value = {}
        store.table = Mock(return_value=table)
        for pk, key, strong in ((ARTICLE[0], "ARTICLE#", True),
                                (ARTICLE[0], "TAXONOMY#", False), ("HUB#other", "ARTICLE#", False)):
            store.get_metadata(pk, key + "id")
            store.query_metadata(pk, key)
            for operation in (table.query, table.get_item):
                self.assertIs(operation.call_args.kwargs.get("ConsistentRead", False), strong)

    def test_storage_conditional_failure_is_not_a_server_error(self):
        store = app.DynamoContentHubStore.__new__(app.DynamoContentHubStore)
        store.dynamodb = Mock()
        error = Exception()
        error.response = {"Error": {"Code": "TransactionCanceledException"},
                          "CancellationReasons": [{"Code": "ConditionalCheckFailed"}]}
        store.dynamodb.meta.client.transact_write_items.side_effect = error
        with self.assertRaises(app.ContentHubConflict):
            store._write_blog_metadata([])

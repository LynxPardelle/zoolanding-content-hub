import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from tools.classify_production_promotion import classify_selection, PromotionSelectionError
from tools import release_v1_publication_date as release
from tools.v1_zooblog_devices_patch import MODE, CANDIDATE
from tools.v1_publication_date_patch import PatchRejected


class ZooBlogRelease(unittest.TestCase):
    def test_new_mode_rejects_missing_or_unreviewed_documents(self):
        coordinates = dict(sourceSha="b"*40, sourceTree="c"*40, targetBaseSha="d"*40, mergeTree="e"*40)
        selection = json.dumps(dict(schemaVersion=1, mode=MODE, **coordinates))
        for docs in (None, ({}, {}), ({"lambda_function.py":"a"}, {"lambda_function.py":"b"}),
                     ({"template.yaml":"a"}, {"template.yaml":"b"})):
            with self.assertRaises(PromotionSelectionError):
                classify_selection(selection, **coordinates, v1_documents=docs)

    def test_reviewed_handler_and_separate_recovery_namespace(self):
        source = (Path(__file__).resolve().parents[1] / "lambda_function.py").read_text(encoding="utf-8")
        self.assertEqual(release.hashlib.sha256(source.encode()).hexdigest(), CANDIDATE)
        with patch.dict(os.environ, {"GITHUB_RUN_ID":"101","GITHUB_RUN_ATTEMPT":"1"}):
            ctx = {"headSha":"a"*40, "mode":MODE}
            self.assertIn("/v1-zooblog-devices/", release._prefix(ctx))
            self.assertNotEqual(release._contract(ctx), release.CONTRACT)
        with self.assertRaises(PatchRejected):
            release.patch_deployed_zip(b"test", b"unreviewed", source.encode(), MODE)
        with self.assertRaises(PatchRejected):
            release.patch_deployed_zip(b"test", b"unreviewed", source.encode(), "legacy")

"""Review lock for this single deployed v1 handler and the ZooBlog-only delta."""
from hashlib import sha256

from tools.v1_publication_date_patch import require


MODE = "v1-zooblog-devices"
BASE = "4df8dfa8832e85ad779a5ec586c53f79405949cef5711029b52762a3418ea08e"
CANDIDATE = "56607e55c3e49d827394c0a5913e2f0c74868114733fca3e233cf2f74ca8865f"
SUPPORT = frozenset({
    ".github/workflows/deploy-production.yml",
    "tools/classify_production_promotion.py",
    "tools/release_v1_publication_date.py",
    "tools/v1_zooblog_devices_patch.py",
    "tests/test_blog_devices.py",
    "tests/test_blog_device_scope.py",
    "tests/test_blog_device_release.py",
    "README.md",
    "changelog/2026-12-22-zooblog-trusted-devices.md",
})


def validate_handler(before, after):
    for text, expected in ((before, BASE), (after, CANDIDATE)):
        require(isinstance(text, str), "zooblog_handler_required")
        require(sha256(text.replace("\r\n", "\n").encode()).hexdigest() == expected,
                "zooblog_handler_not_reviewed")


def validate_devices_patch(before, after):
    require(isinstance(before, dict) and isinstance(after, dict), "zooblog_source_required")
    require(set(before) == set(after) and set(after) <= SUPPORT | {"lambda_function.py"},
            "zooblog_changed_path_rejected")
    require(all(isinstance(text, str) for text in after.values()), "zooblog_no_deletions")
    validate_handler(before.get("lambda_function.py"), after.get("lambda_function.py"))

"""Privacy boundaries for the documentation site's reviewed configuration."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import docs_audience


class AudienceBoundaryTests(unittest.TestCase):
    def validate(self, change):
        base = json.loads((docs_audience.ROOT / "scripts/audience-config.json").read_text())
        base.update(change)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts").mkdir()
            (root / "scripts/audience-config.json").write_text(json.dumps(base))
            with patch.object(docs_audience, "ROOT", root):
                return docs_audience.settings()

    def test_explicit_active_and_inactive_modes_keep_the_same_public_scope(self):
        inactive = self.validate({"enabled": False})
        active = self.validate({"enabled": True})
        self.assertEqual(inactive["paths"], active["paths"])
        self.assertNotIn("/vaultwarden-eso-provider/privacy/", active["paths"])

    def test_nearby_projects_queries_and_private_notice_are_not_authorized_paths(self):
        for path in [
            "/bronto-ui/",
            "/vaultwarden-eso-provider-elsewhere/",
            "/vaultwarden-eso-provider/../bronto-ui/",
            "/vaultwarden-eso-provider/%2e%2e/bronto-ui/",
            "/vaultwarden-eso-provider/?q=private",
            "/vaultwarden-eso-provider/#private",
            "/vaultwarden-eso-provider/privacy/",
        ]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.validate({"paths": [path]})

    def test_cross_origin_and_unreviewed_fields_are_rejected(self):
        for change in [
            {"origins": ["http://docs.zeno.observer"]},
            {"origins": ["https://docs.zeno.observer", "https://example.com"]},
            {"site": "bronto-ui"},
            {"enabled": "true"},
            {"userId": "not-permitted"},
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.validate(change)

    def test_referrers_are_explicit_hostnames_and_paths_are_an_explicit_list(self):
        for change in [
            {"referrers": "google.com"},
            {"referrers": ["*.example.com"]},
            {"referrers": ["https://example.com/private?q=private"]},
            {"referrers": ["example.com:443"]},
            {"referrers": ["example.com", "example.com"]},
            {"paths": "/vaultwarden-eso-provider/"},
            {"paths": ["/vaultwarden-eso-provider/", "/vaultwarden-eso-provider/"]},
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.validate(change)


if __name__ == "__main__":
    unittest.main()

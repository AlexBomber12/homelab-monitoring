import unittest

import local_policy as policy


class TelegramText(unittest.TestCase):
    def test_backup_identifies_job_age_and_threshold(self):
        state = {"source_verified": True, "last_success": 1234}
        result = policy.backup("backup.cloud", state, 1234 + 33 * 86400, 48 * 3600, "example.service")
        self.assertEqual(policy.message("SERVER", result), "⚠️ SERVER · example · последний успех 33 д. назад (порог 48 ч)")

    def test_host_and_resource_survive_recovery(self):
        issue = policy.Observation("web.example.org.https", "critical", "test", "сбой HTTPS", "", "private evidence")
        self.assertEqual(policy.message("SERVER", issue), "🔴 SERVER · example.org HTTPS · сбой HTTPS")
        self.assertEqual(policy.message("SERVER", issue, recovered=True), "✅ SERVER · example.org HTTPS · восстановлено")

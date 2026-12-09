import unittest
from unittest.mock import patch, Mock
import wake

class SessionTests(unittest.TestCase):
    def test_queue_window_fits_inside_job_limit(self):
        # Kaggle's T4 x2 queue was observed past two hours; the wait must stay under the 350-minute job timeout.
        self.assertGreater(wake.WAIT_SECONDS, 7200)
        self.assertLess(wake.WAIT_SECONDS, 350 * 60)

    def test_status_poll_interval(self):
        self.assertEqual(wake.POLL_SECONDS, 20)

    def test_session_is_encrypted_and_restorable(self):
        state = {"cookies": [{"domain": ".kaggle.com", "name": "session", "value": "test-session-value", "path": "/"}]}
        encrypted = wake.encode_session(state, "test-key")
        self.assertNotIn(b"test-session-value", encrypted)
        self.assertEqual(wake.decode_session(encrypted, "test-key"), {**state, "origins": []})

    def test_another_origin_cannot_receive_session(self):
        state = wake.validate_state([{"domain": "example.com", "name": "session", "value": "test"},
                                     {"domain": ".kaggle.com", "name": "k", "value": "v"}])
        self.assertEqual([c["name"] for c in state["cookies"]], ["k"])

    def test_third_party_cookies_do_not_break_session_saving(self):
        state = {"cookies": [{"domain": ".google.com", "name": "NID", "value": "x"}], "origins": []}
        self.assertEqual(wake.decode_session(wake.encode_session(state, "k"), "k")["cookies"], [])

    def test_queue_give_up_leaves_time_to_fail_over(self):
        self.assertLess(wake.QUEUE_GIVE_UP_SECONDS, wake.WAIT_SECONDS)

    def test_extension_export_becomes_kaggle_only_cookies(self):
        raw = {"all_cookies": {"__Host-KAGGLEID": {"value": "v1", "domain": "www.kaggle.com", "httpOnly": True},
                               "evil": {"value": "v2", "domain": "example.com"}}}
        cookies = wake.normalize_cookies(raw)
        self.assertEqual([c["name"] for c in cookies], ["__Host-KAGGLEID"])
        self.assertEqual(cookies[0]["url"], "https://www.kaggle.com/")

    def test_array_export_still_works(self):
        cookies = wake.normalize_cookies([{"domain": ".kaggle.com", "name": "a", "value": "b"}])
        self.assertEqual(cookies[0]["name"], "a")

    def test_wrong_key_cannot_restore_session(self):
        with self.assertRaises(Exception):
            wake.decode_session(wake.encode_session({"cookies": []}, "first-key"), "wrong-key")

    def test_html_or_public_http_200_is_not_readiness(self):
        response = Mock(status_code=200)
        response.json.return_value = {"status": "ok"}
        with patch("wake.requests.get", return_value=response):
            self.assertFalse(wake.verify_worker("https://test.ngrok-free.dev", "test-key"))

    def test_authenticated_bridge_health_is_readiness(self):
        response = Mock(status_code=200)
        response.json.return_value = {"version": 3, "heartbeat": True}
        with patch("wake.requests.get", return_value=response) as get:
            self.assertTrue(wake.verify_worker("https://test.ngrok-free.dev", "test-key"))
            self.assertFalse(get.call_args.kwargs["allow_redirects"])

    def test_security_challenge_stops_automation(self):
        import asyncio
        page = Mock()
        from unittest.mock import AsyncMock
        page.locator.return_value.inner_text = AsyncMock(return_value="Verify your identity: enter verification code")
        with self.assertRaises(wake.ApprovalRequired):
            asyncio.run(wake.require_no_challenge(page))

if __name__ == "__main__":
    unittest.main()
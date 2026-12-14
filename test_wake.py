import unittest
import os
from unittest.mock import patch, Mock, MagicMock, AsyncMock
import wake

class SessionTests(unittest.TestCase):
    def test_fallback_origins_are_limited_to_actual_notebook_tunnels(self):
        text = "https://same-engine.gradio.live https://same-engine.gradio.live.evil.com https://example.com https://worker.trycloudflare.com"
        self.assertEqual(wake.alternative_origins(text), ["https://same-engine.gradio.live", "https://worker.trycloudflare.com"])
    def test_unknown_existing_status_preserves_tab_instead_of_new_gpu_or_queue_failure(self):
        self.assertTrue(wake.retain_unknown_existing(True, "unknown", 0, 25*60))
        self.assertFalse(wake.retain_unknown_existing(False, "unknown", 0, 25*60))
        self.assertFalse(wake.retain_unknown_existing(True, "STOPPED", 0, 25*60))
        self.assertFalse(wake.retain_unknown_existing(True, "unknown", 0, 24*60))
    def test_shift_runs_0845_to_2100_west_africa_time(self):
        self.assertFalse(wake.in_shift(7 * 60 + 44))
        self.assertTrue(wake.in_shift(7 * 60 + 45))
        self.assertTrue(wake.in_shift(19 * 60 + 59))
        self.assertFalse(wake.in_shift(20 * 60))

    def test_sessions_are_stored_per_username_not_slot(self):
        self.assertEqual(wake.artifact_name("MandNrjrj/minimax-h3-turbo-int8-video-audio"), "kaggle-session-mandnrjrj")
        with self.assertRaises(ValueError):
            wake.artifact_name("../x/nb")

    def test_relay_starts_early_enough_to_overlap(self):
        self.assertGreater(wake.HANDOFF_LEAD_SECONDS, wake.HANDOFF_MARGIN_SECONDS + 10 * 60)
        self.assertEqual(wake.SLOTS, {str(n) for n in range(1, 13)})

    def test_relay_covers_even_a_short_tail_before_2100(self):
        self.assertTrue(wake.should_request_handoff(40 * 60, 43 * 60))
        self.assertFalse(wake.should_request_handoff(40 * 60, 30 * 60))
        self.assertFalse(wake.should_request_handoff(60 * 60, 5 * 60 * 60))

    def test_relay_requires_a_readiness_receipt_not_just_dispatch(self):
        import os
        with patch.dict(os.environ, {"REGISTER_URL": "https://app.example/api/public/worker/register", "NOTEBOOK_SLUG": "u/nb"}), patch("wake.requests.get") as fetch:
            fetch.return_value.status_code = 200
            fetch.return_value.json.return_value = {"ready": False}
            self.assertFalse(wake.relay_ready("handoff-1", "test-secret"))
            fetch.return_value.json.return_value = {"ready": True}
            self.assertTrue(wake.relay_ready("handoff-1", "test-secret"))
            self.assertEqual(fetch.call_args.kwargs["params"], {"request_id": "handoff-1", "kernel_slug": "u/nb"})

    def test_queue_window_fits_inside_job_limit(self):
        # Kaggle's T4 x2 queue was observed past two hours; the wait must stay under the 350-minute job timeout.
        self.assertEqual(wake.WAIT_SECONDS, 65 * 60)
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

    def test_hands_off_before_job_limit(self):
        self.assertLess(wake.JOB_SECONDS, 350 * 60)
        self.assertGreater(wake.HANDOFF_MARGIN_SECONDS, wake.POLL_SECONDS * 3)

    def test_draft_allocation_uses_queue_budget(self):
        self.assertEqual(wake.DRAFT_STALL_SECONDS, 25 * 60)
        self.assertEqual(wake.DRAFT_STALL_SECONDS, wake.EDITOR_READY_SECONDS)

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

class RecoveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_alternate_origin_must_pass_private_health(self):
        page = Mock(); frame = Mock(); frame.locator.return_value.inner_text = AsyncMock(return_value="https://same-engine.gradio.live")
        page.frames = [frame]
        with patch("wake.verify_worker", return_value=False):
            self.assertIsNone(await wake.discover_existing_origin(page, "test-secret", "https://broken.ngrok-free.dev"))
        with patch("wake.verify_worker", return_value=True):
            self.assertEqual(await wake.discover_existing_origin(page, "test-secret", "https://broken.ngrok-free.dev"), "https://same-engine.gradio.live")
    async def test_alternate_origin_is_adopted_only_after_same_account_registration(self):
        with patch("wake.discover_existing_origin", new_callable=AsyncMock, return_value="https://same-engine.gradio.live"), \
             patch("wake.recover_origin") as register:
            self.assertEqual(await wake.recover_alternate_origin(Mock(), "https://broken.ngrok-free.dev", "test-secret"), "https://same-engine.gradio.live")
        register.assert_called_once_with("https://same-engine.gradio.live", "test-secret")
    async def test_alternate_origin_registration_refusal_keeps_current_address(self):
        with patch("wake.discover_existing_origin", new_callable=AsyncMock, return_value="https://same-engine.gradio.live"), \
             patch("wake.recover_origin", side_effect=RuntimeError("refused")):
            self.assertIsNone(await wake.recover_alternate_origin(Mock(), "https://broken.ngrok-free.dev", "test-secret"))
    async def test_relay_waits_for_existing_running_session_without_run_all(self):
        page = Mock()
        with patch("wake.session_status", new_callable=AsyncMock, return_value="RUNNING") as status, patch("wake.require_no_challenge", new_callable=AsyncMock), patch("wake.keep_tab_active", new_callable=AsyncMock):
            await wake.wait_for_relay_editor(page, 123)
        status.assert_awaited_once_with(page, 123)
        page.request.post.assert_not_called()
        page.get_by_role.assert_not_called()
    async def test_observer_reads_editor_responses_without_issuing_requests(self):
        import json
        page = Mock()
        state = wake.observe_session(page)
        callback = page.on.call_args.args[1]
        response = Mock(status=200, url="https://www.kaggle.com/api/i/kernels.KernelsService/GetOrCreateKernelSession")
        response.request.post_data = json.dumps({"kernelId": 123})
        response.json = AsyncMock(return_value={"sessionStatus": "RUNNING", "sessionId": "existing", "draft": {"blob": {}}})
        await callback(response)
        self.assertEqual(state["status"], "RUNNING")
        self.assertEqual(state["kernel_id"], 123)
        page.request.post.assert_not_called()

    async def test_explicit_relay_refusal_retries_without_closing_the_tab(self):
        clock = [wake.JOB_SECONDS - 45*60]
        async def advance(_): clock[0] += 5*60
        with patch("wake.STARTED", 0), patch("wake.utc_minutes", return_value=10*60), patch("wake.time.monotonic", side_effect=lambda: clock[0]), \
             patch("wake.handoff_to_fresh_run", side_effect=[None, "handoff-retry"]) as dispatch, patch("wake.relay_ready", return_value=True), \
             patch("wake.verify_worker", return_value=True), patch("wake.keep_tab_active", new_callable=AsyncMock) as keep, \
             patch("wake.require_no_challenge", new_callable=AsyncMock), patch("wake.asyncio.sleep", side_effect=advance):
            await wake.keep_worker_online(Mock(), "https://test.ngrok-free.dev", "test-key")
        self.assertEqual(dispatch.call_count, 2)
        keep.assert_awaited_once()

    async def _run_with_slow_editor(self, resume_existing=False, preserve_healthy=False, bootstrap_existing=False):
        from contextlib import ExitStack
        import asyncio
        import json
        import os
        from unittest.mock import AsyncMock
        clock = [0]
        page = Mock()
        async def navigate(url, **_):
            page.url = "https://www.kaggle.com/u" if url.endswith("/me") else url
        page.goto = AsyncMock(side_effect=navigate)
        page.locator.return_value.inner_text = AsyncMock(return_value="Queued")
        button = Mock()
        button.count = AsyncMock(return_value=0)
        button.first.wait_for = AsyncMock()
        allocated_stop = Mock()
        allocated_stop.count = AsyncMock(return_value=1)
        def control(_role, name=None):
            return allocated_stop if hasattr(name, "search") and name.search("Stop session") else button
        page.get_by_role.side_effect = control
        context = Mock()
        context.add_cookies = AsyncMock()
        context.new_page = AsyncMock(return_value=page)
        browser = Mock()
        browser.new_context = AsyncMock(return_value=context)
        browser.close = AsyncMock()
        playwright = Mock()
        playwright.chromium.launch = AsyncMock(return_value=browser)
        manager = MagicMock()
        manager.__aenter__ = AsyncMock(return_value=playwright)
        manager.__aexit__ = AsyncMock(return_value=False)
        async def editor(*_):
            clock[0] += 24 * 60
            if preserve_healthy: raise wake.QueueStalled("editor unavailable")
        async def queue_wait(_): clock[0] += 10 * 60
        response = Mock()
        response.status_code = 200
        response.headers = {}
        response.json.return_value = {"ok": True}
        env = {"ACCOUNT_SLOT": "1", "NOTEBOOK_SLUG": "u/nb", "SESSION_ENCRYPTION_KEY": "test-key",
               "WORKER_REGISTER_SECRET": "test-secret", "WORKER_ORIGIN": "https://test.ngrok-free.dev",
               "REGISTER_URL": "https://app.example/api/public/worker/register", "STARTUP_REQUEST_ID": "test-receipt",
               "GITHUB_ENV": "", "KAGGLE_COOKIES": json.dumps([{"name": "s", "value": "v", "domain": ".kaggle.com"}])}
        env["RESUME_EXISTING"] = "true" if resume_existing else "false"
        env["BOOTSTRAP_EXISTING"] = "true" if bootstrap_existing else "false"
        patches = [patch.dict(os.environ, env), patch("wake.async_playwright", return_value=manager),
            patch("wake.discover_existing_origin", new_callable=AsyncMock, return_value=None),
            patch("wake.in_shift", return_value=True), patch("wake.restore_session", return_value=None),
            patch("wake.kernel_id_for", new_callable=AsyncMock, return_value=1), patch("wake.session_status", new_callable=AsyncMock, return_value="RUNNING" if resume_existing else "QUEUED"),
            patch("wake.require_no_challenge", new_callable=AsyncMock), patch("wake.keep_tab_active", new_callable=AsyncMock),
            patch("wake.ensure_internet", new_callable=AsyncMock, return_value=True), patch("wake.wait_for_editor", side_effect=editor), patch("wake.wait_for_relay_editor", side_effect=editor),
            patch("wake.wait_until_gpu_window", new_callable=AsyncMock, return_value=True),
            patch("wake.verify_worker", side_effect=[True] if preserve_healthy else [False, False, False, True]),
            patch("wake.requests.post", return_value=response), patch("wake.save_session", new_callable=AsyncMock),
            patch("wake.time.monotonic", side_effect=lambda: clock[0]), patch("wake.asyncio.sleep", side_effect=queue_wait)]
        with ExitStack() as stack:
            for item in patches: stack.enter_context(item)
            run_all_clicked = stack.enter_context(patch("wake.click_run_all", new_callable=AsyncMock))
            online = stack.enter_context(patch("wake.keep_worker_online", new_callable=AsyncMock))
            stop_gpu = stack.enter_context(patch("wake.stop_notebook_for_night", new_callable=AsyncMock))
            outcome = stack.enter_context(patch("wake.record_runner_outcome"))
            if preserve_healthy:
                with self.assertRaises(wake.QueueStalled): await wake.run()
                stop_gpu.assert_not_awaited()
                outcome.assert_not_called()
                return
            await wake.run()
            if resume_existing and not bootstrap_existing:
                run_all_clicked.assert_not_awaited()
            else:
                run_all_clicked.assert_awaited_once()
            online.assert_awaited_once()
            self.assertEqual(clock[0], 44 * 60)

    async def test_slow_editor_does_not_consume_the_gpu_queue_window(self):
        await self._run_with_slow_editor()

    async def test_existing_session_recovery_never_clicks_run_all(self):
        await self._run_with_slow_editor(True)

    async def test_idle_never_healthy_cells_can_bootstrap_on_the_confirmed_existing_gpu(self):
        await self._run_with_slow_editor(True, False, True)

    async def test_failed_relay_editor_never_stops_the_healthy_predecessor(self):
        await self._run_with_slow_editor(True, True)

    async def test_preparation_waits_until_9_wat_before_gpu_start(self):
        page = Mock()
        clock = [465]
        async def advance(_): clock[0] = 480
        with patch("wake.utc_minutes", side_effect=lambda: clock[0]), patch("wake.keep_tab_active", new_callable=AsyncMock) as keep, patch("wake.asyncio.sleep", side_effect=advance):
            self.assertTrue(await wake.wait_until_gpu_window(page))
            keep.assert_awaited_once()

    async def test_retained_session_registers_when_its_health_recovers(self):
        clock = [0]
        async def advance(_): clock[0] = wake.JOB_SECONDS - 60
        callback = Mock()
        with patch("wake.STARTED", 0), patch("wake.utc_minutes", return_value=10*60), patch("wake.time.monotonic", side_effect=lambda: clock[0]), patch("wake.verify_worker", return_value=True), patch("wake.require_no_challenge", new_callable=AsyncMock), patch("wake.keep_tab_active", new_callable=AsyncMock), patch("wake.asyncio.sleep", side_effect=advance):
            await wake.keep_worker_online(Mock(), "https://test.ngrok-free.dev", "test-key", on_recovery=callback)
        callback.assert_called_once()

    async def test_healthy_runner_refreshes_same_account_recovery_registration(self):
        clock = [0]
        async def advance(_): clock[0] = wake.JOB_SECONDS - 60
        with patch.dict(os.environ, {"REGISTER_URL": "https://studio.example/api/public/worker/register"}), patch("wake.STARTED", 0), patch("wake.utc_minutes", return_value=10*60), patch("wake.time.monotonic", side_effect=lambda: clock[0]), patch("wake.verify_worker", return_value=True), patch("wake.recover_origin") as recovery, patch("wake.require_no_challenge", new_callable=AsyncMock), patch("wake.keep_tab_active", new_callable=AsyncMock), patch("wake.asyncio.sleep", side_effect=advance):
            await wake.keep_worker_online(Mock(), "https://test.gradio.live", "test-key")
        recovery.assert_called_once_with("https://test.gradio.live", "test-key")

    async def test_failed_relay_dispatch_keeps_the_original_tab_active(self):
        clock = [wake.JOB_SECONDS - 45*60]
        async def advance(_): clock[0] = wake.JOB_SECONDS - 60
        with patch("wake.STARTED", 0), patch("wake.utc_minutes", return_value=10*60), patch("wake.time.monotonic", side_effect=lambda: clock[0]), patch("wake.handoff_to_fresh_run", return_value=None), patch("wake.verify_worker", return_value=True), patch("wake.require_no_challenge", new_callable=AsyncMock), patch("wake.keep_tab_active", new_callable=AsyncMock) as keep, patch("wake.asyncio.sleep", side_effect=advance):
            await wake.keep_worker_online(Mock(), "https://test.ngrok-free.dev", "test-key")
            keep.assert_awaited_once()

    async def test_retained_session_uses_authoritative_stop_not_a_missing_page_label(self):
        clock = [0]
        async def advance(_): clock[0] += 25*60
        with patch("wake.STARTED", 0), patch("wake.utc_minutes", return_value=10*60), patch("wake.time.monotonic", side_effect=lambda: clock[0]), patch("wake.verify_worker", return_value=False), patch("wake.require_no_challenge", new_callable=AsyncMock), patch("wake.keep_tab_active", new_callable=AsyncMock), patch("wake.asyncio.sleep", side_effect=advance), patch("wake.session_status", new_callable=AsyncMock, return_value="CANCEL_ACKNOWLEDGED") as state:
            await wake.keep_worker_online(Mock(), "https://test.ngrok-free.dev", "test-key", kernel_id=123)
        state.assert_awaited_once()

    async def test_status_check_only_reads_fresh_same_notebook_observations(self):
        page = Mock()
        page._vibe_session = {"status": "RUNNING", "kernel_id": 123, "at": 600}
        page.locator.return_value.inner_text = AsyncMock(return_value="Notebook title Running tutorial")
        with patch("wake.time.monotonic", return_value=600):
            self.assertEqual(await wake.session_status(page, 123), "RUNNING")
            self.assertEqual(await wake.session_status(page, 999), "unknown")
        with patch("wake.time.monotonic", return_value=900):
            self.assertEqual(await wake.session_status(page, 123), "unknown")
        page.request.post.assert_not_called()

    async def test_missing_status_never_means_stopped(self):
        page = Mock()
        page._vibe_session = {"status": "unknown", "kernel_id": None, "at": 0}
        page.locator.return_value.inner_text = AsyncMock(side_effect=["", "Session has stopped", "Session is starting"])
        self.assertEqual(await wake.session_status(page, 123), "unknown")
        self.assertEqual(await wake.session_status(page, 123), "STOPPED")
        self.assertEqual(await wake.session_status(page, 123), "STARTING")
        page.request.post.assert_not_called()

    async def test_healthy_receipt_without_healthy_ingress_does_not_yield_to_relay(self):
        clock = [wake.JOB_SECONDS - 45 * 60]
        async def advance(_): clock[0] += 5 * 60
        with patch("wake.utc_minutes", return_value=10 * 60), patch("wake.STARTED", 0), \
             patch("wake.time.monotonic", side_effect=lambda: clock[0]), \
             patch("wake.handoff_to_fresh_run", return_value="handoff-unhealthy"), \
             patch("wake.relay_ready", return_value=True), patch("wake.verify_worker", return_value=False), \
             patch("wake.require_no_challenge", new_callable=AsyncMock), patch("wake.asyncio.sleep", side_effect=advance):
            page = Mock(); page.locator.return_value.inner_text = AsyncMock(return_value="Session is running")
            await wake.keep_worker_online(page, "https://test.ngrok-free.dev", "test-key")
        self.assertGreaterEqual(clock[0], wake.JOB_SECONDS - wake.HANDOFF_MARGIN_SECONDS)

    async def test_replacement_gets_more_than_25_minutes_to_confirm(self):
        from unittest.mock import AsyncMock
        clock = [wake.JOB_SECONDS - 45 * 60]
        async def advance(_): clock[0] += 5 * 60
        with patch("wake.utc_minutes", return_value=10 * 60), patch("wake.STARTED", 0), \
             patch("wake.time.monotonic", side_effect=lambda: clock[0]), \
             patch("wake.handoff_to_fresh_run", return_value="handoff-slow"), \
             patch("wake.relay_ready", side_effect=lambda *_: clock[0] >= wake.JOB_SECONDS - 10 * 60), \
             patch("wake.verify_worker", return_value=True), patch("wake.require_no_challenge", new_callable=AsyncMock), \
             patch("wake.asyncio.sleep", side_effect=advance):
            await wake.keep_worker_online(Mock(), "https://test.ngrok-free.dev", "test-key")
            self.assertEqual(clock[0], wake.JOB_SECONDS - 10 * 60)

    async def test_overnight_rest_does_not_keep_the_runner_active(self):
        with patch("wake.utc_minutes", return_value=20 * 60), patch("wake.verify_worker") as health:
            await wake.keep_worker_online(Mock(), "https://test.ngrok-free.dev", "test-key")
            health.assert_not_called()

    async def test_confirmed_replacement_ends_the_old_runner(self):
        from unittest.mock import AsyncMock
        with patch("wake.utc_minutes", return_value=10 * 60), patch("wake.STARTED", 0), \
             patch("wake.time.monotonic", return_value=wake.JOB_SECONDS - 20 * 60), \
             patch("wake.handoff_to_fresh_run", return_value="handoff-ack"), \
             patch("wake.relay_ready", return_value=True) as receipt, \
             patch("wake.verify_worker", return_value=True) as health:
            await wake.keep_worker_online(Mock(), "https://test.ngrok-free.dev", "test-key")
            receipt.assert_called_once_with("handoff-ack", "test-key")
            health.assert_called_once_with("https://test.ngrok-free.dev", "test-key")

    async def test_night_stop_uses_the_normal_session_stop_control(self):
        from unittest.mock import AsyncMock
        page = Mock()
        stop = Mock()
        stop.count = AsyncMock(return_value=1)
        stop.first.click = AsyncMock()
        dialog = Mock()
        dialog.get_by_role.return_value.count = AsyncMock(return_value=0)
        page.get_by_role.side_effect = [stop, dialog]
        self.assertTrue(await wake.stop_notebook_for_night(page))
        stop.first.click.assert_awaited_once()

    def test_allocation_does_not_consume_boot_budget(self):
        boot = wake.startup_phase("Running", 0, None, 24 * 60)
        self.assertEqual(boot, 24 * 60)
        self.assertEqual(wake.startup_phase("Running", 0, boot, 63 * 60), boot)
        with self.assertRaises(RuntimeError):
            wake.startup_phase("Running", 0, boot, 64 * 60)

    def test_unknown_status_waits_for_outer_bound_not_queue_alarm(self):
        self.assertIsNone(wake.startup_phase("unknown", 0, None, 25 * 60))
        with self.assertRaises(wake.QueueStalled):
            wake.startup_phase("unknown", 0, None, wake.WAIT_SECONDS)

    def test_unknown_gap_pauses_boot_clock(self):
        # Run 57: RUNNING, then ~38 min unknown, then RUNNING must not trip the 40-min boot limit.
        boot = wake.startup_phase("unknown", 0, 600, 900, 660)
        self.assertEqual(boot, 840)
        self.assertEqual(wake.startup_phase("running", 0, boot, 900 + 120), boot)

    def test_unknown_after_confirmed_boot_keeps_boot_clock(self):
        self.assertEqual(wake.startup_phase("unknown", 0, 600, 900), 600)
        # Silence never trips the boot alarm; only the outer startup bound ends the attempt.
        self.assertEqual(wake.startup_phase("unknown", 0, 600, 600 + wake.BOOT_SECONDS), 600)

    def test_transient_running_does_not_consume_later_boot_window(self):
        boot = wake.startup_phase("RUNNING", 0, None, 90)
        boot = wake.startup_phase("QUEUED", 0, boot, 120)
        self.assertIsNone(boot)
        boot = wake.startup_phase("RUNNING", 0, boot, 24 * 60)
        self.assertEqual(boot, 24 * 60)
        self.assertEqual(wake.startup_phase("RUNNING", 0, boot, 63 * 60), boot)
        with self.assertRaisesRegex(RuntimeError, "execution window"):
            wake.startup_phase("RUNNING", 0, boot, 64 * 60)

    def test_non_running_observations_invalidate_boot_not_queue_deadline(self):
        for label in ("Queued", "Session is starting"):
            with self.subTest(label=label):
                self.assertIsNone(wake.startup_phase(label, 0, 90, 120))
                with self.assertRaises(wake.QueueStalled):
                    wake.startup_phase(label, 0, 90, 25 * 60)

    async def test_checkpoint_is_encrypted_and_origin_scoped(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import AsyncMock
        context = Mock()
        context.storage_state = AsyncMock(return_value={"cookies": [
            {"domain": ".kaggle.com", "name": "s", "value": "private-test-cookie"},
            {"domain": "example.com", "name": "foreign", "value": "v"}]})
        with tempfile.TemporaryDirectory() as folder, patch.dict("os.environ", {"RUNNER_TEMP": folder}):
            await wake.save_session(context, "test-key")
            data = Path(folder, "vibevid-session.enc").read_bytes()
            self.assertNotIn(b"private-test-cookie", data)
            self.assertEqual(len(wake.decode_session(data, "test-key")["cookies"]), 1)

    async def test_tunnel_silence_alone_does_not_close_notebook(self):
        from unittest.mock import AsyncMock
        page = Mock()
        page.locator.return_value.inner_text = AsyncMock(return_value="Session running")
        clock = [0]
        async def advance(_):
            clock[0] += 610
            if clock[0] >= 1830:
                clock[0] = wake.JOB_SECONDS
        with patch("wake.STARTED", 0), patch("wake.time") as timer, \
             patch("wake.keep_tab_active", new_callable=AsyncMock), \
             patch("wake.require_no_challenge", new_callable=AsyncMock), \
             patch("wake.verify_worker", return_value=False) as health, \
             patch("wake.handoff_to_fresh_run", return_value=False), patch("wake.utc_minutes", return_value=600), \
             patch("wake.asyncio.sleep", side_effect=advance):
            timer.monotonic.side_effect = lambda: clock[0]
            await wake.keep_worker_online(page, "https://test.ngrok-free.dev", "test-key")
            self.assertGreaterEqual(health.call_count, 3)

if __name__ == "__main__":
    unittest.main()

def test_drive_url_sits_beside_register():
    import wake
    assert wake.drive_url("https://living-project-compass.lovable.app/api/public/worker/register") == "https://living-project-compass.lovable.app/api/public/worker/drive"

def test_notebook_repairs_never_touch_running_unknown_or_relay_sessions():
    assert wake.can_repair_notebook(False, False, "STOPPED", None)
    for status in ("RUNNING", "STARTING", "QUEUED", "unknown"):
        assert not wake.can_repair_notebook(False, False, status, None)
    assert not wake.can_repair_notebook(True, False, "STOPPED", None)
    assert not wake.can_repair_notebook(False, True, "STOPPED", None)
    assert not wake.can_repair_notebook(False, False, "STOPPED", "active-session")


def test_registration_retries_transient_server_errors_and_uses_same_notebook_recovery():
    responses = []
    for status in (503, 503, 200):
        response = Mock(status_code=status, headers={})
        response.json.return_value = {"ok": status == 200}
        responses.append(response)
    with patch("wake.requests.post", side_effect=responses) as post, patch("wake.time.sleep") as pause:
        wake.register_worker_ready("https://app.example/register", "https://fresh.gradio.live", "receipt-1", "user/nb", "secret")
    assert post.call_count == 3
    assert post.call_args.kwargs["json"] == {
        "status": "online", "worker_url": "https://fresh.gradio.live", "runner_request_id": "receipt-1",
        "kernel_slug": "user/nb", "recovery": True,
    }
    assert pause.call_count == 2


def test_registration_refusal_is_not_retried_or_misreported_as_ready():
    response = Mock(status_code=409, headers={})
    with patch("wake.requests.post", return_value=response) as post, patch("wake.time.sleep") as pause:
        try:
            wake.register_worker_ready("https://app.example/register", "https://fresh.gradio.live", "receipt-1", "user/nb", "secret")
        except wake.RegistrationRejected:
            pass
        else:
            raise AssertionError("Expected a permanent registration refusal")
    post.assert_called_once()
    pause.assert_not_called()


class CaptureTests(unittest.IsolatedAsyncioTestCase):
    async def test_visual_checkpoints_are_encrypted_before_artifact_storage(self):
        import io
        import tempfile
        from pathlib import Path
        from zipfile import ZipFile
        wake.RUNNER_CAPTURES.clear()
        image = b"\x89PNG\r\n\x1a\nprivate-test-screenshot"
        page = Mock()
        page.screenshot = AsyncMock(return_value=image)
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {"RUNNER_TEMP": folder, "WORKER_REGISTER_SECRET": "test-secret"}):
            self.assertTrue(await wake.capture_checkpoint(page, "01_editor_ready"))
            artifact = wake.persist_runner_captures()
            self.assertEqual(artifact, Path(folder) / "vibevid-runner-captures.enc")
            encrypted = artifact.read_bytes()
            self.assertNotIn(image, encrypted)
            decrypted = wake.capture_encryption_box("test-secret").decrypt(encrypted)
            with ZipFile(io.BytesIO(decrypted)) as zipped:
                self.assertEqual(zipped.namelist(), ["01_editor_ready.png"])
                self.assertEqual(zipped.read("01_editor_ready.png"), image)


class RegistrationRecoveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_transient_registration_failure_keeps_the_same_notebook_open(self):
        clock = [0]
        async def advance(_):
            clock[0] = wake.JOB_SECONDS
        retry = Mock(side_effect=wake.RegistrationPending("temporary 503"))
        with patch.dict(os.environ, {"REGISTER_URL": ""}), patch("wake.STARTED", 0), \
             patch("wake.time.monotonic", side_effect=lambda: clock[0]), patch("wake.utc_minutes", return_value=600), \
             patch("wake.verify_worker", return_value=True), patch("wake.keep_tab_active", new_callable=AsyncMock), \
             patch("wake.require_no_challenge", new_callable=AsyncMock), patch("wake.asyncio.sleep", side_effect=advance):
            await wake.keep_worker_online(Mock(), "https://test.ngrok-free.dev", "test-secret", on_recovery=retry)
        retry.assert_called_once()

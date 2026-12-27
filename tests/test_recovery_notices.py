"""One-way publication with a fake local receiver and monotonic clock."""
import json
import os
import unittest
from unittest.mock import Mock, patch

from test_recovery_coordinator import c

notices = c.notices


class NoticeTests(unittest.TestCase):
    def test_live_copy_notice_uses_file_bytes_and_is_not_terminal(self):
        seen=[]
        def send(command,operation,payload):
            self.assertEqual((command,operation),("lcd","notice"))
            seen.append(json.loads(payload))
        for sample in (("base",None,None),("copy",17,78),("copy",78,78),("check",1,78)):
            notices.publish("gway-001","a"*32,30,90,sample,send)
        self.assertEqual(seen[1]["subject"]["done_bytes"],17)
        self.assertEqual(seen[1]["subject"]["total_bytes"],78)
        self.assertTrue(all(r["state"]=="active" for r in seen))
        self.assertEqual(seen[-1]["reason_code"],"BACKUP_CHECK")

    def test_coalescing_refresh_terminal_and_eof(self):
        for terminal, event in (("verified", "completed"), ("failed", "failed"),
                                ("interrupted", "failed"), (None, None)):
            with self.subTest(terminal=terminal):
                calls = []
                now = [100]
                def wait(r, w, x, timeout):
                    now[0] += timeout
                    return (r if now[0] in (130, 220) and timeout else [], [], [])
                records = (json.dumps([terminal, None, None]) + "\n").encode() if terminal else b""
                with patch.object(notices.select, "select", side_effect=wait), patch.object(
                        os, "read", side_effect=[b'["copy",null,null]\n["check",1,9]\n', records]):
                    notices.serve(0, "gway-001", "a"*32, 30, 100,
                                  lambda *args: calls.append(args), lambda: now[0])
                cues = [args[2] for args in calls if args[0] == "sound"]
                self.assertEqual(cues, ["backup-started"] + (["backup-"+event] if event else []))
                docs = [json.loads(args[2]) for args in calls if args[0] == "lcd"]
                self.assertEqual([d["subject"]["phase"] for d in docs],
                                 ["prepare", "check", "check", "check"] + ([terminal] if event else []))
                self.assertEqual({d["episode_id"] for d in docs}, {"a"*32})
                self.assertEqual(docs[0]["expires_in"], 90)
                self.assertEqual(docs[-1]["expires_in"], 30 if event else 90)

    def test_admission_renews_then_admitted_base_gets_one_start_cue(self):
        calls, now = [], [100]
        def wait(r, w, x, timeout):
            now[0] += timeout
            return (r if now[0] in (160, 190) and timeout else [], [], [])
        with patch.object(notices.select, "select", side_effect=wait), patch.object(
                os, "read", side_effect=[b'["base",null,null]\n', b'["verified",null,null]\n']):
            notices.serve(0, "gway-001", "a"*32, 30, 100,
                          lambda *args: calls.append(args), lambda: now[0],
                          initial_phase="admission")
        docs = [json.loads(args[2]) for args in calls if args[0] == "lcd"]
        self.assertEqual([d["subject"]["phase"] for d in docs],
                         ["admission", "admission", "base", "verified"])
        self.assertEqual([args[2] for args in calls if args[0] == "sound"],
                         ["backup-started", "backup-completed"])

    def test_admission_failure_never_plays_start_cue(self):
        calls = []
        with patch.object(notices.select, "select", return_value=([0], [], [])), patch.object(
                os, "read", return_value=b'["failed",null,null]\n'):
            notices.serve(0, "gway-001", "a"*32, 30, 100,
                          lambda *args: calls.append(args), lambda: 100,
                          initial_phase="admission")
        self.assertEqual([args[2] for args in calls if args[0] == "sound"], ["backup-failed"])
        self.assertEqual([json.loads(args[2])["subject"]["phase"] for args in calls if args[0] == "lcd"],
                         ["admission", "failed"])

    def test_duplicate_boundaries_and_pipe_pressure(self):
        user = Mock(pw_uid=1001, pw_gid=1001, pw_dir="/home/fixture")
        review = dict(selected_user="fixture", request_id="r"*32, box_id="gway-001")
        with patch.dict(os.environ, GWAY_BOX_LCD="1"), patch.object(
                notices.pwd, "getpwnam", return_value=user), patch.object(
                notices.subprocess, "Popen") as spawn, patch.object(os, "set_blocking"), patch.object(
                os, "write", side_effect=BlockingIOError) as write:
            episode = notices.Episode()
            episode.start(review)
            episode.start(review)
            episode.phase("check", 5)
            episode.advance(4)
            episode.advance(-1)
            self.assertEqual(episode.done, 4)
            episode.advance(2)
            self.assertIsNone(episode.total)
            episode.finish("failed")
            episode.finish("verified")
            episode.phase("copy")
            spawn.assert_called_once()
            self.assertEqual(spawn.call_args.kwargs["user"], 1001)
            self.assertEqual(spawn.call_args.kwargs["env"]["GWAY_LCD_SOUND_FORCE_LOCAL"], "1")
            self.assertEqual(json.loads(write.call_args.args[1])[0], "failed")

    def test_notices_default_on_and_explicit_opt_out(self):
        user = Mock(pw_uid=1001, pw_gid=1001, pw_dir="/home/fixture")
        review = dict(selected_user="fixture", request_id="r"*32, box_id="gway-001")
        for value, enabled in ((None, True), ("1", True), ("0", False), ("invalid", False)):
            with self.subTest(value=value), patch.dict(os.environ, {}, clear=True):
                if value is not None:
                    os.environ["GWAY_BOX_LCD"] = value
                with patch.object(notices.pwd, "getpwnam", return_value=user), patch.object(
                        notices, "_playback_groups", return_value=[]), patch.object(
                        notices.subprocess, "Popen") as spawn, patch.object(os, "set_blocking"), patch.object(os, "write"):
                    episode = notices.Episode()
                    self.assertIsNone(episode.worker)
                    spawn.assert_not_called()  # No publication before an admitted start.
                    episode.start(review)
                    episode.start(review)
                    self.assertEqual(spawn.call_count, int(enabled))
                    self.assertEqual(episode.worker is not None, enabled)
                    if enabled:
                        self.assertEqual(spawn.call_args.args[0][6], "30")
                    episode.finish("verified")

    def test_default_notifier_startup_failure_is_nonfatal(self):
        user = Mock(pw_uid=1001, pw_gid=1001, pw_dir="/home/fixture")
        review = dict(selected_user="fixture", request_id="r"*32, box_id="gway-001")
        with patch.dict(os.environ, {}, clear=True), patch.object(
                notices.pwd, "getpwnam", return_value=user), patch.object(
                notices, "_playback_groups", return_value=[]), patch.object(
                notices.subprocess, "Popen", side_effect=FileNotFoundError) as spawn:
            episode = notices.Episode()
            episode.start(review)
            episode.phase("base")
            episode.finish("verified")
            spawn.assert_called_once()
            self.assertIsNone(episode.worker)

    def test_only_preexisting_gpio_membership_survives(self):
        with patch.object(notices.grp, "getgrnam", return_value=Mock(gr_gid=993)), patch.object(
                os, "getgrouplist", return_value=[1000, 27, 993, 44]) as groups:
            self.assertEqual(notices._playback_groups("fixture", 1000), [993])
            groups.return_value = [1000, 27]
            self.assertEqual(notices._playback_groups("fixture", 1000), [])
        with patch.object(notices.grp, "getgrnam", side_effect=KeyError):
            self.assertEqual(notices._playback_groups("fixture", 1000), [])

    def test_local_route_timeouts_allow_cold_start(self):
        with patch.object(notices.subprocess, "Popen") as spawn:
            child = spawn.return_value.__enter__.return_value
            notices.local("lcd", "notice", "{}")
            child.wait.assert_called_once_with(timeout=3)
            child.wait.reset_mock()
            notices.local("sound", "--event", "backup-completed", "--source", "gway-box")
            child.wait.assert_called_once_with(timeout=6)

    def test_no_provider(self):
        with patch.object(notices.subprocess, "Popen", side_effect=FileNotFoundError):
            notices.publish("gway-001", "a"*32, 30, 0, ("prepare", None, None), start=True)

    @unittest.skipIf(os.getuid() == 0, "worker deliberately rejects root")
    def test_worker_uses_local_commands_and_terminates(self):
        from pathlib import Path
        import subprocess
        import tempfile
        with tempfile.TemporaryDirectory() as home:
            commands = Path(home) / ".local/bin"
            commands.mkdir(parents=True)
            for name in ("lcd", "sound"):
                entry = commands / name
                entry.write_text('#!/bin/sh\nprintf "%s\\n" "$2" >> "$HOME/trace"\n')
                entry.chmod(0o700)
            subprocess.run([notices.sys.executable, "-I", "-B", notices.__file__,
                            "gway-001", "a"*32, "30", str(notices.time.monotonic())],
                           input=b'["verified",null,null]\n',
                           env={"HOME": home, "PATH": "/usr/bin:/bin"}, timeout=5, check=True)
            first, start, last, end = (Path(home)/"trace").read_text().splitlines()
            self.assertEqual([start, end], ["backup-started", "backup-completed"])
            self.assertEqual([json.loads(first)["state"], json.loads(last)["state"]],
                             ["active", "completed"])

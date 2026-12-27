"""All operating system effects use synthetic boundaries."""
import io
import json
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch, Mock

app = runpy.run_path(str(Path(__file__).resolve().parents[1] / "packaging/box-deploy.py"))
main = app["main"]
globals_ = main.__globals__


class InactiveBox(unittest.TestCase):
    def test_declaration(self):
        decl = app["declaration"]()
        self.assertEqual(decl["source_id"], "box")
        self.assertEqual(decl["argv"], [decl["deployment"]["runner"], "--catalog"])
        self.assertEqual(decl["deployment"]["revision"], "1242f787b00f6fbc4886d788c60d927ca5112244")
        self.assertEqual(set(decl["deployment"]), {"schema","checkout","runner","revision"})

    def test_closed_surface(self):
        with patch("subprocess.run") as run, patch("socket.gethostname", return_value="gway-004"):
            for args in [[], ["--install"], ["profile", "init"], ["backup", "run-installed"], ["-e", "x"]]:
                self.assertNotEqual(main(args), 0)
            stream = Mock(buffer=io.BytesIO(b'{"id":1,"method":"tools/list"}\n{"id":2,"method":"tools/call"}\n'))
            with patch("sys.stdin", stream), patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertEqual(main(["--catalog"]), 0)
                result, denied = map(json.loads, out.getvalue().splitlines())
                self.assertEqual(result["result"]["tools"], [])
                self.assertIn("error", denied)
            run.assert_not_called()

    def test_broker_cannot_supply_operator_parameters(self):
        with patch.dict(globals_, __file__=str(app["RUNNER"]), trusted=Mock(), install=Mock()), \
                patch("socket.gethostname", return_value="gway-001"), \
                patch.object(Path, "cwd", return_value=app["ROOT"]), \
                patch("os.geteuid", return_value=1000), patch("subprocess.run") as run, \
                patch("pwd.getpwuid") as account:
            account.return_value.pw_name = "arthe"
            self.assertEqual(main([]), 3)
            run.assert_not_called()
            account.return_value.pw_name = "gway-box-deploy"
            run.return_value.returncode = 1
            self.assertEqual(main([]), 1)
            self.assertEqual(run.call_args.args[0], ["/usr/bin/sudo", "-n", "--", str(app["RUNNER"])])
            self.assertNotEqual(main(["--extra-vars"]), 0)
            self.assertEqual(run.call_count, 1)
            globals_["install"].assert_not_called()

    def test_exact_play_only(self):
        content = Mock(return_value=b"fixture")
        with patch.dict(globals_, content=content), patch("subprocess.run") as run, \
                patch("tempfile.TemporaryDirectory") as tmp, patch.object(Path, "mkdir"), \
                patch.object(Path, "write_bytes"), patch.object(Path, "write_text"):
            tmp.return_value.__enter__.return_value = "/run/fixture"
            app["install"]()
            run.assert_called_once()
            argv = run.call_args.args[0]
            self.assertEqual(argv[:-1], ["/usr/bin/ansible-playbook", "-i", "localhost,",
                                        "packaging/ansible/install-recovery-runtime.yml", "-e"])
            self.assertEqual(json.loads(argv[-1]), {"box_timer_install":True,"box_profile_tools":True})
            self.assertEqual(content.call_count, 40 + 37)
            run.reset_mock()
            content.side_effect = ValueError("drift")
            with self.assertRaises(ValueError):
                app["install"]()
            run.assert_not_called()

    def test_package_has_no_live_registration(self):
        import tarfile
        builder = runpy.run_path(str(Path(__file__).resolve().parents[1] / "packaging/build-box-deploy.py"))
        output = io.BytesIO()
        with patch("subprocess.check_output", return_value=b"fixture"), patch("hashlib.sha1") as digest:
            digest.return_value.hexdigest.side_effect = [v for _,v in sorted(app["PINS"].items())]
            builder["build"](Path("."), output)
        output.seek(0)
        with tarfile.open(fileobj=output) as archive:
            names = archive.getnames()
            self.assertEqual(len(names), 43)
            root = str(app["ROOT"]).lstrip("/")
            self.assertEqual(set(names), {"review/box.json", "review/gway-box-deploy", root + "/box-deploy"} |
                             {root + "/source/" + name for name in app["PINS"]})
            self.assertEqual(json.load(archive.extractfile("review/box.json")), app["declaration"]())
            self.assertEqual(archive.getmember(root + "/box-deploy").mode, 0o755)

            import hashlib
            digest = hashlib.sha256(archive.extractfile(root + "/box-deploy").read()).hexdigest()
            self.assertEqual(archive.extractfile("review/gway-box-deploy").read().decode(),
                             f'gway-box-deploy gway-001 = (root:root) CWD=/{root} NOPASSWD: NOSETENV: sha256:{digest} /{root}/box-deploy ""\n')

            visudo = Path("/usr/sbin/visudo")
            if visudo.is_file():
                subprocess.run([str(visudo), "-c", "-f", "-"], check=True,
                               input=archive.extractfile("review/gway-box-deploy").read())

    def test_sudo_descriptor_only_for_same_installed_inode(self):
        with patch.dict(globals_, __file__="/dev/fd/9", trusted=Mock(), install=Mock()), \
                patch("socket.gethostname", return_value="gway-001"), \
                patch.object(Path, "cwd", return_value=app["ROOT"]), \
                patch("os.geteuid", return_value=0), patch("os.getegid", return_value=0), \
                patch.object(Path, "samefile", return_value=False) as same:
            self.assertEqual(main([]), 2)
            globals_["install"].assert_not_called()
            same.return_value = True
            self.assertEqual(main([]), 0)
            globals_["install"].assert_called_once_with()

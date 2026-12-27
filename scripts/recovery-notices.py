"""Optional, one-way backup telemetry. No provider calls in the supervisor."""
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import select
import subprocess
import sys
import time


TERMINAL = {"pending": "completed", "verified": "completed", "failed": "failed", "interrupted": "interrupted"}


LCD_SECONDS = 3
SOUND_SECONDS = 6


def _playback_groups(name, primary):
    """Keep only pre-existing GPIO access on GPIO-equipped hosts."""
    try:
        gpio = grp.getgrnam("gpio").gr_gid
        if gpio > 0 and gpio != primary and gpio in os.getgrouplist(name, primary):
            return [gpio]
    except (KeyError, OSError):
        pass
    return []


class Episode:
    """One instance per transaction. Only a reviewed attempt may open a pipe."""

    def __init__(self):
        self.worker = None
        self.started = self.closed = False
        self.phase_name = None
        self.done = self.total = None
        self.next_sample = 0

    def start(self, review, *, initial_phase="prepare"):
        if self.started or self.closed:
            return
        self.started = True
        self.phase_name = initial_phase
        if os.environ.get("GWAY_BOX_LCD", "1") != "1":
            return
        try:
            interval = int(os.environ.get("GWAY_BOX_LCD_SECONDS", "30"))
            user = pwd.getpwnam(review["selected_user"])
            if min(user.pw_uid, user.pw_gid) <= 0 or not 10 <= interval <= 90:
                return
            episode = hashlib.sha256(("backup:" + review["request_id"]).encode()).hexdigest()[:32]
            self.worker = subprocess.Popen(
                ["/usr/bin/python3", "-I", "-B", __file__, review["box_id"], episode,
                 str(interval), str(time.monotonic()), initial_phase],
                user=user.pw_uid, group=user.pw_gid, cwd="/",
                extra_groups=_playback_groups(review["selected_user"], user.pw_gid),
                env={"PATH": "/usr/bin:/bin", "HOME": user.pw_dir,
                     "XDG_RUNTIME_DIR": f"/run/user/{user.pw_uid}",
                     "GWAY_LCD_SOUND_FORCE_LOCAL": "1", "PYTHONDONTWRITEBYTECODE": "1"},
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, bufsize=0, start_new_session=True)
            os.set_blocking(self.worker.stdin.fileno(), False)
        except Exception:
            if self.worker:
                self.worker.stdin.close()
            self.worker = None

    def waiting(self, sample, delay):
        self._event("waiting",dict(sample,retry_seconds=delay))
        if self.phase_name=="admission":
            self._send("recheck")

    def resumed(self):
        self._event("load-cleared",{})
        self._send()

    def _event(self, state, fields):
        try:
            print(json.dumps(dict(fields,event=state,phase=self.phase_name,
                                  waits=self.pacing_waits),sort_keys=True),file=sys.stderr,flush=True)
        except (OSError,ValueError):
            pass

    def _send(self, display=None):
        if self.worker is None:
            return
        # A record fits in PIPE_BUF. Dropping telemetry is always safe.
        try:
            data = json.dumps([display or self.phase_name, self.done, self.total]).encode() + b"\n"
            os.write(self.worker.stdin.fileno(), data)
        except OSError:
            pass

    def phase(self, name, total=None):
        if not self.started or self.closed or name == self.phase_name:
            return
        self.phase_name = name
        self.total = total or None
        self.done = 0 if self.total else None
        self._send()

    def advance(self, count):
        if self.closed or self.total is None or count <= 0:
            return
        self.done += count
        now = time.monotonic()
        if self.done > self.total:
            self.done = self.total = None
        elif now < self.next_sample and self.done != self.total:
            return
        self.next_sample = now + 1
        self._send()

    def finish(self, phase):
        if self.closed:
            return
        self.phase(phase)
        self.closed = True
        if self.worker:
            try:
                self.worker.stdin.close()
                # All recovery scopes have exited. Bound final delivery for oneshot units.
                self.worker.wait(timeout=LCD_SECONDS + SOUND_SECONDS + 1)
            except (OSError, subprocess.TimeoutExpired):
                pass


def local(command, *args):
    """Only called in the unprivileged child. Bound the entire route process group."""
    try:
        with subprocess.Popen([str(Path.home() / ".local/bin" / command), *args],
                              stdin=subprocess.DEVNULL, start_new_session=True) as child:
            try:
                child.wait(timeout=SOUND_SECONDS if command == "sound" else LCD_SECONDS)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, 9)
    except OSError:
        pass


def publish(node, episode, interval, elapsed, sample, send=local, *, start=False):
    phase, done, total = sample
    state = TERMINAL.get(phase, "active")
    doc = dict(schema="gway-notification/v1", system="backup", origin_node=node,
               target_node=node, episode_id=episode, state=state,
               severity="error" if state in ("failed", "interrupted") else "important",
               expires_in=3 * interval if state == "active" else 30,
               reason_code="BACKUP_" + phase.upper(),
               subject=dict(type="service", name="gway-box", phase=phase,
                            done_bytes=done, total_bytes=total, elapsed_seconds=elapsed))
    send("lcd", "notice", json.dumps(doc, separators=(",", ":")))
    if start or state != "active":
        event = "started" if start else "completed" if state == "completed" else "failed"
        send("sound", "--event", "backup-" + event, "--source", "gway-box")


def serve(fd, node, episode, interval, began, send=local, clock=time.monotonic, initial_phase="prepare"):
    """Coalesce samples. EOF without a terminal transition lets the lease expire."""
    def emit(sample, start=False):
        publish(node, episode, interval, max(0, int(clock()-began)), sample, send, start=start)

    sample = (initial_phase, None, None)
    started = initial_phase != "admission"
    emit(sample, start=started)
    last_phase = sample[0]
    last = clock()
    pending = b""
    while True:
        due = last + (1 if last_phase != sample[0] else interval)
        if select.select([fd], [], [], max(0, due-clock()))[0]:
            block = os.read(fd, 65536)
            if not block:
                return
            *records, pending = (pending + block).split(b"\n")
            for record in records:
                sample = json.loads(record)
                if sample[0] in TERMINAL:
                    emit(sample)
                    return
            continue
        new_start = not started and sample[0] not in ("admission","recheck")
        emit(sample, start=new_start)
        started = started or new_start
        last_phase, last = sample[0], clock()


if __name__ == "__main__":
    if os.getuid() == 0:
        sys.exit(1)
    serve(0, sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), initial_phase=sys.argv[5] if len(sys.argv)>5 else "prepare")

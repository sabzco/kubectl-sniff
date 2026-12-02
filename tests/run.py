#!/usr/bin/env python3
"""Shutdown tests. Needs Docker and a local image with a POSIX sh: run.py [IMAGE ...]

A stub kubectl maps the pod to local containers; a stub tcpdump prints its arguments, then streams.
"""
import os, pathlib, shutil, signal, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
TCPDUMP = """#!/bin/sh
echo $$ >/tmp/tcpdump.pid
for a in "$@"; do echo "arg=[$a]"; done
while :; do echo packet; sleep 1; done
"""


def docker(*a):
    return subprocess.run(["docker", *a], capture_output=True, text=True).stdout.strip()


class Case:
    def __init__(self, image, with_tcpdump):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        (self.dir / "tcpdump").write_text(TCPDUMP)
        (self.dir / "tcpdump").chmod(0o755)
        mount = ["-v", f"{self.dir}/tcpdump:/usr/bin/tcpdump:ro"] if with_tcpdump else []
        self.pod = docker("run", "-d", "--network", "none", "--label", "kubectl-sniff-test", "--init", *mount, image, "sleep", "600")
        self.env = dict(os.environ, PATH=f"{HERE}/bin:{os.environ['PATH']}", TEST_DIR=str(self.dir), TEST_IMAGE=image, TEST_POD=self.pod)

    def start(self, *args):
        self.out = open(self.dir / "out", "wb")
        self.err = open(self.dir / "err", "wb")
        self.p = subprocess.Popen([str(HERE.parent / "kubectl-sniff"), "mypod", "-o", "-", "--ttl", "10", *args],
                                  env=self.env, stdout=self.out, stderr=self.err, start_new_session=True)
        for _ in range(100):
            if b"packet" in (self.dir / "out").read_bytes():
                return
            time.sleep(0.2)
        raise AssertionError("no capture: " + (self.dir / "err").read_text())

    @property
    def sniffer(self):
        names = docker("ps", "-a", "--filter", "name=sniff-", "--filter", "label=kubectl-sniff-test", "--format", "{{.Names}}").split()
        return names[0] if names else None

    def status(self, c):
        return docker("inspect", "-f", "{{.State.Status}}", c)

    def tcpdump_running(self, c):
        return docker("exec", c, "sh", "-c", "[ -d /proc/$(cat /tmp/tcpdump.pid) ] && echo yes") == "yes"

    def wait_for(self, what, fn, limit):
        t = time.time()
        while time.time() - t < limit:
            if fn():
                return time.time() - t
            time.sleep(0.2)
        raise AssertionError(f"{what}: not within {limit}s\n" + (self.dir / "err").read_text())

    def close(self):
        if self.p.poll() is None:
            os.killpg(self.p.pid, signal.SIGCONT)
            os.killpg(self.p.pid, signal.SIGKILL)
        for c in docker("ps", "-aq", "--filter", "label=kubectl-sniff-test").split():
            docker("rm", "-f", c)
        shutil.rmtree(self.dir, ignore_errors=True)


def gone(c, inject):
    if inject:
        return lambda: c.status(c.sniffer) == "exited"
    return lambda: not c.tcpdump_running(c.pod)


def ctrl_c(c, inject):
    os.killpg(c.p.pid, signal.SIGINT)
    t = c.wait_for("remote stop", gone(c, inject), 8)
    c.p.wait(12)
    assert c.p.returncode == 0, c.p.returncode
    if inject:
        assert "stopped." in (c.dir / "err").read_text()
    return t


def client_killed(c, inject):
    os.kill(c.p.pid, signal.SIGKILL)  # only the script: helpers must notice by themselves
    c.p.wait()  # reap it, as a shell would
    return c.wait_for("remote stop", gone(c, inject), 25)


def client_frozen(c, inject):
    os.killpg(c.p.pid, signal.SIGSTOP)  # no FIN, no heartbeat: like a cut network or suspended laptop
    return c.wait_for("remote stop", gone(c, inject), 25)


def stays_alive(c, inject):
    time.sleep(25)  # 2.5 x ttl: heartbeats must keep it running
    assert c.p.poll() is None and not gone(c, inject)()
    return ctrl_c(c, inject)


def tcpdump_dies(c, inject):
    where = c.sniffer if inject else c.pod
    docker("exec", where, "sh", "-c", "kill -9 $(cat /tmp/tcpdump.pid)")
    c.wait_for("client exit", lambda: c.p.poll() is not None, 25)
    return c.wait_for("remote stop", gone(c, inject), 5)


def printed_stop_command(c, inject):
    line = next(l for l in (c.dir / "err").read_text().splitlines() if l.strip().startswith("kubectl "))
    assert "--context=test-ctx" in line and "--namespace=test-ns" in line, line
    subprocess.run(line, shell=True, env=c.env, check=True)
    return c.wait_for("remote stop", gone(c, inject), 5)


FILTER = "(tcp[13] & 2 != 0) && port 80 $(touch /tmp/x)"


def filter_intact(c, inject):
    out = (c.dir / "out").read_text()
    assert f"arg=[{FILTER}]" in out, out
    return 0.0


def main(images):
    failed = 0
    for image in images:
        for inject in (True, False):
            for fn in (ctrl_c, client_killed, client_frozen, stays_alive, tcpdump_dies, printed_stop_command, filter_intact):
                if fn is printed_stop_command and not inject:
                    continue
                c = Case(image, with_tcpdump=not inject)
                try:
                    c.start("-f", FILTER)
                    assert bool(c.sniffer) == inject, "wrong mode"
                    print(f"ok    {image} {'inject' if inject else 'exec  '} {fn.__name__} ({fn(c, inject):.1f}s)", flush=True)
                except Exception as e:
                    failed += 1
                    print(f"FAIL  {image} {'inject' if inject else 'exec  '} {fn.__name__}: {e}", flush=True)
                finally:
                    c.close()
    sys.exit(bool(failed))


if __name__ == "__main__":
    main(sys.argv[1:] or ["debian:stable-slim"])

"""Small standard-library CI timer; records durations, not fixture contents."""
import argparse
import json
import os
import platform
from pathlib import Path
import subprocess
import sys
import time
import unittest


def elapsed(start):
    return round((time.monotonic_ns()-start)/1_000_000, 3)


def write_report(path, payload):
    common={"schema_version":1,"runner_arch":platform.machine(),
            "python_version":platform.python_version(),
            "revision":os.environ.get("GITHUB_SHA"),"run_id":os.environ.get("GITHUB_RUN_ID"),
            "run_attempt":os.environ.get("GITHUB_RUN_ATTEMPT"),
            "subject_revision":os.environ.get("BOX_TIMING_SOURCE_REVISION")}
    Path(path).write_text(json.dumps({**common,**payload}, sort_keys=True,indent=2)+"\n",encoding="utf-8")


class TimedResult(unittest.TextTestResult):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.timings=[]
        self.active=None
        self.outcome="unrecorded"

    def startTest(self,test):
        super().startTest(test)
        self.active=time.monotonic_ns()
        self.outcome="passed"

    def stopTest(self,test):
        if self.active is not None:
            self.timings.append({"test":test.id(),"elapsed_ms":elapsed(self.active),"outcome":self.outcome})
        self.active=None
        super().stopTest(test)

    def addFailure(self,test,err):
        self.outcome="failed"
        super().addFailure(test,err)

    def addError(self,test,err):
        self.outcome="error"
        super().addError(test,err)

    def addSkip(self,test,reason):
        self.outcome="skipped"
        super().addSkip(test,reason)

    def addExpectedFailure(self,test,err):
        self.outcome="expected-failure"
        super().addExpectedFailure(test,err)

    def addUnexpectedSuccess(self,test):
        self.outcome="unexpected-success"
        super().addUnexpectedSuccess(test)

    def addSubTest(self,test,subtest,err):
        if err is not None:
            self.outcome="failed" if issubclass(err[0],test.failureException) else "error"
        super().addSubTest(test,subtest,err)


def run_suite(args):
    start=time.monotonic_ns()
    suite=unittest.defaultTestLoader.discover(args.start_dir,pattern=args.pattern)
    discovery=elapsed(start)
    start=time.monotonic_ns()
    result=unittest.TextTestRunner(verbosity=2,resultclass=TimedResult).run(suite)
    total=elapsed(start)
    payload=dict(kind="unittest",label=args.label,discovery_ms=discovery,elapsed_ms=total,
                 tests_run=result.testsRun,successful=result.wasSuccessful(),
                 counts={"failed":len(result.failures),"errors":len(result.errors),"skipped":len(result.skipped),
                         "expected_failures":len(result.expectedFailures),"unexpected_successes":len(result.unexpectedSuccesses)},
                 tests=result.timings)
    write_report(args.output,payload)
    print("\nSlowest tests (wall-clock ms):")
    for row in sorted(result.timings,key=lambda row:row["elapsed_ms"],reverse=True)[:20]:
        print(f"{row['elapsed_ms']:10.3f}  {row['outcome']:18}  {row['test']}")
    return 0 if result.wasSuccessful() else 1


def run_phase(args):
    command=args.command
    if command and command[0]=="--":command=command[1:]
    if not command:raise ValueError("phase command required")
    start=time.monotonic_ns()
    status=1
    try:
        status=subprocess.run(command,check=False).returncode
        if status<0:status=128-status
    finally:
        duration=elapsed(start)
        write_report(args.output,dict(kind="phase",label=args.label,elapsed_ms=duration,exit_code=status))
        print(f"{args.label}: {duration/1000:.3f} s (exit {status})",flush=True)
    return status


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="operation",required=True)
    for op in ("suite","phase"):
        p=sub.add_parser(op)
        p.add_argument("--output",required=True)
        p.add_argument("--label",required=True)
        if op=="suite":
            p.add_argument("--start-dir",default="tests")
            p.add_argument("--pattern",default="test*.py")
        else:p.add_argument("command",nargs=argparse.REMAINDER)
    args=parser.parse_args(argv)
    return run_suite(args) if args.operation=="suite" else run_phase(args)


if __name__=="__main__":raise SystemExit(main())

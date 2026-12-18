"""
Use this plugin for testing the results of a system run.
"""

from typing import Dict, Optional
from penguin import Plugin, PluginArgs
from pydantic import Field
from os.path import join, exists
import re
import yaml
from junit_xml import TestSuite, TestCase
import threading
import time

from sqlalchemy.orm import Session
from sqlalchemy import create_engine
from pengutils.utils.cli_db import syscall_filter

GREEN = "\x1b[32m"
RED = "\x1b[31m"
END = "\x1b[0m"
PASSED = f"{GREEN}passed{END}"
FAILED = f"{RED}failed{END}"


class Verifier(Plugin):
    """
    Verifies the results of a system run against a set of named test conditions.
    """

    # Conditions read files other plugins finish in their uninit()
    # (health_final.yaml, pseudofiles_failures.yaml, plugins.db, ...), so
    # evaluate after all of them.
    unload_last = True

    class Args(PluginArgs):
        conditions: Optional[Dict[str, dict]] = Field(
            default=None, description="Mapping of test-case name to its test definition (each must have a 'type')."
        )
        continuous_eval: bool = Field(
            default=False, description="If true, re-evaluate test conditions periodically and end analysis once all pass."
        )

    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.conditions = self.get_arg("conditions")

        if not self.conditions:
            # A verifier with nothing to verify is a misconfiguration, not a
            # pass: `all({}.values())` is True, so this used to report "ALL
            # tests passed" and write JUnit XML with tests="0" failures="0" --
            # which is exactly what CI reads. Say so now, and fail the run's
            # verdict below rather than reporting a vacuous green.
            self.logger.error(
                "Verifier loaded with no test conditions; nothing will be "
                "verified. Set plugins.verifier.conditions (a zero-condition "
                "run is reported as a failure, not a pass)."
            )

        self.continuous_eval = self.get_arg("continuous_eval") or False

        if self.continuous_eval:
            self.logger.info("Continuous evaluation enabled")
            self.shutdown_event = threading.Event()
            self.eval_thread = threading.Thread(
                target=self.eval_thread,
            )
            self.eval_thread.start()

    @staticmethod
    def _all_passed(results):
        """True only if there was at least one condition and all of them passed.

        Guards the `all({}.values()) is True` trap: an empty result set means
        nothing was checked, which must never read as success.
        """
        return bool(results) and all(results.values())

    def eval_thread(self):
        while True:
            if self.shutdown_event.is_set():
                return
            _, results = self.check_test_cases()
            if self._all_passed(results):
                self.logger.info("Verifier: ALL tests passed")
                self.shutdown_event.set()
                self.plugins.request_shutdown(self, "all tests passed")
                return
            else:
                self.logger.debug(
                    "Some tests failed, waiting 10s before re-evaluating")
            time.sleep(10)

    def test_file_contains(self, name, test_case):
        f = join(self.outdir, test_case["file"])
        if not exists(f):
            self.logger.debug(f"Test {name}: file not found at {f}")
            return False

        if "strings" in test_case:
            test_strs = test_case["strings"]
            with open(f, "r", encoding="latin-1") as f:
                f_text = f.read()
                return all([test_str in f_text for test_str in test_strs])
        elif "string" in test_case:
            test_str = test_case["string"]
            with open(f, "r", encoding="latin-1") as f:
                f_text = f.read()
            # PID 1 can exit while the UART still has buffered output: the
            # kernel panic then splits the runner's final PASS line. Only
            # recognize exact runner checks, not arbitrary console searches.
            if test_case["file"] == "console.log" and test_case["type"] == "file_contains":
                marker = re.fullmatch(r"/tests/([\w.-]+\.sh) PASS", test_str)
                if marker:
                    script = marker[1]
                    if f"/tests/{script} FAIL" in f_text:
                        return False
                    status = join(self.outdir, "shared", "tests", script, "status")
                    try:
                        with open(status, "rb") as result:
                            return result.read(6) == b"PASS\n"
                    except FileNotFoundError:
                        pass  # Legacy runner: require the intact console marker.
                    except OSError:
                        return False
            return test_str in f_text
        else:
            self.logger.error(f"Test {name}: No strings to test for")
            return False

    def test_file_not_contains(self, name, test_case):
        return not self.test_file_contains(name, test_case)

    def test_csv_contains(self, name, test_case):
        f = join(self.outdir, test_case["file"])
        if not exists(f):
            self.logger.error(f"Test {name}: file not found at {f}")
            return False

        if "strings" in test_case:
            test_strs = test_case["strings"]
            with open(f, "r", encoding="latin-1") as f:
                f_text = f.read()
                return all([test_str in f_text for test_str in test_strs])
        elif "string" in test_case:
            test_str = test_case["string"]
            with open(f, "r", encoding="latin-1") as f:
                f_text = f.read()
                return test_str in f_text
        else:
            self.logger.error(f"Test {name}: No strings to test for")
            return False

    def test_yaml_contains(self, name, test_case):
        f = join(self.outdir, test_case["file"])
        if not exists(f):
            self.logger.error(f"Test {name}: Console log not found at {f}")
            return False

        data = yaml.safe_load(open(f, "r"))
        subkeys_l = test_case.get("subkeys", [])

        def check_subkeys(data, subkeys):
            if data == subkeys:
                return True
            if isinstance(subkeys, dict):
                for subkey in subkeys:
                    if subkey not in data:
                        return False
                    d = data[subkey]
                    if not check_subkeys(d, subkeys[subkey]):
                        self.logger.debug(
                            f"Test {name}: failed on condition {d} {subkeys[subkey]}"
                        )
                        return False
            else:
                self.logger.error(f"Test {name}: error in yaml subkeys")
                return False
            return True

        return check_subkeys(data, subkeys_l)

    def test_syscall_log_contains(self, name, test_case):
        """
        Test that syscalls from database contain specific strings when formatted.

        Expected test_case format:
        {
            "type": "syscall_log_contains",
            "procname": "optional process name filter",
            "syscall": "optional syscall name filter",
            "errors": true/false (optional, filter for error syscalls),
            "strings": ["string1", "string2"] or "string": "single_string"
        }
        """
        db_path = join(self.outdir, "plugins.db")
        if not exists(db_path):
            self.logger.error(f"Test {name}: Database not found at {db_path}")
            return False

        try:
            engine = create_engine(f"sqlite:///{db_path}")
            with Session(engine) as sess:
                procname = test_case.get("procname")
                syscall = test_case.get("syscall")
                errors = test_case.get("errors", False)

                query = syscall_filter(sess, procname, syscall, errors)

                if "strings" in test_case:
                    test_strs = test_case["strings"]
                    found_strings = set()

                    for result in query:
                        result_str = str(result)
                        for test_str in test_strs:
                            if test_str in result_str:
                                found_strings.add(test_str)

                        if len(found_strings) == len(test_strs):
                            return True

                    missing_strings = [
                        s for s in test_strs if s not in found_strings]
                    if missing_strings:
                        self.logger.debug(
                            f"Test {name}: Missing strings in syscall log: {missing_strings}")
                        return False
                    return True

                elif "string" in test_case:
                    test_str = test_case["string"]

                    for result in query:
                        if test_str in str(result):
                            return True

                    self.logger.debug(
                        f"Test {name}: String '{test_str}' not found in syscall log")
                    return False
                else:
                    self.logger.error(f"Test {name}: No strings to test for")
                    return False

        except Exception as e:
            self.logger.error(f"Test {name}: Database query failed: {e}")
            return False

    def get_test_case_output(self, name, kind):
        if "+" in name:
            name = name.split("+")[0]
        testcase_outdir = join(self.outdir, f"shared/tests/{name}.sh/")
        kind_f = join(testcase_outdir, kind)
        val = ""
        if exists(kind_f):
            val = open(kind_f, encoding="latin-1").read()
        return val

    def check_test_cases(self):
        results = {}
        test_cases = []
        for name in self.conditions or {}:
            test_type = self.conditions[name]["type"]
            test = getattr(self, f"test_{test_type}", None)
            if test is None:
                # Record it as a failure: skipping left the condition out of
                # `results` entirely, so a set of conditions whose types were
                # all misspelled produced an empty (vacuously passing) result.
                self.logger.error(
                    f"Test {name}: no test_{test_type} -- unknown condition "
                    f"type {test_type!r}"
                )
                results[name] = False
                tc = TestCase(name=name, stdout="", stderr="")
                tc.add_failure_info(f"Unknown condition type '{test_type}'")
                test_cases.append(tc)
                continue
            test_passed = test(name, self.conditions[name])

            results[name] = test_passed
            tc = TestCase(
                name=name,
                stdout=self.get_test_case_output(name, "stdout"),
                stderr=self.get_test_case_output(name, "stderr"),
            )
            if not test_passed:
                tc.add_failure_info("Failed")
            test_cases.append(tc)
        return test_cases, results

    def uninit(self):
        if hasattr(self, "shutdown_event"):
            self.shutdown_event.set()
        # Write the verdict once. The plugin manager runs this after every
        # other plugin's uninit (unload_last), so the first evaluation already
        # sees every final file; a direct second call does not rewrite it.
        if getattr(self, "_verdict_written", False):
            self.logger.debug("Verifier already wrote its result; not re-evaluating")
            return
        self._verdict_written = True
        self.logger.info("Running verifier")
        test_cases, results = self.check_test_cases()

        if not results:
            # Nothing ran. Write a failing test case rather than an empty
            # suite: tests="0" failures="0" passes every JUnit consumer.
            tc = TestCase(name="verifier.no_conditions", stdout="", stderr="")
            tc.add_failure_info(
                "Verifier ran with no test conditions, so nothing was "
                "verified. Set plugins.verifier.conditions."
            )
            test_cases.append(tc)
            results["verifier.no_conditions"] = False

        for tc in test_cases:
            test_passed = results[tc.name]
            if not test_passed:
                self.logger.info(
                    f"Test {tc.name} {PASSED if test_passed else FAILED}")
                self.logger.info(f"STDOUT: {tc.stdout}")
                self.logger.info(f"STDERR: {tc.stderr}")

        ts = TestSuite("verifier", test_cases)
        with open(join(self.outdir, "verifier.xml"), "w") as f:
            TestSuite.to_file(f, [ts])
        self.logger.info(
            f"Verified output written to {join(self.outdir, 'verifier.xml')}")

        if self._all_passed(results):
            self.logger.info(f"{GREEN}Verifier: ALL tests passed{END}")
        else:
            self.logger.info(f"{RED}Verifier: Some tests failed{END}")

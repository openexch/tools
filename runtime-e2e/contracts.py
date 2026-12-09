# SPDX-License-Identifier: Apache-2.0
"""The harness's shared verdict types and checks: INCONCLUSIVE and FAIL errors, exact integer evidence, the PASS rule
of a scenario result (check_result) and the fixed-point unit FP."""
import hashlib
import json

FP = 100_000_000


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def integer(value):
    if type(value) is not int:
        raise Inconclusive('exact integer evidence required; no float/coercion')
    return value

class Inconclusive(ValueError):
    pass


class Violation(ValueError):
    pass


class ProductDefect(Violation):
    """A FAIL the product caused and the harness identified (``defect``: a short stable tag, recorded in the result as
    ``product_defect``), kept apart from harness refusals and from INCONCLUSIVE noise."""

    def __init__(self, defect, message):
        super().__init__(message)
        self.defect = defect


def check_result(result):
    if result.get('status') != 'PASS' or result.get('skipped') != 0:
        raise Inconclusive('non-PASS or skipped work')
    if integer(result.get('assertions')) <= 0 or integer(result.get('processed')) <= 0:
        raise Inconclusive('zero assertions or zero processed work')
    exits = result.get('child_exit_codes')
    if not isinstance(exits, list) or not exits:
        raise Inconclusive('missing child process evidence')
    if any(code != 0 for code in exits):
        raise Violation('child process failed')
    fault = result.get('fault')
    if fault and fault.get('kind') == 'kill':
        if fault.get('before_running') is not True or fault.get('after_running') is not False or fault.get('exit_observed') is not True:
            raise Inconclusive('kill did not demonstrably happen')

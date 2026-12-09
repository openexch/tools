# SPDX-License-Identifier: Apache-2.0
import unittest

from contracts import Inconclusive, Violation, check_result


class ResultContractTest(unittest.TestCase):
    def test_success_requires_assertions_and_processed_work(self):
        check_result({'status': 'PASS', 'assertions': 4, 'processed': 10, 'child_exit_codes': [0], 'skipped': 0})

    def test_zero_tests_or_work_is_rejected(self):
        for field in ['assertions', 'processed']:
            r = {'status': 'PASS', 'assertions': 4, 'processed': 10, 'child_exit_codes': [0], 'skipped': 0}; r[field] = 0
            with self.subTest(field=field), self.assertRaises(Inconclusive): check_result(r)

    def test_failed_child_skip_unknown_and_missing_kill_are_rejected(self):
        for update in [{'child_exit_codes': [0, 17]}, {'skipped': 1}, {'status': 'INDETERMINATE'},
                       {'fault': {'kind': 'kill', 'before_running': True, 'after_running': True, 'exit_observed': False}}]:
            r = {'status': 'PASS', 'assertions': 4, 'processed': 10, 'child_exit_codes': [0], 'skipped': 0}; r.update(update)
            with self.subTest(update=update), self.assertRaises((Inconclusive, Violation)): check_result(r)


if __name__ == '__main__':
    unittest.main()

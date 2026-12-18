import tempfile
import threading
import unittest
from unittest.mock import patch

from netlens import collector
from netlens.manager import Manager
from netlens.reproduction import new_case, present


class ReproductionLifecycle(unittest.TestCase):
    def test_exit_after_deadline_with_request_in_flight(self):
        entered = threading.Event()
        with tempfile.TemporaryDirectory() as directory:
            manager = Manager(directory, lambda **kw: dict(timestamp='2026-12-01T12:00:00+08:00'))
            manager.collect()
            manager.worker.join(2)

            def slow_request(*args):
                entered.set()
                manager._feedback.wait(2)
                return dict(phase='before', probes=[])

            with patch('netlens.manager.collect_reproduction', side_effect=slow_request):
                manager.start_reproduction(dict(app='工具', operation='连接'))
                self.assertTrue(entered.wait(2))
                manager._replay_deadline = 0
                manager.close()
            self.assertFalse(manager.worker.is_alive())
            self.assertIsNone(manager._session_lock_fd)
            saved = Manager(directory).history(manager.session_id)['reproduction']
            self.assertEqual(saved['status'], 'timeout')
            self.assertEqual(saved['assessment']['status'], 'unverified')
            self.assertIn('未采到操作中、操作后', saved['assessment']['explanation'])

    def test_missing_configuration_and_phases(self):
        def denied(item, **kwargs):
            return dict(id=item[0], status='unknown', output='', error='Operation not permitted')

        with patch.object(collector, 'run_command', side_effect=denied):
            sample = collector.collect_reproduction('', 'before')
        case = new_case(None, dict(app='应用', operation='连接'))
        case['status'] = 'cancelled'
        case['attempts'][0].update(outcome='cancelled', samples=[sample])
        result = present(case)['assessment']
        self.assertEqual(result['status'], 'unverified')
        for text in ['已取消', '未采到操作中、操作后', '未能完整读取系统代理', 'DNS 解析器', 'IPv4 默认路由']:
            self.assertIn(text, result['explanation'])

    def test_resume_past_deadline_rejects_feedback_and_allows_new_attempt(self):
        entered = threading.Event()
        release = threading.Event()

        def sample(*args):
            entered.set()
            release.wait(2)
            return dict(phase='before', probes=[])

        with tempfile.TemporaryDirectory() as directory, \
             patch('netlens.reproduction.elapsed_clock', return_value=100) as clock, \
             patch('netlens.manager.collect_reproduction', side_effect=sample):
            manager = Manager(directory, lambda **kw: dict(timestamp='2026-12-01T12:00:00+08:00'))
            manager.collect()
            manager.worker.join(2)
            task = dict(app='工具', operation='连接')
            manager.start_reproduction(task)
            self.assertTrue(entered.wait(2))
            clock.return_value = 161
            self.assertEqual(manager.history()['reproduction']['status'], 'timeout')
            with self.assertRaisesRegex(ValueError, '超时'):
                manager.finish_reproduction(dict(outcome='failure'))
            release.set()
            manager.worker.join(2)
            self.assertFalse(manager.busy)
            manager.start_reproduction(task)
            self.assertEqual(manager.history()['reproduction']['remaining_seconds'], 60)
            manager.finish_reproduction(dict(outcome='cancelled'))
            manager.close()
            saved = Manager(directory).history(manager.session_id)['reproduction']
            self.assertEqual([a['outcome'] for a in saved['attempts']], ['timeout', 'cancelled'])
            self.assertIsNone(manager._session_lock_fd)

    def test_feedback_received_before_sleep_is_preserved_in_history(self):
        case = new_case(None, dict(app='工具', operation='连接'))
        case.update(started='2020-01-01T00:00:00+08:00', status='finishing')
        case['attempts'][0]['outcome'] = 'failure'
        result = present(case)
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['attempts'][0]['outcome'], 'failure')

    def test_resume_observation_skips_missed_intervals_and_stops_at_deadline(self):
        sampled = threading.Event()

        def collect(**kw):
            sampled.set()
            return dict(timestamp='2026-12-01T12:00:00+08:00', probes=[])

        with tempfile.TemporaryDirectory() as directory, \
             patch('netlens.reproduction.elapsed_clock', return_value=100) as clock:
            manager = Manager(directory, collect)
            try:
                manager.start(dict(interval=15, duration=60))
                self.assertTrue(sampled.wait(2))
                manager.worker.join(2)
                sampled.clear()
                clock.return_value = 148
                self.assertTrue(sampled.wait(2))
                manager.worker.join(2)
                manager.sample_now()
                manager.worker.join(2)
                clock.return_value = 161
                with self.assertRaises(ValueError):
                    manager.sample_now()
                manager.monitor_thread.join(2)
                self.assertFalse(manager.monitoring)
                self.assertEqual(len(manager.samples), 3)
                self.assertIsNone(manager._session_lock_fd)
            finally:
                manager.close()

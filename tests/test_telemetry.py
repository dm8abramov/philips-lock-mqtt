import base64
import json
import os
import sys
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
import local_lock_ui as ui
from telemetry import Activity, Telemetry, decode_records


class TelemetryTest(unittest.TestCase):
    def setUp(self):
        self.controller = ui.Controller(b'0' * 16)
        self.session = ui.Session(self.controller, Mock())
        self.controller.session = self.session
        self.number = 0
        self.stamp = int(time.time())

    def receive(self, func, params, *, stamp=None, msg_id=None, flags=0):
        self.number += 1
        data = {'func': func, 'eventparams': params, 'msgtype': 'event',
                'msgId': self.number if msg_id is None else msg_id,
                'timestamp': self.stamp if stamp is None else stamp}
        body = ui.protocol.mqtt_utf8(ui.protocol.EVENT_TOPIC)
        if flags & 2:
            body += b'\x00\x01'
        self.session.receive_publish(flags, body + ui.protocol.json_payload(data))

    def test_device_fields_merge_without_credentials(self):
        self.receive('bleAction', {'openStatus': 1, 'power': 24, 'password': 'secret', 'autoLockTime': 261})
        self.receive('bleAction', {'bellDisturb': '23.00-06.00', 'safeMode': 0, 'volume': {'offlinePwd': 'secret'}})
        self.receive('gwInf', {'wifiSignal': -9, 'wifiName': 'Test network', 'powerStatus': 1, 'password1': 'secret'})
        self.receive('bleInf', {'lockFirmwareVersion': 'V1.43.008', 'functionSet': 0})
        self.receive('keyListBle', {'c': 'secret', 'f': 'secret', 'p': 'secret'})
        state = self.controller.snapshot()
        self.assertEqual(state['telemetry']['status']['autoLockTime'], 261)
        self.assertEqual(state['telemetry']['status']['bellDisturb'], '23.00-06.00')
        self.assertEqual(state['telemetry']['gateway']['wifiSignal'], -9)
        self.assertEqual(state['telemetry']['lock_info']['lockFirmwareVersion'], 'V1.43.008')
        self.assertEqual(state['telemetry']['key_groups'], ['c', 'f', 'p'])
        self.assertEqual(state['open_status'], 1)
        self.assertNotIn('secret', json.dumps(state))
        state['telemetry']['gateway']['wifiName'] = 'changed snapshot'
        self.assertEqual(self.controller.snapshot()['telemetry']['gateway']['wifiName'], 'Test network')

    def test_gateway_power_tracks_only_actual_reports(self):
        self.assertIsNone(self.controller.snapshot()['telemetry']['gateway_power_updated'])
        with patch('telemetry.time.time', return_value=self.stamp):
            self.receive('gwInf', {'powerStatus': 0, 'ledStatus': 1})
        with patch('telemetry.time.time', return_value=self.stamp + 10):
            self.receive('gwInf', {'wifiSignal': -12})
            self.receive('opeRecord', [{'eventType': 5, 'eventCode': 2,
                                       'timeStamp': self.stamp - 60}])
        s = self.controller.snapshot()
        self.assertEqual(s['telemetry']['gateway']['powerStatus'], 0)
        self.assertEqual(s['telemetry']['gateway']['ledStatus'], 1)
        self.assertEqual(s['telemetry']['gateway_power_updated'], self.stamp)
        self.assertEqual(s['events'][0]['text'], 'Нажата кнопка шлюза')
        self.assertTrue(s['events'][0]['historical'])
        for i, power in enumerate((1, 1, 7), 1):
            with patch('telemetry.time.time', return_value=self.stamp + 10 + i):
                self.receive('gwInf', {'powerStatus': power})
            t = self.controller.snapshot()['telemetry']
            self.assertEqual(t['gateway']['powerStatus'], power)
            self.assertEqual(t['gateway_power_updated'], self.stamp + 10 + i)
        self.controller.session = ui.Session(self.controller, Mock())
        t = self.controller.snapshot()['telemetry']
        self.assertNotIn('powerStatus', t['gateway'])
        self.assertIsNone(t['gateway_power_updated'])

    def test_opening_methods_and_failure_do_not_invent_lock_changes(self):
        self.receive('opeBle', {'eventType': 1, 'eventCode': 2, 'eventSource': 4, 'userID': 7})
        self.assertIn('Отпечаток', self.controller.snapshot()['latest']['unlock']['method'])
        self.receive('opeBle', {'eventType': 1, 'eventCode': 1, 'eventSource': 255})
        self.receive('opeBle', {'eventType': 3, 'eventCode': 1, 'eventSource': 255})
        s = self.controller.snapshot()
        self.assertEqual(s['open_status'], 1)
        self.assertEqual(s['counts']['failed'], 1)
        self.assertEqual(s['counts']['unlock'], 1)
        self.receive('opeBle', {'eventType': 1, 'eventCode': 2, 'eventSource': 8})
        self.assertIn('удалённая', self.controller.snapshot()['latest']['unlock']['method'])

    def test_observed_doorbell_is_not_a_failed_attempt(self):
        # Exact tuple reported after a physical doorbell press on 2026-10-25.
        bell = {'eventType': 1, 'eventSource': 255, 'eventCode': 32, 'userID': 255, 'appID': 0}
        self.receive('bleAction', {'openStatus': 1})
        self.receive('opeBle', bell)
        self.receive('opeBle', bell, stamp=self.stamp + 1)
        state = self.controller.snapshot()
        self.assertEqual(state['counts'], {'bell': 2, 'failed': 0, 'unlock': 0})
        self.assertEqual(state['latest']['bell']['text'], 'Дверной звонок')
        self.assertEqual(state['latest']['bell']['details'], {'func': 'opeBle', **bell})
        self.assertEqual(state['open_status'], 1)
        # The following alarm is a different action, even when received nearby.
        self.receive('alarmBle', {'alarmCode': 1, 'clusterID': 257})
        self.receive('opeBle', {'eventType': 3, 'eventCode': 1, 'eventSource': 255})
        state = self.controller.snapshot()
        self.assertEqual(state['counts'], {'bell': 2, 'failed': 2, 'unlock': 0})
        self.assertEqual(len(state['events']), 4)
        self.assertEqual(state['open_status'], 1)

    def test_failure_alarm_messages_remain_separate(self):
        self.receive('alarmBle', {'alarmCode': 1, 'clusterID': 257})
        self.receive('opeBle', {'eventType': 3, 'eventCode': 1, 'eventSource': 255})
        s = self.controller.snapshot()
        self.assertEqual(s['counts'], {'bell': 0, 'failed': 2, 'unlock': 0})
        self.assertEqual(len(s['events']), 2)
        self.assertEqual(s['events'][0]['details'], {
            'func': 'opeBle', 'eventType': 3, 'eventCode': 1, 'eventSource': 255})
        self.assertEqual(s['events'][1]['details'], {
            'func': 'alarmBle', 'alarmCode': 1, 'clusterID': 257})
        self.assertIsNone(s['open_status'])
        self.receive('alarmBle', {'alarmCode': 1, 'clusterID': 257}, stamp=self.stamp + 1)
        self.assertEqual(self.controller.snapshot()['counts']['failed'], 3)

    def test_failure_alarm_pair_reverse_order_and_unknown_alarm(self):
        self.receive('opeBle', {'eventType': 3, 'eventCode': 1})
        self.receive('alarmBle', {'alarmCode': 1, 'clusterID': 257})
        self.receive('alarmBle', {'alarmCode': 99, 'clusterID': 999})
        s = self.controller.snapshot()
        self.assertEqual(s['counts'], {'bell': 0, 'failed': 2, 'unlock': 0})
        self.assertEqual([e['details']['func'] for e in s['events']], ['alarmBle', 'alarmBle', 'opeBle'])
        self.assertEqual(s['events'][0]['kind'], 'alarm')

    def test_duplicate_qos_messages_acknowledged_without_recounting(self):
        self.receive('opeBle', {'eventType': 1, 'eventCode': 32}, msg_id=42, flags=2)
        self.receive('opeBle', {'eventType': 1, 'eventCode': 32}, msg_id=42, flags=10)
        self.assertEqual(self.controller.snapshot()['counts']['bell'], 1)
        acks = [call.args[0] for call in self.session.conn.sendall.call_args_list if call.args[0] == b'\x40\x02\x00\x01']
        self.assertEqual(len(acks), 2)

    def test_history_is_deduplicated_and_never_changes_live_state(self):
        self.receive('bleAction', {'openStatus': 1, 'power': 24})
        raw = bytes([1, 4, 2, 7, 0]) + (self.stamp - 60).to_bytes(4, 'big')
        raw += bytes([1, 255, 32, 255, 0]) + (self.stamp - 50).to_bytes(4, 'big')
        raw += bytes([3, 255, 1, 255, 0]) + (self.stamp - 40).to_bytes(4, 'big')
        encoded = base64.b64encode(raw).decode()
        self.receive('opeRecordBle', encoded)
        self.receive('opeRecordBle', encoded)
        s = self.controller.snapshot()
        self.assertEqual(s['open_status'], 1)
        self.assertEqual(s['counts'], {'bell': 0, 'failed': 0, 'unlock': 0})
        history = [e for e in s['events'] if e['historical']]
        self.assertEqual([e['kind'] for e in history], ['failed', 'bell', 'unlock'])
        self.assertEqual(history[2]['details']['userID'], 7)
        self.assertEqual(history[2]['occurred_at'], self.stamp - 60)
        self.assertNotIn(encoded, json.dumps(s))
        self.receive('opeRecord', [{'eventType': 5, 'eventCode': 2, 'timeStamp': self.stamp - 45}])
        self.assertEqual(self.controller.snapshot()['events'][0]['occurred_at'], self.stamp - 45)

    def test_live_operation_followed_by_history_is_not_duplicated(self):
        self.receive('opeBle', {'eventType': 1, 'eventSource': 8, 'eventCode': 2, 'userID': 1, 'appID': 0})
        encoded = base64.b64encode(bytes([1, 8, 2, 1, 0]) + self.stamp.to_bytes(4, 'big')).decode()
        self.receive('opeRecordBle', encoded)
        self.assertEqual(len(self.controller.snapshot()['events']), 1)

    def test_malformed_history_unknown_event_and_no_fabricated_dates(self):
        for encoded in ['bad!', base64.b64encode(b'x').decode(), None]:
            self.receive('opeRecordBle', encoded)
        self.receive('customEvent', {'password': 'secret'})
        self.receive('opeBle', {'eventType': 1, 'eventCode': 77, 'eventSource': 9}, stamp='invalid')
        state = self.controller.snapshot()
        self.assertEqual(state['events'][0]['kind'], 'other')
        self.assertIsNone(state['events'][0]['occurred_at'])
        self.assertNotIn('secret', json.dumps(state))
        self.assertIsNone(state['open_status'])

    def test_reconnection_resets_telemetry_but_retains_journal(self):
        self.receive('bleAction', {'openStatus': 2})
        self.receive('opeBle', {'eventType': 1, 'eventCode': 32})
        self.controller.session = None
        self.assertIsNone(self.controller.snapshot()['telemetry'])
        self.assertIsNone(self.controller.snapshot()['open_status'])
        self.controller.session = ui.Session(self.controller, Mock())
        state = self.controller.snapshot()
        self.assertEqual(state['telemetry']['status'], {})
        self.assertEqual(state['counts']['bell'], 1)
        self.assertFalse(state['ready'])

    def test_journal_is_bounded(self):
        for i in range(300):
            self.controller.note(str(i))
        self.assertEqual(len(self.controller.snapshot()['events']), 250)


if __name__ == '__main__':
    unittest.main()

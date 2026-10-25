import json
import os
import sys
import threading
import unittest
from unittest.mock import Mock, patch
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
import local_lock_ui as ui


class LocalUITest(unittest.TestCase):
    def setUp(self):
        self.controller = ui.Controller(b'0' * 16)
        self.session = ui.Session(self.controller, Mock())
        self.controller.session = self.session

    def ready(self):
        self.session.subscribed = True
        self.session.random_code = 'test-code'

    def test_no_automatic_commands_and_not_ready_rejects(self):
        self.session.conn.sendall.assert_not_called()
        with self.assertRaises(ValueError):
            self.controller.command('unlock')
        self.assertFalse(self.controller.command_lock.locked())

    def test_password_generated_after_preflight(self):
        self.ready()
        calls = []
        self.session.request = lambda payload, timeout: calls.append(payload['func'])
        with patch.object(ui.protocol, 'offline_pwd_from_random_code', side_effect=lambda *args: calls.append('fresh-password') or '123456'), patch.object(ui.protocol, 'make_set_lock_ble', return_value={'func': 'setLockBle'}):
            self.controller.command('unlock')
        self.assertEqual(calls, ['queryPartsAttr', 'fresh-password', 'setLockBle'])

    def test_failed_preflight_does_not_unlock(self):
        self.ready()
        self.session.request = Mock(side_effect=ValueError('rejected'))
        with patch.object(ui.protocol, 'make_set_lock_ble') as build:
            with self.assertRaises(ValueError):
                self.controller.command('unlock')
            build.assert_not_called()
        self.assertFalse(self.controller.command_lock.locked())

    def test_reply_correlated_by_id_and_rejection(self):
        def publish(payload):
            wrong = {'func': 'queryPartsAttr', 'msgId': 99, 'code': 200}
            self.deliver(ui.protocol.REPLY_TOPIC, wrong)
            self.assertFalse(self.session.pending['42']['event'].is_set())
            self.deliver(ui.protocol.REPLY_TOPIC, {**wrong, 'msgId': 42, 'code': 403})
        self.session.publish = publish
        with self.assertRaisesRegex(ValueError, '403'):
            self.session.request({'msgId': 42}, .01)
        self.assertFalse(self.session.pending)

    def deliver(self, topic, data):
        body = ui.protocol.mqtt_utf8(topic) + ui.protocol.json_payload(data)
        self.session.receive_publish(0, body)

    def test_status_and_snapshot_hide_secrets(self):
        self.ready()
        self.deliver(ui.protocol.EVENT_TOPIC, {'func': 'bleAction', 'eventparams': {'openStatus': 2, 'power': 24, 'password': 'secret'}})
        state = self.controller.snapshot()
        self.assertEqual(state['open_status'], 2)
        self.assertEqual(state['battery'], 24)
        self.assertNotIn('test-code', json.dumps(state))
        self.assertNotIn('secret', json.dumps(state))
        self.controller.session = None
        self.assertIsNone(self.controller.snapshot()['open_status'])
        self.assertFalse(self.controller.snapshot()['ready'])

    def test_alarm_does_not_change_lock_state(self):
        self.session.status["openStatus"] = 2
        self.deliver(ui.protocol.EVENT_TOPIC, {"func": "opeBle", "eventparams": {"eventType": 3, "eventCode": 1}})
        self.assertEqual(self.controller.snapshot()["open_status"], 2)

    def test_refresh_works_without_access_lists_or_unlock_auth(self):
        self.session.subscribed = True
        self.session.request = Mock()
        state = self.controller.snapshot()
        self.assertTrue(state['can_refresh'])
        self.assertFalse(state['ready'])
        with patch.object(ui.protocol, 'make_set_lock_ble') as build:
            self.controller.command('refresh')
            build.assert_not_called()
        payload = self.session.request.call_args.args[0]
        self.assertEqual(payload['func'], 'queryPartsAttr')
        self.assertEqual(self.session.request.call_count, 1)

    def test_events_and_access_lists_do_not_replace_unlock_auth(self):
        self.session.subscribed = True
        self.session.request = Mock()
        self.deliver(ui.protocol.EVENT_TOPIC, {'func': 'bleAction', 'eventparams': {'openStatus': 1}})
        self.deliver(ui.protocol.EVENT_TOPIC, {'func': 'keyListBle', 'eventparams': {'c': 1}})
        state = self.controller.snapshot()
        self.assertFalse(state['ready'])
        self.assertTrue(state['readiness']['access_lists_received'])
        with self.assertRaisesRegex(ValueError, 'данные для открытия'):
            self.controller.command('unlock')
        self.session.request.assert_not_called()

    def test_startup_acknowledges_current_random_code_without_waiting_for_access_lists(self):
        self.session.subscribed = True
        report = {"func": "reportRandomCode", "msgId": 123, "eventparams": {"randomCode": "fresh"}}
        self.session.publish = Mock()
        with patch.object(ui.protocol, "decrypt_encreport_payload", return_value=report):
            self.deliver(f"/orangeiot/{ui.protocol.GATEWAY_SN}/encreport", {})
        self.assertTrue(self.controller.snapshot()["ready"])
        self.assertFalse(self.controller.snapshot()['readiness']['access_lists_received'])
        self.deliver(ui.protocol.EVENT_TOPIC, {"func": "keyListBle", "msgtype": "event", "eventparams": {"c": 1}})
        self.assertTrue(self.controller.snapshot()["ready"])
        sent = [call.args[0] for call in self.session.publish.call_args_list]
        self.assertEqual(sent[0]["msgId"], 123)
        self.assertEqual([p["func"] for p in sent], ["reportRandomCode", "keyListBle"])
        self.assertNotIn(json.dumps(report['eventparams']['randomCode']), json.dumps(self.controller.snapshot()))

    def test_failed_auth_acknowledgement_does_not_enable_unlock(self):
        self.session.subscribed = True
        self.session.publish = Mock(side_effect=OSError('disconnected'))
        report = {'func': 'reportRandomCode', 'msgId': 123, 'eventparams': {'randomCode': 'fresh'}}
        with patch.object(ui.protocol, 'decrypt_encreport_payload', return_value=report):
            with self.assertRaises(OSError):
                self.deliver(f'/orangeiot/{ui.protocol.GATEWAY_SN}/encreport', {})
        self.assertFalse(self.controller.snapshot()['ready'])
        self.assertIsNone(self.session.random_code)

    def test_reconnect_auth_before_subscription_and_additional_subscription(self):
        self.controller.session = None
        self.session.publish = Mock()
        report = {'func': 'reportRandomCode', 'msgId': 123, 'eventparams': {'randomCode': 'fresh'}}
        packets = [
            (1, 0, b''),
            (3, 0, ui.protocol.mqtt_utf8(f'/orangeiot/{ui.protocol.GATEWAY_SN}/encreport') + b'{}'),
            (8, 2, b'\x00\x01' + ui.protocol.mqtt_utf8(ui.protocol.CALL_TOPIC) + b'\x00'),
            (8, 2, b'\x00\x02' + ui.protocol.mqtt_utf8('/other') + b'\x00'),
            None,
        ]
        identity = ('MQTT', 4, 60, f'wf:{ui.protocol.GATEWAY_SN}', ui.protocol.GATEWAY_SN)
        with patch.object(ui.protocol, 'read_mqtt_packet', side_effect=packets), \
             patch.object(ui.protocol, 'parse_connect', return_value=identity), \
             patch.object(ui.protocol, 'decrypt_encreport_payload', return_value=report):
            self.session.run()
        state = self.controller.snapshot()
        self.assertTrue(state['ready'])
        self.assertTrue(state['can_refresh'])
        self.assertFalse(state['readiness']['access_lists_received'])
        self.assertEqual(sum(e['text'] == 'Шлюз готов к управлению' for e in state['events']), 1)
        self.controller.session = ui.Session(self.controller, Mock())
        self.controller.session.subscribed = True
        self.assertFalse(self.controller.snapshot()['ready'])

    def test_http_origin_protection_and_assets(self):
        server = ThreadingHTTPServer(('127.0.0.1', 0), ui.make_handler(self.controller, 0))
        port = server.server_address[1]
        server.RequestHandlerClass = ui.make_handler(self.controller, port)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        conn = HTTPConnection('127.0.0.1', port)
        try:
            conn.request('GET', '/')
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            self.assertIn('Входная дверь', response.read().decode())
            conn.request('GET', '/api/state', headers={'Host': 'evil.example'})
            response = conn.getresponse()
            self.assertEqual(response.status, 403)
            response.read()
            conn.request('POST', '/api/unlock')
            response = conn.getresponse()
            self.assertEqual(response.status, 403)
            response.read()
            conn.request('GET', '/api/state')
            response = conn.getresponse()
            token = json.loads(response.read())['token']
            conn.request('POST', '/api/unlock', headers={'X-Lock-Token': token})
            response = conn.getresponse()
            self.assertEqual(response.status, 409)
            response.read()
        finally:
            conn.close()
            server.shutdown()
            server.server_close()


if __name__ == '__main__':
    unittest.main()

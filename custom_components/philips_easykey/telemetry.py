"""Allowlisted device telemetry and a bounded, deduplicated event journal."""
import base64
import binascii
from collections import OrderedDict, deque
import copy
import time

STATUS_FIELDS = {
    'openStatus', 'power', 'partsState', 'timeZone', 'language', 'volume',
    'autoLockTime', 'bellVolumeMode', 'bellDisturb', 'disturbMode', 'amMode',
    'defences', 'doorSensor', 'operatingMode', 'safeMode', 'magneticStatus',
}
GATEWAY_FIELDS = {
    'functionSet', 'ip', 'mac', 'model', 'wifiName', 'wifiSignal',
    'wifiVersion', 'ledStatus', 'powerStatus', 'timeZone',
}
LOCK_FIELDS = {
    'functionSet', 'lockModel', 'lockSoftwareVersion', 'lockFirmwareVersion',
    'languageVersion',
}
OPERATION_FIELDS = {'eventType', 'eventSource', 'eventCode', 'userID', 'appID'}


def safe_fields(data, fields):
    """Never pass arbitrary payloads, nested objects or credential lists to HTTP."""
    if not isinstance(data, dict):
        return {}
    return {k: v[:256] if isinstance(v, str) else v for k, v in data.items()
            if k in fields and isinstance(v, (str, int, bool))}


def timestamp(value):
    try:
        value = int(value)
        # Captures use Unix seconds. Unknown encodings must not become invented dates.
        return value if 946684800 <= value <= time.time() + 86400 else None
    except (TypeError, ValueError, OverflowError):
        return None


def operation(params, gateway=False):
    kind, code, source = (params.get(k) for k in ('eventType', 'eventCode', 'eventSource'))
    method = {8: 'Приложение / удалённая команда', 4: 'Отпечаток (наблюдалось в опыте)',
              255: 'Источник не указан'}.get(source, f'Источник {source}' if source is not None else 'Источник не указан')
    if gateway or kind == 5:
        text = {1: 'Событие питания шлюза (код 1)', 2: 'Нажата кнопка шлюза'}.get(code, 'Операция шлюза')
        return 'gateway', text, method
    if kind == 1:
        if code == 2:
            return 'unlock', 'Замок открыт', method
        if code == 1:
            return 'lock', 'Замок заперт', 'Автозапирание (наблюдалось в опыте)' if source == 255 else method
        if code == 32:
            # Doorbell confirmed by a physical press on 2026-10-25; see protocol.md.
            return 'bell', 'Дверной звонок', method
    if kind == 3 and code == 1:
        return 'failed', 'Тревога после неверных попыток / блокировка', method
    return 'other', 'Событие замка с неизвестным значением', method


def decode_records(value):
    if not isinstance(value, str) or len(value) > 65536:
        raise ValueError('invalid history')
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError('invalid history') from exc
    if len(raw) % 9:
        raise ValueError('invalid history length')
    return [dict(zip(('eventType', 'eventSource', 'eventCode', 'userID', 'appID', 'timestamp'),
                     (*raw[i:i + 5], int.from_bytes(raw[i + 5:i + 9], 'big'))))
            for i in range(0, len(raw), 9)]


class Activity:
    def __init__(self):
        self.events = deque(maxlen=250)
        self.seen = OrderedDict()
        self.sequence = 0
        self.started_at = time.time()
        self.counts = {'bell': 0, 'failed': 0, 'unlock': 0}
        self.latest = {}

    def add(self, text, kind='system', *, occurred_at=None, historical=False,
            details=None, method=None, identity=None, received_at=None):
        if identity is not None:
            if identity in self.seen:
                return None
            self.seen[identity] = True
            if len(self.seen) > 4096:
                self.seen.popitem(last=False)
        received_at = received_at or time.time()
        self.sequence += 1
        entry = {'id': self.sequence, 'time': received_at, 'received_at': received_at,
                 'occurred_at': occurred_at, 'historical': historical,
                 'kind': kind, 'text': text, 'details': details or {},
                 'method': method}
        self.events.appendleft(entry)
        if not historical and kind in self.counts:
            self.counts[kind] += 1
            self.latest[kind] = entry
        return entry

    def snapshot(self):
        return copy.deepcopy({'events': list(self.events), 'counts': self.counts,
                              'latest': self.latest, 'started_at': self.started_at})


class Telemetry:
    def __init__(self, activity):
        self.activity = activity
        self.status = {}
        self.gateway = {}
        self.lock_info = {}
        self.status_updated = self.gateway_updated = self.info_updated = None
        self.gateway_power_updated = None
        self.connected_at = time.time()
        self.last_seen = None
        self.key_groups = set()
        self.linked_devices = None
        self.seen_messages = OrderedDict()

    def duplicate(self, data):
        if data.get('msgId') is None:
            return False
        identity = (str(data.get('func')), str(data['msgId']), str(data.get('timestamp')))
        if identity in self.seen_messages:
            return True
        self.seen_messages[identity] = True
        if len(self.seen_messages) > 1024:
            self.seen_messages.popitem(last=False)
        return False

    def add_operation(self, params, data, *, historical=False, gateway=False):
        params = safe_fields(params, OPERATION_FIELDS | {'timestamp', 'time', 'timeStamp'})
        codes = {k: v for k, v in params.items() if k in OPERATION_FIELDS}
        if not codes:
            return
        stamp = timestamp(params.get('timestamp', params.get('timeStamp', params.get('time')))) if historical else timestamp(data.get('timestamp'))
        kind, text, method = operation(codes, gateway)
        identity = (gateway, stamp, *(codes.get(k) for k in sorted(OPERATION_FIELDS))) if stamp else None
        self.activity.add(text, kind, occurred_at=stamp, historical=historical,
                          details={'func': data.get('func'), **codes}, method=method,
                          identity=identity)
        # Historical reports must never overwrite the current lock position.
        if not historical and not gateway and codes.get('eventType') == 1 and codes.get('eventCode') in (1, 2):
            self.status['openStatus'] = codes['eventCode']
            self.status_updated = time.time()

    def receive(self, data):
        if self.duplicate(data):
            return
        func = data.get('func')
        params = data.get('eventparams')
        now = time.time()
        if func in ('bleAction', 'gwInf', 'bleInf'):
            target, fields, updated = {
                'bleAction': (self.status, STATUS_FIELDS, 'status_updated'),
                'gwInf': (self.gateway, GATEWAY_FIELDS, 'gateway_updated'),
                'bleInf': (self.lock_info, LOCK_FIELDS, 'info_updated'),
            }[func]
            values = safe_fields(params, fields)
            changes = {k: v for k, v in values.items() if target.get(k) != v}
            target.update(values)
            if values:
                setattr(self, updated, now)
            if func == 'gwInf' and 'powerStatus' in values:
                # Only a power report refreshes this timestamp, not Wi-Fi or history.
                self.gateway_power_updated = now
            if func == 'gwInf' and changes:
                self.activity.add('Обновилось состояние шлюза', 'gateway', details=changes)
            if func == 'bleAction' and 'partsState' in changes:
                label = {0: 'Замок недоступен через шлюз', 1: 'Замок доступен через шлюз'}.get(changes['partsState'], 'Изменилось состояние связи с замком')
                self.activity.add(label, 'gateway', details={'partsState': changes['partsState']})
        elif func == 'opeBle' and isinstance(params, dict):
            self.add_operation(params, data)
        elif func == 'alarmBle' and isinstance(params, dict):
            details = safe_fields(params, {'alarmCode', 'clusterID'})
            failed = details.get('alarmCode') == 1 and details.get('clusterID') == 257
            self.activity.add('Тревога после неверных попыток / блокировка' if failed else 'Тревожное событие замка',
                              'failed' if failed else 'alarm', occurred_at=timestamp(data.get('timestamp')),
                              details={'func': func, **details})
        elif func == 'opeRecordBle':
            try:
                for record in decode_records(params):
                    self.add_operation(record, data, historical=True)
            except ValueError:
                self.activity.add('Получена история в неизвестном формате', 'other', details={'func': func})
        elif func == 'opeRecord' and isinstance(params, list):
            for record in params[:1024]:
                self.add_operation(record, data, historical=True, gateway=True)
        elif func == 'keyListBle' and isinstance(params, dict):
            self.key_groups.update(k for k in ('c', 'f', 'p') if k in params)
        elif func == 'checkParts' and isinstance(params, list):
            self.linked_devices = len(params)
        elif func not in ('recordCheck', 'partsRecordCheck'):
            # Show that an event arrived without publishing opaque/sensitive data.
            safe_func = func if isinstance(func, str) and func.isidentifier() and len(func) <= 64 else 'unknown'
            self.activity.add('Получено нерасшифрованное событие', 'other', details={'func': safe_func})

    def snapshot(self):
        return copy.deepcopy({
            'status': self.status, 'gateway': self.gateway, 'lock_info': self.lock_info,
            'status_updated': self.status_updated, 'gateway_updated': self.gateway_updated,
            'gateway_power_updated': self.gateway_power_updated,
            'info_updated': self.info_updated, 'connected_at': self.connected_at,
            'last_seen': self.last_seen, 'key_groups': sorted(self.key_groups),
            'linked_devices': self.linked_devices,
        })

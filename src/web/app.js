let token = '', pending = false, state = null, journalSignature = '';
const el = id => document.getElementById(id);
const labels = {
  openStatus: 'Состояние замка', power: 'Заряд батареи', partsState: 'Связь с замком', timeZone: 'Часовой пояс', language: 'Язык', volume: 'Громкость · код',
  autoLockTime: 'Автозапирание · исходное значение', bellVolumeMode: 'Громкость звонка · код', bellDisturb: 'Интервал «не беспокоить»', disturbMode: 'Режим «не беспокоить» · код',
  amMode: 'amMode · код', defences: 'defences · код', doorSensor: 'Датчик двери · код', operatingMode: 'Режим работы · код', safeMode: 'safeMode · код', magneticStatus: 'magneticStatus · код',
  functionSet: 'Набор функций · код', ip: 'IP-адрес', mac: 'MAC-адрес', model: 'Модель', wifiName: 'Сеть Wi-Fi', wifiSignal: 'Сигнал Wi-Fi · исходное значение',
  wifiVersion: 'Версия ПО шлюза', ledStatus: 'Светодиод · код', powerStatus: 'Розетка · код', lockModel: 'Модель замка', lockSoftwareVersion: 'Версия ПО', lockFirmwareVersion: 'Прошивка', languageVersion: 'Языковые ресурсы',
  func: 'Сообщение', eventType: 'Тип', eventCode: 'Код', eventSource: 'Источник', userID: 'ID пользователя', appID: 'ID приложения', alarmCode: 'Код тревоги', clusterID: 'Кластер',
};
const kindLabels = {unlock: 'Открытие', lock: 'Запирание', bell: 'Звонок', failed: 'Попытки', alarm: 'Тревога', gateway: 'Шлюз', system: 'Система', other: 'Событие'};
function date(value, full = false) {
  if (value == null) return '—';
  if (typeof value !== 'number') return String(value);
  return new Date(value * 1000).toLocaleString('ru-RU', full ? {day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'} : {hour:'2-digit',minute:'2-digit',second:'2-digit'});
}
function value(key, v) {
  if (v == null) return '—';
  if (key === 'openStatus') return ({1: 'Заперт', 2: 'Открыт'})[v] || `Код ${v}`;
  if (key === 'power') return `${v}%`;
  if (key === 'partsState') return ({0: 'Недоступен', 1: 'Доступен'})[v] || `Код ${v}`;
  return String(v);
}
function rows(id, entries) {
  const nodes = [];
  for (const [name, text] of entries) {
    const dt = document.createElement('dt'), dd = document.createElement('dd');
    dt.textContent = name; dd.textContent = text ?? '—'; nodes.push(dt, dd);
  }
  el(id).replaceChildren(...nodes);
}
function parameters(id, data, keys) {
  rows(id, keys.map(k => [labels[k] || k, value(k, data?.[k])]));
}
function renderOutlet(s) {
  const t = s.telemetry || {}, power = t.gateway?.powerStatus;
  // Outlet off/on mapping physically confirmed by the user on 2026-10-25.
  const on = power === 1 || power === '1', off = power === 0 || power === '0';
  el('outlet-state').textContent = !s.connected ? 'Нет связи со шлюзом' : on ? 'Включена' : off ? 'Выключена' : 'Состояние неизвестно';
  el('outlet-state').classList.toggle('outlet-on', s.connected && on);
  el('outlet-updated').textContent = !s.connected ? 'Новое показание появится после подключения' : power == null ? 'Ожидаем показание шлюза' : `Показание: ${power} · Получено ${date(t.gateway_power_updated, true)}`;
}
function renderJournal() {
  if (!state) return;
  const filter = el('event-filter').value;
  const events = state.events.filter(e => filter === 'all' || (filter === 'history' ? e.historical : filter === 'access' ? ['unlock','lock'].includes(e.kind) : filter === 'other' ? ['other','system','alarm'].includes(e.kind) : e.kind === filter));
  const signature = JSON.stringify([filter, events]);
  if (signature === journalSignature) return;
  journalSignature = signature;
  const items = events.map(e => {
    const li = document.createElement('li'); li.className = `event event-${e.kind}`;
    const when = document.createElement('time'); when.textContent = date(e.occurred_at ?? e.received_at ?? e.time, true);
    const body = document.createElement('div'); body.className = 'event-body';
    const title = document.createElement('strong'); title.textContent = e.text;
    const tag = document.createElement('span'); tag.className = 'event-tag'; tag.textContent = e.historical ? 'Архив устройства' : kindLabels[e.kind] || 'Событие';
    const sub = document.createElement('p'); sub.className = 'muted';
    const user = e.details?.userID;
    sub.textContent = [e.method, user != null && user !== 255 ? `Пользователь #${user}` : null, e.historical && !e.occurred_at ? 'Время события неизвестно; показано время получения' : null].filter(Boolean).join(' · ');
    body.append(title, tag); if (sub.textContent) body.append(sub);
    if (Object.keys(e.details || {}).length) {
      const details = document.createElement('details'), summary = document.createElement('summary'), pre = document.createElement('p');
      summary.textContent = 'Данные события'; pre.className = 'event-details';
      pre.textContent = Object.entries(e.details).map(([k,v]) => `${labels[k] || k}: ${v}`).join(' · ');
      details.append(summary, pre); body.append(details);
    }
    li.append(when, body); return li;
  });
  if (!items.length) { const empty = document.createElement('li'); empty.className = 'empty'; empty.textContent = 'Событий пока нет'; items.push(empty); }
  el('events').replaceChildren(...items);
}
function render(s) {
  state = s;
  const t = s.telemetry || {}, gateway = t.gateway || {}, lock = t.lock_info || {}, status = t.status || {};
  el('connection').textContent = s.connected ? '● Шлюз в сети' : '○ Шлюз не подключён';
  el('connection').classList.toggle('online', s.connected);
  el('status').textContent = s.open_status === 2 ? 'Замок открыт' : s.open_status === 1 ? 'Замок заперт' : 'Состояние неизвестно';
  el('detail').textContent = !s.connected ? 'Включите шлюз и проверьте перенаправление на этот компьютер' : status.partsState === 0 ? 'Связь шлюза с замком потеряна. Показано последнее состояние.' : s.ready ? 'Готов к управлению' : s.can_refresh ? 'Состояние можно обновить. Ожидаем данные для открытия от шлюза.' : 'Ожидаем подключения канала команд шлюза';
  el('battery').textContent = value('power', s.battery); el('updated').textContent = date(s.updated);
  el('unlock').disabled = !s.ready || s.busy || pending;
  el('refresh').disabled = !s.can_refresh || s.busy || pending;
  el('gateway-state').textContent = !s.connected ? 'Нет связи' : s.ready ? 'Готов' : s.can_refresh ? 'Доступен запрос состояния' : 'Подключается';
  el('lock-link').textContent = value('partsState', status.partsState);
  renderOutlet(s);
  rows('gateway-data', [['Связь с программой', s.connected ? 'Подключён' : 'Отключён'], ['Последнее сообщение', date(t.last_seen, true)], ['Подключён с', date(t.connected_at, true)], ['Последнее отключение', date(s.disconnected_at, true)], ['Wi-Fi', gateway.wifiName], ['Сигнал Wi-Fi · исходное значение', gateway.wifiSignal], ['Светодиод · код', gateway.ledStatus], ['IP-адрес', gateway.ip], ['Серийный номер', s.identity?.gateway_sn]]);
  rows('lock-data', [['Связь через шлюз', value('partsState', status.partsState)], ['Модель', lock.lockModel], ['Прошивка', lock.lockFirmwareVersion], ['Версия ПО', lock.lockSoftwareVersion], ['Язык', status.language], ['Часовой пояс', status.timeZone], ['Серийный номер', s.identity?.lock_sn], ['BLE MAC', s.identity?.lock_mac], ['Устройств за шлюзом', t.linked_devices], ['Синхронизация списков доступа', t.key_groups?.length ? `Получены группы: ${t.key_groups.join(', ')} (содержимое скрыто)` : '—']]);
  parameters('status-params', status, ['openStatus','power','partsState','timeZone','language','volume','autoLockTime','bellVolumeMode','bellDisturb','disturbMode','doorSensor','magneticStatus','amMode','defences','operatingMode','safeMode']);
  parameters('lock-params', lock, ['lockModel','lockSoftwareVersion','lockFirmwareVersion','languageVersion','functionSet']);
  parameters('gateway-params', gateway, ['model','wifiVersion','wifiName','wifiSignal','ip','mac','powerStatus','ledStatus','timeZone','functionSet']);
  for (const kind of ['bell','failed','unlock']) el(`${kind}-count`).textContent = s.counts?.[kind] || 0;
  const latest = s.latest || {};
  el('bell-last').textContent = latest.bell ? date(latest.bell.occurred_at ?? latest.bell.time, true) : 'Звонков ещё не было';
  el('bell-detail').textContent = latest.bell ? 'Последний полученный звонок' : 'С момента запуска программы';
  el('failed-last').textContent = latest.failed ? date(latest.failed.occurred_at ?? latest.failed.time, true) : 'Событий ещё не было';
  el('unlock-method').textContent = latest.unlock?.method || 'Открытий ещё не было';
  el('unlock-last').textContent = latest.unlock ? date(latest.unlock.occurred_at ?? latest.unlock.time, true) : 'С момента запуска программы';
  for (const kind of ['bell','failed']) el(`${kind}-card`).classList.toggle('recent', !!latest[kind] && Date.now() / 1000 - latest[kind].received_at < 15);
  el('journal-note').textContent = `По времени получения · до 250 записей · запуск ${date(s.started_at, true)} · журнал хранится в памяти`;
  el('poll-note').textContent = `Страница обновлена ${date(Date.now() / 1000)} · опрос каждые 2 с`;
  renderJournal();
}
async function update() {
  try {
    const response = await fetch('/api/state', {signal: AbortSignal.timeout(5000)});
    if (!response.ok) throw new Error();
    const s = await response.json(); token = s.token; render(s);
  } catch {
    el('connection').textContent = '○ Сервер недоступен'; el('connection').classList.remove('online');
    el('detail').textContent = 'Связь с программой потеряна. Данные на странице могут быть устаревшими.';
    el('poll-note').textContent = 'Обновление приостановлено — нет связи с сервером';
    el('outlet-state').classList.remove('outlet-on');
    el('outlet-updated').textContent = 'Нет связи с программой · показание может быть устаревшим';
    el('unlock').disabled = el('refresh').disabled = true;
  }
}
async function command(action) {
  if (pending) return;
  pending = true; el('unlock').disabled = el('refresh').disabled = true;
  el('message').textContent = action === 'unlock' ? 'Отправляем команду открытия…' : 'Запрашиваем состояние…';
  try {
    const response = await fetch(`/api/${action}`, {method: 'POST', headers: {'X-Lock-Token': token}, signal: AbortSignal.timeout(30000)});
    const result = await response.json(); el('message').textContent = result.message || result.error;
  } catch { el('message').textContent = 'Связь с сервером потеряна. Проверьте замок перед повтором.'; }
  finally { pending = false; await update(); }
}
el('unlock').addEventListener('click', () => command('unlock'));
el('refresh').addEventListener('click', () => command('refresh'));
el('event-filter').addEventListener('change', renderJournal);
async function poll() { await update(); setTimeout(poll, 2000); }
poll();

'use strict';
'require view';
'require rpc';
'require poll';
'require ui';
'require network-topology.graph as graph';
'require network-topology.details as details';

/* SPDX-License-Identifier: Apache-2.0 */

var DEVICE_KINDS = [
	['', _('Not set')],
	['router', _('Router')],
	['switch', _('Switch')],
	['ap', _('Access point')],
	['server', _('Server')],
	['nas', _('NAS')],
	['vm', _('Virtual machine')],
	['pc', _('Desktop PC')],
	['laptop', _('Laptop')],
	['phone', _('Phone')],
	['tablet', _('Tablet')],
	['printer', _('Printer')],
	['iot', _('IoT device')],
	['tv', _('TV / Media')],
	['camera', _('Camera')],
	['ups', _('UPS')],
	['kvm', _('KVM / IPMI')],
	['phone_voip', _('VoIP phone')],
	['other', _('Other')],
	['unknown', _('Unknown')]
];

var callStatus = rpc.declare({
	object: 'network-topology',
	method: 'status',
	reject: true,
	expect: {}
});

var callGet = rpc.declare({
	object: 'network-topology',
	method: 'get',
	params: ['since', 'cursor', 'snapshot_version'],
	reject: true,
	expect: {}
});

var callRefresh = rpc.declare({
	object: 'network-topology',
	method: 'refresh',
	reject: true,
	expect: {}
});

var callSetAlias = rpc.declare({
	object: 'network-topology',
	method: 'set_alias',
	params: ['mac', 'name', 'kind', 'links', 'switch_ports', 'switch_sealed'],
	reject: true,
	expect: {}
});

var callAck = rpc.declare({
	object: 'network-topology',
	method: 'ack',
	params: ['macs'],
	reject: true,
	expect: {}
});

function textEl(tag, attrs, text) {
	var el = E(tag, attrs || {});
	if (text !== undefined && text !== null) {
		el.textContent = String(text);
	}
	return el;
}

function formatEpoch(sec) {
	if (!sec) {
		return _('never');
	}
	try {
		return new Date(sec * 1000).toLocaleString();
	} catch (e) {
		return String(sec);
	}
}

function formatAge(epochSec) {
	if (!epochSec) {
		return _('never');
	}
	var diff = Math.max(0, Math.floor(Date.now() / 1000) - epochSec);
	if (diff < 60) {
		return _('%ds ago').format(diff);
	}
	if (diff < 3600) {
		return _('%dm ago').format(Math.floor(diff / 60));
	}
	if (diff < 86400) {
		return _('%dh ago').format(Math.floor(diff / 3600));
	}
	return _('%dd ago').format(Math.floor(diff / 86400));
}

function ipSortKey(ip) {
	var s = String(ip || '');
	if (s.indexOf('.') >= 0 && s.indexOf(':') < 0) {
		var parts = s.split('.');
		if (parts.length === 4) {
			return '0:' + parts.map(function (p) {
				return ('000' + (parseInt(p, 10) || 0)).slice(-3);
			}).join('.');
		}
	}
	return '1:' + s;
}

function scanStateLabel(st) {
	switch (st) {
	case 'probing': return _('Probing');
	case 'deferred_load': return _('Deferred (high load)');
	case 'standby_backup': return _('Standby (HA backup)');
	case 'disabled': return _('Passive only');
	default: return _('Idle');
	}
}

function roleLabel(role) {
	switch (role) {
	case 'master': return 'MASTER';
	case 'backup': return 'BACKUP';
	case 'standalone': return _('Standalone');
	default: return _('Unknown');
	}
}

const collections = ['uplinks','nodes','segments','access_points','wireguard','lldp_neighbors','devices','findings'];
const kinds = new Map(DEVICE_KINDS);

function kindLabel(kind) {
	return kinds.get(kind || 'unknown') || _('Unknown');
}

function button(label, action, cls) {
	return textEl('button', { type: 'button', 'class': cls || 'btn', click: action }, label);
}

function option(value, label) {
	return textEl('option', { value }, label);
}

function failure(err) {
	ui.addNotification(null, textEl('p', {}, err && err.message || _('Request failed')), 'error');
}

// One version per render. An older daemon simply ignores the cursor.
async function snapshot(since, retry) {
	const snap = await callGet(since, 0, 0);
	if (since && snap.unchanged === true && snap.version === since) return null;
	if (!snap || snap.schema_version !== 1 || !snap.version || !Array.isArray(snap.devices))
		throw new Error(_('Invalid snapshot'));
	for (const name of collections)
		if (!Array.isArray(snap[name])) snap[name] = [];
	let offset = 0;
	while (snap.next_cursor != null) {
		if (!Number.isSafeInteger(snap.next_cursor) || snap.next_cursor <= offset)
			throw new Error(_('Invalid snapshot'));
		offset = snap.next_cursor;
		const next = await callGet(0, offset, snap.version);
		if (next.restart || next.version !== snap.version) {
			if (!retry) return snapshot(0, true);
			throw new Error(_('Snapshot changed during transfer'));
		}
		for (const name of collections) {
			if (!Array.isArray(next[name])) throw new Error(_('Invalid snapshot'));
			for (const item of next[name]) snap[name].push(item);
		}
		snap.next_cursor = next.next_cursor;
	}
	return snap;
}

function searchable(d) {
	const f = d.fingerprint || {}, w = d.wifi || {}, l = d.lldp || {};
	return [d.alias, d.hostname, d.vendor, d.mac, d.kind, d.inferred_kind,
		kindLabel(d.kind || d.inferred_kind), d.bridge_port, w.ap, w.ssid, l.sys_name, l.port_id,
		l.port_desc, f.ptr, f.ssh_banner, f.http_title, f.http_server, f.https_cn,
		...d.addresses.map(a => a.ip)].filter(Boolean).join(' ').toLowerCase();
}

function matches(filter, d, issues, model) {
	switch (filter) {
	case 'online': return details.presence(d) === 'online';
	case 'wifi': return !!d.wifi;
	case 'wired': return !d.wifi && (!!d.lldp || !!d.bridge_port ||
		(model ? d.addresses.some(a => model.bySegment.has(a.segment_id)) : d.addresses.length > 0));
	case 'new': return !d.known;
	case 'unnamed': return !d.alias && !d.hostname;
	case 'dhcp': return issues && (issues.has('static_mismatch_ip') || issues.has('static_mismatch_mac'));
	case 'icmp': return issues && issues.has('silent_icmp');
	case 'other': return model.unmapped.has(d.mac);
	default: return true;
	}
}

function groupsFor(view, model, records) {
	const groups = new Map();
	function add(id, title, dev, segment, rank) {
		if (!groups.has(id)) groups.set(id, { id: String(id == null ? 'other' : id), title, segment, rank: rank || 0, devices: [] });
		groups.get(id).devices.push(dev);
	}
	for (const d of records) {
		switch (view) {
		case 'segment': {
			const seen = new Set();
			for (const a of d.addresses) {
				if (!model.bySegment.has(a.segment_id) || seen.has(a.segment_id)) continue;
				seen.add(a.segment_id);
				const s = model.segmentNames.get(a.segment_id);
				add(a.segment_id, s, d, a.segment_id, 0);
			}
			if (!seen.size) add(null, _('Other / link-local'), d, undefined, 2);
			break;
		}
		case 'ap':
			if (d.wifi) add(d.wifi.ap_id, d.wifi.ap, d, undefined, 0);
			else if (matches('wired', d, null, model)) add('wired', _('Wired'), d, undefined, 1);
			else add(null, _('Connection unknown'), d, undefined, 2);
			break;
		case 'kind':
			add(d.kind || d.inferred_kind, kindLabel(d.kind || d.inferred_kind), d, undefined, d.kind || d.inferred_kind ? 0 : 2);
			break;
		default:
			add(null, _('Devices'), d, undefined, 0);
		}
	}
	const list = Array.from(groups.values()).sort((a, b) => a.rank - b.rank || a.title.localeCompare(b.title));
	for (const g of list) {
		g.devices.sort((a, b) => {
			const pickIp = d => {
				const addrs = (d.addresses || []).slice().sort((x, y) =>
					Number(y.segment_id === g.segment) - Number(x.segment_id === g.segment) || ipSortKey(x.ip).localeCompare(ipSortKey(y.ip)));
				return addrs.length ? ipSortKey(addrs[0].ip) : '9:' + d.mac;
			};
			return pickIp(a).localeCompare(pickIp(b)) || a.mac.localeCompare(b.mac);
		});
	}
	return list;
}

return view.extend({
	load: function () {
		return Promise.all([callStatus().catch(() => null), snapshot(0).catch(() => null)]);
	},

	render: function (data) {
		const href = L.resource('network-topology/topology.css');
		if (!Array.from(document.querySelectorAll('link')).some(link => link.getAttribute('href') === href))
			document.head.appendChild(E('link', { rel: 'stylesheet', href }));
		this.writable = L.hasViewPermission() === true;
		this.generation = 0;
		this.statusData = data[0] || {};
		this.snapshot = null;
		this.selectedNode = null;
		this.filters = new Set();
		this.rows = new Map();
		this.chips = new Map();
		this.busy = false;
		this.meta = E('div', { 'class': 'ntopo-header-meta' });
		this.warning = E('div', { 'class': 'nt-warning', role: 'status' });
		this.kpis = E('div', { 'class': 'ntopo-kpis' });
		this.diagram = E('div', { 'class': 'nt-graph' });
		this.panel = E('div', { 'class': 'nt-panel', id: 'nt-details' });
		this.results = E('div', { id: 'nt-results', tabindex: -1 });
		this.count = E('strong', { 'aria-live': 'polite' });
		this.findings = E('div', { 'class': 'ntopo-card' });
		this.search = E('input', { type: 'search', 'class': 'ntopo-search',
			placeholder: _('Search devices'), 'aria-label': _('Search devices'),
			input: () => this.updateList() });
		this.scope = E('select', { 'aria-label': _('Selected node'),
			change: () => this.selectNode(this.scope.value || null, true) });
		this.grouping = E('select', { 'aria-label': _('Group by'), change: () => this.updateList() }, [
			option('segment', _('By segment')), option('ap', _('By access point')),
			option('kind', _('By type')), option('flat', _('Flat list'))
		]);
		const filters = E('div', { 'class': 'ntopo-chips' });
		for (const [id,label] of [['all',_('All')],['online',_('Online')],['wifi',_('Wi-Fi')],
			['wired',_('Wired')],['new',_('New')],['unnamed',_('Unnamed')],['dhcp',_('DHCP issues')],
			['icmp',_('No ICMP reply')],['other',_('Other / link-local')]]) {
			const chip = button(label, () => {
				if (id === 'all') this.filters.clear();
				else if (!this.filters.delete(id)) {
					if (id === 'wired' || id === 'wifi') this.filters.delete(id === 'wifi' ? 'wired' : 'wifi');
					this.filters.add(id);
				}
				this.updateList();
			}, 'ntopo-chip');
			this.chips.set(id, chip);
			filters.appendChild(chip);
		}
		const actions = E('div', { 'class': 'ntopo-actions' });
		if (this.writable) {
			const refresh = button(_('Refresh now'), () => this.triggerRefresh(), 'btn cbi-button-action');
			refresh.id = 'ntopo-refresh-btn';
			actions.appendChild(refresh);
		}
		this.ackButton = button('', () => this.confirmAck());
		if (!this.writable) this.ackButton.hidden = true;
		const reset = button(_('All nodes'), () => this.selectNode(null, true));
		this.rootEl = E('div', { 'class': 'ntopo-root', keydown: ev => {
			if (ev.key === 'Escape' && !ev.target.matches('input, select, textarea') && !this.dialog)
				this.selectNode(null, true);
		}}, [
			E('div', { 'class': 'ntopo-header' }, [
				E('div', {}, [textEl('h2', {}, _('Network topology')), this.meta]), actions
			]), this.warning, this.kpis,
			E('section', { 'class': 'ntopo-card' }, [
				E('div', { 'class': 'ntopo-tools' }, [reset, this.scope,
					button(_('Show devices'), () => this.results.focus())]),
				this.diagram, this.panel
			]),
			E('section', { 'class': 'ntopo-card' }, [
				E('div', { 'class': 'ntopo-tools' }, [this.search, this.grouping, this.count, this.ackButton,
					button(_('Back to map'), () => {
						const target = this.diagram.querySelector('[aria-pressed="true"]') || this.scope;
						target.focus({ preventScroll: true });
						target.scrollIntoView({ block: 'center' });
					})]),
				filters
			]),
			this.results, this.findings
		]);
		if (data[1]) this.applySnapshot(data[1]);
		else this.warning.textContent = _('Unable to load topology. Retrying.');
		this.updateStatus();
		this.mounted = false;
		this.resize = new ResizeObserver(entries => {
			if (this.rootEl.isConnected) this.mounted = true;
			const width = Math.floor(entries[0].contentRect.width);
			if (width > 0 && this.width !== width) {
				this.width = width;
				this.draw();
			}
		});
		this.resize.observe(this.diagram);
		this.pollFn = () => {
			if (this.rootEl.isConnected) {
				this.mounted = true;
			} else if (this.mounted) {
				poll.remove(this.pollFn);
				this.resize.disconnect();
				document.removeEventListener('visibilitychange', this.onVisible);
				return;
			} else {
				return;
			}
			if (!document.hidden && !this.busy) return this.reload(false);
		};
		this.onVisible = () => { if (!document.hidden) this.pollFn(); };
		document.addEventListener('visibilitychange', this.onVisible);
		poll.add(this.pollFn, 10);
		return this.rootEl;
	},

	updateStatus: function () {
		const st = this.statusData;
		this.meta.replaceChildren(textEl('strong', { id: 'ntopo-scan-state' }, st.scan_state ? scanStateLabel(st.scan_state) : _('Unknown')),
			textEl('span', {}, ' · ' + _('Snapshot: %s').format(formatEpoch(this.snapshot && this.snapshot.generated_at)) +
				' · ' + _('Last scan: %s').format(formatAge(st.last_scan_end))));
		this.updateRefreshButton();
	},

	reload: async function (force) {
		const id = ++this.generation;
		const status = await callStatus().catch(() => null);
		if (id !== this.generation) return;
		const restart = status && status.uptime_sec < this.statusData.uptime_sec;
		if (status) this.statusData = status;
		try {
			const snap = await snapshot(force || restart || !this.snapshot ? 0 : this.snapshot.version);
			if (id !== this.generation) return;
			this.warning.textContent = status ? '' : _('Status unavailable');
			if (snap) this.applySnapshot(snap);
		} catch (err) {
			if (id !== this.generation) return;
			this.warning.textContent = this.snapshot ? _('Showing the last successful snapshot') : _('Unable to load topology. Retrying.');
		}
		this.updateStatus();
	},

	applySnapshot: function (snap) {
		this.snapshot = snap;
		this.model = graph.build(snap);
		this.model.segmentNames = new Map();
		this.index = new Map();
		for (const d of this.model.devices.values()) this.index.set(d.mac, searchable(d));
		this.scope.replaceChildren(option('', _('All nodes')));
		for (const n of this.model.nodes.values()) {
			let label = n.type === 'segment' ? n.raw.interface + ' · ' + n.title : n.title;
			if (n.type === 'access_point') label += ' · ' + (n.raw.ip || n.raw.interface || n.id);
			this.scope.appendChild(option(n.key, label));
			if (n.type === 'segment') this.model.segmentNames.set(n.id, label);
		}
		if (this.selectedNode && !this.model.nodes.has(this.selectedNode)) {
			this.warning.textContent = _('Selected node is no longer available');
			this.selectedNode = null;
		}
		const m = this.model, devices = Array.from(m.devices.values());
		const stats = [[_('Devices'), devices.length], [_('LAN segments'), m.segmentNames.size],
			[_('Access points'), (snap.access_points || []).length], [_('Wi-Fi'), devices.filter(d => d.wifi).length],
			[_('New'), devices.filter(d => !d.known).length], [_('Findings'), snap.findings.filter(f => !m.uplinkOnly.has(f.mac)).length]];
		this.kpis.replaceChildren(...stats.map(([label, count]) => E('div', { 'class': 'ntopo-kpi' }, [
			textEl('span', { 'class': 'ntopo-kpi-val' }, count), textEl('span', { 'class': 'ntopo-kpi-lbl' }, label)
		])));
		this.draw();
		this.showSelection();
		if (this.dialog) this.refreshDialog();
	},

	draw: function () {
		if (this.model && this.width)
			graph.render(this.diagram, this.model, this.selectedNode, k => this.selectNode(k), this.width);
	},

	selectNode: function (key, absolute) {
		if (!this.model) return;
		this.selectedNode = !absolute && this.selectedNode === key ? null : key;
		this.showSelection();
		if (absolute && this.selectedNode) {
			const el = this.diagram.querySelector('[aria-pressed="true"]');
			if (el) el.scrollIntoView({ block: 'nearest' });
		}
	},

	showSelection: function () {
		const n = this.model.nodes.get(this.selectedNode);
		this.scope.value = this.selectedNode || '';
		this.diagram.selected = this.selectedNode;
		graph.mark(this.diagram, this.selectedNode);
		const buttonFocused = this.panel.contains(document.activeElement);
		if (n) {
			this.panel.replaceChildren(E('div', { 'class': 'ntopo-tools' }, [
				textEl('h3', {}, n.title),
				button(n.members ? _('%d devices').format(n.members.size) : _('All LAN devices'), () => this.results.focus())
			]), details.nodeInfo(n, formatAge));
			if (buttonFocused) this.panel.querySelector('button').focus({ preventScroll: true });
		} else {
			this.panel.replaceChildren(textEl('span', {}, _('Solid blue arrows show the active HA traffic path; green lines show online uplinks; dashed lines show standby, offline, or inferred paths. Select any node for details and device filtering.')));
		}
		this.updateList();
	},

	updateList: function () {
		if (!this.model) return;
		const m = this.model, n = m.nodes.get(this.selectedNode);
		const query = this.search.value.trim().toLowerCase();
		this.chips.forEach((chip,id) => chip.setAttribute('aria-pressed', String(id === 'all' ? !this.filters.size : this.filters.has(id))));
		const records = Array.from(m.devices.values()).filter(d =>
			(!n || !n.members || n.members.has(d.mac)) && this.index.get(d.mac).includes(query) &&
			Array.from(this.filters).every(f => matches(f, d, m.problems.get(d.mac), m)));
		this.count.textContent = _('%d devices').format(records.length);
		this.unconfirmed = records.filter(d => !d.known).map(d => d.mac);
		this.ackButton.hidden = !this.writable || !this.unconfirmed.length;
		this.ackButton.textContent = _('Confirm shown (%d)').format(this.unconfirmed.length);
		const view = this.grouping.value;
		const groups = groupsFor(view, m, records);
		const nodes = [], keep = new Map();
		const focus = document.activeElement;
		const focusedRow = this.results.contains(focus) && focus.closest('.ntopo-dev');
		const focusedAction = focusedRow && Array.from(focusedRow.querySelectorAll('button')).indexOf(focus);
		let restore;
		const anchor = Array.from(this.results.querySelectorAll('.ntopo-dev')).find(row => row.getBoundingClientRect().bottom > 0);
		const oldTop = anchor && anchor.getBoundingClientRect().top;
		if (!this.collapsedGroups) this.collapsedGroups = new Set();
		for (const g of groups) {
			if (view === 'segment' && n && n.type === 'segment' && n.id !== g.segment) continue;
			const gKey = view + ':' + g.id;
			const grid = E('div', { 'class': 'ntopo-dev-grid' });
			const head = E('summary', { 'class': 'ntopo-seg-head' }, [
				textEl('span', { 'class': 'ntopo-seg-title' }, g.title),
				textEl('span', { 'class': 'ntopo-seg-count' }, _('%d devices').format(g.devices.length))
			]);
			const card = E('details', { 'class': 'ntopo-seg' }, [head, grid]);
			card.open = !this.collapsedGroups.has(gKey);
			card.addEventListener('toggle', () => card.open ? this.collapsedGroups.delete(gKey) : this.collapsedGroups.add(gKey));
			for (const dev of g.devices) {
				const id = JSON.stringify([g.segment || view, dev.mac]);
				const signature = details.presence(dev) + '\0' + JSON.stringify(dev);
				let item = this.rows.get(id);
				if (!item || item.signature !== signature)
					item = { signature, row: this.buildDeviceRow(dev, g.segment) };
				if (focusedRow && this.rows.get(id)?.row === focusedRow)
					restore = item.row.querySelectorAll('button')[focusedAction] || item.row.querySelector('button');
				keep.set(id, item);
				grid.appendChild(item.row);
			}
			nodes.push(card);
		}
		this.rows = keep;
		this.results.className = view === 'flat' ? 'nt-flat' : 'ntopo-groups';
		this.results.replaceChildren(...(nodes.length ? nodes : [textEl('p', {}, _('No matching devices'))]));
		if (restore) restore.focus({ preventScroll: true });
		if (anchor && anchor.isConnected && oldTop < 100 && !this.dialog) window.scrollBy(0, anchor.getBoundingClientRect().top - oldTop);
		this.showFindings(new Set(records.map(d => d.mac)));
	},

	showFindings: function (visible) {
		const sections = new Map();
		const labels = new Map([['new_device', _('New')], ['unnamed', _('Unnamed')],
			['silent_icmp', _('Silent on ICMP (ARP only)')], ['static_mismatch_mac', _('Unexpected MAC')],
			['static_mismatch_ip', _('Unexpected IP')]]);
		const selected = this.model.nodes.get(this.selectedNode);
		for (const f of this.snapshot.findings) {
			if (this.model.uplinkOnly.has(f.mac)) continue;
			if (!visible.has(f.mac) && !visible.has(f.expected_mac) &&
			    (this.search.value.trim() || this.filters.size || (selected && selected.members))) continue;
			if (selected && selected.type === 'segment' && f.segment_id && f.segment_id !== selected.id &&
			    !['new_device', 'unnamed'].includes(f.kind)) continue;
			if (!sections.has(f.kind)) sections.set(f.kind, []);
			sections.get(f.kind).push(f);
		}
		const cards = [];
		for (const [kind, entries] of sections) {
			const list = E('ul', { 'class': 'ntopo-finding-list' });
			for (const f of entries) {
				const mac = visible.has(f.mac) ? f.mac : f.expected_mac;
				const label = [f.hostname, f.ip, f.mac].filter(Boolean).join(' · ') || mac || '—';
				const link = visible.has(mac)
					? button(label, ev => this.openDeviceModal(mac, ev.currentTarget), 'nt-link-button')
					: textEl('span', {}, label);
				const expected = [f.expected_ip, f.expected_mac].filter(Boolean).join(' · ');
				list.appendChild(E('li', {}, [link, textEl('span', {}, expected ? ' → ' + expected : '')]));
			}
			const box = E('details', { 'class': 'ntopo-finding-card' }, [
				textEl('summary', {}, (labels.get(kind) || kind) + ' · ' + entries.length), list
			]);
			if (!this.expanded) this.expanded = new Set();
			box.open = this.expanded.has(kind);
			box.addEventListener('toggle', () => box.open ? this.expanded.add(kind) : this.expanded.delete(kind));
			cards.push(box);
		}
		this.findings.replaceChildren(textEl('h3', {}, _('Findings')),
			cards.length ? E('div', { 'class': 'ntopo-findings' }, cards) : textEl('p', {}, _('No matching findings')));
	},
	buildDeviceRow: function (dev, group) {
		var self = this;
		var displayName = dev.alias || dev.hostname || _('Unnamed device');
		var addrs = (dev.addresses || []).slice().sort(function (a, b) {
			return Number(b.segment_id === group) - Number(a.segment_id === group) || ipSortKey(a.ip).localeCompare(ipSortKey(b.ip));
		});
		var primaryIp = addrs.length > 0 ? addrs[0].ip : '-';
		var extraIps = addrs.slice(1).map(function (a) { return a.ip; });

		var metaParts = [];
		if (dev.alias && dev.hostname && dev.alias !== dev.hostname) {
			metaParts.push(dev.hostname);
		}
		if (dev.kind || dev.inferred_kind) {
			metaParts.push(kindLabel(dev.kind || dev.inferred_kind) + (dev.kind ? '' : ' · ' + _('Automatic')));
		}
		if (dev.vendor) {
			metaParts.push(dev.vendor);
		}
		metaParts.push(dev.mac);
		if (dev.bridge_port) {
			metaParts.push(_('port %s').format(dev.bridge_port));
		}

		var tags = [];
		const state = details.presence(dev);
		tags.push(textEl('span', { 'class': 'ntopo-tag' + (state === 'online' ? ' ok' : '') },
			state === 'online' ? _('Online') : state === 'seen' ? _('Previously seen') : _('Unknown')));
		if (dev.locally_administered) {
			tags.push(textEl('span', { 'class': 'ntopo-tag' }, _('Locally administered MAC')));
		}
		if (dev.wifi) {
			var wtxt = dev.wifi.ap + (dev.wifi.ssid ? ' · ' + dev.wifi.ssid : '') + (dev.wifi.band ? (' \u00b7 ' + dev.wifi.band + ' GHz') : '') +
				(dev.wifi.signal_dbm !== null && dev.wifi.signal_dbm !== undefined ? (' \u00b7 ' + dev.wifi.signal_dbm + ' dBm') : '');
			tags.push(textEl('span', { 'class': 'ntopo-tag ok' }, wtxt));
		}
		if (addrs.some(function (a) { return a.static_lease; })) {
			tags.push(textEl('span', { 'class': 'ntopo-tag' }, _('Static DHCP')));
		}
		if (addrs.some(function (a) { return a.arp_seen && a.ping_ok === false; })) {
			tags.push(textEl('span', { 'class': 'ntopo-tag warn' }, _('Silent on ICMP (ARP only)')));
		}
		if (!dev.known) {
			tags.push(textEl('span', { 'class': 'ntopo-tag warn' }, _('New')));
		}
		if (Array.isArray(dev.links) && dev.links.length > 0) {
			var swTag = dev.switch_ports > 0
				? _('Ports: %d/%d').format(dev.links.length, dev.switch_ports)
				: _('Linked: %d').format(dev.links.length);
			if (dev.switch_sealed) swTag += ' · ' + _('sealed');
			tags.push(textEl('span', { 'class': 'ntopo-tag ok' }, swTag));
		}
		if (extraIps.length > 0) {
			var alsoText = extraIps.length <= 2
				? _('Also: %s').format(extraIps.join(', '))
				: _('Also: %s (+%d)').format(extraIps[0], extraIps.length - 1);
			tags.push(textEl('span', { 'class': 'ntopo-tag', title: extraIps.join(', ') }, alsoText));
		}
		if (dev.lldp) {
			tags.push(textEl('span', { 'class': 'ntopo-tag' }, _('LLDP: %s (%s)').format(
				dev.lldp.sys_name || dev.lldp.port_id, dev.lldp.local_interface
			)));
		}
		if (dev.fingerprint) {
			if (dev.fingerprint.ssh_banner) {
				tags.push(textEl('span', { 'class': 'ntopo-tag' }, 'SSH: ' + dev.fingerprint.ssh_banner));
			}
			if (dev.fingerprint.http_title) {
				tags.push(textEl('span', { 'class': 'ntopo-tag' }, 'HTTP: ' + dev.fingerprint.http_title));
			}
			if (dev.fingerprint.https_cn) {
				tags.push(textEl('span', { 'class': 'ntopo-tag' }, 'TLS: ' + dev.fingerprint.https_cn));
			}
		}

		var actionBtns = [
			textEl('button', {
				type: 'button',
				'class': 'btn ntopo-dev-btn',
				click: function (ev) { self.openDeviceModal(dev.mac, ev.currentTarget); }
			}, self.writable ? _('Edit') : _('Details'))
		];
		if (self.writable && !dev.known) {
			actionBtns.push(textEl('button', {
				type: 'button',
				'class': 'btn cbi-button-positive ntopo-dev-btn',
				click: function () { self.ackDevices([dev.mac]); }
			}, _('This is mine')));
		}

		var rowChildren = [
			E('div', { 'class': 'ntopo-dev-top' }, [
				textEl('span', { 'class': 'ntopo-dev-name' }, displayName),
				textEl('span', { 'class': 'ntopo-dev-ip' }, primaryIp)
			]),
			textEl('div', { 'class': 'ntopo-dev-meta' }, metaParts.join(' \u00b7 '))
		];
		if (tags.length > 0) {
			rowChildren.push(E('div', { 'class': 'ntopo-tags' }, tags));
		}
		rowChildren.push(E('div', { 'class': 'ntopo-dev-actions' }, actionBtns));
		return E('div', { 'class': 'ntopo-dev', 'data-mac': dev.mac }, rowChildren);
	},

	updateRefreshButton: function () {
		var btn = this.rootEl ? this.rootEl.querySelector('#ntopo-refresh-btn') : null;
		var stateEl = this.rootEl ? this.rootEl.querySelector('#ntopo-scan-state') : null;
		if (!btn || !this.statusData) {
			return;
		}
		var cd = this.statusData.refresh_cooldown_sec || 0;
		var st = this.statusData.scan_state || 'idle';
		if (stateEl) {
			stateEl.textContent = scanStateLabel(st);
		}
		if (st === 'probing') {
			btn.disabled = true;
			btn.textContent = _('Scanning...');
		} else if (cd > 0) {
			btn.disabled = true;
			btn.textContent = _('Refresh (%ds)').format(cd);
		} else if (st === 'disabled' || st === 'standby_backup') {
			btn.disabled = true;
			btn.textContent = _('Refresh unavailable');
		} else {
			btn.disabled = false;
			btn.textContent = _('Refresh now');
		}
	},

	triggerRefresh: function () {
		var self = this;
		return callRefresh().then(function (res) {
			if (res && res.accepted) {
				ui.addNotification(null, textEl('p', {}, _('Active discovery cycle started.')), 'info');
			} else {
				var reason = (res && res.reason) ? res.reason : 'rejected';
				var cd = (res && res.cooldown_sec) ? res.cooldown_sec : 0;
				ui.addNotification(null, textEl('p', {}, _('Refresh deferred (%s, cooldown %ds).').format(reason, cd)), 'warning');
			}
			return callStatus().then(function (st) {
				self.statusData = st || self.statusData;
				self.updateRefreshButton();
			});
		}).catch(function (err) {
			ui.addNotification(null, textEl('p', {}, _('Refresh failed: %s').format(err && err.message ? err.message : String(err))), 'error');
		});
	},

	confirmAck: function () {
		const macs = this.unconfirmed.slice();
		if (!macs.length || this.busy) return;
		ui.showModal(textEl('span', {}, _('Confirm ownership')), [
			textEl('p', {}, _('Mark the %d shown devices as yours?').format(macs.length)),
			E('div', { 'class': 'right' }, [
				button(_('Cancel'), ui.hideModal),
				button(_('Confirm'), () => { ui.hideModal(); this.ackDevices(macs); }, 'btn cbi-button-positive')
			])
		]);
	},

	ackDevices: async function (macs) {
		if (!this.writable || this.busy || !macs.length) return;
		this.busy = true;
		++this.generation;
		const pending = Array.from(new Set(macs));
		let done = 0;
		try {
			while (done < pending.length) {
				const batch = pending.slice(done, done + 256);
				const result = await callAck(batch);
				if (!result.ok || result.acknowledged !== batch.length) throw new Error(_('Request failed'));
				done += batch.length;
				this.ackButton.textContent = done + ' / ' + pending.length;
			}
		} catch (err) {
			failure(new Error(_('Confirmed %d of %d').format(done, pending.length) + ' · ' + (err && err.message ? err.message : String(err))));
		} finally {
			await this.reload(true);
			this.busy = false;
		}
	},

	openDeviceModal: function (mac, trigger) {
		const d = this.model.devices.get(mac);
		if (!d) return;
		const input = E('input', { id: 'nt-name', type: 'text', value: d.alias || '', placeholder: d.hostname || '' });
		const select = E('select', { id: 'nt-kind' }, DEVICE_KINDS.map(pair => option(pair[0], pair[1])));
		select.value = d.kind || '';
		const info = E('div'), warning = E('p', { role: 'status' });
		const close = () => {
			if (this.busy) return;
			ui.hideModal();
			this.dialog = null;
			(trigger.isConnected ? trigger : this.results).focus({ preventScroll: true });
		};
		const actions = E('div', { 'class': 'right' }, [button(_('Cancel'), close)]);
		const body = E('div', { 'class': 'ntopo-modal-grid' }, [info, warning]);
		const save = button(_('Save'), () => this.saveDevice(false), 'btn cbi-button-action important');
		const confirm = button(_('Confirm type'), () => this.saveDevice(true), 'btn nt-confirm');

		// Switch topology configuration block (shown when effective device type is 'switch').
		const selectedLinks = new Set(Array.isArray(d.links) ? d.links : []);
		const switchBox = E('div', { 'class': 'nt-switch-cfg' });
		const portsInput = E('input', {
			id: 'nt-sw-ports',
			type: 'number',
			min: '0',
			max: '256',
			step: '1',
			value: d.switch_ports > 0 ? String(d.switch_ports) : '',
			placeholder: _('Custom')
		});
		const presetBtns = [];
		const presetRow = E('div', { 'class': 'nt-port-presets' });
		const sealedCheck = E('input', { id: 'nt-sw-sealed', type: 'checkbox' });
		sealedCheck.checked = !!d.switch_sealed;
		const swSummary = E('div', { 'class': 'nt-switch-hint' });
		const linkSearch = E('input', {
			type: 'search',
			'class': 'nt-link-search',
			placeholder: _('Filter routers, APs, devices...'),
			'aria-label': _('Filter routers, APs, devices...')
		});
		const linkList = E('div', { 'class': 'nt-link-list' });
		const linkItems = [];

		const syncSwitchUi = () => {
			const effKind = select.value || d.inferred_kind || '';
			switchBox.hidden = effKind !== 'switch';
			const pv = parseInt(portsInput.value, 10);
			const ports = Number.isInteger(pv) && pv > 0 ? pv : 0;
			presetBtns.forEach(b => b.setAttribute('aria-pressed', String(Number(b.dataset.ports) === ports)));
			const count = selectedLinks.size;
			const strict = sealedCheck.checked || (ports > 0 && count >= ports);
			const base = ports > 0
				? _('Ports: %d/%d').format(count, ports)
				: _('Linked: %d').format(count);
			const mode = strict
				? (sealedCheck.checked
					? _('Linked devices only (nothing else connected)')
					: _('Linked devices only (all ports occupied)'))
				: _('All subnet devices (open ports)');
			swSummary.textContent = base + ' — ' + mode;
		};

		for (const p of [5, 8, 16, 32, 48]) {
			const btn = textEl('button', {
				type: 'button',
				'class': 'ntopo-chip nt-port-btn',
				'data-ports': String(p),
				click: () => {
					const cur = parseInt(portsInput.value, 10);
					portsInput.value = cur === p ? '' : String(p);
					syncSwitchUi();
				}
			}, String(p));
			presetBtns.push(btn);
			presetRow.appendChild(btn);
		}
		presetRow.appendChild(portsInput);
		portsInput.addEventListener('input', syncSwitchUi);
		sealedCheck.addEventListener('change', syncSwitchUi);
		select.addEventListener('change', syncSwitchUi);

		const knownTargets = new Set();
		const addGroup = (title, entries) => {
			if (!entries.length) return;
			const groupEl = E('div', { 'class': 'nt-link-group' }, [textEl('div', { 'class': 'nt-link-group-title' }, title)]);
			const rows = [];
			for (const entry of entries) {
				knownTargets.add(entry.value);
				const cb = E('input', { type: 'checkbox', value: entry.value });
				cb.checked = selectedLinks.has(entry.value);
				cb.addEventListener('change', () => {
					if (cb.checked) selectedLinks.add(entry.value);
					else selectedLinks.delete(entry.value);
					syncSwitchUi();
				});
				const opt = E('label', { 'class': 'nt-link-opt' }, [cb, textEl('span', {}, entry.label)]);
				rows.push({ el: opt, search: entry.search });
				groupEl.appendChild(opt);
			}
			linkItems.push({ groupEl, rows });
			linkList.appendChild(groupEl);
		};

		const routerEntries = (this.model.routerNodes || [])
			.filter(r => r.raw && r.raw.hostname)
			.map(r => {
				const ip = (r.raw.addresses || []).find(a => !a.startsWith('fe80:')) || '';
				const lbl = r.title + (ip ? ' (' + ip + ')' : '');
				return { value: 'router:' + r.raw.hostname, label: lbl, search: lbl.toLowerCase() };
			});
		addGroup(_('Router / HA'), routerEntries);

		const apEntries = (this.snapshot && this.snapshot.access_points || []).map(ap => {
			const lbl = [ap.name, ap.model, ap.ip].filter(Boolean).join(' · ');
			return { value: 'ap:' + ap.id, label: lbl, search: (lbl + ' ' + (ap.mac || '')).toLowerCase() };
		});
		addGroup(_('Access points'), apEntries);

		const infraRank = k => ['switch', 'router', 'ap', 'server', 'nas', 'ups', 'kvm', 'printer', 'camera'].includes(k) ? 0 : 1;
		const devEntries = Array.from(this.model.devices.values())
			.filter(other => other.mac !== d.mac)
			.sort((a, b) => {
				const ra = infraRank(a.kind || a.inferred_kind), rb = infraRank(b.kind || b.inferred_kind);
				if (ra !== rb) return ra - rb;
				const na = a.alias || a.hostname || a.mac, nb = b.alias || b.hostname || b.mac;
				return na.localeCompare(nb) || a.mac.localeCompare(b.mac);
			})
			.map(other => {
				const name = other.alias || other.hostname || other.mac;
				const ip = (other.addresses || []).map(a => a.ip).find(x => !x.startsWith('fe80:')) || '';
				const k = other.kind || other.inferred_kind;
				const lbl = [name, k && kindLabel(k), ip, other.mac].filter(Boolean).join(' · ');
				return { value: 'dev:' + other.mac, label: lbl, search: lbl.toLowerCase() };
			});
		addGroup(_('Devices'), devEntries);

		const orphanEntries = Array.from(selectedLinks)
			.filter(t => !knownTargets.has(t))
			.sort()
			.map(t => ({ value: t, label: t, search: t.toLowerCase() }));
		addGroup(_('Saved (offline)'), orphanEntries);

		linkSearch.addEventListener('input', () => {
			const q = linkSearch.value.trim().toLowerCase();
			for (const g of linkItems) {
				let any = false;
				for (const r of g.rows) {
					const show = !q || r.search.includes(q);
					r.el.hidden = !show;
					if (show) any = true;
				}
				g.groupEl.hidden = !any;
			}
		});

		const sealedLabel = E('label', { 'class': 'nt-sw-sealed' }, [
			sealedCheck,
			textEl('span', {}, _('Nothing else connected'))
		]);
		switchBox.append(
			textEl('label', { for: 'nt-sw-ports' }, _('Switch ports')),
			presetRow,
			sealedLabel,
			swSummary,
			textEl('label', {}, _('Connected nodes on map')),
			linkSearch,
			linkList,
			textEl('div', { 'class': 'nt-switch-hint' }, _('Subnets are inferred automatically from linked devices and access points.'))
		);

		if (this.writable) {
			body.append(textEl('label', { for: 'nt-name' }, _('Display alias')), input,
				textEl('label', { for: 'nt-kind' }, _('Device type')), select, switchBox);
			actions.append(confirm, save);
			syncSwitchUi();
		}
		this.dialog = {
			mac, input, select, info, warning, close, save, confirm,
			portsInput, sealedCheck, selectedLinks, syncSwitchUi, original: d
		};
		this.refreshDialog();
		ui.showModal(textEl('span', {}, this.writable ? _('Edit device') : _('Details')), [body, actions]);
		if (this.writable) input.focus();
	},

	refreshDialog: function () {
		const state = this.dialog, d = this.model.devices.get(state.mac);
		const sameLinks = d && JSON.stringify(d.links || []) === JSON.stringify(state.original.links || []);
		const conflict = !d || d.alias !== state.original.alias || d.kind !== state.original.kind ||
			!sameLinks || (d.switch_ports || 0) !== (state.original.switch_ports || 0) ||
			!!d.switch_sealed !== !!state.original.switch_sealed;
		state.warning.textContent = conflict ? _('Device changed or disappeared. Reopen to edit.') : '';
		state.save.disabled = conflict;
		state.confirm.hidden = conflict || !d.inferred_kind || !!d.kind || !kinds.has(d.inferred_kind);
		if (d) state.info.replaceChildren(details.deviceInfo(d, kindLabel, formatEpoch));
	},

	saveDevice: async function (automatic) {
		const state = this.dialog;
		if (!state || this.busy || !this.writable || state.save.disabled) return;
		const d = this.model.devices.get(state.mac);
		const name = state.input.value.trim();
		const kind = automatic ? d.inferred_kind : state.select.value;
		if (Array.from(name).length > 40 || /[\x00-\x1f\x7f-\x9f]/.test(name)) {
			state.warning.textContent = _('Use up to 40 characters without control characters.');
			return;
		}
		const effKind = kind || d.inferred_kind || '';
		let linksArg, portsArg, sealedArg;
		if (effKind === 'switch') {
			const rawPorts = state.portsInput.value.trim();
			let ports = 0;
			if (rawPorts !== '') {
				if (!/^\d+$/.test(rawPorts)) {
					state.warning.textContent = _('Switch ports must be a number from 0 to 256.');
					return;
				}
				ports = Number(rawPorts);
				if (!Number.isInteger(ports) || ports < 0 || ports > 256) {
					state.warning.textContent = _('Switch ports must be a number from 0 to 256.');
					return;
				}
			}
			linksArg = Array.from(state.selectedLinks).sort();
			portsArg = ports;
			sealedArg = !!state.sealedCheck.checked;
		} else if ((d.links && d.links.length) || d.switch_ports || d.switch_sealed) {
			linksArg = [];
			portsArg = 0;
			sealedArg = false;
		}
		this.busy = true;
		++this.generation;
		try {
			const result = linksArg !== undefined
				? await callSetAlias(state.mac, name, kind, linksArg, portsArg, sealedArg)
				: await callSetAlias(state.mac, name, kind);
			if (!result.ok || result.mac !== state.mac) throw new Error(_('Request failed'));
			this.busy = false;
			state.close();
			await this.reload(true);
		} catch (err) {
			state.warning.textContent = _('Save failed: %s').format(err && err.message ? err.message : String(err));
		} finally {
			this.busy = false;
		}
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

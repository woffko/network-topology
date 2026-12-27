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
	params: ['mac', 'name', 'kind', 'links', 'switch_ports', 'switch_only_linked'],
	reject: true,
	expect: {}
});

var callSetGroup = rpc.declare({
	object: 'network-topology',
	method: 'set_group',
	params: ['id', 'name', 'kind', 'primary_mac', 'members', 'delete'],
	reject: true,
	expect: {}
});

function parseLinkTarget(raw) {
	var s = String(raw || '');
	var m = s.match(/^(.*)@p(\d+)$/);
	if (m) {
		var p = Number(m[2]);
		if (Number.isInteger(p) && p >= 1 && p <= 256)
			return { raw: s, base: m[1], port: p };
	}
	return { raw: s, base: s, port: null };
}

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

const collections = ['uplinks','nodes','segments','access_points','wireguard','lldp_neighbors','groups','devices','findings'];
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

function searchable(d, model) {
	const f = d.fingerprint || {}, w = d.wifi || {}, l = d.lldp || {};
	const grp = model && d.group_id && model.groupsById ? model.groupsById.get(d.group_id) : null;
	return [d.alias, d.hostname, d.vendor, d.mac, d.kind, d.inferred_kind,
		kindLabel(d.kind || d.inferred_kind), grp && grp.name, d.bridge_port, w.ap, w.ssid, l.sys_name, l.port_id,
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
		case 'host': {
			const grp = d.group_id && model.groupsById ? model.groupsById.get(d.group_id) : null;
			if (grp) add('host:' + grp.id, grp.name, d, undefined, 0);
			else add('standalone', _('Standalone devices'), d, undefined, 1);
			break;
		}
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
			option('segment', _('By segment')), option('host', _('By physical host')),
			option('ap', _('By access point')), option('kind', _('By type')), option('flat', _('Flat list'))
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
		this.groupsButton = button(_('Physical hosts'), () => this.openGroupsModal());
		this.expandedHosts = new Set();
		this.diagramMode = 'diagram';
		this.diagramZoom = 'fit';
		this.fitScale = 1;
		this.zoomOutBtn = button('−', () => this.stepZoom(-1), 'btn nt-zoom-btn');
		this.zoomOutBtn.setAttribute('aria-label', _('Zoom out'));
		this.zoomResetBtn = button(_('Fit'), () => this.toggleFitZoom(), 'btn nt-zoom-btn nt-zoom-label');
		this.zoomResetBtn.setAttribute('aria-label', _('Reset zoom'));
		this.zoomInBtn = button('+', () => this.stepZoom(1), 'btn nt-zoom-btn');
		this.zoomInBtn.setAttribute('aria-label', _('Zoom in'));
		this.zoomBar = E('div', { 'class': 'nt-zoom-bar', role: 'group', 'aria-label': _('Diagram zoom') }, [
			this.zoomOutBtn, this.zoomResetBtn, this.zoomInBtn
		]);
		this.modeDiagramBtn = button(_('Diagram'), () => this.setDiagramMode('diagram'), 'btn nt-mode-btn');
		this.modeCardsBtn = button(_('Cards'), () => this.setDiagramMode('cards'), 'btn nt-mode-btn');
		this.modeToggle = E('div', { 'class': 'nt-mode-toggle', role: 'group', 'aria-label': _('View mode') }, [
			this.modeDiagramBtn, this.modeCardsBtn
		]);
		const reset = button(_('All nodes'), () => this.selectNode(null, true));
		this.rootEl = E('div', { 'class': 'ntopo-root', keydown: ev => {
			if (ev.key === 'Escape' && !ev.target.matches('input, select, textarea') && !this.dialog)
				this.selectNode(null, true);
		}}, [
			E('div', { 'class': 'ntopo-header' }, [
				E('div', {}, [textEl('h2', {}, _('Network topology')), this.meta]), actions
			]), this.warning, this.kpis,
			E('section', { 'class': 'ntopo-card' }, [
				E('div', { 'class': 'ntopo-tools nt-diagram-tools' }, [
					reset, this.scope,
					button(_('Show devices'), () => this.results.focus()),
					E('div', { 'class': 'nt-diagram-controls' }, [this.zoomBar, this.modeToggle])
				]),
				this.diagram, this.panel
			]),
			E('section', { 'class': 'ntopo-card' }, [
				E('div', { 'class': 'ntopo-tools' }, [this.search, this.grouping, this.groupsButton, this.count, this.ackButton,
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
		let pinch = null;
		const touchDist = (a, b) => Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY);
		this.diagram.addEventListener('touchstart', ev => {
			if (this.diagramMode !== 'diagram' || ev.touches.length !== 2) return;
			const rect = this.diagram.getBoundingClientRect();
			const midX = (ev.touches[0].clientX + ev.touches[1].clientX) / 2 - rect.left;
			const midY = (ev.touches[0].clientY + ev.touches[1].clientY) / 2 - rect.top;
			const startScale = this.diagramZoom === 'fit' ? this.fitScale : Number(this.diagramZoom);
			pinch = {
				dist: Math.max(10, touchDist(ev.touches[0], ev.touches[1])),
				startScale,
				contentX: (this.diagram.scrollLeft + midX) / startScale,
				contentY: (this.diagram.scrollTop + midY) / startScale
			};
		}, { passive: true });
		this.diagram.addEventListener('touchmove', ev => {
			if (!pinch || ev.touches.length !== 2) return;
			ev.preventDefault();
			const ratio = touchDist(ev.touches[0], ev.touches[1]) / pinch.dist;
			const next = Math.max(this.fitScale, Math.min(2.5, pinch.startScale * ratio));
			const rect = this.diagram.getBoundingClientRect();
			const midX = (ev.touches[0].clientX + ev.touches[1].clientX) / 2 - rect.left;
			const midY = (ev.touches[0].clientY + ev.touches[1].clientY) / 2 - rect.top;
			this.setDiagramZoom(next <= this.fitScale * 1.03 ? 'fit' : next, pinch.contentX, pinch.contentY, midX, midY);
		}, { passive: false });
		this.diagram.addEventListener('touchend', ev => {
			if (ev.touches.length < 2) pinch = null;
		}, { passive: true });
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
		for (const d of this.model.devices.values()) this.index.set(d.mac, searchable(d, this.model));
		const groupCount = this.model.groupsById ? this.model.groupsById.size : 0;
		this.groupsButton.hidden = !this.writable && groupCount === 0;
		this.groupsButton.textContent = groupCount > 0 ? _('Physical hosts (%d)').format(groupCount) : _('Physical hosts');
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
		if (this.dialog && this.dialog.type === 'device') this.refreshDialog();
	},

	draw: function () {
		if (!this.model || !this.width) return;
		const info = graph.render(this.diagram, this.model, this.selectedNode, k => this.selectNode(k), this.width, {
			viewMode: this.diagramMode,
			zoom: this.diagramZoom
		});
		this.fitScale = info ? info.fitScale : 1;
		this.syncDiagramControls(info);
	},

	syncDiagramControls: function (info) {
		const isDiagram = this.diagramMode === 'diagram';
		const isNarrow = (this.width || 0) > 0 && this.width < 750;
		const fitScale = info ? info.fitScale : (this.fitScale || 1);
		const scale = info ? info.scale : (this.diagramZoom === 'fit' ? fitScale : Number(this.diagramZoom));
		const zoomed = !!(info ? info.zoomed : (this.diagramZoom !== 'fit' && scale > fitScale * 1.02));
		this.zoomBar.hidden = !isDiagram;
		this.modeToggle.hidden = !isNarrow && isDiagram;
		this.modeDiagramBtn.setAttribute('aria-pressed', String(isDiagram));
		this.modeCardsBtn.setAttribute('aria-pressed', String(!isDiagram));
		this.zoomOutBtn.disabled = !zoomed;
		this.zoomInBtn.disabled = scale >= 2.48;
		this.zoomResetBtn.textContent = zoomed ? Math.round(scale * 100) + '%' : _('Fit');
		this.zoomResetBtn.setAttribute('aria-pressed', String(zoomed));
	},

	setDiagramMode: function (mode) {
		if (this.diagramMode === mode) return;
		this.diagramMode = mode;
		this.draw();
		this.showSelection();
	},

	setDiagramZoom: function (nextZoom, anchorX, anchorY, viewX, viewY) {
		const prevScale = this.diagramZoom === 'fit' ? this.fitScale : Number(this.diagramZoom);
		const cx = anchorX != null ? anchorX : (this.diagram.scrollLeft + this.diagram.clientWidth / 2) / Math.max(0.1, prevScale);
		const cy = anchorY != null ? anchorY : (this.diagram.scrollTop + this.diagram.clientHeight / 2) / Math.max(0.1, prevScale);
		const vx = viewX != null ? viewX : this.diagram.clientWidth / 2;
		const vy = viewY != null ? viewY : this.diagram.clientHeight / 2;
		this.diagramZoom = nextZoom;
		const info = graph.applyZoom(this.diagram, this.diagramZoom, this.width);
		this.fitScale = info.fitScale;
		if (!info.zoomed) {
			this.diagramZoom = 'fit';
			this.diagram.scrollLeft = 0;
		} else {
			this.diagram.scrollLeft = Math.max(0, Math.round(cx * info.scale - vx));
			this.diagram.scrollTop = Math.max(0, Math.round(cy * info.scale - vy));
		}
		this.syncDiagramControls(info);
	},

	stepZoom: function (dir) {
		const fit = this.fitScale || 1;
		const cur = this.diagramZoom === 'fit' ? fit : Number(this.diagramZoom);
		const stops = [fit, 0.85, 1.0, 1.35, 1.75, 2.2].filter((v, i) => i === 0 || v > fit * 1.08);
		let next = fit;
		if (dir > 0) {
			next = stops.find(s => s > cur * 1.04) || stops[stops.length - 1];
		} else {
			const prevs = stops.filter(s => s < cur * 0.96);
			next = prevs.length ? prevs[prevs.length - 1] : fit;
		}
		this.setDiagramZoom(next <= fit * 1.02 ? 'fit' : next);
	},

	toggleFitZoom: function () {
		if (this.diagramZoom !== 'fit') {
			this.setDiagramZoom('fit');
		} else if (this.fitScale < 0.96) {
			this.setDiagramZoom(1.0);
		} else {
			this.setDiagramZoom(1.35);
		}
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
			this.panel.replaceChildren(textEl('span', {}, this.diagramMode === 'cards'
				? _('Select any node for details and device filtering.')
				: _('Solid blue arrows show the active HA traffic path; green lines show online uplinks; dashed lines show standby, offline, or inferred paths. Select any node for details and device filtering.')));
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
		const selectedSwitch = n && n.type === 'switch' ? n : null;
		const nodes = [], keep = new Map();
		const focus = document.activeElement;
		const focusedRow = this.results.contains(focus) && focus.closest('.ntopo-dev');
		const focusedAction = focusedRow && Array.from(focusedRow.querySelectorAll('button')).indexOf(focus);
		let restore;
		const anchor = Array.from(this.results.querySelectorAll('.ntopo-dev')).find(row => row.getBoundingClientRect().bottom > 0);
		const oldTop = anchor && anchor.getBoundingClientRect().top;
		if (!this.collapsedGroups) this.collapsedGroups = new Set();

		const renderDeviceGrid = (grid, devList, scopeKey, segment, portOverride) => {
			const seenHost = new Set();
			const byHost = new Map();
			for (const dev of devList) {
				const gid = dev.group_id && m.groupsById && m.groupsById.has(dev.group_id) ? dev.group_id : null;
				if (gid) {
					if (!byHost.has(gid)) byHost.set(gid, []);
					byHost.get(gid).push(dev);
				}
			}
			const sortedPorts = set => set ? Array.from(set).sort((a, b) => a - b) : [];
			for (const dev of devList) {
				const gid = dev.group_id && m.groupsById && m.groupsById.has(dev.group_id) ? dev.group_id : null;
				if (gid) {
					if (seenHost.has(gid)) continue;
					seenHost.add(gid);
					const grp = m.groupsById.get(gid);
					const members = byHost.get(gid) || [];
					let swPorts = [];
					if (portOverride != null) {
						swPorts = [portOverride];
					} else if (selectedSwitch) {
						const pset = new Set();
						if (selectedSwitch.groupPort && selectedSwitch.groupPort.has(gid))
							for (const p of selectedSwitch.groupPort.get(gid)) pset.add(p);
						if (selectedSwitch.devicePort)
							for (const x of members)
								if (selectedSwitch.devicePort.has(x.mac))
									for (const p of selectedSwitch.devicePort.get(x.mac)) pset.add(p);
						swPorts = sortedPorts(pset);
					}
					grid.appendChild(this.buildHostCard(grp, members, scopeKey, segment, query, swPorts));
					continue;
				}
				const swPorts = portOverride != null
					? [portOverride]
					: (selectedSwitch && selectedSwitch.devicePort ? sortedPorts(selectedSwitch.devicePort.get(dev.mac)) : []);
				const id = JSON.stringify([scopeKey, dev.mac]);
				const signature = details.presence(dev) + '\0' + swPorts.join(',') + '\0' + JSON.stringify(dev);
				let item = this.rows.get(id);
				if (!item || item.signature !== signature)
					item = { signature, row: this.buildDeviceRow(dev, segment, { switchPorts: swPorts }) };
				if (focusedRow && this.rows.get(id)?.row === focusedRow)
					restore = item.row.querySelectorAll('button')[focusedAction] || item.row.querySelector('button');
				keep.set(id, item);
				grid.appendChild(item.row);
			}
		};

		if (selectedSwitch && selectedSwitch.onlyLinked) {
			const recordMap = new Map(records.map(d => [d.mac, d]));
			const byPort = new Map();
			for (const b of selectedSwitch.portBindings || []) {
				if (b.port == null) continue;
				const pk = b.port;
				if (!byPort.has(pk)) byPort.set(pk, []);
				byPort.get(pk).push(b);
			}
			const portKeys = Array.from(byPort.keys()).sort((a, b) => a - b);
			const shownMacs = new Set();
			for (const pk of portKeys) {
				const entries = byPort.get(pk);
				const portDevs = [];
				const portDevSeen = new Set();
				const extraCards = [];
				for (const entry of entries) {
					if (entry.kind === 'router' || entry.kind === 'router_port') {
						if (!query || (entry.label + ' ' + entry.sub).toLowerCase().includes(query))
							extraCards.push(this.buildPortNodeCard(entry, pk));
					} else if (entry.kind === 'ap') {
						const owner = entry.mac && recordMap.get(entry.mac);
						if (owner && !portDevSeen.has(owner.mac)) {
							portDevSeen.add(owner.mac);
							portDevs.push(owner);
							shownMacs.add(owner.mac);
						} else if (!owner && (!query || (entry.label + ' ' + entry.sub).toLowerCase().includes(query))) {
							extraCards.push(this.buildPortNodeCard(entry, pk));
						}
					} else if (entry.kind === 'group') {
						let addedDev = false;
						for (const mac of entry.macs || []) {
							const dev = recordMap.get(mac);
							if (dev && !portDevSeen.has(dev.mac)) {
								portDevSeen.add(dev.mac);
								portDevs.push(dev);
								shownMacs.add(dev.mac);
								addedDev = true;
							}
						}
						if (!addedDev && entry.groupId && m.groupsById && m.groupsById.has(entry.groupId)) {
							const grp = m.groupsById.get(entry.groupId);
							if (!query || grp.name.toLowerCase().includes(query) || (entry.sub || '').toLowerCase().includes(query))
								extraCards.push(this.buildHostCard(grp, [], 'swport:' + selectedSwitch.id + ':' + pk, undefined, query, pk > 0 ? [pk] : []));
						}
					} else if (entry.mac) {
						const dev = recordMap.get(entry.mac);
						if (dev && !portDevSeen.has(dev.mac)) {
							portDevSeen.add(dev.mac);
							portDevs.push(dev);
							shownMacs.add(dev.mac);
						}
					}
				}
				if (!extraCards.length && !portDevs.length) continue;
				const gKey = 'swport:' + selectedSwitch.id + ':' + pk;
				const grid = E('div', { 'class': 'ntopo-dev-grid' });
				for (const c of extraCards) grid.appendChild(c);
				renderDeviceGrid(grid, portDevs, gKey, undefined, pk > 0 ? pk : null);
				const totalHere = extraCards.length + portDevs.length;
				const head = E('summary', { 'class': 'ntopo-seg-head' }, [
					textEl('span', { 'class': 'ntopo-seg-title' }, _('Port %d').format(pk)),
					textEl('span', { 'class': 'ntopo-seg-count' }, _('%d connected').format(totalHere))
				]);
				const card = E('details', { 'class': 'ntopo-seg' }, [head, grid]);
				card.open = !this.collapsedGroups.has(gKey);
				card.addEventListener('toggle', () => card.open ? this.collapsedGroups.delete(gKey) : this.collapsedGroups.add(gKey));
				nodes.push(card);
			}
			const remaining = records.filter(d => !shownMacs.has(d.mac));
			if (remaining.length) {
				const gKey = 'swself:' + selectedSwitch.id;
				const grid = E('div', { 'class': 'ntopo-dev-grid' });
				renderDeviceGrid(grid, remaining, gKey, undefined, null);
				const head = E('summary', { 'class': 'ntopo-seg-head' }, [
					textEl('span', { 'class': 'ntopo-seg-title' }, selectedSwitch.title),
					textEl('span', { 'class': 'ntopo-seg-count' }, _('%d devices').format(remaining.length))
				]);
				const card = E('details', { 'class': 'ntopo-seg' }, [head, grid]);
				card.open = !this.collapsedGroups.has(gKey);
				card.addEventListener('toggle', () => card.open ? this.collapsedGroups.delete(gKey) : this.collapsedGroups.add(gKey));
				nodes.push(card);
			}
		} else {
			const groups = groupsFor(view, m, records);
			const shownHostGroups = new Set();
			for (const g of groups) {
				if (view === 'segment' && n && n.type === 'segment' && n.id !== g.segment) continue;
				if (view === 'host' && g.id.startsWith('host:')) shownHostGroups.add(g.id.slice(5));
				const gKey = view + ':' + g.id;
				const grid = E('div', { 'class': 'ntopo-dev-grid' });
				const head = E('summary', { 'class': 'ntopo-seg-head' }, [
					textEl('span', { 'class': 'ntopo-seg-title' }, g.title),
					textEl('span', { 'class': 'ntopo-seg-count' }, _('%d devices').format(g.devices.length))
				]);
				const card = E('details', { 'class': 'ntopo-seg' }, [head, grid]);
				card.open = !this.collapsedGroups.has(gKey);
				card.addEventListener('toggle', () => card.open ? this.collapsedGroups.delete(gKey) : this.collapsedGroups.add(gKey));
				renderDeviceGrid(grid, g.devices, g.segment || view, g.segment, null);
				nodes.push(card);
			}
			// In "By physical host" mode, also display groups composed purely of router ports / WAN nodes.
			if (view === 'host' && m.groupsById && !this.filters.size && (!n || !n.members)) {
				for (const grp of m.groupsById.values()) {
					if (shownHostGroups.has(grp.id)) continue;
					const rpSummary = (grp.members || []).map(mac => {
						const rp = m.routerPortByMac && m.routerPortByMac.get(String(mac).toLowerCase());
						const ad = m.allDevices && m.allDevices.get(String(mac).toLowerCase());
						return rp ? [rp.hostname, rp.interface, rp.device, ...rp.ips, rp.mac].join(' ')
							: ad ? [ad.alias, ad.hostname, ad.mac, ...(ad.addresses || []).map(a => a.ip)].join(' ') : mac;
					}).join(' ').toLowerCase();
					if (query && !grp.name.toLowerCase().includes(query) && !rpSummary.includes(query))
						continue;
					const gKey = 'host:host:' + grp.id;
					const grid = E('div', { 'class': 'ntopo-dev-grid' });
					const swPorts = selectedSwitch && selectedSwitch.groupPort && selectedSwitch.groupPort.has(grp.id)
						? Array.from(selectedSwitch.groupPort.get(grp.id)).sort((a, b) => a - b) : [];
					grid.appendChild(this.buildHostCard(grp, [], 'host', undefined, query, swPorts));
					const head = E('summary', { 'class': 'ntopo-seg-head' }, [
						textEl('span', { 'class': 'ntopo-seg-title' }, grp.name),
						textEl('span', { 'class': 'ntopo-seg-count' }, _('%d devices').format((grp.members || []).length))
					]);
					const card = E('details', { 'class': 'ntopo-seg' }, [head, grid]);
					card.open = !this.collapsedGroups.has(gKey);
					card.addEventListener('toggle', () => card.open ? this.collapsedGroups.delete(gKey) : this.collapsedGroups.add(gKey));
					nodes.unshift(card);
				}
			}
		}
		this.rows = keep;
		this.results.className = view === 'flat' && !(selectedSwitch && selectedSwitch.onlyLinked) ? 'nt-flat' : 'ntopo-groups';
		this.results.replaceChildren(...(nodes.length ? nodes : [textEl('p', {}, _('No matching devices'))]));
		if (restore) restore.focus({ preventScroll: true });
		if (anchor && anchor.isConnected && oldTop < 100 && !this.dialog) window.scrollBy(0, anchor.getBoundingClientRect().top - oldTop);
		this.showFindings(new Set(records.map(d => d.mac)));
	},

	buildPortNodeCard: function (entry, portNum) {
		const roleTag = entry.kind === 'router' ? _('Router')
			: entry.kind === 'router_port' ? _('Router port')
			: _('Access point');
		const tags = [
			textEl('span', { 'class': 'ntopo-tag' + (entry.online ? ' ok' : ' warn') }, entry.online ? _('Online') : _('Offline')),
			textEl('span', { 'class': 'ntopo-tag' }, roleTag)
		];
		if (portNum > 0) tags.push(textEl('span', { 'class': 'ntopo-tag ok' }, _('Port %d').format(portNum)));
		const children = [
			E('div', { 'class': 'ntopo-dev-top' }, [
				textEl('span', { 'class': 'ntopo-dev-name' }, entry.label),
				textEl('span', { 'class': 'ntopo-dev-ip' }, entry.sub || '')
			]),
			E('div', { 'class': 'ntopo-tags' }, tags)
		];
		const portActions = [];
		const linkedNode = entry.key && this.model.nodes.get(entry.key);
		if (linkedNode) {
			portActions.push(button(_('Select on map'), () => this.selectNode(entry.key, true), 'btn ntopo-dev-btn'));
			for (const wl of linkedNode.webLinks || []) {
				const a = E('a', {
					href: wl.url,
					target: '_blank',
					rel: 'noopener noreferrer',
					'class': 'btn ntopo-dev-btn ntopo-web-btn',
					'aria-label': _('Open web interface') + ' (' + wl.url + ')'
				});
				a.textContent = wl.label + ' ↗';
				portActions.push(a);
			}
		}
		if (portActions.length)
			children.push(E('div', { 'class': 'ntopo-dev-actions' }, portActions));
		return E('div', { 'class': 'ntopo-dev ntopo-port-node' }, children);
	},

	buildRouterPortRow: function (rp, opts) {
		const o = opts || {};
		const name = rp.hostname + ' · ' + (rp.interface || rp.device);
		const primaryIp = rp.ips && rp.ips.length ? rp.ips[0] : '-';
		const extraIps = rp.ips && rp.ips.length > 1 ? rp.ips.slice(1) : [];
		const metaParts = [
			rp.device && rp.device !== rp.interface ? rp.device : null,
			rp.role ? roleLabel(rp.role) : null,
			rp.mac
		].filter(Boolean);
		const tags = [
			textEl('span', { 'class': 'ntopo-tag' + (rp.online ? ' ok' : ' warn') }, rp.online ? _('Online') : _('Offline')),
			textEl('span', { 'class': 'ntopo-tag' }, rp.is_wan ? _('Router port · WAN') : _('Router port'))
		];
		if (o.isPrimary)
			tags.push(textEl('span', { 'class': 'ntopo-tag ok' }, _('Host')));
		if (extraIps.length)
			tags.push(textEl('span', { 'class': 'ntopo-tag', title: extraIps.join(', ') },
				extraIps.length <= 2 ? _('Also: %s').format(extraIps.join(', ')) : _('Also: %s (+%d)').format(extraIps[0], extraIps.length - 1)));
		const children = [
			E('div', { 'class': 'ntopo-dev-top' }, [
				textEl('span', { 'class': 'ntopo-dev-name' }, name),
				textEl('span', { 'class': 'ntopo-dev-ip' }, primaryIp)
			]),
			textEl('div', { 'class': 'ntopo-dev-meta' }, metaParts.join(' · ')),
			E('div', { 'class': 'ntopo-tags' }, tags)
		];
		if (rp.routerNode && this.model.nodes.has(rp.routerNode.key)) {
			children.push(E('div', { 'class': 'ntopo-dev-actions' }, [
				button(_('Select on map'), () => this.selectNode(rp.routerNode.key, true), 'btn ntopo-dev-btn')
			]));
		}
		return E('div', { 'class': 'ntopo-dev ntopo-host-child', 'data-mac': rp.mac }, children);
	},

	buildHostCard: function (grp, members, scopeKey, segment, query, switchPorts) {
		const swPorts = Array.isArray(switchPorts) ? switchPorts : (switchPorts > 0 ? [switchPorts] : []);
		const hostKey = scopeKey + ':host:' + grp.id;
		const seenMacs = new Set(members.map(d => d.mac.toLowerCase()));
		const extraItems = [];
		const allDevs = this.model && this.model.allDevices;
		const rpMap = this.model && this.model.routerPortByMac;
		for (const rawMac of grp.members || []) {
			const mac = String(rawMac).toLowerCase();
			if (seenMacs.has(mac)) continue;
			if (!segment && rpMap && rpMap.has(mac)) {
				extraItems.push({ type: 'router_port', mac, rp: rpMap.get(mac) });
				seenMacs.add(mac);
			} else if (!segment && allDevs && allDevs.has(mac)) {
				extraItems.push({ type: 'device', mac, dev: allDevs.get(mac) });
				seenMacs.add(mac);
			}
		}
		const combined = [
			...members.map(dev => ({ type: 'device', mac: dev.mac.toLowerCase(), dev })),
			...extraItems
		].sort((a, b) => {
			const pa = grp.primary_mac && a.mac === grp.primary_mac.toLowerCase() ? 0 : 1;
			const pb = grp.primary_mac && b.mac === grp.primary_mac.toLowerCase() ? 0 : 1;
			if (pa !== pb) return pa - pb;
			const ipOf = it => it.type === 'router_port'
				? (it.rp.ips && it.rp.ips.length ? ipSortKey(it.rp.ips[0]) : '9:' + it.mac)
				: (it.dev.addresses && it.dev.addresses.length ? ipSortKey(it.dev.addresses[0].ip) : '9:' + it.mac);
			return ipOf(a).localeCompare(ipOf(b)) || a.mac.localeCompare(b.mac);
		});
		const first = combined[0];
		const primaryIp = !first ? '-'
			: first.type === 'router_port' ? (first.rp.ips && first.rp.ips.length ? first.rp.ips[0] : '-')
			: (first.dev.addresses && first.dev.addresses.length ? first.dev.addresses[0].ip : '-');
		const onlineCount = combined.filter(it => it.type === 'router_port' ? it.rp.online : details.presence(it.dev) === 'online').length;
		const newCount = combined.filter(it => it.type === 'device' && !it.dev.known).length;
		const totalCount = (grp.members || []).length;
		const metaParts = [
			grp.kind ? kindLabel(grp.kind) : _('Physical host'),
			totalCount > combined.length
				? _('%d/%d devices').format(combined.length, totalCount)
				: _('%d devices').format(combined.length),
			onlineCount ? _('%d online').format(onlineCount) : null
		].filter(Boolean);

		const tags = [
			textEl('span', { 'class': 'ntopo-tag' + (onlineCount > 0 ? ' ok' : '') },
				onlineCount > 0 ? _('Online') : _('Previously seen')),
			textEl('span', { 'class': 'ntopo-tag' }, _('Physical host'))
		];
		if (swPorts.length === 1)
			tags.push(textEl('span', { 'class': 'ntopo-tag ok' }, _('Port %d').format(swPorts[0])));
		else if (swPorts.length > 1)
			tags.push(textEl('span', { 'class': 'ntopo-tag ok' }, _('Ports: %s').format(swPorts.join(', '))));
		if (newCount > 0)
			tags.push(textEl('span', { 'class': 'ntopo-tag warn' }, _('New') + ' (' + newCount + ')'));

		const headChildren = [
			E('div', { 'class': 'ntopo-dev-top' }, [
				textEl('span', { 'class': 'ntopo-dev-name ntopo-host-title' }, grp.name),
				textEl('span', { 'class': 'ntopo-dev-ip' }, primaryIp)
			]),
			textEl('div', { 'class': 'ntopo-dev-meta' }, metaParts.join(' · ')),
			E('div', { 'class': 'ntopo-tags' }, tags)
		];
		if (this.writable) {
			const editBtn = textEl('button', {
				type: 'button',
				'class': 'btn ntopo-dev-btn',
				click: ev => {
					ev.preventDefault();
					ev.stopPropagation();
					this.openGroupEditor(grp.id, ev.currentTarget);
				}
			}, _('Edit host'));
			headChildren.push(E('div', { 'class': 'ntopo-dev-actions' }, [editBtn]));
		}

		const summary = E('summary', { 'class': 'ntopo-host-head' }, headChildren);
		const list = E('div', { 'class': 'ntopo-host-members' }, combined.map(it => {
			const isPrimary = !!(grp.primary_mac && it.mac === grp.primary_mac.toLowerCase());
			if (it.type === 'router_port')
				return this.buildRouterPortRow(it.rp, { isPrimary, switchPorts: swPorts });
			return this.buildDeviceRow(it.dev, segment, { inHost: true, isPrimary, switchPorts: swPorts });
		}));
		const card = E('details', { 'class': 'ntopo-dev ntopo-host-card', 'data-group-id': grp.id }, [summary, list]);
		card.open = this.expandedHosts.has(hostKey) || (query && query.length > 0);
		card.addEventListener('toggle', () => {
			if (card.open) this.expandedHosts.add(hostKey);
			else this.expandedHosts.delete(hostKey);
		});
		return card;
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
				const items = [link];
				if (expected) {
					items.push(textEl('span', { 'class': 'ntopo-finding-expected' },
						' — ' + _('expected in static DHCP: %s').format(expected)));
				}
				const liAttrs = f.detail ? { 'title': f.detail } : {};
				list.appendChild(E('li', liAttrs, items));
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
	buildDeviceRow: function (dev, group, opts) {
		var self = this;
		var o = opts || {};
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
		if (o.isPrimary) {
			tags.push(textEl('span', { 'class': 'ntopo-tag ok' }, _('Host')));
		}
		var devPorts = Array.isArray(o.switchPorts) ? o.switchPorts : (o.switchPort > 0 ? [o.switchPort] : []);
		if (devPorts.length === 1 && !o.inHost) {
			tags.push(textEl('span', { 'class': 'ntopo-tag ok' }, _('Port %d').format(devPorts[0])));
		} else if (devPorts.length > 1 && !o.inHost) {
			tags.push(textEl('span', { 'class': 'ntopo-tag ok' }, _('Ports: %s').format(devPorts.join(', '))));
		}
		if (!dev.known) {
			tags.push(textEl('span', { 'class': 'ntopo-tag warn' }, _('New')));
		}
		if (Array.isArray(dev.links) && dev.links.length > 0) {
			var onlyLinked = !!(dev.switch_only_linked || dev.switch_sealed);
			var usedPortSet = new Set();
			var assignedCount = 0;
			dev.links.forEach(function (l) {
				var p = parseLinkTarget(l).port;
				if (p) {
					usedPortSet.add(p);
					assignedCount++;
				}
			});
			var linkTotal = onlyLinked ? assignedCount : dev.links.length;
			var swTag = dev.switch_ports > 0
				? _('Ports: %d/%d').format(usedPortSet.size, dev.switch_ports) + ' · ' + _('%d linked').format(linkTotal)
				: _('Linked: %d').format(linkTotal);
			if (onlyLinked) swTag += ' · ' + _('Connected only');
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
		var webLinks = details.deviceWebLinks(dev, group);
		for (var wi = 0; wi < webLinks.length; wi++) {
			var wl = webLinks[wi];
			var linkEl = E('a', {
				href: wl.url,
				target: '_blank',
				rel: 'noopener noreferrer',
				'class': 'btn ntopo-dev-btn ntopo-web-btn',
				'aria-label': _('Open web interface') + ' (' + wl.url + ')'
			});
			linkEl.textContent = wl.label + ' ↗';
			actionBtns.push(linkEl);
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
		return E('div', { 'class': o.inHost ? 'ntopo-dev ntopo-host-child' : 'ntopo-dev', 'data-mac': dev.mac }, rowChildren);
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
		const groupOptions = [option('', _('None'))];
		for (const grp of (this.model.groupsById ? this.model.groupsById.values() : []))
			groupOptions.push(option(grp.id, grp.name));
		const groupSelect = E('select', { id: 'nt-group' }, groupOptions);
		groupSelect.value = d.group_id || '';
		const info = E('div'), warning = E('p', { role: 'status' });
		const close = () => {
			if (this.busy) return;
			ui.hideModal();
			this.dialog = null;
			(trigger && trigger.isConnected ? trigger : this.results).focus({ preventScroll: true });
		};
		const actions = E('div', { 'class': 'right' }, [button(_('Cancel'), close)]);
		const body = E('div', { 'class': 'ntopo-modal-grid' }, [info, warning]);
		const save = button(_('Save'), () => this.saveDevice(false), 'btn cbi-button-action important');
		const confirm = button(_('Confirm type'), () => this.saveDevice(true), 'btn nt-confirm');

		// Switch topology configuration block (shown when effective device type is 'switch').
		// Maps base target (`router:...`, `group:...`, `ap:...`, `dev:...`) -> Set of assigned port numbers.
		const selectedPorts = new Map();
		for (const rawLink of Array.isArray(d.links) ? d.links : []) {
			const parsed = parseLinkTarget(rawLink);
			if (!parsed.base) continue;
			if (!selectedPorts.has(parsed.base)) selectedPorts.set(parsed.base, new Set());
			if (parsed.port != null) selectedPorts.get(parsed.base).add(parsed.port);
		}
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
		const onlyLinkedCheck = E('input', { id: 'nt-sw-only-linked', type: 'checkbox' });
		onlyLinkedCheck.checked = !!(d.switch_only_linked || d.switch_sealed);
		const swSummary = E('div', { 'class': 'nt-switch-hint' });
		const linkSearch = E('input', {
			type: 'search',
			'class': 'nt-link-search',
			placeholder: _('Filter routers, hosts, APs, devices...'),
			'aria-label': _('Filter routers, hosts, APs, devices...')
		});
		const linkList = E('div', { 'class': 'nt-link-list' });
		const linkItems = [];
		const portPickers = [];

		const currentPortCount = () => {
			const pv = parseInt(portsInput.value, 10);
			return Number.isInteger(pv) && pv > 0 && pv <= 256 ? pv : 0;
		};

		const syncPortPickerOptions = () => {
			const ports = currentPortCount();
			const maxOpt = ports > 0 ? ports : 48;
			for (const p of portPickers) {
				const active = selectedPorts.has(p.value);
				const pset = active ? selectedPorts.get(p.value) : null;
				const chosen = pset ? Array.from(pset).sort((a, b) => a - b) : [];
				p.control.disabled = !active;
				const opts = [option('', '+ ' + _('Port'))];
				for (let i = 1; i <= maxOpt; i++) {
					if (!pset || !pset.has(i))
						opts.push(option(String(i), 'P' + i));
				}
				p.control.replaceChildren(...opts);
				p.control.value = '';
				p.chips.replaceChildren(...chosen.map(num => textEl('button', {
					type: 'button',
					'class': 'nt-port-chip-btn',
					'data-port': String(num),
					title: _('Remove port %d').format(num),
					click: () => {
						if (selectedPorts.has(p.value))
							selectedPorts.get(p.value).delete(num);
						syncSwitchUi();
					}
				}, 'P' + num + ' ×')));
			}
		};

		const syncSwitchUi = () => {
			const effKind = select.value || d.inferred_kind || '';
			switchBox.hidden = effKind !== 'switch';
			const ports = currentPortCount();
			presetBtns.forEach(b => b.setAttribute('aria-pressed', String(Number(b.dataset.ports) === ports)));
			let linkCount = 0;
			const usedSet = new Set();
			for (const pset of selectedPorts.values()) {
				linkCount += onlyLinkedCheck.checked ? pset.size : Math.max(1, pset.size);
				for (const num of pset) usedSet.add(num);
			}
			const base = ports > 0
				? _('Ports: %d/%d').format(usedSet.size, ports) + ' · ' + _('%d linked').format(linkCount)
				: _('Linked: %d').format(linkCount);
			const mode = onlyLinkedCheck.checked
				? _('Connected devices only')
				: _('All subnet devices');
			swSummary.textContent = base + ' — ' + mode;
			syncPortPickerOptions();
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
		onlyLinkedCheck.addEventListener('change', syncSwitchUi);
		select.addEventListener('change', syncSwitchUi);

		const knownTargets = new Set();
		const addGroup = (title, entries) => {
			if (!entries.length) return;
			const groupEl = E('div', { 'class': 'nt-link-group' }, [textEl('div', { 'class': 'nt-link-group-title' }, title)]);
			const rows = [];
			for (const entry of entries) {
				knownTargets.add(entry.value);
				const cb = E('input', { type: 'checkbox', value: entry.value });
				cb.checked = selectedPorts.has(entry.value);
				const portSel = E('select', {
					'class': 'nt-port-pick nt-port-add',
					'aria-label': _('Port') + ' · ' + entry.label
				});
				const chips = E('div', { 'class': 'nt-port-chips' });
				portSel.addEventListener('change', () => {
					const pv = parseInt(portSel.value, 10);
					if (selectedPorts.has(entry.value) && Number.isInteger(pv) && pv > 0)
						selectedPorts.get(entry.value).add(pv);
					syncSwitchUi();
				});
				cb.addEventListener('change', () => {
					if (cb.checked) {
						if (!selectedPorts.has(entry.value))
							selectedPorts.set(entry.value, new Set());
					} else {
						selectedPorts.delete(entry.value);
					}
					syncSwitchUi();
				});
				portPickers.push({ value: entry.value, control: portSel, chips });
				const opt = E('label', { 'class': 'nt-link-opt' }, [cb, textEl('span', {}, entry.label)]);
				const rightCtrl = E('div', { 'class': 'nt-port-multi' }, [chips, portSel]);
				const rowEl = E('div', { 'class': 'nt-link-row nt-link-row-multi' }, [opt, rightCtrl]);
				rows.push({ el: rowEl, search: entry.search });
				groupEl.appendChild(rowEl);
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

		const hostEntries = Array.from(this.model.groupsById ? this.model.groupsById.values() : []).map(grp => {
			const lbl = [grp.name, grp.kind && kindLabel(grp.kind), _('%d devices').format((grp.members || []).length)].filter(Boolean).join(' · ');
			return { value: 'group:' + grp.id, label: lbl, search: lbl.toLowerCase() };
		});
		addGroup(_('Physical hosts'), hostEntries);

		const rpMap = this.model.routerPortByMac || new Map();
		const routerPortEntries = Array.from(rpMap.values())
			.filter(rp => rp.mac !== d.mac.toLowerCase())
			.map(rp => {
				const devRec = this.model.allDevices && this.model.allDevices.get(rp.mac);
				const alias = devRec && devRec.alias ? devRec.alias : null;
				const ipStr = rp.ips && rp.ips.length ? rp.ips.slice(0, 2).join(', ') : '';
				const ifacePart = rp.interface + (rp.device && rp.device !== rp.interface ? ' (' + rp.device + ')' : '');
				const lbl = [rp.hostname, ifacePart, alias, ipStr, rp.is_wan ? 'WAN' : null, rp.mac].filter(Boolean).join(' · ');
				return { value: 'dev:' + rp.mac, label: lbl, search: lbl.toLowerCase() };
			});
		addGroup(_('Router ports'), routerPortEntries);

		const apEntries = (this.snapshot && this.snapshot.access_points || []).map(ap => {
			const lbl = [ap.name, ap.model, ap.ip].filter(Boolean).join(' · ');
			return { value: 'ap:' + ap.id, label: lbl, search: (lbl + ' ' + (ap.mac || '')).toLowerCase() };
		});
		addGroup(_('Access points'), apEntries);

		const infraRank = k => ['switch', 'router', 'ap', 'server', 'nas', 'ups', 'kvm', 'printer', 'camera'].includes(k) ? 0 : 1;
		const allDevSource = this.model.allDevices || this.model.devices;
		const devEntries = Array.from(allDevSource.values())
			.filter(other => other.mac !== d.mac && !rpMap.has(other.mac.toLowerCase()))
			.sort((a, b) => {
				const wa = this.model.uplinkOnly && this.model.uplinkOnly.has(a.mac) ? 2 : infraRank(a.kind || a.inferred_kind);
				const wb = this.model.uplinkOnly && this.model.uplinkOnly.has(b.mac) ? 2 : infraRank(b.kind || b.inferred_kind);
				if (wa !== wb) return wa - wb;
				const na = a.alias || a.hostname || a.mac, nb = b.alias || b.hostname || b.mac;
				return na.localeCompare(nb) || a.mac.localeCompare(b.mac);
			})
			.map(other => {
				const name = other.alias || other.hostname || other.mac;
				const ip = (other.addresses || []).map(a => a.ip).find(x => !x.startsWith('fe80:')) || '';
				const k = other.kind || other.inferred_kind;
				const isWan = this.model.uplinkOnly && this.model.uplinkOnly.has(other.mac);
				const grp = other.group_id && this.model.groupsById ? this.model.groupsById.get(other.group_id) : null;
				const lbl = [name, grp && '[' + grp.name + ']', isWan ? 'WAN' : null, k && kindLabel(k), ip, other.mac].filter(Boolean).join(' · ');
				return { value: 'dev:' + other.mac, label: lbl, search: lbl.toLowerCase() };
			});
		addGroup(_('Devices'), devEntries);

		const orphanEntries = Array.from(selectedPorts.keys())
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

		const onlyLinkedLabel = E('label', { 'class': 'nt-sw-sealed' }, [
			onlyLinkedCheck,
			textEl('span', {}, _('Show only connected devices in diagram view'))
		]);
		switchBox.append(
			textEl('label', { for: 'nt-sw-ports' }, _('Switch ports')),
			presetRow,
			onlyLinkedLabel,
			swSummary,
			textEl('label', {}, _('Connected nodes and switch ports')),
			linkSearch,
			linkList,
			textEl('div', { 'class': 'nt-switch-hint' }, _('Multiple devices or physical hosts can share the same switch port. Subnets are inferred automatically.'))
		);

		if (this.writable) {
			body.append(textEl('label', { for: 'nt-name' }, _('Display alias')), input,
				textEl('label', { for: 'nt-kind' }, _('Device type')), select);
			if (this.model.groupsById && this.model.groupsById.size > 0)
				body.append(textEl('label', { for: 'nt-group' }, _('Physical host')), groupSelect);
			body.append(switchBox);
			actions.append(confirm, save);
			syncSwitchUi();
		}
		this.dialog = {
			type: 'device',
			mac, input, select, groupSelect, info, warning, close, save, confirm,
			portsInput, onlyLinkedCheck, selectedPorts, syncSwitchUi, original: d
		};
		this.refreshDialog();
		ui.showModal(textEl('span', {}, this.writable ? _('Edit device') : _('Details')), [body, actions]);
		if (this.writable) input.focus();
	},

	refreshDialog: function () {
		const state = this.dialog;
		if (!state || state.type !== 'device') return;
		const d = this.model.devices.get(state.mac);
		const sameLinks = d && JSON.stringify(d.links || []) === JSON.stringify(state.original.links || []);
		const conflict = !d || d.alias !== state.original.alias || d.kind !== state.original.kind ||
			!sameLinks || (d.switch_ports || 0) !== (state.original.switch_ports || 0) ||
			!!(d.switch_only_linked || d.switch_sealed) !== !!(state.original.switch_only_linked || state.original.switch_sealed) ||
			(d.group_id || '') !== (state.original.group_id || '');
		state.warning.textContent = conflict ? _('Device changed or disappeared. Reopen to edit.') : '';
		state.save.disabled = conflict;
		state.confirm.hidden = conflict || !d.inferred_kind || !!d.kind || !kinds.has(d.inferred_kind);
		if (d) state.info.replaceChildren(details.deviceInfo(d, kindLabel, formatEpoch));
	},

	saveDevice: async function (automatic) {
		const state = this.dialog;
		if (!state || state.type !== 'device' || this.busy || !this.writable || state.save.disabled) return;
		const d = this.model.devices.get(state.mac);
		const name = state.input.value.trim();
		const kind = automatic ? d.inferred_kind : state.select.value;
		if (Array.from(name).length > 40 || /[\x00-\x1f\x7f-\x9f]/.test(name)) {
			state.warning.textContent = _('Use up to 40 characters without control characters.');
			return;
		}
		const effKind = kind || d.inferred_kind || '';
		let linksArg, portsArg, onlyLinkedArg;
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
			const expanded = [];
			for (const [base, pset] of state.selectedPorts.entries()) {
				const nums = Array.from(pset).sort((a, b) => a - b);
				if (!nums.length) expanded.push(base);
				else for (const num of nums) expanded.push(base + '@p' + num);
			}
			linksArg = Array.from(new Set(expanded)).sort();
			portsArg = ports;
			onlyLinkedArg = !!state.onlyLinkedCheck.checked;
		} else if ((d.links && d.links.length) || d.switch_ports || d.switch_only_linked || d.switch_sealed) {
			linksArg = [];
			portsArg = 0;
			onlyLinkedArg = false;
		}
		const oldGid = d.group_id || '';
		const newGid = state.groupSelect && state.groupSelect.isConnected ? state.groupSelect.value : oldGid;
		this.busy = true;
		++this.generation;
		try {
			const result = linksArg !== undefined
				? await callSetAlias(state.mac, name, kind, linksArg, portsArg, onlyLinkedArg)
				: await callSetAlias(state.mac, name, kind);
			if (!result.ok || result.mac !== state.mac) throw new Error(_('Request failed'));
			if (newGid !== oldGid) {
				if (newGid) {
					const targetGrp = this.model.groupsById.get(newGid);
					if (targetGrp) {
						const members = Array.from(new Set([...(targetGrp.members || []), state.mac]));
						const gr = await callSetGroup(targetGrp.id, targetGrp.name, targetGrp.kind || '', targetGrp.primary_mac || '', members, false);
						if (!gr.ok) throw new Error(_('Request failed'));
					}
				} else if (oldGid) {
					const oldGrp = this.model.groupsById.get(oldGid);
					if (oldGrp) {
						const members = (oldGrp.members || []).filter(m => m.toLowerCase() !== state.mac.toLowerCase());
						const primary = oldGrp.primary_mac && oldGrp.primary_mac.toLowerCase() === state.mac.toLowerCase() ? '' : (oldGrp.primary_mac || '');
						const gr = await callSetGroup(oldGrp.id, oldGrp.name, oldGrp.kind || '', primary, members, members.length === 0);
						if (!gr.ok) throw new Error(_('Request failed'));
					}
				}
			}
			this.busy = false;
			state.close();
			await this.reload(true);
		} catch (err) {
			state.warning.textContent = _('Save failed: %s').format(err && err.message ? err.message : String(err));
		} finally {
			this.busy = false;
		}
	},

	openGroupsModal: function () {
		if (!this.model) return;
		const close = () => {
			if (this.busy) return;
			ui.hideModal();
			this.dialog = null;
		};
		const listEl = E('div', { 'class': 'nt-groups-mgr' });
		const groups = Array.from(this.model.groupsById ? this.model.groupsById.values() : []);
		if (!groups.length) {
			listEl.appendChild(textEl('p', { 'class': 'ntopo-empty' }, _('No physical hosts configured yet. Group virtual machines or multi-NIC interfaces under one physical device.')));
		} else {
			for (const grp of groups) {
				const rowActions = [];
				if (this.writable) {
					rowActions.push(button(_('Edit'), () => this.openGroupEditor(grp.id), 'btn ntopo-dev-btn'));
					rowActions.push(button(_('Delete'), () => this.deleteGroup(grp.id, grp.name), 'btn ntopo-dev-btn'));
				}
				const info = E('div', {}, [
					textEl('strong', {}, grp.name),
					textEl('div', { 'class': 'ntopo-dev-meta' }, [
						grp.kind ? kindLabel(grp.kind) : _('Physical host'),
						_('%d devices').format((grp.members || []).length)
					].join(' · '))
				]);
				listEl.appendChild(E('div', { 'class': 'nt-group-row' }, [info, E('div', { 'class': 'ntopo-dev-actions' }, rowActions)]));
			}
		}
		const actions = [button(_('Close'), close)];
		if (this.writable)
			actions.push(button(_('Add physical host'), () => this.openGroupEditor(null), 'btn cbi-button-action important'));
		this.dialog = { type: 'groups', close };
		ui.showModal(textEl('span', {}, _('Physical hosts')), [listEl, E('div', { 'class': 'right' }, actions)]);
	},

	deleteGroup: async function (id, name) {
		if (!this.writable || this.busy) return;
		this.busy = true;
		++this.generation;
		try {
			const res = await callSetGroup(id, '', '', '', [], true);
			if (!res.ok) throw new Error(_('Request failed'));
			this.busy = false;
			ui.hideModal();
			this.dialog = null;
			await this.reload(true);
			this.openGroupsModal();
		} catch (err) {
			failure(new Error(_('Delete failed: %s').format(name) + ' · ' + (err && err.message ? err.message : String(err))));
		} finally {
			this.busy = false;
		}
	},

	openGroupEditor: function (groupId, trigger) {
		if (!this.writable || !this.model) return;
		const existing = groupId && this.model.groupsById ? this.model.groupsById.get(groupId) : null;
		const nameInput = E('input', { id: 'nt-grp-name', type: 'text', value: existing ? existing.name : '', placeholder: 'Proxmox-01' });
		const kindSelect = E('select', { id: 'nt-grp-kind' }, DEVICE_KINDS.map(pair => option(pair[0], pair[1])));
		kindSelect.value = existing ? (existing.kind || 'server') : 'server';
		const primarySelect = E('select', { id: 'nt-grp-primary' });
		const warning = E('p', { role: 'status' });
		const memberSearch = E('input', {
			type: 'search',
			'class': 'nt-link-search',
			placeholder: _('Filter devices...'),
			'aria-label': _('Filter devices...')
		});
		const memberList = E('div', { 'class': 'nt-link-list' });
		const selected = new Set((existing ? existing.members : []).map(m => String(m).toLowerCase()));
		let primaryVal = existing && existing.primary_mac ? existing.primary_mac.toLowerCase() : '';

		const allDevs = this.model.allDevices || this.model.devices;
		const rpMap = this.model.routerPortByMac || new Map();

		const labelForMac = mac => {
			const m = String(mac).toLowerCase();
			const rp = rpMap.get(m);
			const d = allDevs.get(m);
			if (rp) {
				const ifacePart = rp.interface + (rp.device && rp.device !== rp.interface ? ' (' + rp.device + ')' : '');
				const alias = d && d.alias ? d.alias : null;
				const ips = rp.ips && rp.ips.length ? rp.ips.slice(0, 2).join(', ') : '';
				return [rp.hostname, ifacePart, alias, ips, rp.is_wan ? 'WAN' : null, m].filter(Boolean).join(' · ');
			}
			if (d) {
				const ip = (d.addresses || []).map(a => a.ip).find(x => !x.startsWith('fe80:')) || '';
				const isWan = this.model.uplinkOnly && this.model.uplinkOnly.has(d.mac);
				return [d.alias || d.hostname || m, isWan ? 'WAN' : null, ip, m].filter(Boolean).join(' · ');
			}
			return m;
		};

		const syncPrimary = () => {
			if (primaryVal && !selected.has(primaryVal)) primaryVal = '';
			const opts = [option('', _('None (auto)'))];
			for (const mac of Array.from(selected).sort())
				opts.push(option(mac, labelForMac(mac)));
			primarySelect.replaceChildren(...opts);
			primarySelect.value = primaryVal;
		};
		primarySelect.addEventListener('change', () => { primaryVal = primarySelect.value; });

		const groupBlocks = [];
		const addedMacs = new Set();
		const addMemberGroup = (title, macList) => {
			const clean = macList.filter(m => !addedMacs.has(m));
			if (!clean.length) return;
			const blockEl = E('div', { 'class': 'nt-link-group' }, [textEl('div', { 'class': 'nt-link-group-title' }, title)]);
			const rows = [];
			clean.sort((a, b) => {
				const sa = selected.has(a) ? 0 : 1, sb = selected.has(b) ? 0 : 1;
				if (sa !== sb) return sa - sb;
				return labelForMac(a).localeCompare(labelForMac(b));
			});
			for (const mac of clean) {
				addedMacs.add(mac);
				const otherGrp = this.model.groupByMac ? this.model.groupByMac.get(mac) : null;
				const otherNote = otherGrp && otherGrp.id !== groupId ? ' · [' + otherGrp.name + ']' : '';
				const lbl = labelForMac(mac) + otherNote;
				const cb = E('input', { type: 'checkbox', value: mac });
				cb.checked = selected.has(mac);
				cb.addEventListener('change', () => {
					if (cb.checked) selected.add(mac);
					else selected.delete(mac);
					syncPrimary();
				});
				const opt = E('label', { 'class': 'nt-link-opt' }, [cb, textEl('span', {}, lbl)]);
				rows.push({ el: opt, search: lbl.toLowerCase() });
				blockEl.appendChild(opt);
			}
			groupBlocks.push({ blockEl, rows });
			memberList.appendChild(blockEl);
		};

		addMemberGroup(_('Router ports'), Array.from(rpMap.keys()));
		addMemberGroup(_('Devices'), Array.from(this.model.devices.keys()).map(m => m.toLowerCase()));
		addMemberGroup(_('WAN devices'), Array.from(this.model.uplinkOnly || []).map(m => m.toLowerCase()));
		addMemberGroup(_('Saved (offline)'), Array.from(selected));

		memberSearch.addEventListener('input', () => {
			const q = memberSearch.value.trim().toLowerCase();
			for (const g of groupBlocks) {
				let any = false;
				for (const r of g.rows) {
					const show = !q || r.search.includes(q);
					r.el.hidden = !show;
					if (show) any = true;
				}
				g.blockEl.hidden = !any;
			}
		});
		syncPrimary();

		const close = () => {
			if (this.busy) return;
			ui.hideModal();
			this.dialog = null;
			if (trigger && trigger.isConnected) trigger.focus({ preventScroll: true });
		};
		const save = async () => {
			if (this.busy) return;
			const name = nameInput.value.trim();
			if (!name || Array.from(name).length > 40 || /[\x00-\x1f\x7f-\x9f]/.test(name)) {
				warning.textContent = _('Enter a name up to 40 characters without control characters.');
				return;
			}
			const members = Array.from(selected).sort();
			if (!members.length) {
				warning.textContent = _('Select at least one device.');
				return;
			}
			this.busy = true;
			++this.generation;
			try {
				const res = await callSetGroup(existing ? existing.id : '', name, kindSelect.value, primarySelect.value, members, false);
				if (!res.ok) throw new Error(_('Request failed'));
				this.busy = false;
				close();
				await this.reload(true);
			} catch (err) {
				warning.textContent = _('Save failed: %s').format(err && err.message ? err.message : String(err));
			} finally {
				this.busy = false;
			}
		};

		const body = E('div', { 'class': 'ntopo-modal-grid' }, [
			warning,
			textEl('label', { for: 'nt-grp-name' }, _('Host name')), nameInput,
			textEl('label', { for: 'nt-grp-kind' }, _('Device type')), kindSelect,
			textEl('label', { for: 'nt-grp-primary' }, _('Primary (physical) device')), primarySelect,
			textEl('label', {}, _('Devices belonging to this physical host')),
			memberSearch,
			memberList
		]);
		const btns = [button(_('Cancel'), close)];
		if (existing)
			btns.push(button(_('Delete'), () => this.deleteGroup(existing.id, existing.name), 'btn'));
		btns.push(button(_('Save'), save, 'btn cbi-button-action important'));
		this.dialog = { type: 'group-edit', close };
		ui.showModal(textEl('span', {}, existing ? _('Edit physical host') : _('Add physical host')), [body, E('div', { 'class': 'right' }, btns)]);
		nameInput.focus();
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

'use strict';
'require view';
'require rpc';
'require poll';
'require ui';
'require dom';

/* SPDX-License-Identifier: Apache-2.0 */

var SVG_NS = 'http://www.w3.org/2000/svg';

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
	expect: {}
});

var callGet = rpc.declare({
	object: 'network-topology',
	method: 'get',
	params: ['since'],
	expect: {}
});

var callRefresh = rpc.declare({
	object: 'network-topology',
	method: 'refresh',
	expect: {}
});

var callSetAlias = rpc.declare({
	object: 'network-topology',
	method: 'set_alias',
	params: ['mac', 'name', 'kind'],
	expect: {}
});

var callAck = rpc.declare({
	object: 'network-topology',
	method: 'ack',
	params: ['macs'],
	expect: {}
});

function textEl(tag, attrs, text) {
	var el = E(tag, attrs || {});
	if (text !== undefined && text !== null) {
		el.textContent = String(text);
	}
	return el;
}

function svgEl(tag, attrs, text) {
	var el = document.createElementNS(SVG_NS, tag);
	if (attrs) {
		Object.keys(attrs).forEach(function (k) {
			if (attrs[k] !== null && attrs[k] !== undefined) {
				el.setAttribute(k, String(attrs[k]));
			}
		});
	}
	if (text !== undefined && text !== null) {
		el.textContent = String(text);
	}
	return el;
}

function truncText(s, maxLen) {
	var str = String(s || '');
	if (str.length <= maxLen) {
		return str;
	}
	return str.slice(0, Math.max(1, maxLen - 1)) + '\u2026';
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

function buildTopologySvg(snap) {
	var uplinks = Array.isArray(snap.uplinks) ? snap.uplinks : [];
	var nodes = Array.isArray(snap.nodes) ? snap.nodes : [];
	var segments = (Array.isArray(snap.segments) ? snap.segments : []).filter(function (s) {
		return !s.is_wan;
	});
	var devices = Array.isArray(snap.devices) ? snap.devices : [];
	var aps = Array.isArray(snap.access_points) ? snap.access_points : [];
	var wgList = Array.isArray(snap.wireguard) ? snap.wireguard : [];
	var lldpList = Array.isArray(snap.lldp_neighbors) ? snap.lldp_neighbors : [];

	// Group LAN segments by Linux device so multi-subnet bridges stay in one visual box.
	var segGroups = [];
	var byDev = {};
	segments.forEach(function (seg) {
		var key = seg.device || seg.interface || seg.id;
		if (!byDev[key]) {
			byDev[key] = {
				key: key,
				device: seg.device || key,
				iface: seg.interface || '',
				link_kind: seg.link_kind || '',
				vlan_id: seg.vlan_id,
				parent_device: seg.parent_device,
				bridge_ports: seg.bridge_ports || [],
				bond_slaves: seg.bond_slaves || [],
				cidrs: [],
				segIds: {}
			};
			segGroups.push(byDev[key]);
		}
		byDev[key].cidrs.push(seg.cidr);
		byDev[key].segIds[seg.id] = true;
	});

	// Count devices per segment group.
	segGroups.forEach(function (g) {
		var seenMacs = {};
		devices.forEach(function (d) {
			var addrs = Array.isArray(d.addresses) ? d.addresses : [];
			for (var i = 0; i < addrs.length; i++) {
				if (addrs[i].segment_id && g.segIds[addrs[i].segment_id]) {
					seenMacs[d.mac] = true;
					break;
				}
			}
		});
		g.deviceCount = Object.keys(seenMacs).length;
	});

	var rightBoxes = [];
	segGroups.forEach(function (g) {
		var sub1 = g.cidrs.slice(0, 2).join(', ') + (g.cidrs.length > 2 ? ' (+' + (g.cidrs.length - 2) + ')' : '');
		var extra = [];
		if (g.vlan_id !== null && g.vlan_id !== undefined) {
			extra.push('VLAN ' + g.vlan_id);
		}
		if (g.parent_device) {
			extra.push(g.parent_device);
		}
		if (g.bridge_ports.length > 0) {
			extra.push(_('ports: %s').format(g.bridge_ports.slice(0, 4).join(', ')));
		}
		if (g.bond_slaves.length > 0) {
			extra.push(_('bond: %s').format(g.bond_slaves.slice(0, 4).join(', ')));
		}
		extra.push(_('%d devices').format(g.deviceCount));
		rightBoxes.push({
			kind: 'segment',
			title: g.iface ? (g.iface + ' \u00b7 ' + g.device) : g.device,
			lines: [sub1, extra.join(' \u00b7 ')],
			hot: false
		});
	});

	if (aps.length > 0) {
		var apLines = aps.slice(0, 3).map(function (ap) {
			var parts = [ap.name];
			if (ap.model) parts.push(ap.model);
			parts.push(_('%d Wi-Fi').format(ap.client_count || 0));
			return parts.join(' \u00b7 ');
		});
		if (aps.length > 3) {
			apLines.push(_('+%d more access points').format(aps.length - 3));
		}
		rightBoxes.push({
			kind: 'ap',
			title: _('Access points (%d)').format(aps.length),
			lines: apLines,
			hot: false
		});
	}

	if (wgList.length > 0) {
		var wgLines = wgList.slice(0, 3).map(function (wg) {
			var peers = Array.isArray(wg.peers) ? wg.peers : [];
			var activeCount = peers.filter(function (p) { return p.active; }).length;
			var names = peers.slice(0, 2).map(function (p) {
				return p.description || p.public_key_prefix || 'peer';
			}).join(', ');
			return wg.interface + ': ' + _('%d/%d active').format(activeCount, peers.length) + (names ? ' (' + names + ')' : '');
		});
		rightBoxes.push({
			kind: 'wg',
			title: _('WireGuard (%d)').format(wgList.length),
			lines: wgLines,
			hot: false
		});
	}

	if (lldpList.length > 0) {
		var lldpLines = lldpList.slice(0, 3).map(function (n) {
			return (n.local_interface || '?') + ' \u2192 ' + (n.sys_name || n.chassis_id) + ' (' + n.port_id + ')';
		});
		rightBoxes.push({
			kind: 'lldp',
			title: _('LLDP neighbors (%d)').format(lldpList.length),
			lines: lldpLines,
			hot: false
		});
	}

	if (rightBoxes.length === 0) {
		rightBoxes.push({
			kind: 'segment',
			title: _('Local segments'),
			lines: [_('No non-WAN segments detected yet')],
			hot: false
		});
	}

	var uplinkCount = Math.max(1, uplinks.length);
	var nodeCount = Math.max(1, nodes.length);
	var rightCount = rightBoxes.length;

	var boxGap = 18;
	var rightH = 74;
	var rightTotalH = rightCount * rightH + (rightCount - 1) * boxGap;
	var uplinkH = 74;
	var uplinkTotalH = uplinkCount * uplinkH + (uplinkCount - 1) * boxGap;
	var nodeH = 128;
	var nodeTotalH = nodeCount * nodeH + (nodeCount - 1) * 44;

	var svgH = Math.max(280, rightTotalH + 60, uplinkTotalH + 60, nodeTotalH + 60);
	var svgW = 1120;

	var ariaSummary = _('Network topology diagram: %d uplinks, %d router nodes, %d LAN segments, %d access points, %d WireGuard interfaces, %d devices.')
		.format(uplinks.length, nodes.length, segments.length, aps.length, wgList.length, devices.length);

	var svg = svgEl('svg', {
		'class': 'ntopo-svg',
		viewBox: '0 0 ' + svgW + ' ' + svgH,
		role: 'img',
		'aria-label': ariaSummary
	});

	var defs = svgEl('defs');
	var marker = svgEl('marker', {
		id: 'nt-arrow',
		viewBox: '0 0 10 10',
		refX: '9',
		refY: '5',
		markerWidth: '6',
		markerHeight: '6',
		orient: 'auto-start-reverse'
	});
	marker.appendChild(svgEl('path', { d: 'M0 0L10 5L0 10z', fill: 'currentColor' }));
	defs.appendChild(marker);
	svg.appendChild(defs);

	var edgesGroup = svgEl('g');
	var boxesGroup = svgEl('g');
	svg.appendChild(edgesGroup);
	svg.appendChild(boxesGroup);

	// Column 1: Internet pill.
	var inetX = 16, inetW = 116, inetH = 68;
	var inetY = Math.round((svgH - inetH) / 2);
	boxesGroup.appendChild(svgEl('rect', {
		'class': 'nt-box',
		x: inetX, y: inetY, width: inetW, height: inetH, rx: 34
	}));
	boxesGroup.appendChild(svgEl('text', {
		'class': 'nt-title',
		x: inetX + inetW / 2, y: inetY + 39, 'text-anchor': 'middle'
	}, _('Internet')));

	// Column 2: Uplinks.
	var upX = 190, upW = 205;
	var upStartY = Math.round((svgH - uplinkTotalH) / 2);
	var uplinkCenters = [];
	var displayUplinks = uplinks.length > 0 ? uplinks : [{
		interface: 'wan', proto: _('none'), up: false, gateway_v4: null, mwan3_status: null
	}];
	displayUplinks.forEach(function (u, idx) {
		var y = upStartY + idx * (uplinkH + boxGap);
		var cy = y + uplinkH / 2;
		uplinkCenters.push({ xRight: upX + upW, y: cy, active: !!(u.up && u.mwan3_status !== 'offline') });
		var cls = u.mwan3_status === 'offline' ? 'nt-box-warn' : (u.up ? 'nt-box-ok' : 'nt-box');
		boxesGroup.appendChild(svgEl('rect', {
			'class': cls, x: upX, y: y, width: upW, height: uplinkH, rx: 10
		}));
		boxesGroup.appendChild(svgEl('text', {
			'class': 'nt-title', x: upX + 12, y: y + 24
		}, truncText(u.interface + (u.device ? ' (' + u.device + ')' : ''), 24)));
		var stLine = u.mwan3_status
			? ('mwan3: ' + u.mwan3_status + (u.metric !== null && u.metric !== undefined ? ' \u00b7 m' + u.metric : ''))
			: ((u.proto || 'wan') + (u.up ? ' \u00b7 ' + _('up') : ' \u00b7 ' + _('down')));
		boxesGroup.appendChild(svgEl('text', {
			'class': 'nt-sub', x: upX + 12, y: y + 43
		}, truncText(stLine, 28)));
		var gwLine = u.gateway_v4 || u.gateway_v6 || _('no gateway');
		boxesGroup.appendChild(svgEl('text', {
			'class': 'nt-sub', x: upX + 12, y: y + 60
		}, truncText('GW: ' + gwLine, 28)));

		edgesGroup.appendChild(svgEl('path', {
			'class': u.up ? 'nt-edge' : 'nt-edge-dashed',
			d: 'M' + (inetX + inetW) + ' ' + (inetY + inetH / 2) +
				' C' + (inetX + inetW + 24) + ' ' + (inetY + inetH / 2) +
				' ' + (upX - 24) + ' ' + cy + ' ' + upX + ' ' + cy
		}));
	});

	// Column 3: Router / HA nodes.
	var nodeX = 468, nodeW = 240;
	var nodeStartY = Math.round((svgH - nodeTotalH) / 2);
	var nodeCenters = [];
	var displayNodes = nodes.length > 0 ? nodes : [{
		id: 'self', hostname: 'router', role: 'standalone', is_local: true, online: true, addresses: [], vips: []
	}];
	displayNodes.forEach(function (n, idx) {
		var y = nodeStartY + idx * (nodeH + 44);
		var cy = y + nodeH / 2;
		var isPrimary = n.role === 'master' || (n.is_local && n.role === 'standalone');
		nodeCenters.push({ xLeft: nodeX, xRight: nodeX + nodeW, y: cy, yTop: y, yBot: y + nodeH, primary: isPrimary });
		boxesGroup.appendChild(svgEl('rect', {
			'class': isPrimary ? 'nt-box-hot' : 'nt-box',
			x: nodeX, y: y, width: nodeW, height: nodeH, rx: 12
		}));
		boxesGroup.appendChild(svgEl('text', {
			'class': 'nt-title', x: nodeX + 14, y: y + 26
		}, truncText((n.hostname || n.id) + ' \u00b7 ' + roleLabel(n.role), 27)));
		var addrs = Array.isArray(n.addresses) ? n.addresses.filter(function (a) { return a.indexOf('fe80:') !== 0; }) : [];
		var vips = Array.isArray(n.vips) ? n.vips : [];
		boxesGroup.appendChild(svgEl('text', {
			'class': 'nt-sub', x: nodeX + 14, y: y + 48
		}, truncText(_('IP: %s').format(addrs.slice(0, 2).join(', ') || '-'), 31)));
		if (addrs.length > 2) {
			boxesGroup.appendChild(svgEl('text', {
				'class': 'nt-sub', x: nodeX + 14, y: y + 66
			}, truncText(addrs.slice(2, 4).join(', '), 31)));
		}
		if (vips.length > 0) {
			boxesGroup.appendChild(svgEl('text', {
				'class': 'nt-sub', x: nodeX + 14, y: y + 88
			}, truncText('VIP: ' + vips.slice(0, 3).join(', '), 31)));
		}
		boxesGroup.appendChild(svgEl('text', {
			'class': 'nt-sub', x: nodeX + 14, y: y + 110
		}, n.is_local ? _('Local router') : (n.online ? _('HA peer (online)') : _('HA peer (offline)'))));
	});

	// Connect uplinks -> router nodes.
	uplinkCenters.forEach(function (uc) {
		nodeCenters.forEach(function (nc) {
			var cls = (uc.active && nc.primary) ? 'nt-edge-active' : 'nt-edge-dashed';
			edgesGroup.appendChild(svgEl('path', {
				'class': cls,
				'marker-end': (uc.active && nc.primary) ? 'url(#nt-arrow)' : null,
				d: 'M' + uc.xRight + ' ' + uc.y +
					' C' + (uc.xRight + 32) + ' ' + uc.y +
					' ' + (nc.xLeft - 32) + ' ' + nc.y + ' ' + nc.xLeft + ' ' + nc.y
			}));
		});
	});

	// HA sync edge between primary and backup nodes.
	if (nodeCenters.length >= 2) {
		var midX = nodeX + nodeW / 2;
		edgesGroup.appendChild(svgEl('path', {
			'class': 'nt-edge',
			d: 'M' + midX + ' ' + nodeCenters[0].yBot + ' L' + midX + ' ' + nodeCenters[1].yTop
		}));
		boxesGroup.appendChild(svgEl('text', {
			'class': 'nt-sub',
			x: midX + 8,
			y: Math.round((nodeCenters[0].yBot + nodeCenters[1].yTop) / 2) + 4
		}, _('HA VRRP / sync')));
	}

	// Column 4: Segments, APs, WireGuard, LLDP.
	var rX = 782, rW = 322;
	var rStartY = Math.round((svgH - rightTotalH) / 2);
	rightBoxes.forEach(function (box, idx) {
		var y = rStartY + idx * (rightH + boxGap);
		var cy = y + rightH / 2;
		boxesGroup.appendChild(svgEl('rect', {
			'class': 'nt-box', x: rX, y: y, width: rW, height: rightH, rx: 10
		}));
		boxesGroup.appendChild(svgEl('text', {
			'class': 'nt-title', x: rX + 12, y: y + 24
		}, truncText(box.title, 36)));
		box.lines.slice(0, 2).forEach(function (line, li) {
			boxesGroup.appendChild(svgEl('text', {
				'class': 'nt-sub', x: rX + 12, y: y + 44 + li * 17
			}, truncText(line, 44)));
		});

		nodeCenters.forEach(function (nc) {
			var cls = nc.primary ? 'nt-edge-active' : 'nt-edge-dashed';
			edgesGroup.appendChild(svgEl('path', {
				'class': cls,
				'marker-end': nc.primary ? 'url(#nt-arrow)' : null,
				d: 'M' + nc.xRight + ' ' + nc.y +
					' C' + (nc.xRight + 32) + ' ' + nc.y +
					' ' + (rX - 32) + ' ' + cy + ' ' + rX + ' ' + cy
			}));
		});
	});

	return svg;
}

return view.extend({
	currentVersion: 0,
	snapshot: null,
	statusData: null,
	searchQuery: '',
	selectedSegment: 'all',
	rootEl: null,
	pollFn: null,

	load: function () {
		return Promise.all([
			callStatus().catch(function () { return {}; }),
			callGet(0).catch(function () { return {}; })
		]);
	},

	render: function (data) {
		var self = this;
		this.statusData = data[0] || {};
		this.snapshot = data[1] || {};
		this.currentVersion = this.snapshot.version || this.statusData.version || 0;

		var cssHref = L.resource('network-topology/topology.css');
		if (!document.querySelector('link[href="' + cssHref + '"]')) {
			document.head.appendChild(E('link', { rel: 'stylesheet', href: cssHref }));
		}

		this.rootEl = E('div', { 'class': 'ntopo-root' });
		this.renderContent();

		// Poll `get {since}` every 10s ONLY when the browser tab is visible;
		// when `unchanged: true`, skip DOM re-rendering completely.
		this.pollFn = function () {
			if (document.visibilityState && document.visibilityState !== 'visible') {
				return Promise.resolve();
			}
			return Promise.all([
				callStatus().catch(function () { return null; }),
				callGet(self.currentVersion).catch(function () { return null; })
			]).then(function (res) {
				var st = res[0];
				var snap = res[1];
				var statusChanged = false;
				if (st && st.schema_version) {
					var prevCooldown = self.statusData ? self.statusData.refresh_cooldown_sec : null;
					var prevScan = self.statusData ? self.statusData.scan_state : null;
					self.statusData = st;
					if (prevCooldown !== st.refresh_cooldown_sec || prevScan !== st.scan_state) {
						statusChanged = true;
					}
				}
				if (snap && snap.unchanged === false && snap.version) {
					self.snapshot = snap;
					self.currentVersion = snap.version;
					self.renderContent();
				} else if (statusChanged) {
					self.updateRefreshButton();
				}
			});
		};
		poll.add(this.pollFn, 10);

		return this.rootEl;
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

	ackDevices: function (macs) {
		var self = this;
		if (!macs || macs.length === 0) {
			return Promise.resolve();
		}
		return callAck(macs.slice(0, 256)).then(function () {
			return callGet(0).then(function (snap) {
				if (snap && snap.version) {
					self.snapshot = snap;
					self.currentVersion = snap.version;
					self.renderContent();
				}
			});
		}).catch(function (err) {
			ui.addNotification(null, textEl('p', {}, _('Acknowledge failed: %s').format(err && err.message ? err.message : String(err))), 'error');
		});
	},

	openDeviceModal: function (dev) {
		var self = this;
		var nameInput = E('input', {
			type: 'text',
			maxlength: '40',
			value: dev.alias || '',
			placeholder: dev.hostname || _('Custom device name (max 40 chars)')
		});
		var kindSelect = E('select', {}, DEVICE_KINDS.map(function (item) {
			var attrs = { value: item[0] };
			if ((dev.kind || '') === item[0]) {
				attrs.selected = 'selected';
			}
			return textEl('option', attrs, item[1]);
		}));

		var infoRows = [
			textEl('div', { 'class': 'ntopo-dev-meta' }, _('MAC: %s').format(dev.mac) +
				(dev.locally_administered ? (' (' + _('Random / locally administered MAC') + ')') :
					(dev.vendor ? (' \u00b7 ' + dev.vendor) : ''))),
			textEl('div', { 'class': 'ntopo-dev-meta' }, _('Hostname: %s').format(dev.hostname || _('none'))),
			textEl('div', { 'class': 'ntopo-dev-meta' }, _('Addresses: %s').format(
				(dev.addresses || []).map(function (a) { return a.ip; }).join(', ') || '-'
			)),
			textEl('div', { 'class': 'ntopo-dev-meta' }, _('Sources: %s').format((dev.sources || []).join(', ') || '-')),
			textEl('div', { 'class': 'ntopo-dev-meta' },
				_('First seen: %s').format(formatEpoch(dev.first_seen)) + ' \u00b7 ' +
				_('Last seen: %s').format(formatEpoch(dev.last_seen)))
		];

		var buttons = [
			textEl('button', {
				'class': 'btn',
				click: ui.hideModal
			}, _('Cancel'))
		];

		if (!dev.known) {
			buttons.push(textEl('button', {
				'class': 'btn cbi-button-positive',
				click: function () {
					ui.hideModal();
					self.ackDevices([dev.mac]);
				}
			}, _('This is mine')));
		}

		buttons.push(textEl('button', {
			'class': 'btn cbi-button-action important',
			click: function () {
				var aliasVal = nameInput.value.trim();
				var kindVal = kindSelect.value;
				callSetAlias(dev.mac, aliasVal, kindVal).then(function () {
					ui.hideModal();
					return callGet(0).then(function (snap) {
						if (snap && snap.version) {
							self.snapshot = snap;
							self.currentVersion = snap.version;
							self.renderContent();
						}
					});
				}).catch(function (err) {
					ui.addNotification(null, textEl('p', {}, _('Save failed: %s').format(err && err.message ? err.message : String(err))), 'error');
				});
			}
		}, _('Save')));

		ui.showModal(_('Edit device'), [
			E('div', { 'class': 'ntopo-modal-grid' }, infoRows.concat([
				E('div', {}, [
					textEl('label', {}, _('Display alias')),
					nameInput
				]),
				E('div', {}, [
					textEl('label', {}, _('Device type')),
					kindSelect
				])
			])),
			E('div', { 'class': 'right' }, buttons)
		]);
	},

	deviceMatchesSearch: function (d) {
		var q = this.searchQuery;
		if (!q) {
			return true;
		}
		var parts = [
			d.alias, d.hostname, d.mac, d.kind, d.vendor, d.bridge_port
		];
		(d.addresses || []).forEach(function (a) { parts.push(a.ip); });
		if (d.wifi) {
			parts.push(d.wifi.ap, d.wifi.ssid, d.wifi.band);
		}
		if (d.lldp) {
			parts.push(d.lldp.sys_name, d.lldp.port_id, d.lldp.port_desc);
		}
		if (d.fingerprint) {
			parts.push(d.fingerprint.ptr, d.fingerprint.ssh_banner, d.fingerprint.http_title, d.fingerprint.http_server, d.fingerprint.https_cn);
		}
		return parts.filter(Boolean).join(' ').toLowerCase().indexOf(q) >= 0;
	},

	buildDeviceRow: function (dev) {
		var self = this;
		var displayName = dev.alias || dev.hostname || _('Unnamed device');
		var addrs = (dev.addresses || []).slice().sort(function (a, b) {
			return ipSortKey(a.ip).localeCompare(ipSortKey(b.ip));
		});
		var primaryIp = addrs.length > 0 ? addrs[0].ip : '-';
		var extraIps = addrs.slice(1).map(function (a) { return a.ip; });

		var metaParts = [];
		if (dev.alias && dev.hostname && dev.alias !== dev.hostname) {
			metaParts.push(dev.hostname);
		}
		if (dev.kind) {
			metaParts.push(dev.kind);
		}
		if (dev.vendor) {
			metaParts.push(dev.vendor);
		}
		metaParts.push(dev.mac);
		if (dev.bridge_port) {
			metaParts.push(_('port %s').format(dev.bridge_port));
		}

		var tags = [];
		if (dev.locally_administered) {
			tags.push(textEl('span', { 'class': 'ntopo-tag' }, _('Random MAC')));
		}
		if (dev.wifi) {
			var wtxt = dev.wifi.ap + (dev.wifi.band ? (' \u00b7 ' + dev.wifi.band + ' GHz') : '') +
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
		if (extraIps.length > 0) {
			tags.push(textEl('span', { 'class': 'ntopo-tag' }, _('Also: %s').format(extraIps.join(', '))));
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
				click: function () { self.openDeviceModal(dev); }
			}, _('Edit'))
		];
		if (!dev.known) {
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

	renderDeviceList: function (container) {
		var self = this;
		var snap = this.snapshot || {};
		var segments = (Array.isArray(snap.segments) ? snap.segments : []).filter(function (s) {
			return !s.is_wan;
		});
		var devices = Array.isArray(snap.devices) ? snap.devices : [];

		// Build segment buckets (one per LAN segment + one catch-all for unmapped/link-local devices).
		var buckets = [];
		var bucketById = {};
		segments.forEach(function (seg) {
			var b = {
				id: seg.id,
				title: (seg.interface || seg.device) + ' \u00b7 ' + seg.cidr,
				sub: [seg.device, seg.link_kind, seg.vlan_id ? ('VLAN ' + seg.vlan_id) : null].filter(Boolean).join(' \u00b7 '),
				devices: []
			};
			buckets.push(b);
			bucketById[seg.id] = b;
		});
		var otherBucket = {
			id: '_other',
			title: _('Other / link-local'),
			sub: _('Devices without a matched IPv4/IPv6 LAN segment'),
			devices: []
		};

		devices.forEach(function (d) {
			var matched = false;
			var addrs = Array.isArray(d.addresses) ? d.addresses : [];
			for (var i = 0; i < addrs.length; i++) {
				var sid = addrs[i].segment_id;
				if (sid && bucketById[sid]) {
					bucketById[sid].devices.push(d);
					matched = true;
					break;
				}
			}
			if (!matched) {
				otherBucket.devices.push(d);
			}
		});
		if (otherBucket.devices.length > 0) {
			buckets.push(otherBucket);
		}

		var visibleBuckets = buckets.filter(function (b) {
			return self.selectedSegment === 'all' || self.selectedSegment === b.id;
		});

		var cards = visibleBuckets.map(function (b) {
			var filtered = b.devices.filter(function (d) { return self.deviceMatchesSearch(d); });
			filtered.sort(function (a, bDev) {
				var ipA = (a.addresses && a.addresses[0]) ? a.addresses[0].ip : a.mac;
				var ipB = (bDev.addresses && bDev.addresses[0]) ? bDev.addresses[0].ip : bDev.mac;
				return ipSortKey(ipA).localeCompare(ipSortKey(ipB));
			});
			var rows = filtered.length > 0
				? filtered.map(function (d) { return self.buildDeviceRow(d); })
				: [textEl('div', { 'class': 'ntopo-empty' }, _('No matching devices'))];
			return E('div', { 'class': 'ntopo-seg' }, [
				E('div', { 'class': 'ntopo-seg-head' }, [
					textEl('h4', { 'class': 'ntopo-seg-title' }, b.title),
					textEl('div', { 'class': 'ntopo-seg-sub' }, b.sub + ' \u00b7 ' + _('%d devices').format(filtered.length))
				])
			].concat(rows));
		});

		dom.content(container, cards.length > 0 ? cards : [textEl('div', { 'class': 'ntopo-empty' }, _('No devices discovered yet.'))]);
	},

	buildFindingsSection: function () {
		var self = this;
		var snap = this.snapshot || {};
		var findings = Array.isArray(snap.findings) ? snap.findings : [];

		var mismatches = findings.filter(function (f) {
			return f.kind === 'static_mismatch_mac' || f.kind === 'static_mismatch_ip';
		});
		var silent = findings.filter(function (f) { return f.kind === 'silent_icmp'; });
		var unnamed = findings.filter(function (f) { return f.kind === 'unnamed'; });
		var newDevs = findings.filter(function (f) { return f.kind === 'new_device'; });

		var cards = [];
		if (mismatches.length > 0) {
			cards.push(E('div', { 'class': 'ntopo-finding-card hot' }, [
				textEl('h4', {}, _('Static DHCP mismatches (%d)').format(mismatches.length)),
				E('ul', { 'class': 'ntopo-finding-list' }, mismatches.map(function (f) {
					return textEl('li', {}, f.detail);
				}))
			]));
		}
		if (silent.length > 0) {
			cards.push(E('div', { 'class': 'ntopo-finding-card' }, [
				textEl('h4', {}, _('Silent on ICMP / ARP only (%d)').format(silent.length)),
				E('ul', { 'class': 'ntopo-finding-list' }, silent.map(function (f) {
					return textEl('li', {}, f.detail);
				}))
			]));
		}
		if (unnamed.length > 0) {
			cards.push(E('div', { 'class': 'ntopo-finding-card' }, [
				textEl('h4', {}, _('Unnamed devices (%d)').format(unnamed.length)),
				E('ul', { 'class': 'ntopo-finding-list' }, unnamed.map(function (f) {
					return textEl('li', {}, (f.ip ? (f.ip + ' \u00b7 ') : '') + (f.mac || ''));
				}))
			]));
		}
		if (newDevs.length > 0) {
			var newMacs = newDevs.map(function (f) { return f.mac; }).filter(Boolean);
			cards.push(E('div', { 'class': 'ntopo-finding-card' }, [
				E('div', { 'class': 'ntopo-dev-top' }, [
					textEl('h4', {}, _('New / unacknowledged devices (%d)').format(newDevs.length)),
					textEl('button', {
						type: 'button',
						'class': 'btn cbi-button-positive ntopo-dev-btn',
						click: function () { self.ackDevices(newMacs); }
					}, _('All mine'))
				]),
				E('ul', { 'class': 'ntopo-finding-list' }, newDevs.slice(0, 30).map(function (f) {
					return E('li', {}, [
						textEl('span', {}, (f.hostname ? (f.hostname + ' \u00b7 ') : '') + (f.ip ? (f.ip + ' \u00b7 ') : '') + (f.mac || '') +
							(f.locally_administered ? (' (' + _('random MAC') + ')') : ''))
					]);
				}))
			]));
		}

		if (cards.length === 0) {
			return E('div', { 'class': 'ntopo-card' }, [
				textEl('h3', {}, _('Findings')),
				textEl('div', { 'class': 'ntopo-empty' }, _('No discrepancies or unacknowledged devices.'))
			]);
		}

		return E('div', { 'class': 'ntopo-card' }, [
			textEl('h3', {}, _('Findings')),
			E('div', { 'class': 'ntopo-findings' }, cards)
		]);
	},

	renderContent: function () {
		var self = this;
		var snap = this.snapshot || {};
		var st = this.statusData || snap.status || {};
		var devices = Array.isArray(snap.devices) ? snap.devices : [];
		var segments = (Array.isArray(snap.segments) ? snap.segments : []).filter(function (s) { return !s.is_wan; });
		var findings = Array.isArray(snap.findings) ? snap.findings : [];
		var aps = Array.isArray(snap.access_points) ? snap.access_points : [];
		var wgList = Array.isArray(snap.wireguard) ? snap.wireguard : [];
		var mismatchCount = findings.filter(function (f) {
			return f.kind === 'static_mismatch_mac' || f.kind === 'static_mismatch_ip';
		}).length;
		var newMacs = devices.filter(function (d) { return !d.known; }).map(function (d) { return d.mac; });
		var wifiClientsCount = devices.filter(function (d) { return !!d.wifi; }).length;

		var refreshBtn = textEl('button', {
			id: 'ntopo-refresh-btn',
			type: 'button',
			'class': 'btn cbi-button-action',
			click: function () { self.triggerRefresh(); }
		}, _('Refresh now'));

		var headerBtns = [refreshBtn];
		if (newMacs.length > 0) {
			headerBtns.push(textEl('button', {
				type: 'button',
				'class': 'btn cbi-button-positive',
				click: function () { self.ackDevices(newMacs); }
			}, _('All mine (%d)').format(newMacs.length)));
		}

		var header = E('div', { 'class': 'ntopo-header' }, [
			E('div', {}, [
				textEl('h2', {}, _('Network topology')),
				E('div', { 'class': 'ntopo-header-meta' }, [
					textEl('span', {}, _('Snapshot: %s').format(formatEpoch(snap.generated_at))),
					textEl('span', {}, ' \u00b7 '),
					textEl('span', {}, _('State: ')),
					textEl('strong', { id: 'ntopo-scan-state' }, scanStateLabel(st.scan_state || 'idle')),
					textEl('span', {}, ' \u00b7 '),
					textEl('span', {}, _('Last scan: %s').format(formatAge(st.last_scan_end)))
				])
			]),
			E('div', { 'class': 'ntopo-actions' }, headerBtns)
		]);

		var kpis = E('div', { 'class': 'ntopo-kpis' }, [
			E('div', { 'class': 'ntopo-kpi' }, [
				textEl('span', { 'class': 'ntopo-kpi-val' }, String(devices.length)),
				textEl('span', { 'class': 'ntopo-kpi-lbl' }, _('Devices'))
			]),
			E('div', { 'class': 'ntopo-kpi' }, [
				textEl('span', { 'class': 'ntopo-kpi-val' }, String(segments.length)),
				textEl('span', { 'class': 'ntopo-kpi-lbl' }, _('LAN segments'))
			]),
			E('div', { 'class': 'ntopo-kpi' }, [
				textEl('span', { 'class': 'ntopo-kpi-val' }, String(wifiClientsCount)),
				textEl('span', { 'class': 'ntopo-kpi-lbl' }, _('Wi-Fi clients (%d AP)').format(aps.length))
			]),
			E('div', { 'class': 'ntopo-kpi' }, [
				textEl('span', { 'class': 'ntopo-kpi-val' + (mismatchCount > 0 ? ' warn' : '') }, String(findings.length)),
				textEl('span', { 'class': 'ntopo-kpi-lbl' }, _('Findings (%d DHCP)').format(mismatchCount))
			])
		]);

		var diagramCard = E('div', { 'class': 'ntopo-card' }, [
			textEl('h3', {}, _('Network map')),
			E('div', { 'class': 'ntopo-svg-scroll' }, [buildTopologySvg(snap)]),
			textEl('div', { 'class': 'ntopo-caption' },
				_('Solid lines indicate active links; dashed lines indicate standby or down paths. Switch physical ports require LLDP.'))
		]);

		var listContainer = E('div', { 'class': 'ntopo-grid', id: 'ntopo-device-list' });
		var searchInput = E('input', {
			type: 'search',
			'class': 'ntopo-search',
			value: this.searchQuery,
			placeholder: _('Search name, IP, MAC, vendor, Wi-Fi...'),
			'aria-label': _('Search devices'),
			input: function (ev) {
				self.searchQuery = ev.target.value.trim().toLowerCase();
				self.renderDeviceList(listContainer);
			}
		});

		var chipDefs = [{ id: 'all', label: _('All') }];
		segments.forEach(function (s) {
			chipDefs.push({ id: s.id, label: (s.interface || s.device) + ' ' + s.cidr });
		});

		var chipsContainer = E('div', { 'class': 'ntopo-chips', role: 'group', 'aria-label': _('Filter by segment') });
		var renderChips = function () {
			dom.content(chipsContainer, chipDefs.map(function (c) {
				return textEl('button', {
					type: 'button',
					'class': 'ntopo-chip',
					'aria-pressed': self.selectedSegment === c.id ? 'true' : 'false',
					click: function () {
						self.selectedSegment = c.id;
						renderChips();
						self.renderDeviceList(listContainer);
					}
				}, c.label);
			}));
		};
		renderChips();
		this.renderDeviceList(listContainer);

		var devicesSection = E('div', { 'class': 'ntopo-card' }, [
			textEl('h3', {}, _('Devices by segment')),
			E('div', { 'class': 'ntopo-tools' }, [searchInput, chipsContainer]),
			listContainer
		]);

		var sections = [
			header,
			kpis,
			diagramCard,
			devicesSection,
			this.buildFindingsSection()
		];
		if (wgList.length > 0) {
			var wgItems = [];
			wgList.forEach(function (wg) {
				(wg.peers || []).forEach(function (p) {
					wgItems.push(E('li', {}, [
						textEl('strong', {}, wg.interface + ' \u00b7 ' + (p.description || p.public_key_prefix || 'peer')),
						textEl('span', {}, ' \u2014 ' + ((p.allowed_ips || []).join(', ') || '-') +
							' \u00b7 ' + _('Handshake: %s').format(formatAge(p.last_handshake_epoch)))
					]));
				});
			});
			if (wgItems.length > 0) {
				sections.push(E('div', { 'class': 'ntopo-card' }, [
					textEl('h3', {}, _('WireGuard peers')),
					E('ul', { 'class': 'ntopo-finding-list' }, wgItems)
				]));
			}
		}

		dom.content(this.rootEl, sections);
		this.updateRefreshButton();
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

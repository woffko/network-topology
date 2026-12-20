#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-only
// Zero-dependency CDP driver for headless Chromium verification of luci-app-network-topology.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function parseArgs(argv) {
	const out = {};
	for (let i = 2; i < argv.length; i++) {
		if (argv[i].startsWith('--')) {
			const k = argv[i].slice(2);
			const v = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : '1';
			out[k] = v;
		}
	}
	return out;
}

function findChrome() {
	const home = os.homedir();
	const candidates = [
		path.join(home, '.cache/ms-playwright/chromium_headless_shell-1254/chrome-headless-shell-linux64/chrome-headless-shell'),
		path.join(home, '.cache/ms-playwright/chromium_headless_shell-1228/chrome-headless-shell-linux64/chrome-headless-shell'),
		path.join(home, '.cache/ms-playwright/chromium-1228/chrome-linux64/chrome'),
	];
	for (const p of candidates) {
		if (fs.existsSync(p)) return p;
	}
	const base = path.join(home, '.cache/ms-playwright');
	if (fs.existsSync(base)) {
		for (const d of fs.readdirSync(base)) {
			const p1 = path.join(base, d, 'chrome-headless-shell-linux64', 'chrome-headless-shell');
			if (fs.existsSync(p1)) return p1;
			const p2 = path.join(base, d, 'chrome-linux64', 'chrome');
			if (fs.existsSync(p2)) return p2;
		}
	}
	throw new Error('Playwright Chromium binary not found under ~/.cache/ms-playwright');
}

class CdpClient {
	constructor(wsUrl) {
		this.wsUrl = wsUrl;
		this.nextId = 1;
		this.pending = new Map();
		this.listeners = new Map();
	}

	async connect() {
		this.ws = new WebSocket(this.wsUrl);
		await new Promise((resolve, reject) => {
			this.ws.addEventListener('open', resolve, { once: true });
			this.ws.addEventListener('error', reject, { once: true });
		});
		this.ws.addEventListener('message', (ev) => {
			const msg = JSON.parse(String(ev.data));
			if (msg.id && this.pending.has(msg.id)) {
				const { resolve, reject } = this.pending.get(msg.id);
				this.pending.delete(msg.id);
				if (msg.error) reject(new Error(`${msg.error.code}: ${msg.error.message}`));
				else resolve(msg.result);
			} else if (msg.method) {
				const fns = this.listeners.get(msg.method) || [];
				for (const fn of fns) fn(msg.params);
			}
		});
		this.ws.addEventListener('close', () => {
			for (const { reject } of this.pending.values()) {
				reject(new Error('CDP WebSocket closed'));
			}
			this.pending.clear();
		});
	}

	on(method, fn) {
		if (!this.listeners.has(method)) this.listeners.set(method, []);
		this.listeners.get(method).push(fn);
	}

	send(method, params = {}, timeoutMs = 15000) {
		const id = this.nextId++;
		return new Promise((resolve, reject) => {
			const timer = setTimeout(() => {
				this.pending.delete(id);
				reject(new Error(`CDP timeout on ${method} (${timeoutMs}ms)`));
			}, timeoutMs);
			this.pending.set(id, {
				resolve: (v) => { clearTimeout(timer); resolve(v); },
				reject: (e) => { clearTimeout(timer); reject(e); },
			});
			this.ws.send(JSON.stringify({ id, method, params }));
		});
	}

	async evalJson(expression) {
		const res = await this.send('Runtime.evaluate', {
			expression: `(async () => { ${expression} })()`,
			awaitPromise: true,
			returnByValue: true,
		});
		if (res.exceptionDetails) {
			throw new Error(`JS exception: ${JSON.stringify(res.exceptionDetails)}`);
		}
		return res.result ? res.result.value : undefined;
	}

	async close() {
		try {
			this.ws.close();
		} catch (_) {}
	}
}

async function launchChrome() {
	const chromeBin = findChrome();
	const isHeadlessShell = chromeBin.endsWith('chrome-headless-shell');
	const chromeArgs = [
		...(isHeadlessShell ? [] : ['--headless=new']),
		'--disable-gpu',
		'--no-sandbox',
		'--disable-dev-shm-usage',
		'--disable-background-networking',
		'--no-proxy-server',
		'--incognito',
		'--no-first-run',
		'--remote-debugging-port=0',
		'about:blank',
	];
	const proc = spawn(chromeBin, chromeArgs, { stdio: ['ignore', 'pipe', 'pipe'] });

	const cdpBase = await new Promise((resolve, reject) => {
		let stderr = '';
		const timer = setTimeout(() => reject(new Error(`Chrome startup timeout; stderr:\n${stderr}`)), 20000);
		proc.stderr.on('data', (chunk) => {
			stderr += chunk.toString('utf8');
			const m = stderr.match(/DevTools listening on (ws:\/\/127\.0\.0\.1:(\d+)\/[^\s]+)/);
			if (m) {
				clearTimeout(timer);
				resolve(`http://127.0.0.1:${m[2]}`);
			}
		});
		proc.on('exit', (code) => {
			clearTimeout(timer);
			reject(new Error(`Chrome exited early (${code}); stderr:\n${stderr}`));
		});
	});

	let pageWs = null;
	for (let i = 0; i < 30; i++) {
		const list = await (await fetch(`${cdpBase}/json/list`)).json();
		const target = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
		if (target) {
			pageWs = target.webSocketDebuggerUrl;
			break;
		}
		await new Promise((r) => setTimeout(r, 100));
	}
	if (!pageWs) throw new Error('No page target in Chrome');

	const cdp = new CdpClient(pageWs);
	await cdp.connect();
	await cdp.send('Page.enable');
	await cdp.send('Runtime.enable');
	await cdp.send('DOM.enable');
	return {
		cdp,
		cleanup: async () => {
			await cdp.close();
			proc.kill('SIGTERM');
			await new Promise((r) => setTimeout(r, 300));
			try { proc.kill('SIGKILL'); } catch (_) {}
		},
	};
}

async function waitFor(fn, timeoutMs = 20000, stepMs = 200) {
	const deadline = Date.now() + timeoutMs;
	let lastErr = null;
	while (Date.now() < deadline) {
		try {
			const val = await fn();
			if (val) return val;
		} catch (e) {
			lastErr = e;
		}
		await new Promise((r) => setTimeout(r, stepMs));
	}
	throw new Error(`waitFor timeout (${timeoutMs}ms)${lastErr ? `: ${lastErr.message}` : ''}`);
}

async function navigateAndLogin(cdp, baseUrl, subPath, password) {
	const targetUrl = `${baseUrl}${subPath}`;
	console.error(`[cdp] navigating to ${targetUrl}`);
	await cdp.send('Page.navigate', { url: targetUrl });
	await new Promise((r) => setTimeout(r, 600));
	await waitFor(async () => {
		const state = await cdp.evalJson(`
			return {
				ready: document.readyState,
				hasLogin: !!document.querySelector('input[name="luci_username"]'),
				hasRoot: !!document.querySelector('.ntopo-root'),
				hasForm: !!document.querySelector('.cbi-map')
			};
		`);
		return state && (state.hasLogin || state.hasRoot || state.hasForm);
	}, 20000);

	const hasLogin = await cdp.evalJson(`return !!document.querySelector('input[name="luci_username"]');`);
	if (hasLogin) {
		console.error('[cdp] submitting LuCI login form');
		await cdp.evalJson(`
			const u = document.querySelector('input[name="luci_username"]');
			const p = document.querySelector('input[name="luci_password"]');
			if (u) u.value = 'root';
			if (p) p.value = ${JSON.stringify(password)};
			const btn = document.querySelector('button.cbi-button-positive, button[type="submit"], input[type="submit"]');
			if (btn) btn.click();
			else {
				const form = u ? u.closest('form') : document.querySelector('form');
				if (form) form.submit();
			}
		`);
		await new Promise((r) => setTimeout(r, 1200));
		await waitFor(async () => {
			return await cdp.evalJson(`
				return !document.querySelector('input[name="luci_username"]') &&
					(!!document.querySelector('.ntopo-root') || !!document.querySelector('.cbi-map'));
			`);
		}, 20000);
		console.error('[cdp] logged in');
	}
}

async function waitOverviewReady(cdp, exceptions, consoleErrors) {
	try {
		await waitFor(async () => {
			return await cdp.evalJson(`
				return !!document.querySelector('.ntopo-svg, .nt-branches') &&
					document.querySelectorAll('.ntopo-dev').length > 0;
			`);
		}, 20000);
	} catch (err) {
		const diag = await cdp.evalJson(`
			const root = document.querySelector('.ntopo-root');
			return {
				url: location.href,
				hasRoot: !!root,
				hasSvg: !!document.querySelector('.ntopo-svg'),
				hasBranches: !!document.querySelector('.nt-branches'),
				devCount: document.querySelectorAll('.ntopo-dev').length,
				warning: (document.querySelector('.nt-warning') || {}).textContent || '',
				rootText: root ? root.textContent.slice(0, 600) : document.body.textContent.slice(0, 600)
			};
		`).catch((e) => ({ evalErr: String(e) }));
		throw new Error(`${err.message}\ndiag=${JSON.stringify(diag)}\nexceptions=${JSON.stringify(exceptions)}\nconsoleErrors=${JSON.stringify(consoleErrors)}`);
	}
	// Let LuCI finish initial rendering & fonts/layout settle
	await new Promise((r) => setTimeout(r, 400));
}

async function captureFullPage(cdp, outPath, width, height, mobile, darkMode) {
	await cdp.send('Emulation.setDeviceMetricsOverride', {
		width,
		height,
		deviceScaleFactor: 1,
		mobile,
	});
	await cdp.send('Emulation.setEmulatedMedia', {
		features: [{ name: 'prefers-color-scheme', value: darkMode ? 'dark' : 'light' }],
	});
	await cdp.evalJson(`
		document.documentElement.setAttribute('data-darkmode', ${darkMode ? "'true'" : "'false'"});
	`);
	await new Promise((r) => setTimeout(r, 350));

	const metrics = await cdp.evalJson(`
		return {
			scrollWidth: document.documentElement.scrollWidth,
			innerWidth: window.innerWidth,
			scrollHeight: Math.max(document.body.scrollHeight, document.documentElement.scrollHeight),
			darkmode: document.documentElement.getAttribute('data-darkmode'),
			bodyBg: getComputedStyle(document.body).backgroundColor,
			rootBg: getComputedStyle(document.querySelector('.ntopo-card')).backgroundColor
		};
	`);

	const capHeight = Math.min(Math.max(height, metrics.scrollHeight + 24), 4000);
	await cdp.send('Emulation.setDeviceMetricsOverride', {
		width,
		height: capHeight,
		deviceScaleFactor: 1,
		mobile,
	});
	await new Promise((r) => setTimeout(r, 200));

	const shot = await cdp.send('Page.captureScreenshot', {
		format: 'png',
		fromSurface: true,
	});
	fs.mkdirSync(path.dirname(outPath), { recursive: true });
	fs.writeFileSync(outPath, Buffer.from(shot.data, 'base64'));
	return metrics;
}

async function main() {
	const args = parseArgs(process.argv);
	const mode = args.mode || 'verify';
	const baseUrl = args.url;
	const password = args.password ?? '';
	if (!baseUrl) throw new Error('--url is required');

	const { cdp, cleanup } = await launchChrome();
	const dialogs = [];
	const exceptions = [];
	const consoleErrors = [];

	cdp.on('Page.javascriptDialogOpening', async (params) => {
		dialogs.push(params);
		try {
			await cdp.send('Page.handleJavaScriptDialog', { accept: false });
		} catch (_) {}
	});
	cdp.on('Runtime.exceptionThrown', (params) => {
		const d = params.exceptionDetails;
		const desc = d && d.exception && d.exception.description ? d.exception.description : (d ? d.text : 'unknown');
		exceptions.push(desc);
	});
	cdp.on('Runtime.consoleAPICalled', (params) => {
		if (params.type === 'error') {
			consoleErrors.push((params.args || []).map((a) => a.value || a.description || '').join(' '));
		}
	});

	try {
		await cdp.send('Emulation.setDeviceMetricsOverride', {
			width: 1280,
			height: 900,
			deviceScaleFactor: 1,
			mobile: false,
		});

		if (mode === 'verify') {
			const expectedSnap = args.snapshot ? JSON.parse(fs.readFileSync(args.snapshot, 'utf8')) : null;
			await navigateAndLogin(cdp, baseUrl, '/cgi-bin/luci/admin/status/network-topology/overview', password);
			await waitOverviewReady(cdp, exceptions, consoleErrors);

			const domState = await cdp.evalJson(`
				const root = document.querySelector('.ntopo-root');
				const svg = root.querySelector('.ntopo-svg, .nt-branches');
				const devs = Array.from(root.querySelectorAll('.ntopo-dev')).map((el) => ({
					mac: el.getAttribute('data-mac'),
					name: (el.querySelector('.ntopo-dev-name') || {}).textContent || '',
					ip: (el.querySelector('.ntopo-dev-ip') || {}).textContent || '',
					text: el.textContent || ''
				}));
				return {
					deviceCount: new Set(devs.map(d => d.mac)).size,
					apKeys: Array.from(svg.querySelectorAll('[data-type=access_point]'), el => JSON.parse(el.dataset.ntKey)[1]),
					devs,
					svgRects: svg.querySelectorAll('rect').length,
					svgPaths: svg.querySelectorAll('path').length,
					svgText: svg.textContent || '',
					rootText: root.textContent || '',
					injectedImgs: root.querySelectorAll('img').length,
					injectedScripts: root.querySelectorAll('script').length,
					xssGlobal: typeof window.__xssTriggered !== 'undefined'
				};
			`);

			if (dialogs.length > 0) {
				throw new Error(`XSS FAILED: JavaScript dialog fired: ${JSON.stringify(dialogs)}`);
			}
			if (domState.injectedImgs > 0 || domState.injectedScripts > 0) {
				throw new Error(`XSS FAILED: injected DOM nodes found (imgs=${domState.injectedImgs}, scripts=${domState.injectedScripts})`);
			}

			// Verify literal XSS payloads are rendered safely as plain text
			const xssPayload = '<img src=x onerror=alert(1)>';
			const xssLeaseDev = domState.devs.find((d) => d.mac === '02:00:00:00:00:13');
			if (!xssLeaseDev || !xssLeaseDev.text.includes(xssPayload)) {
				throw new Error(`Expected literal XSS lease text on 02:00:00:00:00:13, got: ${JSON.stringify(xssLeaseDev)}`);
			}
			const xssHttpDev = domState.devs.find((d) => d.mac === '00:00:5e:00:53:10');
			if (!xssHttpDev || !xssHttpDev.text.includes(xssPayload)) {
				throw new Error(`Expected literal XSS HTTP title text on 00:00:5e:00:53:10, got: ${JSON.stringify(xssHttpDev)}`);
			}

			// Verify zero leaked secrets
			for (const secret of ['SUPER_SECRET_PSK_DO_NOT_LEAK', 'SUPER_SECRET_PRIV_DO_NOT_LEAK', 'secret_key', '198.51.100.250']) {
				if (domState.rootText.includes(secret)) {
					throw new Error(`SECRET LEAK in LuCI DOM: found ${secret}`);
				}
			}

			// Verify parity with `ubus call network-topology get`
			if (expectedSnap) {
				const wan = new Set(expectedSnap.segments.filter(s => s.is_wan).map(s => s.id));
				const lan = new Set(expectedSnap.segments.filter(s => !s.is_wan).map(s => s.id));
				const expectedMacs = expectedSnap.devices.filter(d => d.wifi || !d.addresses.some(a => wan.has(a.segment_id)) ||
					d.addresses.some(a => lan.has(a.segment_id))).map(d => d.mac).sort();
				const renderedMacs = Array.from(new Set(domState.devs.map(d => d.mac))).sort();
				const expectedAPs = (expectedSnap.access_points || []).map(a => a.id).sort();
				if (JSON.stringify(expectedAPs) !== JSON.stringify(domState.apKeys.sort()))
					throw new Error('Access point nodes differ from ubus');
				if (JSON.stringify(expectedMacs) !== JSON.stringify(renderedMacs)) {
					throw new Error(`Device MAC mismatch between ubus get (${JSON.stringify(expectedMacs)}) and LuCI DOM (${JSON.stringify(renderedMacs)})`);
				}
			}

			// Verify Goal 2 sources appear in SVG / DOM
			for (const marker of ['IANA Documentation Lab', 'ap-floor1', 'mwan3: online', 'core-sw-01', 'VIP: 192.0.2.254', 'MASTER']) {
				if (!domState.rootText.includes(marker)) {
					throw new Error(`Expected marker '${marker}' in LuCI Overview DOM`);
				}
			}

			await cdp.evalJson(`
				const wg = document.querySelector('[data-type="wireguard"]');
				wg.dispatchEvent(new MouseEvent('click', { bubbles: true }));
				if (!document.getElementById('nt-details').textContent.includes('branch-office'))
					throw new Error('Missing WireGuard peer in selected node');
				wg.dispatchEvent(new MouseEvent('click', { bubbles: true }));
			`);

			// Interactive test 1: Rename device 02:00:00:00:00:16 via UI modal -> 'nas-lab' (kind: 'nas')
			await cdp.evalJson(`
				const row = document.querySelector('.ntopo-dev[data-mac="02:00:00:00:00:16"]');
				if (!row) throw new Error('Row 02:00:00:00:00:16 not found');
				const editBtn = Array.from(row.querySelectorAll('button')).find((b) => b.textContent.trim() === 'Edit');
				if (!editBtn) throw new Error('Edit button not found');
				editBtn.click();
			`);
			await waitFor(async () => await cdp.evalJson(`return !!document.querySelector('.ntopo-modal-grid input');`), 10000);
			await cdp.evalJson(`
				const inp = document.querySelector('.ntopo-modal-grid input');
				const sel = document.querySelector('.ntopo-modal-grid select');
				inp.value = 'nas-lab';
				sel.value = 'nas';
				const saveBtn = Array.from(document.querySelectorAll('.modal button')).find((b) => b.textContent.trim() === 'Save');
				if (!saveBtn) throw new Error('Save button not found in modal');
				saveBtn.click();
			`);
			await waitFor(async () => {
				return await cdp.evalJson(`
					const el = document.querySelector('.ntopo-dev[data-mac="02:00:00:00:00:16"] .ntopo-dev-name');
					return el && el.textContent.trim() === 'nas-lab';
				`);
			}, 15000);

			// Interactive test 2: Click "This is mine" on 02:00:00:00:00:11 -> clears New tag
			await cdp.evalJson(`
				const row = document.querySelector('.ntopo-dev[data-mac="02:00:00:00:00:11"]');
				if (!row) throw new Error('Row 02:00:00:00:00:11 not found');
				const ackBtn = Array.from(row.querySelectorAll('button')).find((b) => b.textContent.trim() === 'This is mine');
				if (!ackBtn) throw new Error('This is mine button not found on 02:00:00:00:00:11');
				ackBtn.click();
			`);
			await waitFor(async () => {
				return await cdp.evalJson(`
					const row = document.querySelector('.ntopo-dev[data-mac="02:00:00:00:00:11"]');
					if (!row) return false;
					const tags = Array.from(row.querySelectorAll('.ntopo-tag')).map((t) => t.textContent.trim());
					return !tags.includes('New');
				`);
			}, 15000);

			// Verify Settings view renders cleanly with both tabs & UCI fields
			await navigateAndLogin(cdp, baseUrl, '/cgi-bin/luci/admin/status/network-topology/settings', password);
			const settingsCheck = await waitFor(async () => {
				return await cdp.evalJson(`
					const map = document.querySelector('.cbi-map');
					if (!map) return null;
					const txt = map.textContent || '';
					const hasInterval = !!document.querySelector('[id*="network-topology.main.interval"]');
					const hasFp = !!document.querySelector('[id*="network-topology.main.fingerprint"]');
					const hasApc = !!document.querySelector('[id*="network-topology.main.source_apcontroller"]');
					if (!hasInterval || !hasFp || !hasApc) return null;
					return {
						hasDiscoveryTab: txt.includes('Discovery & active probing'),
						hasSourcesTab: txt.includes('Optional passive sources'),
						hasInterval,
						hasFp,
						hasApc
					};
				`);
			}, 15000);

			if (dialogs.length > 0) {
				throw new Error(`XSS FAILED during interactions: ${JSON.stringify(dialogs)}`);
			}

			console.log(JSON.stringify({
				mode: 'verify',
				ok: true,
				deviceCount: domState.deviceCount,
				svgRects: domState.svgRects,
				svgPaths: domState.svgPaths,
				xssDialogs: dialogs.length,
				injectedImgs: domState.injectedImgs,
				renamedVerified: true,
				ackVerified: true,
				settingsCheck,
				exceptions,
				consoleErrors,
			}, null, 2));
		} else if (mode === 'post-restart') {
			await navigateAndLogin(cdp, baseUrl, '/cgi-bin/luci/admin/status/network-topology/overview', password);
			await waitOverviewReady(cdp, exceptions, consoleErrors);

			const persisted = await cdp.evalJson(`
				const row16 = document.querySelector('.ntopo-dev[data-mac="02:00:00:00:00:16"]');
				const row11 = document.querySelector('.ntopo-dev[data-mac="02:00:00:00:00:11"]');
				const tags11 = row11 ? Array.from(row11.querySelectorAll('.ntopo-tag')).map((t) => t.textContent.trim()) : [];
				return {
					name16: row16 ? (row16.querySelector('.ntopo-dev-name') || {}).textContent.trim() : null,
					text16: row16 ? row16.textContent : '',
					row11HasNew: tags11.includes('New')
				};
			`);
			if (persisted.name16 !== 'nas-lab' || !persisted.text16.includes('nas')) {
				throw new Error(`Rename did not survive daemon restart: ${JSON.stringify(persisted)}`);
			}
			if (persisted.row11HasNew) {
				throw new Error(`Ack did not survive daemon restart: ${JSON.stringify(persisted)}`);
			}
			if (dialogs.length > 0) {
				throw new Error(`XSS FAILED after restart: ${JSON.stringify(dialogs)}`);
			}
			console.log(JSON.stringify({ mode: 'post-restart', ok: true, persisted, xssDialogs: dialogs.length }, null, 2));
		} else if (mode === 'screenshots') {
			const outDir = args.outdir || 'docs/screenshots';
			await navigateAndLogin(cdp, baseUrl, '/cgi-bin/luci/admin/status/network-topology/overview', password);
			await waitOverviewReady(cdp, exceptions, consoleErrors);

			const lightMetrics = await captureFullPage(
				cdp, path.join(outDir, 'overview-light.png'), 1280, 900, false, false
			);
			const darkMetrics = await captureFullPage(
				cdp, path.join(outDir, 'overview-dark.png'), 1280, 900, false, true
			);
			const mobileMetrics = await captureFullPage(
				cdp, path.join(outDir, 'overview-mobile-400px.png'), 400, 900, true, false
			);
			if (mobileMetrics.scrollWidth > mobileMetrics.innerWidth) {
				throw new Error(`Horizontal page overflow at 400px: scrollWidth=${mobileMetrics.scrollWidth} > innerWidth=${mobileMetrics.innerWidth}`);
			}
			console.log(JSON.stringify({
				mode: 'screenshots',
				ok: true,
				lightMetrics,
				darkMetrics,
				mobileMetrics,
				xssDialogs: dialogs.length,
			}, null, 2));
		} else {
			throw new Error(`Unknown mode: ${mode}`);
		}
	} finally {
		await cleanup();
	}
	process.exit(0);
}

main().catch((err) => {
	console.error(err.stack || String(err));
	process.exit(1);
});

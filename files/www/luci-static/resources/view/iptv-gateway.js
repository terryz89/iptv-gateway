'use strict';
'require view';
'require ui';

/* iptv-gateway LuCI page: status + settings, talking to the iptv-gateway
 * admin API on port 7090 (same host as LuCI). The full web admin
 * (channel table, multicast probing, logs) is one click away. */

var API = location.protocol + '//' + location.hostname + ':7090';

function apiGet(path) {
	/* 超时必备：fetch 无超时时服务忙/重启会让载入无限挂起，
	 * 表单一直空着（保存保护已禁止未载入保存，这里让重试能发生）。 */
	var ctl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
	var timer = ctl ? setTimeout(function() { ctl.abort(); }, 6000) : null;
	return fetch(API + path, ctl ? { signal: ctl.signal } : undefined).then(function(r) {
		if (timer) clearTimeout(timer);
		if (!r.ok) throw new Error('HTTP ' + r.status);
		return r.json();
	}).catch(function(e) {
		if (timer) clearTimeout(timer);
		throw e;
	});
}

function apiPost(path, body) {
	return fetch(API + path, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify(body || {})
	}).then(function(r) {
		if (!r.ok) throw new Error('HTTP ' + r.status);
		return r.json();
	});
}

var FIELDS = [
	[ 'USERID', '业务账号 USERID' ],
	[ 'PASS', '业务密码 PASS（留空不修改）' ],
	[ 'STBID', '机顶盒 STBID' ],
	[ 'MAC', '机顶盒 MAC' ],
	[ 'UPSTREAM_IFACE', '光猫侧接口 UPSTREAM_IFACE' ],
	[ 'STB_IP', '机顶盒 IP STB_IP（留空自动）' ],
	[ 'PORT', '服务端口 PORT' ],
	[ 'TOKEN', '公网令牌 TOKEN' ],
	[ 'ADMIN_USER', '管理账号 ADMIN_USER' ],
	[ 'ADMIN_PASS', '管理密码 ADMIN_PASS（留空不修改）' ]
];

/* 组播/FCC/RTSP 网口选择在 LuCI 页（Web 设置页不再显示）；
 * 空值 = 跟随 UPSTREAM_IFACE。 */
var IFACE_FIELDS = [
	[ 'MCAST_IFACE', '组播 MCAST_IFACE' ],
	[ 'FCC_IFACE', 'FCC FCC_IFACE' ],
	[ 'RTSP_IFACE', 'RTSP RTSP_IFACE' ]
];

/* 全部设置项在 LuCI 账号配置（Web 页只留状态/订阅/探测/日志）；
 * kb=true 的字段界面按 KB 显示、保存时换算回字节。 */
var SETTING_FIELDS = [
	{ key: 'MERGE_CHANNELS', type: 'checkbox',
	  label: '合并高清/标清（4K 单独列）' },
	{ key: 'TOKEN_MODE', type: 'select', label: 'Token 方式',
	  options: [ [ 'content', '内容式（订阅 ?token=，频道地址带令牌）' ],
	             [ 'link', '链接式（订阅链接 /t/令牌/playlist.m3u）' ] ] },
	{ key: 'SYMBOLIC_PLAY', type: 'checkbox',
	  label: '符号播放路径' },
	{ key: 'LIVE_MODE', type: 'select',
	  label: '直播模式',
	  options: [ [ 'builtin', 'builtin 内置' ], [ 'rtp2httpd', 'rtp2httpd' ] ] },
	{ key: 'CATCHUP_MODE', type: 'select',
	  label: '回看模式',
	  options: [ [ 'builtin', 'builtin 内置' ], [ 'rtp2httpd', 'rtp2httpd' ] ] },
	{ key: 'ZEROCOPY', type: 'checkbox',
	  label: '零拷贝发送' },
	{ key: 'MAX_CLIENTS', type: 'number', min: 0, max: 1000,
	  label: '最大并发 maxclients（0=不限）' },
	{ key: 'WORKERS', type: 'number', min: 1, max: 64,
	  label: '工作线程 workers' },
	{ key: 'UDP_RCVBUF_SIZE', type: 'number', kb: true, min: 64, max: 65536,
	  label: '组播接收缓冲 udp_rcvbuf_size（KB）' },
	{ key: 'BUFFER_POOL_MAX_SIZE', type: 'number', kb: true, min: 0, max: 65536,
	  label: '共享环形缓冲 buffer_pool_max_size（KB/频道）' },
	{ key: 'MCAST_REJOIN_INTERVAL', type: 'number', min: 0, max: 86400,
	  label: '组播重加入间隔（秒，0=关）' },
	{ key: 'LOG_LEVEL', type: 'select', label: '日志级别 log_level',
	  options: [ [ 'error', 'error' ], [ 'warn', 'warn' ],
	             [ 'info', 'info' ], [ 'debug', 'debug' ] ] }
];

return view.extend({
	render: function() {
		var inputs = {};
		var ghVer = E('span', {}, [ 'v—' ]);
		var ghLink = E('a', { 'href': 'https://github.com/terryz89/iptv-gateway', 'target': '_blank', 'rel': 'noopener', 'title': '项目地址', 'style': 'display:inline-flex;align-items:center;gap:6px;color:#666;text-decoration:none;transition:color .15s' }, [ ghVer ]);
		ghLink.insertAdjacentHTML('afterbegin', '<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"/></svg>');
		ghLink.addEventListener('mouseover', function() { ghLink.style.color = '#000'; });
		ghLink.addEventListener('mouseout', function() { ghLink.style.color = '#666'; });
		var statusBox = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('状态') ]),
			E('p', {}, [ _('正在读取 IPTV Gateway 状态…') ])
		]);

		var formRows = FIELDS.map(function(f) {
			var input = E('input', {
				'type': (f[0] === 'PASS' || f[0] === 'ADMIN_PASS') ? 'password' : 'text',
				'class': 'cbi-input-text',
				'style': 'width:100%'
			});
			inputs[f[0]] = input;
			return E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ f[1] ]),
				E('div', { 'class': 'cbi-value-field' }, [ input ])
			]);
		});

		var ifaceSelects = {};
		var ifaceDirty = {};
		var ifaceRows = IFACE_FIELDS.map(function(f) {
			var sel = E('select', { 'class': 'cbi-input-select', 'style': 'width:100%' }, [
				E('option', { 'value': '' }, [ '跟随 UPSTREAM_IFACE' ])
			]);
			sel.addEventListener('change', function() { ifaceDirty[f[0]] = true; });
			ifaceSelects[f[0]] = sel;
			return E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ f[1] ]),
				E('div', { 'class': 'cbi-value-field' }, [ sel ])
			]);
		});
		function fillIfaces(c) {
			IFACE_FIELDS.forEach(function(f) {
				var sel = ifaceSelects[f[0]];
				if (ifaceDirty[f[0]] || document.activeElement === sel) return;
				var cur = c[f[0]] || '';
				var names = c._interfaces || [];
				sel.innerHTML = '';
				sel.appendChild(E('option', { 'value': '' }, [ '跟随 UPSTREAM_IFACE' ]));
				names.forEach(function(n) {
					sel.appendChild(E('option', { 'value': n }, [ n ]));
				});
				if (cur && names.indexOf(cur) < 0)
					sel.appendChild(E('option', { 'value': cur }, [ cur ]));
				sel.value = cur;
			});
		}

		var settingInputs = {};
		var settingDirty = {};
		var checkRows = [];
		var otherRows = [];
		var logLevelRow = null;
		SETTING_FIELDS.forEach(function(f) {
			var input;
			if (f.type === 'checkbox') {
				input = E('input', { 'type': 'checkbox' });
			} else if (f.type === 'select') {
				input = E('select', { 'class': 'cbi-input-select', 'style': 'width:100%' },
					f.options.map(function(o) {
						return E('option', { 'value': o[0] }, [ o[1] ]);
					}));
			} else {
				input = E('input', {
					'type': 'number', 'class': 'cbi-input-text', 'style': 'width:100%',
					'min': f.min, 'max': f.max, 'step': 1
				});
			}
			input.addEventListener('change', function() { settingDirty[f.key] = true; });
			input.addEventListener('input', function() { settingDirty[f.key] = true; });
			settingInputs[f.key] = input;
			if (f.type === 'checkbox') {
				checkRows.push(E('label', { 'class': 'iptv-check-label' }, [ input, E('span', {}, [ f.label ]) ]));
			} else {
				var row = E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ f.label ]),
					E('div', { 'class': 'cbi-value-field' }, [ input ])
				]);
				/* 日志级别单独留出：备用源占它原来的位置，
				 * 日志级别和日志导出依次往下移。 */
				if (f.key === 'LOG_LEVEL')
					logLevelRow = row;
				else
					otherRows.push(row);
			}
		});
		var switchBox = E('div', { 'class': 'iptv-switchbox' }, [
			E('div', { 'class': 'iptv-switch-grid' }, checkRows)
		]);
		/* 备用源放在日志级别原来的位置，日志级别和日志导出依次
		 * 往下移：添加 m3u 文件或网络地址，只在添加/手动刷新时
		 * 拉取，不定时刷新。主源无流切备用，主源恢复后下次播放
		 * 切回主源。 */
		var backupUrlInput = E('input', {
			'type': 'text', 'class': 'cbi-input-text', 'style': 'width:100%',
			'placeholder': '备用源网络地址 http://…/xxx.m3u'
		});
		var backupFileInput = E('input', {
			'type': 'file', 'accept': '.m3u,.m3u8,.txt',
			'style': 'display:none'
		});
		var backupStatus = E('span', { 'style': 'margin-left:.6em;color:#666;font-size:.92em;font-weight:normal' },
			[ '读取中…' ]);
		function showBackup(b) {
			if (!b || !b.count) {
				backupStatus.textContent = '未添加';
				return;
			}
			var when = b.updated_at
				? new Date(b.updated_at * 1000).toLocaleString() : '';
			backupStatus.textContent = '已添加 ' + b.count + ' 条' +
				(b.source ? ' · ' + b.source : '') + (when ? ' · ' + when : '');
			if (b.url && document.activeElement !== backupUrlInput)
				backupUrlInput.value = b.url;
		}
		function refreshBackup() {
			return apiGet('/api/backup').then(showBackup).catch(function() {
				backupStatus.textContent = '读取失败';
			});
		}
		function backupPost(body, okMsg) {
			return apiPost('/api/backup', body).then(function(r) {
				showBackup(r.backup);
				ui.addNotification(null, E('p', okMsg +
					'（' + r.count + ' 条；播放器刷新订阅后生效）'), 'info');
			}).catch(function(e) {
				ui.addNotification(null, E('p', '备用源失败：' + e.message), 'error');
				refreshBackup();
			});
		}
		backupFileInput.addEventListener('change', function() {
			var f = backupFileInput.files && backupFileInput.files[0];
			backupFileInput.value = '';
			if (!f) return;
			if (f.size > 5 * 1024 * 1024) {
				ui.addNotification(null, E('p', '备用源文件太大（上限 5MB）'), 'error');
				return;
			}
			var reader = new FileReader();
			reader.onload = function() {
				backupPost({ content: String(reader.result || ''),
					filename: f.name }, '备用源文件已添加');
			};
			reader.readAsText(f);
		});
		var backupBox = E('div', { 'class': 'iptv-backup' }, [
			E('label', { 'class': 'cbi-value-title' }, [ '备用源', backupStatus ]),
			backupUrlInput,
			E('div', { 'style': 'display:flex;gap:.5em;flex-wrap:wrap;margin-top:.5em' }, [
				E('button', {
					'class': 'btn cbi-button',
					'click': function() {
						var url = backupUrlInput.value.trim();
						if (!url) {
							ui.addNotification(null,
								E('p', '先填备用源网络地址'), 'error');
							return;
						}
						backupPost({ url: url }, '备用源网络地址已添加');
					}
				}, [ '添加网络地址' ]),
				E('button', {
					'class': 'btn cbi-button',
					'click': function() { backupFileInput.click(); }
				}, [ '添加 m3u 文件' ]),
				backupFileInput,
				E('button', {
					'class': 'btn cbi-button',
					'click': function() {
						backupPost({ refresh: true }, '备用源已刷新');
					}
				}, [ '刷新备用源' ]),
				E('button', {
					'class': 'btn cbi-button',
					'click': function() {
						backupPost({ clear: true }, '备用源已清除');
						backupUrlInput.value = '';
					}
				}, [ '清除' ])
			])
		]);
		var backupRow = E('div', { 'class': 'cbi-value' }, [ backupBox ]);
		var logExportRow = E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, [ '日志导出' ]),
			E('div', { 'class': 'cbi-value-field' }, [
				E('button', {
					'class': 'btn cbi-button',
					'click': function() {
						fetch(API + '/api/logs/export').then(function(r) {
							if (!r.ok) throw new Error('HTTP ' + r.status);
							return r.blob();
						}).then(function(b) {
							var a = document.createElement('a');
							a.href = URL.createObjectURL(b);
							a.download = 'iptv-gateway-logs.txt';
							document.body.appendChild(a);
							a.click();
							a.remove();
							setTimeout(function() { URL.revokeObjectURL(a.href); }, 5000);
						}).catch(function(e) {
							ui.addNotification(null, E('p', '日志导出失败：' + e.message), 'error');
						});
					}
				}, [ '导出日志' ])
			])
		]);
		refreshBackup();
		function fillSettings(c) {
			SETTING_FIELDS.forEach(function(f) {
				var input = settingInputs[f.key];
				if (settingDirty[f.key] || document.activeElement === input) return;
				var v = c[f.key];
				if (f.type === 'checkbox') {
					input.checked = String(v == null ? (f.key === 'SYMBOLIC_PLAY' ? '0' : '1') : v) !== '0';
				} else if (f.kb) {
					input.value = String(Math.round((parseFloat(v) || 0) / 1024));
				} else {
					input.value = v == null ? '' : v;
				}
			});
		}

		var logoImg = null;
		var enabledInput = E('input', { 'type': 'checkbox', 'checked': 'checked' });
		var enabledDirty = false;
		enabledInput.addEventListener('change', function() { enabledDirty = true; });
		var enabledRow = E('div', { 'class': 'cbi-value iptv-check' }, [
			E('label', { 'class': 'iptv-check-label' }, [ enabledInput, E('span', {}, [ '启用 ENABLED' ]) ])
		]);

		var lastCfg = {};
		/* 保存保护：配置未载入前禁止保存，防空表单覆盖账号配置 */
		var cfgLoaded = false;
		var saveBtn = null, tokenBtn = null;
		function setCfgLoaded() {
			cfgLoaded = true;
			if (saveBtn) saveBtn.disabled = false;
			if (tokenBtn) tokenBtn.disabled = false;
		}
		function updateSub(c) {
			lastCfg = Object.assign({}, lastCfg, c || {});
			if (inputs.TOKEN && document.activeElement !== inputs.TOKEN &&
					lastCfg.TOKEN !== undefined)
				inputs.TOKEN.value = lastCfg.TOKEN || '';
		}
		function withMode(c) {
			return Object.assign({}, c, { TOKEN_MODE: c.TOKEN_MODE || 'content' });
		}

		var fieldDirty = {};
		FIELDS.forEach(function(f) {
			inputs[f[0]].addEventListener('input', function() { fieldDirty[f[0]] = true; });
		});
		function fillFields(c) {
			FIELDS.forEach(function(f) {
				if (fieldDirty[f[0]] || document.activeElement === inputs[f[0]]) return;
				if (f[0] === 'PASS' || f[0] === 'ADMIN_PASS') {
					inputs[f[0]].value = '';
					var isSet = f[0] === 'PASS' ? c.pass_set : c.admin_pass_set;
					inputs[f[0]].placeholder = isSet ? '已设置，留空不修改' : '未设置';
				} else {
					inputs[f[0]].value = c[f[0]] || '';
				}
			});
		}

		function refresh(attempt) {
			attempt = attempt || 0;
			return Promise.all([ apiGet('/api/status'), apiGet('/api/config') ])
			.then(function(res) {
				var s = res[0], c = res[1];
				if (s.version) ghVer.textContent = 'v' + s.version;
				if (logoImg) logoImg.style.height = ({unicom:33, telecom:40, mobile:64}[s.operator] || 33) + 'px';
				statusBox.innerHTML = '';
				statusBox.appendChild(E('h3', {}, [ _('状态') ]));
				statusBox.appendChild(E('p', {}, [
					
					(s.enabled === false ? '已停用' : (s.logged_in ? '已登录' : '未登录')) +
					' · 频道 ' + s.channels +
					' · 组播频道 ' + s.multicast_channels +
					' · 回看频道 ' + s.catchup_channels +
					' · EPG 节目 ' + s.epg_programmes
				]));
				statusBox.appendChild(E('p', {}, [
					'上游接口 ' + s.upstream_iface +
					' (' + (s.upstream_ip || '-') + ') · 直播 ' + s.live_mode +
					' · 回看 ' + s.catchup_mode +
					' · 令牌 ' + (c.TOKEN ? '已设置' : '未设置')
				]));
				updateSub(withMode(c));
				fillIfaces(c);
				fillSettings(c);
				if (!enabledDirty)
					enabledInput.checked = String(c.ENABLED == null ? '1' : c.ENABLED) !== '0';
				fillFields(c);
				setCfgLoaded();
			}).catch(function(e) {
				/* 不放弃重试：服务重启/忙时载入失败，表单保持未载入
				 * 状态（保存禁用），直到载入成功为止。 */
				setTimeout(function() { refresh(attempt + 1); }, attempt < 5 ? 2000 : 5000);
				if (attempt < 5) return;
				statusBox.innerHTML = '';
				statusBox.appendChild(E('h3', {}, [ _('状态') ]));
				statusBox.appendChild(E('p', {}, [
					'连不上 iptv-gateway 服务（' + API + '）：' + e.message +
					'。请确认服务已启动，或点下方按钮打开 Web 管理页查看。'
				]));
			});
		}

		function collect() {
			var body = {};
			Object.keys(inputs).forEach(function(k) { body[k] = inputs[k].value; });
			IFACE_FIELDS.forEach(function(f) { body[f[0]] = ifaceSelects[f[0]].value; });
			body.ENABLED = enabledInput.checked ? '1' : '0';
			SETTING_FIELDS.forEach(function(f) {
				var input = settingInputs[f.key];
				if (f.type === 'checkbox')
					body[f.key] = input.checked ? '1' : '0';
				else if (f.kb)
					body[f.key] = String(Math.round((parseFloat(input.value) || 0) * 1024));
				else
					body[f.key] = input.value;
			});
			return body;
		}

		var page = E('div', {}, [
			E('style', {}, [
				'.iptv-cols{display:flex;gap:1.2em;align-items:stretch;flex-wrap:wrap}' +
				'.iptv-col{flex:1 1 26em;min-width:min(26em,100%);box-sizing:border-box;margin:0}' +
				'.iptv-col h3{margin:0 0 .4em;padding-bottom:.55em;line-height:1.35;height:1.35em;box-sizing:content-box}' +
				'.iptv-col .cbi-value{display:block;padding:.5em 0;margin:0;box-sizing:border-box}' +
				'.iptv-col .cbi-value-title{float:none;width:auto;text-align:left;padding:0;margin:0 0 .35em;line-height:1.35;height:1.35em;font-size:.94em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}' +
				'.iptv-col .cbi-value-field{margin-left:0;width:100%}' +
				'.iptv-col input[type="text"],.iptv-col input[type="password"],' +
				'.iptv-col input[type="number"],.iptv-col select{box-sizing:border-box;width:100%;max-width:100%;height:2.4em;line-height:1.4;padding:.35em .65em;font:inherit}' +
				'.iptv-col .iptv-check{display:flex;align-items:center;height:3.4em;min-height:0;padding:.5em 0;box-sizing:border-box}' +
				'.iptv-check-label{display:flex;align-items:center;gap:.55em;cursor:pointer;line-height:1.35;font-size:.94em;margin:0}' +
				'.iptv-check-label input[type="checkbox"]{flex:0 0 auto;width:1.15em;height:1.15em;margin:0;cursor:pointer}' +
				'.iptv-switchbox{border:0;padding:0;margin:0;background:none;height:3.4em;box-sizing:border-box;display:flex;align-items:center}' +
				'.iptv-switch-grid{display:flex;justify-content:space-between;align-items:center;gap:1em;width:100%;white-space:nowrap}' +
				'.iptv-backup{width:100%}' +
				'@media(max-width:34em){.iptv-switch-grid{flex-wrap:wrap;white-space:normal}.iptv-switchbox{height:auto;padding:.5em 0}}'
			]),
			E('h2', {}, [ 'IPTV Gateway' ]),
			E('div', { 'style': 'display:flex;align-items:center;margin:1em 0' }, [
				E('a', {
					'class': 'btn cbi-button cbi-button-action',
					'href': API + '/',
					'target': '_blank',
					'rel': 'noopener'
				}, [ '打开 Web 管理页（频道表 / 组播探测 / 日志）' ]),
				(logoImg = E('img', {
					'src': API + '/operator-logo.png',
					'alt': '',
					'style': 'height:33px;margin-left:105px',
					'error': function(ev) { ev.target.style.display = 'none'; }
				}))
			]),
			statusBox,
			E('div', { 'class': 'iptv-cols' }, [
				E('div', { 'class': 'cbi-section iptv-col' }, [
					E('h3', {}, [ _('账号配置') ])
				].concat([ enabledRow ])
					.concat(formRows.slice(0, 5)).concat(ifaceRows).concat(formRows.slice(5))),
				E('div', { 'class': 'cbi-section iptv-col' }, [
					E('h3', {}, [ _('软件设置') ])
				].concat([ switchBox ]).concat(otherRows)
					.concat([ backupRow, logLevelRow, logExportRow ]))
			]),
			E('div', { 'style': 'margin:0.5em 0 1em 0.2em' }, [ ghLink ]),
			E('div', { 'class': 'cbi-page-actions' }, [
				(saveBtn = E('button', {
					'class': 'btn cbi-button cbi-button-apply',
					'disabled': 'disabled',
					'click': function() {
						if (!cfgLoaded) {
							ui.addNotification(null, E('p', '配置尚未载入，禁止保存，请稍候或刷新页面。'), 'error');
							return;
						}
						apiPost('/api/config', collect()).then(function(r) {
							enabledDirty = false;
							ifaceDirty = {};
							settingDirty = {};
							updateSub(r);
							ui.addNotification(null, E('p', r.restarting
								? '已保存，服务正在重启；订阅地址已按新令牌更新。'
								: '已保存并立即生效，订阅地址已更新。'), 'info');
							setTimeout(refresh, r.restarting ? 4000 : 1000);
						}).catch(function(e) {
							ui.addNotification(null, E('p', '保存失败：' + e.message), 'error');
						});
					}
				}, [ '保存并应用' ])),
				' ',
				(tokenBtn = E('button', {
					'class': 'btn cbi-button',
					'disabled': 'disabled',
					'click': function() {
						if (!cfgLoaded) {
							ui.addNotification(null, E('p', '配置尚未载入，禁止保存，请稍候或刷新页面。'), 'error');
							return;
						}
						var b = collect();
						b.TOKEN = Array.from(crypto.getRandomValues(new Uint8Array(16)))
							.map(function(x) { return x.toString(16).padStart(2, '0'); }).join('');
						inputs.TOKEN.value = b.TOKEN;
						apiPost('/api/config', b).then(function(r) {
							ifaceDirty = {};
							settingDirty = {};
							updateSub(r);
							ui.addNotification(null, E('p', r.restarting
								? '新令牌已生成，服务正在重启；公网订阅地址已换新令牌。'
								: '新令牌已生成并立即生效；公网订阅地址已换新令牌。'), 'info');
							setTimeout(refresh, r.restarting ? 4000 : 1000);
						}).catch(function(e) {
							ui.addNotification(null, E('p', '生成失败：' + e.message), 'error');
						});
					}
				}, [ '生成新令牌并保存' ])),
				' ',
				E('button', {
					'class': 'btn cbi-button',
					'click': function() {
						apiPost('/api/login', {}).then(function() {
							ui.addNotification(null, E('p', '已重新登录并获取频道/组播。'), 'info');
							refresh();
						}).catch(function(e) {
							ui.addNotification(null, E('p', '登录失败：' + e.message), 'error');
						});
					}
				}, [ '重新登录并获取频道/组播' ]),
				' ',
				E('button', {
					'class': 'btn cbi-button',
					'click': function() { refresh(); }
				}, [ '刷新状态' ])
			])
		]);

		refresh();
		var pollTimer = setInterval(function() {
			if (!document.contains(statusBox)) {
				clearInterval(pollTimer);
				return;
			}
			apiGet('/api/config').then(function(c) {
				updateSub(withMode(c));
				fillIfaces(c);
				fillSettings(c);
				/* 轮询也补填账号字段：初次 refresh 失败时，
				 * 账号表单不再永远空着。 */
				fillFields(c);
				setCfgLoaded();
				if (!enabledDirty)
					enabledInput.checked = String(c.ENABLED == null ? '1' : c.ENABLED) !== '0';
			}).catch(function() {});
		}, 5000);
		return page;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

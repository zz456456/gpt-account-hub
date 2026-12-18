'use strict';

// A running Flask instance may still serve the previous template from memory.
if (document.getElementById('setup') && !document.getElementById('theme')) {
  location.replace('/static/index.html');
} else {
  startDashboard();
}

function startDashboard() {
  const $ = id => document.getElementById(id);
  const selection = new Set();
  let rows = [], initialLoad = true, loading = false, deleting = false, detailId = null, detailKind = null, totpExpiresAt = 0, totpLoading = false;
  let proxyAccountId = null, proxySaving = false;
  let proxyTest = null;
  let emailAccountId = null, emailSubmitting = false;
  let verification = null, verificationSubmitting = false;
  let oauthExporting = false;
  let copyingCredentials = false;
  let tokenMonitorDirty = false, tokenMonitorSaving = false;
  const statusNames = {idle:'待操作',queued:'排队中',running:'执行中',awaiting_otp:'等待邮箱验证码',success:'已完成',failed:'失败',interrupted:'已中断',stopped:'已停止'};
  const busy = row => ['queued','running','awaiting_otp'].includes(row.status);
  const phoneWaiting = row => !row.stop_requested && row.status === 'awaiting_otp' && ['phone','sms'].includes(row.otp_kind);
  const waitLabel = row => row.otp_kind === 'phone' ? '等待输入手机号' : row.otp_kind === 'sms' ? '等待短信验证码' : '等待邮箱验证码';
  const phoneLabel = row => (row.otp_message || '').includes('重新输入') ? '重新输入手机号' : '输入手机号';
  let noticeTimer;
  function notice(text) {
    clearTimeout(noticeTimer);
    $('notice').textContent = text;
    noticeTimer = setTimeout(() => { $('notice').textContent = ''; }, text.length > 40 ? 10000 : 3200);
  }
  function icon(name) {
    return `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><use href="#i-${name}"/></svg>`;
  }
  function setTheme(dark) {
    document.documentElement.classList.toggle('dark', dark);
    $('theme').innerHTML = icon(dark ? 'sun' : 'moon');
    $('theme').title = dark ? '切换浅色模式' : '切换深色模式';
    $('theme').setAttribute('aria-label', $('theme').title);
  }
  try { setTheme(localStorage.getItem('theme') === 'dark'); } catch { setTheme(false); }
  $('theme').addEventListener('click', () => {
    const dark = !document.documentElement.classList.contains('dark');
    setTheme(dark);
    try { localStorage.setItem('theme', dark ? 'dark' : 'light'); } catch { /* Private browsing */ }
  });
  $('help').addEventListener('click', () => $('guide').showModal());
  $('close-guide').addEventListener('click', () => $('guide').close());
  const overviewToggle = $('overview-toggle');
  overviewToggle.addEventListener('click', () => {
    overviewToggle.setAttribute('aria-expanded', String(overviewToggle.getAttribute('aria-expanded') !== 'true'));
  });
  $('network').addEventListener('click', () => {
    const panel = $('proxy-settings');
    panel.hidden = !panel.hidden;
    $('network').setAttribute('aria-expanded', String(!panel.hidden));
  });
  function updateNetwork() {
    $('proxy').disabled = $('direct').checked;
    $('network').classList.toggle('active', $('direct').checked || Boolean($('proxy').value.trim()));
  }
  $('direct').addEventListener('change', updateNetwork);
  $('proxy').addEventListener('input', updateNetwork);
  updateNetwork();
  function esc(value) {return String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
  async function api(path, data) {
    const response = await fetch(path, {method:data === undefined ? 'GET' : 'POST', headers:{'Content-Type':'application/json'}, ...(data === undefined ? {} : {body:JSON.stringify(data)})});
    let body;
    try {
      body = await response.json();
    } catch {
      if (response.status === 404 || response.status === 405) {
        throw new Error(`接口尚未加载（HTTP ${response.status}），请重启本工具的服务后刷新页面再试`);
      }
      if (response.status >= 500) throw new Error(`服务端出错（HTTP ${response.status}），请查看服务日志后重试`);
      throw new Error(`接口返回格式异常（HTTP ${response.status}），请确认访问本工具的地址，重启服务后刷新页面再试`);
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('接口返回格式异常，请重启服务后刷新页面再试');
    if (!response.ok) throw new Error(body.error || `请求失败 ${response.status}`);
    return body;
  }
  function updateSelection() {
    $('selected-count').textContent = `已选 ${selection.size} 个`;
    $('oauth-selected').disabled = !selection.size || rows.some(row => selection.has(row.id) && busy(row));
    for (const id of ['liveness-selected', 'subscription-selected']) {
      $(id).disabled = !selection.size || rows.some(row => selection.has(row.id) && (busy(row) || row.email_change_uncertain));
    }
    $('delete').disabled = deleting || !selection.size || rows.some(row => selection.has(row.id) && busy(row));
    $('export-oauth').disabled = oauthExporting || !selection.size || rows.some(row => selection.has(row.id) && busy(row));
    $('copy-login-credentials').disabled = copyingCredentials || !selection.size || rows.some(row => selection.has(row.id) && (busy(row) || row.has_pending || row.email_change_uncertain));
    $('select-all').disabled = !rows.length;
    $('select-all').checked = rows.length > 0 && rows.every(row => selection.has(row.id));
    $('select-all').indeterminate = selection.size > 0 && !$('select-all').checked;
    for (const input of $('accounts').querySelectorAll('[data-select]')) {
      input.checked = selection.has(Number(input.dataset.select));
    }
  }
  function fieldButton(action, id, label, symbol) {
    return `<button class="quiet square field-button" data-action="${action}" data-id="${id}" title="${label}" aria-label="${label}">${icon(symbol)}</button>`;
  }
  const passwordMask = '••••••••';
  function avatar(row) {
    const name = row.display_name?.trim() || row.email;
    const initial = Array.from(name)[0]?.toUpperCase() || '?';
    return `<span class="avatar" data-tone="${row.id % 4}" aria-hidden="true">${esc(initial)}</span>`;
  }
  function taskFeedback(row, working) {
    const retry = !working && !row.email_change_uncertain && ['failed', 'unknown'].includes(row.logout_status);
    const errors = [...new Set([row.logout_error, ...(row.status === 'stopped' ? [] : [row.error, row.oauth_error])].filter(Boolean))];
    const messages = [
      working && `<button class="quiet" data-action="stop" data-id="${row.id}" ${row.stop_requested?'disabled':''}>${row.stop_requested?'停止中…':'停止任务'}</button>`,
      working && row.stop_requested && '<span>正在等待当前请求结束，已保存的凭证和恢复材料会保留</span>',
      row.status === 'stopped' && `<span>${esc(row.error || '任务已停止')}</span>`,
      row.logout_status === 'running' && '<span class="logout-result">正在退出全部设备…</span>',
      ...errors.map(message => `<span class="error">${esc(message)}</span>`),
      retry && `<button class="quiet logout-retry" data-action="logout" data-id="${row.id}">${icon('refresh')}重试退出设备</button>`,
      !row.stop_requested && row.status === 'awaiting_otp' && `<span>${esc(row.otp_message || '请输入邮箱验证码')}${row.otp_email?' · '+esc(row.otp_email):''}</span>`,
      !row.stop_requested && row.status === 'awaiting_otp' && `<button class="tinted otp-submit" data-action="${phoneWaiting(row)?'phone-input':'otp'}" data-id="${row.id}">${row.otp_kind==='phone'?phoneLabel(row):row.otp_kind==='sms'?'输入短信验证码':'输入邮箱验证码'}</button>`,
      phoneWaiting(row) && `<button class="quiet" data-action="cancel-phone" data-id="${row.id}">取消授权</button>`,
      !row.stop_requested && row.mode === 'email' && row.status === 'awaiting_otp' && `<button class="quiet" data-action="cancel-email" data-id="${row.id}">取消换绑</button>`
    ].filter(Boolean);
    return messages.length ? `<tr class="feedback-row"><td colspan="7">
      <div class="task-feedback${errors.length?' has-error':''}">${icon('info')}${messages.join('')}</div>
    </td></tr>` : '';
  }
  function formatTime(value) {
    if (value === null || value === undefined || value === '') return '未提供';
    const date = new Date(typeof value === 'number' ? value * 1000 : value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString('zh-CN');
  }
  function health(row) {
    if (row.liveness_status === 'valid') return 'valid';
    if (row.liveness_status === 'invalid') return 'invalid';
    return row.liveness_error || row.liveness_checked_at ? 'uncertain' : 'unchecked';
  }
  const healthLabels = {valid:'存活', invalid:'Token 失效', uncertain:'待确认', unchecked:'未检查'};
  function renderHealth() {
    const counts = {valid:0, invalid:0, uncertain:0, unchecked:0};
    for (const row of rows) counts[health(row)]++;
    $('total-count').textContent = rows.length;
    $('valid-count').textContent = counts.valid;
    $('invalid-count').textContent = counts.invalid;
    $('unknown-count').textContent = counts.uncertain + counts.unchecked;
  }
  function codexUsage(usage, stale) {
    const windows = usage?.windows || [];
    const failed = usage?.status === 'failed';
    const hasPrevious = (stale || failed) && windows.length > 0;
    const hint = [usage?.checked_at && '查询时间：'+formatTime(usage.checked_at), usage?.error].filter(Boolean).join(' · ');
    return `<details class="codex-usage" title="${esc(hint)}">
      <summary class="quota-heading">${hasPrevious ? '上次 Codex 额度' : 'Codex 额度'}</summary>
      ${[[18000, '5 小时'], [604800, '每周']].map(([seconds, label]) => {
        const window = windows.find(item => item.window_seconds === seconds);
        const remaining = window?.remaining_percent;
        const known = typeof remaining === 'number' && Number.isFinite(remaining) && remaining >= 0 && remaining <= 100;
        const reset = window?.reset_at;
        const awaitingRefresh = typeof reset === 'number' && reset * 1000 <= Date.now();
        return `<div class="quota-window${known && remaining <= 10 ? ' low' : ''}">
          <span>${label}剩余：<strong>${known ? esc(remaining)+'%' : '未提供'}</strong></span>
          ${known ? `<meter min="0" max="100" value="${remaining}" aria-label="${label}剩余额度"></meter>` : ''}
          <span class="quota-reset">刷新：${esc(formatTime(reset))}${awaitingRefresh ? '（待更新）' : ''}</span>
        </div>`;
      }).join('')}
      ${failed ? '<span class="quota-error">额度查询失败，请刷新重试</span>' : !usage ? '<span class="quota-pending">刷新套餐以获取额度</span>' : ''}
    </details>`;
  }
  function planSummary(accounts, stale) {
    const names = new Map(Object.entries({
      free:'Free', plus:'Plus', pro:'Pro', team:'Team', business:'Business',
      enterprise:'Enterprise', edu:'Edu', go:'Go', chatgptfreeplan:'Free',
      chatgptplusplan:'Plus', chatgptproplan:'Pro'
    }));
    const groups = new Map();
    for (const item of accounts) {
      const type = String(item.plan_type || '未知套餐');
      const name = names.get(type.toLowerCase()) || type;
      const expires = item.expires_at === '' ? null : item.expires_at ?? null;
      const usage = item.codex_usage;
      const key = JSON.stringify([name, expires, usage?.windows, usage?.status, usage?.error]);
      groups.set(key, {name, expires, usage});
    }
    return Array.from(groups.values(), ({name, expires, usage}) => {
      const time = formatTime(expires);
      return `<div class="subscription-plan">
        <strong class="plan-name${name==='Free'?' free':''}">${esc(name)}</strong>
        <span class="expiry">到期：${esc(time)}</span>
        ${codexUsage(usage, stale)}
      </div>`;
    }).join('');
  }
  function accountChecks(row, working, kind) {
    const disabled = working || row.email_change_uncertain || (!row.has_password && !row.has_access_token);
    const checking = working && ['liveness', 'subscription', 'token_check'].includes(row.mode);
    const state = row.status === 'awaiting_otp' ? waitLabel(row) : row.status === 'queued' ? '排队中' :
      row.mode === 'subscription' ? '查询中' : '检查中';
    const plans = row.subscription?.accounts || [];
    const live = kind === 'liveness';
    const label = live ? '查活' : '查套餐及 Codex 额度';
    const compact = live || plans.length || (checking && row.mode === 'subscription');
    const button = `<button class="quiet check-button${compact?' compact':''}" data-action="${kind}" data-id="${row.id}" title="${label}" aria-label="${label}" ${disabled?'disabled':''}>${icon('refresh')}${compact ? '' : '查套餐'}</button>`;
    if (live) {
      const status = health(row);
      const tone = checking ? 'checking' : status;
      const scheduled = row.liveness_check_source === 'scheduled';
      const time = formatTime(row.liveness_checked_at);
      const hint = [status === 'valid' && 'Token 有效', row.liveness_checked_at && '最近检查：'+time, row.liveness_error].filter(Boolean).join(' · ');
      return `<div class="account-checks" title="${esc(hint)}">
        <span class="check-status ${tone}">${esc(checking ? state : healthLabels[status])}</span>
        ${button}
        ${row.liveness_checked_at ? `<span class="check-time ${scheduled?'monitor-check-time':''}">${scheduled?'定时':'手动'} · ${esc(time.replace(/^\d{4}\//, '').replace(/:\d{2}$/, ''))}</span>` : ''}
      </div>`;
    }
    const failed = row.subscription_status === 'failed';
    return `<div class="account-checks">
      ${plans.length ? `<div class="subscription-result">${failed?'<span class="check-status">上次套餐：</span>':''}${planSummary(plans, failed)}</div>` : checking && row.mode==='subscription' ? `<span class="check-status">${esc(state)}</span>` : ''}
      ${button}
      ${failed?'<span class="error">套餐查询失败，请重试</span>':''}
    </div>`;
  }
  function quotaKey(detail) {
    const plan = detail.closest('.subscription-plan');
    const id = detail.closest('.account-row').querySelector('[data-select]').dataset.select;
    return [id, plan.querySelector('.plan-name').textContent, plan.querySelector('.expiry').textContent].join('|');
  }
  function render() {
    renderHealth();
    const expanded = new Set(Array.from($('accounts').querySelectorAll('.codex-usage[open]'), quotaKey));
    $('count').textContent = rows.length;
    $('empty').hidden = rows.length > 0;
    $('accounts').innerHTML = rows.map(row => {
      const working = busy(row);
      const available = row.totp_enabled && !working && !row.email_change_uncertain;
      const state = working ? (row.stop_requested ? '停止中…' : row.status === 'awaiting_otp' ? waitLabel(row) : row.mode === 'email' ? '换绑中' : row.mode === 'oauth' ? '授权中' : statusNames[row.status] || '执行中') : row.has_pending ? '待恢复' : row.totp_enabled ? '已启用' : '未启用';
      const stateClass = working ? 'working' : row.has_pending ? 'pending' : row.totp_enabled ? 'enabled' : 'inactive';
      const proxyLabel = row.has_proxy ? '修改代理' : '设置代理';
      const oauthLabel = row.oauth_ready ? '重新授权' : 'OAuth 授权';
      const oauthState = row.oauth_ready ? '已授权' : ['queued','running','exchanging'].includes(row.oauth_status) ? '授权处理中' : row.oauth_status === 'pending' ? '待重新授权' : row.oauth_expires_at ? '需重新授权' : '';
      const feedback = taskFeedback(row, working);
      return `<tr class="account-row">
        <td class="select-col"><input type="checkbox" data-select="${row.id}" ${selection.has(row.id)?'checked':''} aria-label="选择 ${esc(row.email)}"></td>
        <td class="email-col"><div class="identity">
          ${avatar(row)}
          <div class="account-info">
            <div class="field">
              <strong class="account-email">${esc(row.email)}</strong>
              ${fieldButton('copy-email', row.id, '复制邮箱', 'copy')}
            </div>
            <div class="account-meta">
              ${row.display_name?`<span class="account-name" title="${esc(row.display_name)}">${esc(row.display_name)}</span>`:''}
              <div class="oauth-account">
                <button class="quiet" data-action="oauth" data-id="${row.id}" ${working||row.email_change_uncertain?'disabled':''}>${oauthLabel}</button>
                ${oauthState?`<span class="oauth-status ${row.oauth_ready?'ready':''}">${oauthState}</span>`:''}
              </div>
            </div>
            ${row.email_change_target?`<span class="email-change-target">待换绑：${esc(row.email_change_target)}</span>`:''}
          </div>
        </div></td>
        <td class="liveness-col">${accountChecks(row, working, 'liveness')}</td>
        <td class="password-col"><div class="field">
          <code class="account-password">${row.password ? passwordMask : '—'}</code>
          ${row.password ? fieldButton('toggle-password', row.id, '显示密码', 'eye') + fieldButton('copy-password', row.id, '复制密码', 'copy') : ''}
        </div></td>
        <td class="twofa-col">
          <div class="twofa-grid">
            <span class="twofa-state ${stateClass}">${esc(state)}</span>
            <div class="twofa-actions">
              <div class="lookup">
                <button class="quiet" data-action="copy-secret" data-id="${row.id}" ${available?'':'disabled'}>复制密钥</button>
                <button class="quiet" data-action="totp" data-id="${row.id}" ${available?'':'disabled'}>看验证码</button>
              </div>
              <button class="tinted change-2fa" data-action="${row.has_pending?'setup':'reset'}" data-id="${row.id}" ${row.has_password&&!working&&!row.email_change_uncertain?'':'disabled'}>${row.has_pending?'恢复':'修改 2FA'}</button>
            </div>
          </div>
        </td>
        <td class="subscription-col">${accountChecks(row, working, 'subscription')}</td>
        <td class="operations-col"><div class="row-tools">
          <button class="quiet twofa-log" data-action="log" data-id="${row.id}" title="任务日志" aria-label="任务日志">${icon('log')}<span>日志</span></button>
          <button class="quiet account-proxy-button ${row.has_proxy?'configured':''}" data-action="proxy" data-id="${row.id}" title="${proxyLabel}" aria-label="${proxyLabel}" ${working?'disabled':''}>${icon('settings')}<span>${proxyLabel}</span></button>
          <button class="quiet account-email-button" data-action="email" data-id="${row.id}" title="${row.email_change_uncertain?'核对换绑':'换绑邮箱'}" aria-label="${row.email_change_uncertain?'核对换绑':'换绑邮箱'}" ${!working&&row.has_password&&!row.has_pending?'':'disabled'}>${icon('mail')}<span>${row.email_change_uncertain?'核对换绑':'换绑邮箱'}</span></button>
          <span class="divider" aria-hidden="true"></span>
          <button class="quiet danger delete-account" data-action="delete" data-id="${row.id}" title="删除账号" aria-label="删除账号" ${working||deleting?'disabled':''}>${icon('trash')}<span>删除</span></button>
        </div></td>
      </tr>${feedback}`;
    }).join('');
    if (expanded.size) {
      for (const detail of $('accounts').querySelectorAll('.codex-usage')) {
        detail.open = expanded.has(quotaKey(detail));
      }
    }
    updateSelection();
  }
  async function refresh() {
    if (loading) return;
    loading = true;
    try {
      const [data, monitor] = await Promise.all([api('/api/accounts'), api('/api/token-monitor')]).catch(error => {
        $('connection').className = 'offline';
        $('connection').textContent = '连接失败';
        throw error;
      });
      $('connection').className = 'online';
      $('connection').textContent = '本地服务在线';
      renderTokenMonitor(monitor);
      const changed = JSON.stringify(rows) !== JSON.stringify(data.accounts);
      rows = data.accounts;
      if (initialLoad && rows.length && matchMedia('(max-width: 780px)').matches && !$('import-text').value && !$('account-settings').contains(document.activeElement)) {
        overviewToggle.setAttribute('aria-expanded', 'false');
      } else if (!rows.length) {
        overviewToggle.setAttribute('aria-expanded', 'true');
      }
      $('overview-summary').textContent = `当前任务 ${data.queue.outstanding}`;
      for (const id of selection) if (!rows.some(row => row.id === id)) selection.delete(id);
      if ($('details').open && !rows.some(row => row.id === detailId)) $('details').close();
      if ($('account-proxy-dialog').open && !rows.some(row => row.id === proxyAccountId)) $('account-proxy-dialog').close();
      if ($('email-dialog').open && !rows.some(row => row.id === emailAccountId)) $('email-dialog').close();
      if ($('phone-dialog').open && !rows.some(row => sameChallenge(row, verification))) $('phone-dialog').close();
      $('outstanding').textContent = data.queue.outstanding;
      $('workers').textContent = data.queue.workers;
      $('limit').textContent = data.queue.queue_limit;
      if (initialLoad || changed) render();
      else updateSelection();
      initialLoad = false;
      if ($('details').open && detailKind === 'log') await showDetail(detailId, 'log', true);
    }
    finally {loading = false;}
  }
  async function run(ids, mode) {
    if (!ids.length) throw new Error('请先选择账号');
    if (mode === 'reset' && !confirm(`将修改 ${ids.length} 个账号的 2FA：先关闭旧密钥，再绑定新密钥。新密钥保存后将退出全部设备。完成后请保存新凭证。继续？`)) return;
    if (mode === 'logout' && !confirm('将退出此账号的全部设备，包括当前登录会话。继续？')) return;
    const proxy = $('direct').checked ? '' : $('proxy').value.trim() || null;
    const result = await api('/api/tasks', {account_ids:ids, mode, proxy});
    notice(`已提交 ${result.started.length} 个任务` + (result.skipped.length?'\n'+result.skipped.map(item=>`#${item.id}：${item.error}`).join('\n'):''));
    for (const item of result.started) selection.delete(item.id);
    await refresh();
  }
  function renderTokenMonitor(data) {
    if (!tokenMonitorDirty && !tokenMonitorSaving) {
      $('token-monitor-enabled').checked = data.enabled;
      $('token-monitor-interval').value = data.interval_minutes;
    }
    const next = data.next_run_at && data.next_run_at * 1000 <= Date.now() ? '等待空闲账号执行' : data.next_run_at ? formatTime(data.next_run_at) : '暂无待检查 Token';
    $('monitor-label').textContent = tokenMonitorDirty ? '待保存' : data.enabled ? '已开启' : '已关闭';
    $('token-monitor-status').textContent = data.error || (data.enabled
      ? `已开启 · 每 ${data.interval_minutes} 分钟 · ${data.tracked_accounts} 个 Token · 下次：${next}`
      : '已关闭 · 仅检查已保存的 Token，修改后请保存设置');
  }
  $('token-monitor-panel').addEventListener('input', () => {
    tokenMonitorDirty = true;
    $('monitor-label').textContent = '待保存';
  });
  $('token-monitor-form').addEventListener('submit', async event => {
    event.preventDefault();
    if (tokenMonitorSaving) return;
    tokenMonitorSaving = true;
    $('save-token-monitor').disabled = true;
    $('token-monitor-error').textContent = '';
    try {
      const data = await api('/api/token-monitor', {enabled:$('token-monitor-enabled').checked, interval_minutes:Number($('token-monitor-interval').value)});
      tokenMonitorDirty = false;
      renderTokenMonitor(data);
      notice(data.enabled ? `已开启定时检查，每 ${data.interval_minutes} 分钟一次` : '已关闭定时检查');
      await refresh();
    } catch (error) {
      $('token-monitor-error').textContent = error.message;
    } finally {
      tokenMonitorSaving = false;
      $('save-token-monitor').disabled = false;
    }
  });
  async function deleteAccounts(ids) {
    if (deleting) return;
    if (!ids.length) throw new Error('请先选择账号');
    const selectedRows = rows.filter(row => ids.includes(row.id));
    if (selectedRows.some(busy)) throw new Error('选中账号正在排队或执行，请等待任务结束后删除');
    const target = ids.length === 1 ? `账号 ${selectedRows[0]?.email || '#' + ids[0]}` : `选中的 ${ids.length} 个账号`;
    const pendingWarning = selectedRows.some(row => row.has_pending) ? '\n其中包含待恢复账号，删除后将丢失恢复材料。' : '';
    if (!confirm(`确定删除${target}？\n本地凭证、密钥和日志将永久删除，无法撤销，请先备份凭证。此操作不会注销 ChatGPT 账号。${pendingWarning}`)) return;
    deleting = true;
    render();
    try {
      const result = await api('/api/accounts/delete', {account_ids:ids});
      const deleted = new Set(result.deleted);
      for (const id of deleted) selection.delete(id);
      if (deleted.has(detailId)) $('details').close();
      rows = rows.filter(row => !deleted.has(row.id));
      notice(`已删除 ${deleted.size} 个账号`);
    } finally {
      deleting = false;
      render();
    }
    await refresh();
  }
  async function editProxy(id) {
    const row = rows.find(row => row.id === id);
    if (!row) throw new Error('账号不存在，请刷新列表');
    if (busy(row)) throw new Error('账号正在排队或执行，请等待任务结束后修改代理');
    const data = await api(`/api/accounts/${id}/proxy`);
    proxyAccountId = id;
    $('account-proxy-email').textContent = row.email;
    $('account-proxy').value = data.proxy;
    $('account-proxy-error').textContent = '';
    resetProxyTest();
    $('account-proxy-dialog').showModal();
    $('account-proxy').focus();
  }
  function editEmail(id) {
    const row = rows.find(row => row.id === id);
    if (!row || busy(row)) throw new Error('账号正在执行或不存在，请刷新列表后重试');
    emailAccountId = id;
    $('email-title').textContent = row.email_change_uncertain ? '核对邮箱换绑' : '换绑邮箱';
    $('email-current').textContent = `当前邮箱：${row.email}`;
    $('new-email').value = row.email_change_uncertain ? row.email_change_target : '';
    $('new-email').readOnly = Boolean(row.email_change_uncertain);
    $('email-hint').textContent = row.email_change_uncertain
      ? '上次确认请求结果未知。将使用新邮箱登录并核对账号身份，匹配成功后更新本地邮箱。'
      : '请使用未关联其他 OpenAI 账号、且能接收验证码的邮箱。密码和 2FA 密钥会保留；成功后会退出全部设备。任务使用当前代理设置。';
    $('email-error').textContent = '';
    $('submit-email').textContent = row.email_change_uncertain ? '核对新邮箱登录' : '发送验证码';
    $('email-dialog').showModal();
    $('new-email').focus();
  }
  function sameChallenge(row, challenge) {
    return challenge && row.id === challenge.id && row.status === 'awaiting_otp' && !row.stop_requested
      && (row.otp_kind || 'email') === challenge.kind && row.otp_request_id === challenge.requestId
      && row.otp_email === challenge.email && row.mode === challenge.mode;
  }
  function openVerification(id) {
    const row = rows.find(row => row.id === id);
    if (!row || row.status !== 'awaiting_otp' || row.stop_requested) throw new Error('验证步骤已变化，请刷新列表');
    const kind = row.otp_kind || 'email';
    const number = kind === 'phone';
    const email = kind === 'email';
    verification = {id, kind, requestId:row.otp_request_id, email:row.otp_email, mode:row.mode};
    const dialog = $('phone-dialog');
    dialog.dataset.kind = kind;
    $('verification-icon').innerHTML = icon(number ? 'phone' : email ? 'mail' : 'message');
    $('phone-title').textContent = number ? phoneLabel(row) : email ? '输入邮箱验证码' : '输入短信验证码';
    $('phone-account').textContent = row.email;
    $('phone-steps').hidden = email;
    for (const [index, step] of Array.from($('phone-steps').children).entries()) {
      if (index === (number ? 0 : 1)) step.setAttribute('aria-current', 'step');
      else step.removeAttribute('aria-current');
    }
    $('phone-input-label').textContent = number ? '国际手机号' : email ? '邮箱验证码' : '短信验证码';
    const input = $('phone-input');
    input.type = number ? 'tel' : 'text';
    input.inputMode = number ? 'tel' : 'numeric';
    input.autocomplete = number ? 'tel' : 'one-time-code';
    input.maxLength = number ? 16 : 6;
    input.pattern = number ? '\\+?[1-9][0-9]{6,14}' : '[0-9]{6}';
    input.placeholder = number ? '+14155552671' : '';
    input.value = '';
    input.removeAttribute('aria-invalid');
    const hint = row.otp_message || (number ? '请输入包含国家区号的手机号，未填写 + 时会自动补齐。' : '请输入收到的 6 位数字验证码。');
    $('phone-hint').textContent = email && row.otp_email && !hint.includes(row.otp_email)
      ? hint + ' · 收件邮箱 ' + row.otp_email : hint;
    $('phone-error').textContent = '';
    $('submit-phone').textContent = number ? '发送短信验证码' : email ? '提交验证码' : '验证并继续授权';
    dialog.showModal();
    input.focus();
  }
  $('phone-input').addEventListener('input', event => {
    if (verification?.kind === 'phone' && /^[0-9]+$/.test(event.target.value.trim())) {
      event.target.value = '+' + event.target.value.trim();
    }
    event.target.removeAttribute('aria-invalid');
    $('phone-error').textContent = '';
  });
  $('phone-form').addEventListener('submit', async event => {
    event.preventDefault();
    if (!verification || verificationSubmitting) return;
    const current = verification;
    const input = $('phone-input');
    if (current.kind === 'phone' && /^[0-9]+$/.test(input.value.trim())) input.value = '+' + input.value.trim();
    if (!input.checkValidity()) {
      $('phone-error').textContent = current.kind === 'phone'
        ? '请输入包含国家区号的 7 至 15 位数字，未填写 + 时会自动补齐。' : '请输入完整的 6 位数字验证码。';
      input.setAttribute('aria-invalid', 'true');
      input.focus();
      return;
    }
    verificationSubmitting = true;
    $('submit-phone').disabled = true;
    $('phone-error').textContent = '';
    try {
      if (current.kind === 'email') {
        await api(`/api/accounts/${current.id}/otp`, {code:input.value.trim()});
      } else {
        await api(`/api/accounts/${current.id}/oauth/phone`, {kind:current.kind, value:input.value.trim(), request_id:current.requestId});
      }
      if (verification === current) $('phone-dialog').close();
      notice(current.kind === 'phone' ? '手机号已提交，请等待短信验证码' : '验证码已提交');
      await refresh();
    } catch (error) {
      if (verification === current && $('phone-dialog').open) $('phone-error').textContent = error.message;
      else notice(error.message);
    } finally {
      verificationSubmitting = false;
      $('submit-phone').disabled = false;
    }
  });
  for (const id of ['close-phone','later-phone']) $(id).addEventListener('click', () => $('phone-dialog').close());
  $('phone-dialog').addEventListener('close', () => {
    if ($('phone-dialog').open) return;
    verification = null;
    $('phone-input').value = '';
    $('phone-account').textContent = '';
    $('phone-hint').textContent = '';
    $('phone-error').textContent = '';
  });
  $('email-form').addEventListener('submit', async event => {
    event.preventDefault();
    if (emailSubmitting || emailAccountId === null) return;
    const id = emailAccountId;
    emailSubmitting = true;
    $('submit-email').disabled = true;
    $('email-error').textContent = '';
    try {
      const proxy = $('direct').checked ? '' : $('proxy').value.trim() || null;
      await api(`/api/accounts/${id}/email`, {new_email:$('new-email').value.trim(), proxy});
      if (emailAccountId === id) $('email-dialog').close();
      notice('邮箱换绑任务已提交，请等待验证码提示');
      await refresh();
    } catch (error) {
      if ($('email-dialog').open && emailAccountId === id) $('email-error').textContent = error.message;
      else notice(error.message);
    } finally {
      emailSubmitting = false;
      $('submit-email').disabled = false;
    }
  });
  for (const id of ['close-email', 'cancel-email-dialog']) $(id).addEventListener('click', () => $('email-dialog').close());
  $('email-dialog').addEventListener('close', () => {emailAccountId=null; $('new-email').value=''; $('email-error').textContent='';});
  $('account-proxy-form').addEventListener('submit', async event => {
    event.preventDefault();
    if (proxySaving || proxyAccountId === null) return;
    const id = proxyAccountId;
    proxySaving = true;
    $('save-account-proxy').disabled = true;
    $('account-proxy-error').textContent = '';
    try {
      const result = await api(`/api/accounts/${id}/proxy`, {proxy:$('account-proxy').value});
      const row = rows.find(row => row.id === id);
      if (row) row.has_proxy = Boolean(result.proxy);
      render();
      if (proxyAccountId === id) $('account-proxy-dialog').close();
      notice(result.proxy ? '账号代理已保存' : '账号代理已清空，使用默认线路');
      await refresh();
    } catch (error) {
      if ($('account-proxy-dialog').open && proxyAccountId === id) $('account-proxy-error').textContent = error.message;
      else notice(error.message);
    } finally {
      proxySaving = false;
      $('save-account-proxy').disabled = false;
    }
  });
  function resetProxyTest() {
    proxyTest = null;
    $('test-account-proxy').disabled = false;
    $('test-account-proxy').textContent = '测试代理';
    $('account-proxy-test-result').textContent = '';
    $('account-proxy-test-result').dataset.state = '';
  }
  $('test-account-proxy').addEventListener('click', async () => {
    if (proxyTest || proxyAccountId === null) return;
    const test = {id:proxyAccountId, proxy:$('account-proxy').value};
    proxyTest = test;
    const button = $('test-account-proxy'), output = $('account-proxy-test-result');
    button.disabled = true;
    button.textContent = '测试中…';
    $('account-proxy-error').textContent = '';
    output.dataset.state = '';
    output.textContent = '正在测试访问 ChatGPT，请稍候…';
    try {
      const result = await api(`/api/accounts/${test.id}/proxy/test`, {proxy:test.proxy});
      if (proxyTest !== test || !$('account-proxy-dialog').open) return;
      output.dataset.state = result.ok ? 'success' : 'error';
      output.textContent = `${result.message}${result.ip ? '，出口 IP：' + result.ip : ''}（耗时 ${result.elapsed_ms} ms）`;
    } catch (error) {
      if (proxyTest !== test || !$('account-proxy-dialog').open) return;
      output.dataset.state = 'error';
      output.textContent = error.message;
    } finally {
      if (proxyTest === test) {
        proxyTest = null;
        button.disabled = false;
        button.textContent = '测试代理';
      }
    }
  });
  $('account-proxy').addEventListener('input', resetProxyTest);
  $('close-account-proxy').addEventListener('click', () => $('account-proxy-dialog').close());
  $('clear-account-proxy').addEventListener('click', () => {resetProxyTest(); $('account-proxy').value=''; $('account-proxy').focus();});
  $('account-proxy-dialog').addEventListener('close', () => {resetProxyTest(); proxyAccountId=null; $('account-proxy').value=''; $('account-proxy-email').textContent=''; $('account-proxy-error').textContent='';});
  async function showDetail(id, kind, refreshOnly = false) {
    const data = await api(`/api/accounts/${id}/${kind === 'totp' ? 'totp-code' : kind}`);
    if (refreshOnly && (!$('details').open || detailId !== id || detailKind !== kind)) return;
    detailId = id; detailKind = kind;
    $('detail-title').textContent = kind === 'log' ? '任务日志' : kind === 'totp' ? '当前2FA验证码' : '账号凭证';
    $('totp-display').hidden = kind !== 'totp';
    $('detail-body').hidden = kind === 'totp';
    $('detail-body').textContent = kind === 'log' ? data.log : kind === 'totp' ? '' : JSON.stringify(data, null, 2);
    if (kind === 'totp') {
      $('totp-value').textContent = `${data.code.slice(0, 3)} ${data.code.slice(3)}`;
      $('copy-totp').textContent = '复制验证码';
      $('totp-copy-status').textContent = '';
      totpExpiresAt = data.expires_at * 1000;
      updateTotpCountdown();
    }
    if (!$('details').open) $('details').showModal();
  }
  function updateTotpCountdown() {
    $('totp-countdown').textContent = `${Math.max(0, Math.ceil((totpExpiresAt - Date.now()) / 1000))} 秒后刷新`;
  }
  async function copySecret(id) {
    const data = await api(`/api/accounts/${id}/credentials`);
    if (!data.totp_secret) throw new Error('账号暂无已启用的 2FA 密钥');
    await navigator.clipboard.writeText(data.totp_secret);
    notice('2FA 密钥已复制');
  }

  function bind(id, callback) {$(id).addEventListener('click', async event => {const button=event.currentTarget; button.disabled=true; try {await callback();} catch(error) {notice(error.message);} finally {button.disabled=false; updateSelection();}});}
  async function startOAuth(id) {
    await run([id], 'oauth');
  }
  bind('oauth-selected', () => run([...selection], 'oauth'));
  bind('liveness-selected', () => run([...selection], 'liveness'));
  bind('subscription-selected', () => run([...selection], 'subscription'));
  $('copy-login-credentials').addEventListener('click', async () => {
    if (copyingCredentials) return;
    const selected = rows.filter(row => selection.has(row.id));
    if (!selected.length) {notice('请先选择账号'); return;}
    if (selected.some(row => busy(row) || row.has_pending || row.email_change_uncertain)) {
      notice('选中账号有未完成的任务，请完成后复制');
      return;
    }
    copyingCredentials = true;
    updateSelection();
    try {
      const data = await api('/api/accounts/export', {account_ids:selected.map(row => row.id)});
      if (!Array.isArray(data.accounts) || data.accounts.length !== selected.length) {
        throw new Error('选中账号已发生变化，请刷新列表后重试');
      }
      if (data.accounts.some(row => ['email', 'password', 'totp_secret'].some(key => typeof row[key] !== 'string' || !row[key]))) {
        throw new Error('选中账号缺少邮箱、密码或 2FA 密钥，未复制');
      }
      if (data.accounts.some(row => row.pending)) throw new Error('选中账号有待恢复的 2FA，请恢复后复制');
      const text = data.accounts.map(row => `${row.email}----${row.password}---${row.totp_secret}`).join('\n');
      try {
        await navigator.clipboard.writeText(text);
      } catch {
        throw new Error('复制失败，请检查浏览器的剪贴板权限');
      }
      notice(`已复制 ${data.accounts.length} 个账号的登录凭据`);
    } catch (error) {notice(error.message);}
    finally {copyingCredentials = false; updateSelection();}
  });
  function updateOAuthExportOptions() {
    $('oauth-include-proxy-option').hidden = $('oauth-export-format').value !== 'sub2api';
  }
  $('oauth-export-format').addEventListener('change', updateOAuthExportOptions);
  updateOAuthExportOptions();
  $('export-oauth').addEventListener('click', async () => {
    if (oauthExporting) return;
    if (!selection.size) {notice('请先选择账号'); return;}
    oauthExporting = true;
    updateSelection();
    try {
      const response = await fetch('/api/accounts/oauth/export', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({account_ids:[...selection], format:$('oauth-export-format').value, include_proxy:$('oauth-export-format').value === 'sub2api' && $('oauth-include-proxy').checked})});
      if (!response.ok) {
        let result;
        try {result=await response.json();} catch {throw new Error(`导出接口未就绪（HTTP ${response.status}），请重启服务后刷新页面`);}
        throw new Error(result.error || '导出失败');
      }
      if (!['application/json','application/zip'].some(type => (response.headers.get('Content-Type') || '').includes(type))) throw new Error('导出接口返回格式异常，请重启服务后刷新页面');
      const name = /filename="?([^";]+)"?/.exec(response.headers.get('Content-Disposition') || '')?.[1] || 'oauth-accounts.json';
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement('a'); link.href=url; link.download=name; link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      notice('OAuth 凭证已导出，请妥善保管文件');
    } catch (error) {notice(error.message);}
    finally {oauthExporting=false; updateSelection();}
  });
  bind('refresh', async () => { await refresh(); notice('账号列表已刷新'); });
  bind('import', async () => {const result=await api('/api/accounts/import',{text:$('import-text').value}); $('import-text').value=''; notice(`已导入 ${result.imported} 个账号`); await refresh();});
  bind('reset', () => run([...selection], 'reset'));
  $('delete').addEventListener('click', () => deleteAccounts([...selection]).catch(error => notice(error.message)));
  $('select-all').addEventListener('change', event => {for(const row of rows) event.target.checked?selection.add(row.id):selection.delete(row.id); updateSelection();});
  $('accounts').addEventListener('change', event => {if(event.target.dataset.select) {const id=Number(event.target.dataset.select); event.target.checked?selection.add(id):selection.delete(id); updateSelection();}});
  function togglePassword(button, row) {
    const show = button.getAttribute('aria-pressed') !== 'true';
    button.parentElement.querySelector('code').textContent = show ? row.password : passwordMask;
    button.setAttribute('aria-pressed', String(show));
    button.title = show ? '隐藏密码' : '显示密码';
    button.setAttribute('aria-label', button.title);
    button.innerHTML = icon(show ? 'hidden' : 'eye');
  }
  async function copyField(button, row) {
    const email = button.dataset.action === 'copy-email';
    try {
      await navigator.clipboard.writeText(email ? row.email : row.password);
    } catch {
      throw new Error('复制失败，请检查浏览器的剪贴板权限');
    }
    notice(email ? '邮箱已复制' : '密码已复制');
    button.innerHTML = icon('check');
    button.classList.add('copied');
    clearTimeout(button.feedbackTimer);
    button.feedbackTimer = setTimeout(() => {
      button.innerHTML = icon('copy');
      button.classList.remove('copied');
    }, 1600);
  }
  $('accounts').addEventListener('click', async event => {
    const button=event.target.closest('button[data-action]'); if(!button) return;
    button.disabled=true;
    try {
      const id=Number(button.dataset.id), action=button.dataset.action;
      if (action === 'toggle-password') togglePassword(button, rows.find(row => row.id === id));
      else if (action === 'copy-email' || action === 'copy-password') await copyField(button, rows.find(row => row.id === id));
      else if(['reset','setup','logout','liveness','subscription'].includes(action)) await run([id],action);
      else if(action==='delete') await deleteAccounts([id]);
      else if(action==='proxy') await editProxy(id);
      else if(action==='oauth') await startOAuth(id);
      else if(action==='email') editEmail(id);
      else if(action==='stop') {const row=rows.find(row=>row.id===id); await api(`/api/accounts/${id}/stop`,{run_id:row?.run_id}); notice('已请求停止任务，正在等待当前请求结束'); await refresh();}
      else if(action==='phone-input' || action==='otp') openVerification(id);
      else if(action==='cancel-phone') {const row=rows.find(row=>row.id===id); await api(`/api/accounts/${id}/oauth/phone/cancel`,{request_id:row?.otp_request_id}); notice('已取消 OAuth 授权'); await refresh();}
      else if(action==='cancel-email') {await api(`/api/accounts/${id}/email/cancel`,{}); notice('已取消邮箱换绑'); await refresh();}
      else if(action==='copy-secret') await copySecret(id);
      else await showDetail(id, action);
    } catch(error) {notice(error.message);} finally {button.disabled=false;}
  });
  $('copy-totp').addEventListener('click', async () => {
    const button = $('copy-totp');
    button.disabled = true;
    $('totp-copy-status').textContent = '';
    try {
      if (Date.now() >= totpExpiresAt) await showDetail(detailId, 'totp', true);
      if (!$('details').open || detailKind !== 'totp') return;
      const code = $('totp-value').textContent.replace(/\s/g, '');
      if (!/^[0-9]{6}$/.test(code)) throw new Error('验证码正在刷新，请稍后重试');
      await navigator.clipboard.writeText(code);
      button.textContent = '已复制';
      $('totp-copy-status').textContent = '验证码已复制';
    } catch (error) {
      $('totp-copy-status').textContent = `复制失败：${error.message}`;
    } finally {
      button.disabled = false;
    }
  });
  $('close-detail').addEventListener('click', () => $('details').close());
  $('details').addEventListener('close', () => {$('detail-body').textContent=''; $('totp-value').textContent=''; detailId=null; detailKind=null; totpExpiresAt=0;});
  setInterval(async () => {
    if (!$('details').open || detailKind !== 'totp') return;
    updateTotpCountdown();
    if (Date.now() >= totpExpiresAt && !totpLoading) {
      totpLoading = true;
      try {await showDetail(detailId, 'totp', true);} catch (error) {$('details').close(); notice(error.message);} finally {totpLoading=false;}
    }
  }, 1000);
  refresh().catch(error=>notice(error.message));
  setInterval(() => refresh().catch(error=>notice(error.message)),2500);
}

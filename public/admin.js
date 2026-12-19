'use strict';

(function () {
  const loginView = document.getElementById('login-view');
  const dashView = document.getElementById('dash-view');
  const loginForm = document.getElementById('login-form');
  const passwordInput = document.getElementById('password');
  const loginBtn = document.getElementById('login-btn');
  const loginError = document.getElementById('login-error');
  const dashError = document.getElementById('dash-error');
  const rowsEl = document.getElementById('rows');
  const emptyEl = document.getElementById('empty');
  const searchInput = document.getElementById('search');
  const filterTrack = document.getElementById('filter-track');
  const filterNiche = document.getElementById('filter-niche');
  const refreshBtn = document.getElementById('refresh-btn');
  const exportBtn = document.getElementById('export-btn');
  const logoutBtn = document.getElementById('logout-btn');

  let csrf = '';
  let teams = [];

  function showError(el, message) {
    el.textContent = message;
    el.classList.remove('hidden');
  }
  function clearError(el) {
    el.textContent = '';
    el.classList.add('hidden');
  }

  function fmtDate(iso) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString(undefined, {
      month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
    });
  }

  function showLogin() {
    csrf = '';
    teams = [];
    rowsEl.replaceChildren();
    dashView.classList.add('hidden');
    loginView.classList.remove('hidden');
    passwordInput.value = '';
    passwordInput.focus();
  }

  function showDashboard() {
    loginView.classList.add('hidden');
    dashView.classList.remove('hidden');
  }

  function populateNicheFilter() {
    const current = filterNiche.value;
    const seen = new Map();
    for (const t of teams) if (!seen.has(t.niche)) seen.set(t.niche, t.niche + ': ' + t.nicheTitle);
    filterNiche.replaceChildren();
    const all = document.createElement('option');
    all.value = '';
    all.textContent = 'All niches';
    filterNiche.appendChild(all);
    for (const [code, label] of [...seen.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      const o = document.createElement('option');
      o.value = code;
      o.textContent = label;
      filterNiche.appendChild(o);
    }
    if (seen.has(current)) filterNiche.value = current;
  }

  function renderStats() {
    document.getElementById('stat-teams').textContent = String(teams.length);
    document.getElementById('stat-members').textContent = String(teams.reduce((n, t) => n + t.members.length, 0));
    document.getElementById('stat-niches').textContent = String(new Set(teams.map((t) => t.niche)).size);
    document.getElementById('stat-ai-marketing').textContent = String(teams.filter((t) => t.niche === 'M').length);
  }

  function renderRows() {
    const q = searchInput.value.trim().toLowerCase();
    const track = filterTrack.value;
    const niche = filterNiche.value;
    const filtered = teams.filter((t) => {
      if (track && String(t.track) !== track) return false;
      if (niche && t.niche !== niche) return false;
      if (!q) return true;
      return (
        t.teamName.toLowerCase().includes(q) ||
        t.members.some((m) => m.toLowerCase().includes(q)) ||
        t.niche.toLowerCase().includes(q) ||
        t.nicheTitle.toLowerCase().includes(q) ||
        (t.ideaTitle || '').toLowerCase().includes(q) ||
        (t.ideaDescription || '').toLowerCase().includes(q)
      );
    });

    rowsEl.replaceChildren();
    emptyEl.classList.toggle('hidden', filtered.length > 0);

    for (const t of filtered) {
      const tr = document.createElement('tr');

      const tdTeam = document.createElement('td');
      tdTeam.className = 'team';
      tdTeam.textContent = t.teamName;
      tr.appendChild(tdTeam);

      const tdMembers = document.createElement('td');
      tdMembers.textContent = t.members.join(', ');
      tr.appendChild(tdMembers);

      const tdTrack = document.createElement('td');
      tdTrack.textContent = t.track + ' · ' + t.trackTitle;
      tr.appendChild(tdTrack);

      const tdNiche = document.createElement('td');
      const pill = document.createElement('span');
      pill.className = 'pill';
      pill.textContent = t.niche;
      tdNiche.appendChild(pill);
      tdNiche.appendChild(document.createTextNode(' ' + t.nicheTitle));
      tr.appendChild(tdNiche);

      const tdIdea = document.createElement('td');
      tdIdea.className = 'idea-cell';
      const ideaTitleEl = document.createElement('div');
      ideaTitleEl.className = 'idea-title';
      ideaTitleEl.textContent = t.ideaTitle || '';
      tdIdea.appendChild(ideaTitleEl);
      const ideaDescEl = document.createElement('div');
      ideaDescEl.className = 'idea-desc';
      ideaDescEl.textContent = t.ideaDescription || '';
      tdIdea.appendChild(ideaDescEl);
      tr.appendChild(tdIdea);

      const tdDate = document.createElement('td');
      tdDate.className = 'num';
      tdDate.textContent = fmtDate(t.createdAt);
      tr.appendChild(tdDate);

      const tdAct = document.createElement('td');
      tdAct.className = 'row-actions';
      const del = document.createElement('button');
      del.type = 'button';
      del.className = 'btn btn-danger btn-sm';
      del.textContent = 'Delete';
      del.addEventListener('click', () => deleteTeam(t));
      tdAct.appendChild(del);
      tr.appendChild(tdAct);

      rowsEl.appendChild(tr);
    }
  }

  async function loadTeams() {
    clearError(dashError);
    try {
      const res = await fetch('/api/admin/submissions', { headers: { Accept: 'application/json' } });
      if (res.status === 401) {
        showLogin();
        return;
      }
      const data = await res.json();
      if (!res.ok) throw new Error(data && data.error ? data.error : 'Failed to load');
      teams = Array.isArray(data.teams) ? data.teams : [];
      populateNicheFilter();
      renderStats();
      renderRows();
    } catch {
      showError(dashError, 'Could not load submissions. Try refreshing.');
    }
  }

  async function deleteTeam(team) {
    if (!window.confirm('Delete the submission for "' + team.teamName + '"? This frees the team name so they can resubmit.')) return;
    clearError(dashError);
    try {
      const res = await fetch('/api/admin/submissions/' + encodeURIComponent(team.id), {
        method: 'DELETE',
        headers: { Accept: 'application/json', 'X-CSRF-Token': csrf },
      });
      if (res.status === 401) {
        showLogin();
        return;
      }
      const data = await res.json().catch(() => null);
      if (!res.ok) throw new Error(data && data.error ? data.error : 'Delete failed');
      teams = teams.filter((t) => t.id !== team.id);
      populateNicheFilter();
      renderStats();
      renderRows();
    } catch (err) {
      showError(dashError, (err && err.message) || 'Could not delete. Try again.');
    }
  }

  async function downloadCsv() {
    clearError(dashError);
    try {
      const res = await fetch('/api/admin/export.csv', { headers: { Accept: 'text/csv' } });
      if (res.status === 401) {
        showLogin();
        return;
      }
      if (!res.ok) throw new Error('Export failed');
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'catalyst-2026-ideas.csv';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    } catch {
      showError(dashError, 'Could not export CSV. Try again.');
    }
  }

  loginForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    clearError(loginError);
    const password = passwordInput.value;
    if (!password) {
      showError(loginError, 'Enter the admin password.');
      passwordInput.focus();
      return;
    }
    loginBtn.disabled = true;
    loginBtn.textContent = 'Signing in…';
    try {
      const res = await fetch('/api/admin/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ password }),
      });
      const data = await res.json().catch(() => null);
      if (res.status === 200 && data && data.ok) {
        csrf = data.csrf;
        passwordInput.value = '';
        showDashboard();
        showLoginDisabledReset();
        await loadTeams();
      } else {
        showError(loginError, (data && data.error) || 'Could not sign in.');
        passwordInput.value = '';
        passwordInput.focus();
      }
    } catch {
      showError(loginError, 'Could not reach the server. Try again.');
    } finally {
      loginBtn.disabled = false;
      loginBtn.textContent = 'Sign in';
    }
  });

  function showLoginDisabledReset() {
    // no-op hook kept for clarity; login button is only shown on the login view
    loginBtn.disabled = false;
    loginBtn.textContent = 'Sign in';
  }

  logoutBtn.addEventListener('click', async () => {
    try {
      await fetch('/api/admin/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({}),
      });
    } catch {
      // ignore network failure; cookie is cleared server-side when possible
    }
    showLogin();
  });

  refreshBtn.addEventListener('click', loadTeams);
  exportBtn.addEventListener('click', downloadCsv);
  searchInput.addEventListener('input', renderRows);
  filterTrack.addEventListener('change', renderRows);
  filterNiche.addEventListener('change', renderRows);

  async function init() {
    try {
      const res = await fetch('/api/admin/session', { headers: { Accept: 'application/json' } });
      const data = await res.json();
      if (data && data.authenticated) {
        csrf = data.csrf;
        showDashboard();
        await loadTeams();
        return;
      }
    } catch {
      // fall through to login
    }
    showLogin();
  }

  init();
})();

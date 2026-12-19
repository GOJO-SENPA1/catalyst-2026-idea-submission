'use strict';

(function () {
  const form = document.getElementById('niche-form');
  const teamInput = document.getElementById('team-name');
  const memberInputs = [1, 2, 3, 4].map((n) => document.getElementById('member-' + n));
  const nicheSelect = document.getElementById('niche');
  const trackWrap = document.getElementById('track-wrap');
  const trackSelect = document.getElementById('track');
  const ideaTitleInput = document.getElementById('idea-title');
  const ideaDescInput = document.getElementById('idea-description');
  const errorBox = document.getElementById('form-error');
  const submitBtn = document.getElementById('submit-btn');
  const successBox = document.getElementById('success');
  const details = document.getElementById('success-details');
  const closedNotice = document.getElementById('closed-notice');

  let niches = [];

  function showError(message) {
    errorBox.textContent = message;
    errorBox.classList.remove('hidden');
  }
  function clearError() {
    errorBox.textContent = '';
    errorBox.classList.add('hidden');
  }
  function markInvalid(el, invalid) {
    if (invalid) el.setAttribute('aria-invalid', 'true');
    else el.removeAttribute('aria-invalid');
  }

  function addOption(parent, value, label) {
    const opt = document.createElement('option');
    opt.value = value;
    opt.textContent = label;
    parent.appendChild(opt);
  }

  async function loadNiches() {
    try {
      const res = await fetch('/api/niches', { headers: { Accept: 'application/json' } });
      if (!res.ok) throw new Error('Request failed');
      const data = await res.json();
      niches = data.niches;
      if (data.submissionsOpen === false) {
        form.classList.add('hidden');
        closedNotice.classList.remove('hidden');
        return;
      }
      nicheSelect.replaceChildren();
      addOption(nicheSelect, '', 'Choose a niche…');

      const groups = [
        { track: 1, label: 'Track 1 · AI for Business and Industry' },
        { track: 2, label: 'Track 2 · AI Agents and Workflow Automation' },
        { track: 3, label: 'Track 3 · AI for Education and Everyday Life' },
      ];
      for (const g of groups) {
        const og = document.createElement('optgroup');
        og.label = g.label;
        for (const n of niches.filter((x) => x.track === g.track)) {
          addOption(og, n.code, n.code + ': ' + n.title);
        }
        nicheSelect.appendChild(og);
      }
      const anyTrack = niches.filter((x) => x.anyTrack);
      if (anyTrack.length) {
        const og = document.createElement('optgroup');
        og.label = 'AI Marketing: pick any track';
        for (const n of anyTrack) addOption(og, n.code, n.code + ': ' + n.title);
        nicheSelect.appendChild(og);
      }
      nicheSelect.disabled = false;
      submitBtn.disabled = false;
    } catch {
      nicheSelect.replaceChildren();
      addOption(nicheSelect, '', 'Could not load niches');
      showError('Could not load the niche list. Refresh the page or ask an organiser.');
    }
  }

  function needsTrack(code) {
    const n = niches.find((x) => x.code === code);
    return !!(n && n.anyTrack);
  }

  function updateTrackVisibility() {
    const needsTrackPick = needsTrack(nicheSelect.value);
    trackWrap.classList.toggle('hidden', !needsTrackPick);
    if (!needsTrackPick) {
      trackSelect.value = '';
      markInvalid(trackSelect, false);
    }
  }

  nicheSelect.addEventListener('change', () => {
    markInvalid(nicheSelect, false);
    updateTrackVisibility();
  });

  const allInputs = [teamInput, ...memberInputs, ideaTitleInput, ideaDescInput];
  for (const el of allInputs) {
    el.addEventListener('input', () => markInvalid(el, false));
  }

  function validateClient() {
    clearError();
    let firstBad = null;
    const bad = (el, msg) => {
      markInvalid(el, true);
      if (!firstBad) firstBad = { el, msg };
    };

    const teamName = teamInput.value.trim().replace(/\s+/g, ' ');
    if (teamName.length < 2) bad(teamInput, 'Enter a team name (2 to 60 characters).');

    const members = memberInputs.map((i) => i.value.trim().replace(/\s+/g, ' '));
    for (let i = 0; i < 2; i++) {
      if (members[i].length < 2) bad(memberInputs[i], 'Member ' + (i + 1) + ' needs a name (2 to 60 characters).');
    }
    if (members[3].length > 0 && members[2].length === 0) {
      bad(memberInputs[2], 'Fill Member 3 before Member 4, or leave both empty.');
    }
    for (const i of [2, 3]) {
      if (members[i].length > 0 && members[i].length < 2) {
        bad(memberInputs[i], 'Member ' + (i + 1) + ' name must be at least 2 characters.');
      }
    }
    const filled = members.filter((m) => m.length > 0);
    const seen = new Set();
    for (const i of [0, 1, 2, 3]) {
      const m = members[i];
      if (!m) continue;
      const k = m.toLowerCase();
      if (seen.has(k)) bad(memberInputs[i], 'Each member must have a different name.');
      seen.add(k);
    }

    if (!nicheSelect.value) bad(nicheSelect, 'Choose a niche.');
    if (needsTrack(nicheSelect.value) && !trackSelect.value) {
      bad(trackSelect, 'Choose which track you are building under.');
    }

    const ideaTitle = ideaTitleInput.value.trim().replace(/\s+/g, ' ');
    if (ideaTitle.length < 3) bad(ideaTitleInput, 'Give your idea a title (3 to 100 characters).');

    const ideaDescription = ideaDescInput.value.trim();
    const descLen = [...ideaDescription].length;
    if (descLen < 20) bad(ideaDescInput, 'Describe your idea in at least 20 characters.');
    else if (descLen > 10000) bad(ideaDescInput, 'Keep the idea description to 10000 characters or fewer.');

    if (firstBad) {
      showError(firstBad.msg);
      firstBad.el.focus();
      return null;
    }
    return {
      teamName,
      members: filled,
      niche: nicheSelect.value,
      track: trackSelect.value ? Number(trackSelect.value) : undefined,
      ideaTitle,
      ideaDescription,
    };
  }

  function renderDetails(team) {
    details.replaceChildren();
    const rows = [
      ['Team', team.teamName],
      ['Members', team.members.join(', ')],
      ['Track', team.trackTitle],
      ['Niche', team.niche + ': ' + team.nicheTitle],
      ['Idea', team.ideaTitle],
      ['Description', team.ideaDescription],
    ];
    for (const [k, v] of rows) {
      const dt = document.createElement('dt');
      dt.textContent = k;
      const dd = document.createElement('dd');
      dd.textContent = v;
      if (k === 'Description') dd.className = 'idea-text';
      details.appendChild(dt);
      details.appendChild(dd);
    }
  }

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const payload = validateClient();
    if (!payload) return;

    submitBtn.disabled = true;
    submitBtn.textContent = 'Submitting…';
    clearError();

    try {
      const res = await fetch('/api/submissions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(payload),
      });
      let data = null;
      try { data = await res.json(); } catch { data = null; }

      if (res.status === 201 && data && data.ok) {
        renderDetails(data.team);
        form.classList.add('hidden');
        successBox.classList.remove('hidden');
        successBox.scrollIntoView({ behavior: 'smooth', block: 'start' });
        return;
      }
      const message = (data && typeof data.error === 'string')
        ? data.error
        : 'Could not submit. Check your connection and try again.';
      showError(message);
      submitBtn.disabled = false;
      submitBtn.textContent = 'Submit my idea!';
    } catch {
      showError('Could not reach the server. Check your connection and try again.');
      submitBtn.disabled = false;
      submitBtn.textContent = 'Submit my idea!';
    }
  });

  loadNiches();
})();

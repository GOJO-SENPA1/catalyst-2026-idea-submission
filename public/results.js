'use strict';
(function () {
  var list = document.getElementById('team-list');
  if (!list) return;
  var cards = Array.prototype.slice.call(list.querySelectorAll('.card'));
  var q = document.getElementById('q');
  var niche = document.getElementById('niche-filter');
  var buttons = Array.prototype.slice.call(document.querySelectorAll('.fbtn'));
  var count = document.getElementById('count');
  var empty = document.getElementById('empty');
  var activeStatus = 'ALL';

  function apply() {
    var term = (q.value || '').trim().toLowerCase();
    var nc = niche.value;
    var shown = 0;
    cards.forEach(function (card) {
      var okStatus = activeStatus === 'ALL' || card.getAttribute('data-status') === activeStatus;
      var okNiche = !nc || card.getAttribute('data-niche') === nc;
      var okTerm = !term || card.getAttribute('data-search').indexOf(term) !== -1;
      var show = okStatus && okNiche && okTerm;
      card.classList.toggle('hidden', !show);
      if (show) shown++;
    });
    count.textContent = 'Showing ' + shown + ' of ' + cards.length + ' teams';
    empty.classList.toggle('hidden', shown !== 0);
  }

  buttons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      activeStatus = btn.getAttribute('data-filter');
      buttons.forEach(function (b) { b.setAttribute('aria-pressed', b === btn ? 'true' : 'false'); });
      apply();
    });
  });
  q.addEventListener('input', apply);
  niche.addEventListener('change', apply);
  apply();
})();

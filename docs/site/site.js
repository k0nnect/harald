document.documentElement.classList.add('interactive');

for (const button of document.querySelectorAll('.command button')) {
  const code = button.previousElementSibling;
  button.setAttribute('aria-label', 'copy ' + code.textContent);
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = 'copied';
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = 'selected';
    }
    setTimeout(() => { button.textContent = 'copy'; }, 1800);
  });
}

const search = document.querySelector('#guide-search');
if (search) {
  const input = search.querySelector('input');
  const count = search.querySelector('[role="status"]');
  const guides = [...document.querySelectorAll('#guide-list article')];
  const normalize = text => text.toLowerCase().replace(/-/g, '');
  const index = guides.map(guide => normalize(guide.textContent + ' ' + guide.dataset.terms));

  function filter() {
    const words = normalize(input.value).trim().split(/\s+/).map(word => word.replace(/^0x/, ''));
    let matches = 0;
    guides.forEach((guide, i) => {
      guide.hidden = !words.every(word => index[i].includes(word));
      if (!guide.hidden) matches++;
    });
    count.textContent = matches === 0 ? 'no guides match. try a different model or feature.'
      : matches === 1 ? '1 guide' : matches + ' guides';
  }
  input.addEventListener('input', filter);
  filter();
  search.hidden = false;
}

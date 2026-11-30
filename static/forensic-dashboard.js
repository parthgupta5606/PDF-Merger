(() => {
  const input = document.getElementById('pdfFile');
  const drop = document.getElementById('dropzone');
  const label = document.getElementById('fileName');
  const form = document.getElementById('uploadForm');
  const button = document.getElementById('analyzeButton');
  const menu = document.getElementById('menuToggle');
  const sidebar = document.getElementById('sidebar');

  const resetLabel = () => {
    if (label) label.textContent = 'PDF files only · Maximum 25 MB';
  };

  const showFile = file => {
    if (!file) { resetLabel(); return; }
    if (!file.name.toLowerCase().endsWith('.pdf') || file.type && file.type !== 'application/pdf') {
      if (label) label.textContent = 'Please select a valid PDF file.';
      if (input) input.value = '';
      return;
    }
    if (file.size > 25 * 1024 * 1024) {
      if (label) label.textContent = 'File exceeds the 25 MB upload limit.';
      if (input) input.value = '';
      return;
    }
    if (label) label.innerHTML = `<i class="bi bi-file-earmark-pdf"></i> ${escapeHtml(file.name)} <span class="file-size">(${(file.size / 1048576).toFixed(2)} MB)</span>`;
    if (drop) drop.classList.add('has-file');
  };

  const escapeHtml = value => String(value).replace(/[&<>"']/g, char => ({
    '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
  }[char]));

  if (input) input.addEventListener('change', () => {
    if (drop) drop.classList.remove('has-file');
    showFile(input.files && input.files[0]);
  });

  if (drop && input) {
    ['dragenter','dragover'].forEach(type => drop.addEventListener(type, event => {
      event.preventDefault();
      drop.classList.add('dragover');
    }));
    ['dragleave','drop'].forEach(type => drop.addEventListener(type, event => {
      event.preventDefault();
      drop.classList.remove('dragover');
    }));
    drop.addEventListener('drop', event => {
      const files = event.dataTransfer && event.dataTransfer.files;
      if (!files || !files.length) return;
      try { input.files = files; } catch (_) { return; }
      input.dispatchEvent(new Event('change', {bubbles:true}));
    });
  }

  // Do not prevent the native POST submission. Only provide visual feedback.
  if (form) form.addEventListener('submit', event => {
    if (!input || !input.files || !input.files.length) {
      event.preventDefault();
      if (label) label.textContent = 'Please choose a PDF before starting analysis.';
      return;
    }
    if (button) {
      button.disabled = true;
      button.innerHTML = '<span class="button-spinner"></span> Analyzing PDF…';
      button.classList.add('is-loading');
    }
  });

  if (menu && sidebar) menu.addEventListener('click', () => sidebar.classList.toggle('open'));

  // Smoothly close the mobile navigation after choosing a section.
  document.querySelectorAll('.side-link').forEach(link => {
    link.addEventListener('click', () => sidebar && sidebar.classList.remove('open'));
  });
})();
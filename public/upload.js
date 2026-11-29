(() => {
  const C = window.SecureCrypto;
  const $ = (id) => document.getElementById(id);
  const MAX_MB = 100;

  let current = null; // { id, deleteToken }

  const fileInput = $('file');
  const drop = $('drop');

  fileInput.addEventListener('change', () => {
    $('drop-text').textContent = fileInput.files[0] ? fileInput.files[0].name : 'Click or drop a file here';
  });
  ['dragover', 'dragenter'].forEach((e) => drop.addEventListener(e, (ev) => { ev.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach((e) => drop.addEventListener(e, () => drop.classList.remove('over')));
  drop.addEventListener('drop', (ev) => {
    ev.preventDefault();
    if (ev.dataTransfer.files.length) {
      fileInput.files = ev.dataTransfer.files;
      fileInput.dispatchEvent(new Event('change'));
    }
  });

  function setStatus(msg, isError) {
    $('status').textContent = msg;
    $('status').classList.toggle('error', !!isError);
  }

  // Web Crypto only works on HTTPS (or localhost)
  if (!window.isSecureContext || !window.crypto || !crypto.subtle) {
    setStatus('Encryption needs a secure connection. Open this site over HTTPS (or via localhost).', true);
    $('submit').disabled = true;
  }

  // Draw the share link as a QR code (generated locally, nothing is sent anywhere)
  function showQr(link) {
    const qr = qrcode(0, 'M'); // auto size, medium error correction
    qr.addData(link);
    qr.make();
    const svg = qr.createSvgTag({ cellSize: 6, margin: 4, scalable: true });
    const url = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
    $('qr').src = url;
    $('qr-save').href = url;
    const host = location.hostname;
    $('qr-warning').hidden = !(host === 'localhost' || host === '127.0.0.1' || host === '[::1]');
  }

  $('upload-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const file = fileInput.files[0];
    if (!file) return;
    if (file.size > MAX_MB * 1024 * 1024) return setStatus(`File too large (max ${MAX_MB} MB).`, true);

    $('submit').disabled = true;
    try {
      const password = $('password').value;
      const linkSecret = C.randomBytes(32);
      const salt = password ? C.randomBytes(16) : null;

      setStatus(password ? 'Deriving key from password…' : 'Preparing key…');
      const key = await C.buildKey(linkSecret, password, salt);

      setStatus('Encrypting…');
      const metaJson = JSON.stringify({ name: file.name, type: file.type || 'application/octet-stream', size: file.size });
      const encMeta = await C.encryptBytes(key, new TextEncoder().encode(metaJson));
      const encFile = await C.encryptBytes(key, await file.arrayBuffer());

      setStatus('Uploading…');
      const headers = {
        'Content-Type': 'application/octet-stream',
        'X-Encrypted-Meta': C.b64urlEncode(encMeta),
        'X-Expires-In': $('expiry').value,
        'X-Max-Downloads': $('downloads').value,
      };
      if (salt) headers['X-Password-Salt'] = C.b64urlEncode(salt);

      const res = await fetch('/api/upload', { method: 'POST', headers, body: encFile });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `Upload failed (${res.status})`);

      current = data;
      $('link').value = `${location.origin}/d/${data.id}#${C.b64urlEncode(linkSecret)}`;
      showQr($('link').value);
      $('upload-form').hidden = true;
      $('result').hidden = false;
      setStatus(password ? 'Done. Remember to send the password through a different channel.' : 'Done.');
    } catch (err) {
      setStatus(err.message, true);
    } finally {
      $('submit').disabled = false;
    }
  });

  $('copy').addEventListener('click', async () => {
    await navigator.clipboard.writeText($('link').value);
    $('copy').textContent = 'Copied!';
    setTimeout(() => ($('copy').textContent = 'Copy'), 1500);
  });

  $('delete').addEventListener('click', async () => {
    if (!current) return;
    const res = await fetch(`/api/file/${current.id}`, { method: 'DELETE', headers: { 'X-Delete-Token': current.deleteToken } });
    setStatus(res.ok ? 'File deleted from the server.' : 'Could not delete (already gone?).', !res.ok);
    $('delete').disabled = true;
  });

  $('another').addEventListener('click', () => location.reload());
})();

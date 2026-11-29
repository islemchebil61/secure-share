(async () => {
  const C = window.SecureCrypto;
  const $ = (id) => document.getElementById(id);

  function setStatus(msg, isError) {
    $('status').textContent = msg;
    $('status').classList.toggle('error', !!isError);
  }
  function fmtSize(n) {
    const u = ['B', 'KB', 'MB', 'GB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
  }

  if (!window.isSecureContext || !window.crypto || !crypto.subtle) {
    return setStatus('Decryption needs a secure connection. Open this link over HTTPS.', true);
  }

  const id = location.pathname.split('/').pop();
  const fragment = location.hash.slice(1);
  if (!fragment) return setStatus('This link is missing its key (the part after #).', true);

  let linkSecret;
  try {
    linkSecret = C.b64urlDecode(fragment);
    if (linkSecret.length !== 32) throw new Error();
  } catch {
    return setStatus('This link is malformed.', true);
  }

  const res = await fetch(`/api/file/${encodeURIComponent(id)}/info`);
  if (!res.ok) return setStatus('This file does not exist, has expired, or reached its download limit.', true);
  const info = await res.json();

  let key = null;
  let meta = null;

  // Decrypting the metadata proves the key (and password) are right
  // BEFORE we spend one of the limited downloads.
  async function tryUnlock(password) {
    const salt = info.salt ? C.b64urlDecode(info.salt) : null;
    const k = await C.buildKey(linkSecret, password, salt);
    const plain = await C.decryptBytes(k, C.b64urlDecode(info.encryptedMeta)); // throws if wrong
    key = k;
    meta = JSON.parse(new TextDecoder().decode(plain));
    $('filename').textContent = meta.name;
    $('details').textContent =
      `${fmtSize(meta.size)} · ${info.remainingDownloads} download(s) left · expires ${new Date(info.expiresAt).toLocaleString()}`;
    $('pw-wrap').hidden = true;
    $('unlock').hidden = true;
    $('download').hidden = false;
    setStatus('Ready.');
  }

  $('info').hidden = false;
  if (info.hasPassword) {
    $('pw-wrap').hidden = false;
    $('unlock').hidden = false;
    $('details').textContent = `${fmtSize(info.size)} (encrypted) · ${info.remainingDownloads} download(s) left`;
    setStatus('Enter the password to unlock.');
    const unlock = async () => {
      $('unlock').disabled = true;
      setStatus('Checking password…');
      try {
        await tryUnlock($('password').value);
      } catch {
        setStatus('Wrong password.', true);
      } finally {
        $('unlock').disabled = false;
      }
    };
    $('unlock').addEventListener('click', unlock);
    $('password').addEventListener('keydown', (e) => e.key === 'Enter' && unlock());
  } else {
    try {
      await tryUnlock('');
    } catch {
      return setStatus('Could not decrypt: the key in this link is wrong.', true);
    }
  }

  $('download').addEventListener('click', async () => {
    $('download').disabled = true;
    try {
      setStatus('Downloading…');
      const r = await fetch(`/api/file/${encodeURIComponent(id)}`);
      if (!r.ok) throw new Error('File no longer available.');
      const blob = await r.arrayBuffer();

      setStatus('Decrypting…');
      const plain = await C.decryptBytes(key, blob);

      const url = URL.createObjectURL(new Blob([plain], { type: 'application/octet-stream' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = meta.name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      setStatus('Done! File decrypted and saved.');
    } catch (err) {
      setStatus(err.message || 'Decryption failed: the file may have been tampered with.', true);
      $('download').disabled = false;
    }
  });
})();

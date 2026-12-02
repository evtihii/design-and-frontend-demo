(() => {
  const casesUrl = new URL('./', document.currentScript.src);
  const handoffKey = `${casesUrl.pathname}preview-handoff`;
  const trigger = document.querySelector('[data-preview-trigger]');
  const dialog = document.querySelector('#client-cases-dialog');
  const form = document.querySelector('#preview-form');
  const password = document.querySelector('#preview-password');
  const status = document.querySelector('#preview-status');
  const content = document.querySelector('#preview-content');
  const locked = document.querySelector('#preview-locked');
  const submitButton = form.querySelector('button');
  let attempt;

  function renderCases(cases) {
    const articles = cases.map(({ title, sections }) => {
      const article = document.createElement('article');
      const heading = document.createElement('h2');
      heading.textContent = title;
      article.append(heading);

      for (const { title, paragraphs } of sections) {
        const subheading = document.createElement('h3');
        subheading.textContent = title;
        article.append(subheading);

        for (const { label, text, quote } of paragraphs) {
          const block = document.createElement(quote ? 'blockquote' : 'p');
          if (label) {
            const emphasis = document.createElement('strong');
            emphasis.textContent = label + ' ';
            block.append(emphasis);
          }
          block.append(text);
          article.append(block);
        }
      }

      return article;
    });

    content.replaceChildren(...articles);
    content.hidden = false;
    locked.hidden = true;
  }

  if (content) {
    try {
      const handoff = sessionStorage.getItem(handoffKey);
      sessionStorage.removeItem(handoffKey);
      if (handoff) renderCases(JSON.parse(handoff));
    } catch {
      // The password form also works when session storage is unavailable.
    }
  }

  async function decryptCases(payload, phrase) {
    const fromBase64 = (value) => Uint8Array.from(atob(value), char => char.charCodeAt(0));
    const material = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(phrase), 'PBKDF2', false, ['deriveKey']
    );
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: fromBase64(payload.salt), iterations: 600_000, hash: 'SHA-256' },
      material, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromBase64(payload.iv) }, key, fromBase64(payload.ciphertext)
    );

    return JSON.parse(new TextDecoder().decode(plaintext));
  }

  trigger.addEventListener('click', () => {
    attempt?.abort();
    form.reset();
    submitButton.disabled = false;
    status.textContent = '';
    password.removeAttribute('aria-invalid');
    dialog.showModal();
  });

  dialog.querySelector('.preview-close').addEventListener('click', () => dialog.close());
  dialog.addEventListener('close', () => {
    if (dialog.open) return;
    attempt?.abort();
    form.reset();
    if (!locked?.hidden) trigger.focus();
  });

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!dialog.open || submitButton.disabled) return;

    if (location.protocol === 'file:' || !globalThis.crypto?.subtle) {
      status.textContent = 'Відкрийте сайт через HTTPS або localhost.';
      return;
    }

    const currentAttempt = new AbortController();
    attempt = currentAttempt;
    const phrase = password.value;
    submitButton.disabled = true;
    status.textContent = 'Перевіряємо пароль…';
    password.removeAttribute('aria-invalid');

    try {
      const response = await fetch(new URL('content.json', casesUrl), { signal: currentAttempt.signal });
      if (!response.ok) throw new Error('Preview request failed');
      const cases = await decryptCases(await response.json(), phrase);
      if (currentAttempt.signal.aborted || !dialog.open) return;

      form.reset();
      dialog.close();

      if (content) {
        renderCases(cases);
        const heading = content.querySelector('h2');
        heading.tabIndex = -1;
        heading.focus();
        return;
      }

      // Pass the unlocked cases to the next page once, without storing the password.
      try {
        sessionStorage.setItem(handoffKey, JSON.stringify(cases));
      } catch {
        // The destination can still be unlocked directly.
      }
      location.assign(casesUrl);
    } catch (error) {
      if (currentAttempt.signal.aborted || !dialog.open) return;
      if (error.name === 'OperationError') {
        status.textContent = 'Неправильний пароль. Спробуйте ще раз.';
        password.setAttribute('aria-invalid', 'true');
        password.focus();
        password.select();
      } else {
        status.textContent = 'Не вдалося завантажити кейси. Спробуйте ще раз.';
      }
    } finally {
      if (!currentAttempt.signal.aborted) submitButton.disabled = false;
    }
  });
})();

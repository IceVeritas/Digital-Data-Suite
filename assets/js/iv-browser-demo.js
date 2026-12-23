(() => {
    const lab = document.querySelector('#iv-browser .ivb-lab');
    const field = lab.querySelector('input');
    const original = field.defaultValue;
    const hint = lab.querySelector('#ivb-hint');
    const button = lab.querySelector('button');
    const graph = lab.querySelector('.ivb-graph');
    const state = lab.querySelector('.ivb-state');
    const rows = lab.querySelectorAll('.ivb-hash span');
    const reference = rows[0].textContent + rows[1].textContent;
    let revision = 0;

    function display(digest) {
        rows[0].textContent = digest.slice(0, 32);
        rows[1].textContent = digest.slice(32);
        graph.replaceChildren(...Array.from(digest, digit => {
            const bar = document.createElement('span');
            bar.style.height = (10 + 6 * parseInt(digit, 16)) + '%';
            return bar;
        }));
        graph.hidden = false;
        const changed = digest !== reference;
        lab.toggleAttribute('data-changed', changed);
        state.textContent = changed ? 'Huella distinta' : 'Huella original';
        button.textContent = changed ? 'Restaurar' : 'Cambiar cifra';
    }

    function fallback() {
        field.value = original;
        field.readOnly = true;
        button.hidden = true;
        hint.textContent = 'Huella del texto de ejemplo. Para editarlo, abre la página mediante HTTPS o localhost en un navegador compatible.';
        display(reference);
    }

    async function update() {
        const current = ++revision;
        const bytes = new TextEncoder().encode(field.value);
        try {
            const result = await crypto.subtle.digest('SHA-256', bytes);
            if (current !== revision) return;
            display(Array.from(new Uint8Array(result), b => b.toString(16).padStart(2, '0')).join(''));
        } catch {
            if (current === revision) fallback();
        }
    }

    if (!window.crypto?.subtle || !window.TextEncoder) return fallback();
    field.value = original;
    field.readOnly = false;
    button.hidden = false;
    field.addEventListener('input', update);
    button.addEventListener('click', () => {
        field.value = field.value === original ? original.replace('15', '16') : original;
        update();
    });
    update();
})();

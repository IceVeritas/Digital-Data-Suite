// Prueba de inclusión real del caso sintético CP15.4.
(() => {
    const panel = document.getElementById('ivb-proof');
    if (!panel) return;
    const digest = document.getElementById('ivb-leaf-digest').textContent.trim();
    const expectedRoot = document.getElementById('ivb-expected-root').textContent.trim();
    const status = document.getElementById('ivb-proof-result');
    const check = panel.querySelector('[data-proof-check]');
    const alter = panel.querySelector('[data-proof-alter]');
    const proof = [
    {
        "position": "left",
        "hash": "d880c472247eb688ae3c31b7190e9e94ba63ac2d9019f06be3a302ce407b506e"
    },
    {
        "position": "left",
        "hash": "d6e86e42216e6634847154df6081414055b75ec511d3f8f0ce94d34cb8e57205"
    },
    {
        "position": "left",
        "hash": "d0e392ed779741ea0d3118b322593a2962c66545772e7ea236f2a4cbed275124"
    },
    {
        "position": "right",
        "hash": "2bc0009d638d59dff40663d05fe561949ca0ef446f5888cf4ecec3ea802cf18a"
    }
];

    const bytes = hex => Uint8Array.from(hex.match(/../g), v => parseInt(v, 16));
    const hex = b => Array.from(b, n => n.toString(16).padStart(2, '0')).join('');
    async function hash(...arrays) {
        const input = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0));
        let offset = 0;
        for (const array of arrays) {
            input.set(array, offset);
            offset += array.length;
        }
        return new Uint8Array(await crypto.subtle.digest('SHA-256', input));
    }
    let request = 0;
    async function verify(modified) {
        const own = ++request;
        const candidate = modified ? (digest[0] === '0' ? '1' : '0') + digest.slice(1) : digest;
        status.textContent = 'Calculando…';
        try {
            let node = await hash(Uint8Array.of(0), bytes(candidate));
            for (const sibling of proof) {
                const b = bytes(sibling.hash);
                node = sibling.position === 'left' ? await hash(Uint8Array.of(1), b, node) : await hash(Uint8Array.of(1), node, b);
            }
            if (own !== request) return;
            const root = hex(node), equal = root === expectedRoot;
            status.dataset.state = equal ? 'ok' : 'bad';
            status.textContent = (equal ? 'Inclusión verificada. ' : 'Raíz distinta. Inclusión rechazada. ') + 'Raíz calculada: ' + root;
        } catch {
            if (own !== request) return;
            status.dataset.state = 'bad';
            status.textContent = 'No se pudo completar el cálculo en este navegador.';
        }
    }
    if (!window.crypto?.subtle) return;
    check.disabled = alter.disabled = false;
    status.textContent = 'Selecciona Verificar inclusión o Simular alteración.';
    check.addEventListener('click', () => verify(false));
    alter.addEventListener('click', () => verify(true));
})();

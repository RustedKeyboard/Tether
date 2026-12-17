(function () {
    const STORAGE_KEY = 'tether_theme_v1';

    const PRESETS = {
        midnight_teal: {
            label: 'Midnight Teal',
            bg: '#1a1a2e',
            surface: '#16213e',
            card: '#1e2a4a',
            input_bg: '#0f172a',
            border: '#2d3b5e',
            accent: '#4ecdc4',
            text: '#e2e8f0',
            muted: '#94a3b8'
        },
        obsidian_emerald: {
            label: 'Obsidian Emerald',
            bg: '#0b0f14',
            surface: '#111827',
            card: '#1f2937',
            input_bg: '#090d12',
            border: '#374151',
            accent: '#10b981',
            text: '#f3f4f6',
            muted: '#9ca3af'
        },
        cyber_violet: {
            label: 'Cyber Violet',
            bg: '#13111c',
            surface: '#1c1829',
            card: '#27223a',
            input_bg: '#0d0b14',
            border: '#3b3355',
            accent: '#a78bfa',
            text: '#ede9fe',
            muted: '#a5a0c4'
        },
        amber_terminal: {
            label: 'Amber Terminal',
            bg: '#141210',
            surface: '#1e1b18',
            card: '#2b2621',
            input_bg: '#0e0c0b',
            border: '#443b33',
            accent: '#f59e0b',
            text: '#fef3c7',
            muted: '#b5a695'
        },
        crimson_ops: {
            label: 'Crimson Ops',
            bg: '#121216',
            surface: '#1b1b22',
            card: '#252530',
            input_bg: '#0c0c10',
            border: '#3a3a4a',
            accent: '#f43f5e',
            text: '#f1f5f9',
            muted: '#94a3b8'
        },
        clean_light: {
            label: 'Clean Light',
            bg: '#f1f5f9',
            surface: '#ffffff',
            card: '#e8eef5',
            input_bg: '#ffffff',
            border: '#cbd5e1',
            accent: '#0d9488',
            text: '#0f172a',
            muted: '#475569'
        }
    };

    const DEFAULT_THEME = Object.assign({ preset: 'midnight_teal' }, PRESETS.midnight_teal);
    delete DEFAULT_THEME.label;

    function isHex(v) {
        return typeof v === 'string' && /^#[0-9a-fA-F]{6}$/.test(v);
    }

    function normalizeTheme(raw) {
        const out = Object.assign({}, DEFAULT_THEME);
        if (!raw || typeof raw !== 'object') return out;
        if (typeof raw.preset === 'string' && raw.preset.length > 0 && raw.preset.length <= 32) {
            out.preset = raw.preset;
        }
        for (const k of ['bg', 'surface', 'card', 'input_bg', 'border', 'accent', 'text', 'muted']) {
            if (isHex(raw[k])) out[k] = raw[k].toLowerCase();
        }
        return out;
    }

    function computeContrastText(hex) {
        if (!isHex(hex)) return '#0f172a';
        const r = parseInt(hex.slice(1, 3), 16) / 255;
        const g = parseInt(hex.slice(3, 5), 16) / 255;
        const b = parseInt(hex.slice(5, 7), 16) / 255;
        const lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
        return lum > 0.48 ? '#0f172a' : '#ffffff';
    }

    function hexToRgba(hex, alpha) {
        if (!isHex(hex)) return `rgba(78,204,196,${alpha})`;
        const r = parseInt(hex.slice(1, 3), 16);
        const g = parseInt(hex.slice(3, 5), 16);
        const b = parseInt(hex.slice(5, 7), 16);
        return `rgba(${r},${g},${b},${alpha})`;
    }

    let currentTheme = Object.assign({}, DEFAULT_THEME);
    const listeners = [];

    function applyTheme(raw, cacheLocal = true) {
        const t = normalizeTheme(raw);
        currentTheme = t;
        const root = document.documentElement;
        root.style.setProperty('--bg', t.bg);
        root.style.setProperty('--surface', t.surface);
        root.style.setProperty('--card', t.card);
        root.style.setProperty('--input-bg', t.input_bg);
        root.style.setProperty('--border', t.border);
        root.style.setProperty('--accent', t.accent);
        root.style.setProperty('--accent-text', computeContrastText(t.accent));
        root.style.setProperty('--accent-soft', hexToRgba(t.accent, 0.16));
        root.style.setProperty('--accent-glow', hexToRgba(t.accent, 0.35));
        root.style.setProperty('--text', t.text);
        root.style.setProperty('--muted', t.muted);
        if (cacheLocal) {
            try {
                localStorage.setItem(STORAGE_KEY, JSON.stringify(t));
            } catch (_) {}
        }
        listeners.forEach(fn => {
            try { fn(t); } catch (_) {}
        });
        return t;
    }

    // Immediate zero-flash apply from localStorage before first paint.
    try {
        const cached = localStorage.getItem(STORAGE_KEY);
        if (cached) {
            applyTheme(JSON.parse(cached), false);
        } else {
            applyTheme(DEFAULT_THEME, false);
        }
    } catch (_) {
        applyTheme(DEFAULT_THEME, false);
    }

    async function syncFromServer() {
        try {
            const p = (window.location && window.location.pathname) || '';
            const endpoint = (p === '/login' || p === '/login.html' || p === '/assets/login.html')
                ? '/api/auth/status'
                : '/api/settings';
            const resp = await fetch(endpoint);
            if (!resp.ok) return currentTheme;
            const data = await resp.json();
            if (data && data.theme) {
                return applyTheme(data.theme, true);
            }
        } catch (_) {}
        return currentTheme;
    }

    async function saveTheme(themeObj) {
        const t = applyTheme(themeObj, true);
        const resp = await fetch('/api/settings', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ theme: t })
        });
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const data = await resp.json();
        if (data && data.theme) {
            return applyTheme(data.theme, true);
        }
        return t;
    }

    function mountThemeEditor(containerId, onSavedToast) {
        const container = document.getElementById(containerId);
        if (!container) return;

        const fields = [
            { key: 'bg', label: 'Background' },
            { key: 'surface', label: 'Surface' },
            { key: 'card', label: 'Cards / Headers' },
            { key: 'input_bg', label: 'Inputs / Wells' },
            { key: 'border', label: 'Borders' },
            { key: 'accent', label: 'Accent' },
            { key: 'text', label: 'Text' },
            { key: 'muted', label: 'Muted Text' }
        ];

        container.innerHTML = '';

        const presetRow = document.createElement('div');
        presetRow.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px';

        const pickerGrid = document.createElement('div');
        pickerGrid.style.cssText = 'display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin-bottom:14px';

        const inputs = {};
        const presetBtns = {};

        function syncControls(t) {
            for (const f of fields) {
                if (inputs[f.key]) {
                    inputs[f.key].color.value = t[f.key];
                    inputs[f.key].hex.textContent = t[f.key];
                }
            }
            for (const [id, btn] of Object.entries(presetBtns)) {
                btn.style.outline = t.preset === id ? '2px solid var(--accent)' : 'none';
            }
        }

        for (const [id, p] of Object.entries(PRESETS)) {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.dataset.preset = id;
            btn.style.cssText = 'display:inline-flex;align-items:center;gap:8px;padding:7px 12px;border-radius:8px;border:1px solid var(--border);background:var(--input-bg);color:var(--text);cursor:pointer;font-size:13px;font-weight:600';
            btn.innerHTML = `<span style="display:inline-flex;gap:2px"><span style="width:12px;height:12px;border-radius:3px;background:${p.bg};border:1px solid #64748b"></span><span style="width:12px;height:12px;border-radius:3px;background:${p.card};border:1px solid #64748b"></span><span style="width:12px;height:12px;border-radius:3px;background:${p.accent}"></span></span><span>${p.label}</span>`;
            btn.addEventListener('click', () => {
                const next = Object.assign({ preset: id }, p);
                delete next.label;
                applyTheme(next, true);
                syncControls(currentTheme);
            });
            presetBtns[id] = btn;
            presetRow.appendChild(btn);
        }

        for (const f of fields) {
            const box = document.createElement('label');
            box.style.cssText = 'display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:8px;background:var(--input-bg);border:1px solid var(--border);cursor:pointer;margin:0;font-size:12px;font-weight:600;color:var(--text)';

            const colorInp = document.createElement('input');
            colorInp.type = 'color';
            colorInp.id = containerId + '-' + f.key;
            colorInp.value = currentTheme[f.key];
            colorInp.style.cssText = 'width:28px;height:28px;border:none;background:transparent;cursor:pointer;padding:0';

            const meta = document.createElement('div');
            meta.style.cssText = 'display:flex;flex-direction:column;line-height:1.25';
            const lbl = document.createElement('span');
            lbl.textContent = f.label;
            const hexSpan = document.createElement('span');
            hexSpan.style.cssText = 'font-family:Consolas,monospace;font-size:11px;color:var(--muted)';
            hexSpan.textContent = currentTheme[f.key];
            meta.appendChild(lbl);
            meta.appendChild(hexSpan);

            colorInp.addEventListener('input', () => {
                const next = Object.assign({}, currentTheme, { preset: 'custom' });
                next[f.key] = colorInp.value;
                applyTheme(next, true);
                syncControls(currentTheme);
            });

            inputs[f.key] = { color: colorInp, hex: hexSpan };
            box.appendChild(colorInp);
            box.appendChild(meta);
            pickerGrid.appendChild(box);
        }

        const actions = document.createElement('div');
        actions.style.cssText = 'display:flex;gap:10px;flex-wrap:wrap;align-items:center';

        const saveBtn = document.createElement('button');
        saveBtn.type = 'button';
        saveBtn.className = 'btn';
        saveBtn.style.width = 'auto';
        saveBtn.textContent = 'Save Color Scheme';
        saveBtn.addEventListener('click', async () => {
            saveBtn.disabled = true;
            try {
                await saveTheme(currentTheme);
                if (onSavedToast) onSavedToast(true, `Color scheme "${currentTheme.preset}" saved for all pages.`);
            } catch (err) {
                if (onSavedToast) onSavedToast(false, 'Failed to save color scheme: ' + err.message);
            } finally {
                saveBtn.disabled = false;
            }
        });

        const resetBtn = document.createElement('button');
        resetBtn.type = 'button';
        resetBtn.className = 'btn btn-secondary';
        resetBtn.style.width = 'auto';
        resetBtn.textContent = 'Reset to Default';
        resetBtn.addEventListener('click', async () => {
            applyTheme(DEFAULT_THEME, true);
            syncControls(currentTheme);
            try {
                await saveTheme(DEFAULT_THEME);
                if (onSavedToast) onSavedToast(true, 'Color scheme reset to Midnight Teal.');
            } catch (err) {
                if (onSavedToast) onSavedToast(false, 'Failed to reset color scheme: ' + err.message);
            }
        });

        actions.appendChild(saveBtn);
        actions.appendChild(resetBtn);

        container.appendChild(presetRow);
        container.appendChild(pickerGrid);
        container.appendChild(actions);

        syncControls(currentTheme);
        listeners.push(syncControls);
    }

    window.TetherTheme = {
        PRESETS,
        DEFAULT_THEME,
        getCurrent: () => Object.assign({}, currentTheme),
        applyTheme,
        syncFromServer,
        saveTheme,
        mountThemeEditor,
        onChange: (fn) => listeners.push(fn)
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => syncFromServer());
    } else {
        syncFromServer();
    }
})();

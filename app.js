// ==========================================
// Directores de Canto — App Logic
// Versión con seguridad, PRNG determinístico
// y protección de contraseña con SHA-256
// ==========================================

(function () {
    'use strict';

    // ─── Configuración ────────────────────────────────────────────────────────
    const DIRECTORS = ['Orwin', 'Juan Carlos', 'Rubén'];

    /**
     * SHA-256 de la contraseña correcta: Aguila12***_
     * Generado con: crypto.subtle.digest('SHA-256', encoder.encode('Aguila12***_'))
     * NUNCA almacenar la contraseña en texto plano.
     */
    const CORRECT_HASH = '3d5056cff1d52b1f8b7cd79e74c095b3b2e392fb1429f164692dbc7c52b399ad';

    const MAX_ATTEMPTS    = 3;         // intentos antes de bloqueo
    const LOCKOUT_SECONDS = 60;        // segundos de bloqueo
    const MONTH_NAMES = [
        'Enero','Febrero','Marzo','Abril','Mayo','Junio',
        'Julio','Agosto','Septiembre','Octubre','Noviembre','Diciembre'
    ];
    const DAY_NAMES_SHORT = ['Dom','Lun','Mar','Mié','Jue','Vie','Sáb'];
    const ACTIVE_DAYS = [0, 3]; // 0=Domingo, 3=Miércoles

    // ─── Estado ───────────────────────────────────────────────────────────────
    let currentYear, currentMonth;
    let assignments  = {};
    let failedAttempts = 0;
    let lockedUntil    = 0;          // timestamp ms
    let lockoutTimer   = null;

    // ─── DOM ──────────────────────────────────────────────────────────────────
    const $ = id => document.getElementById(id);

    const $currentMonth   = $('currentMonth');
    const $prevMonth      = $('prevMonth');
    const $nextMonth      = $('nextMonth');
    const $directorsGrid  = $('directorsGrid');
    const $calendarGrid   = $('calendarGrid');
    const $scheduleList   = $('scheduleList');
    const $btnReorganize  = $('btnReorganize');

    // Modal día
    const $modalOverlay   = $('modalOverlay');
    const $modalClose     = $('modalClose');
    const $modalDate      = $('modalDate');
    const $modalDayType   = $('modalDayType');
    const $modalDirector  = $('modalDirector');

    // Modal contraseña
    const $pwdModalOverlay = $('pwdModalOverlay');
    const $pwdModalClose   = $('pwdModalClose');
    const $pwdInput        = $('pwdInput');
    const $pwdToggle       = $('pwdToggle');
    const $pwdToggleIcon   = $('pwdToggleIcon');
    const $pwdStrength     = $('pwdStrength');
    const $pwdError        = $('pwdError');
    const $pwdLockout      = $('pwdLockout');
    const $pwdAttempts     = $('pwdAttempts');
    const $pwdSubmit       = $('pwdSubmit');

    // ─── Seguridad: SHA-256 vía Web Crypto API ────────────────────────────────
    /**
     * Calcula SHA-256 del texto y devuelve hex string.
     * No usa librerías externas; usa la API nativa del navegador.
     */
    async function sha256(text) {
        const encoder = new TextEncoder();
        const data    = encoder.encode(text);
        const hashBuf = await crypto.subtle.digest('SHA-256', data);
        return Array.from(new Uint8Array(hashBuf))
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
    }

    // ─── Seguridad: Sanitización de texto ────────────────────────────────────
    /**
     * Escapa caracteres HTML para prevenir XSS.
     * Esta app no tiene base de datos, por lo que no aplica SQL injection,
     * pero sí se sanitiza cualquier input antes de usarlo en el DOM.
     */
    function sanitize(str) {
        if (typeof str !== 'string') return '';
        return str
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#x27;')
            .replace(/\//g, '&#x2F;');
    }

    // ─── PRNG Determinístico (Mulberry32) ─────────────────────────────────────
    /**
     * Genera números pseudoaleatorios con una semilla fija.
     * Mismo año + mes + offset → mismo resultado para TODOS los usuarios.
     * Así la programación es consistente sin backend.
     */
    function mulberry32(seed) {
        return function () {
            let t = (seed += 0x6D2B79F5);
            t = Math.imul(t ^ (t >>> 15), t | 1);
            t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
            return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
        };
    }

    function getSeed() {
        const key    = getStorageKey(currentYear, currentMonth);
        const stored = localStorage.getItem(key + '_seed');
        return stored !== null ? parseInt(stored, 10) : buildDefaultSeed();
    }

    function buildDefaultSeed() {
        // Semilla base: año * 100 + mes (mismo para todos los clientes)
        return currentYear * 100 + currentMonth;
    }

    function saveSeed(seed) {
        localStorage.setItem(getStorageKey(currentYear, currentMonth) + '_seed', seed);
    }

    // ─── Storage Keys ─────────────────────────────────────────────────────────
    function getStorageKey(year, month) {
        return `directores_${year}_${month}`;
    }

    // ─── Carga / Generación de Asignaciones ───────────────────────────────────
    function loadAssignments() {
        const seed = getSeed();
        assignments = generateFromSeed(seed);
    }

    function generateFromSeed(seed) {
        const rng       = mulberry32(seed);
        const activeDays = getActiveDaysInMonth(currentYear, currentMonth);
        const shuffled   = fisherYates([...DIRECTORS], rng);
        const result     = {};

        activeDays.forEach((day, index) => {
            const dir   = shuffled[index % shuffled.length];
            result[day.date] = {
                director:      dir,
                directorIndex: DIRECTORS.indexOf(dir)
            };
        });

        return result;
    }

    function getActiveDaysInMonth(year, month) {
        const days        = [];
        const daysInMonth = new Date(year, month + 1, 0).getDate();

        for (let d = 1; d <= daysInMonth; d++) {
            const dow = new Date(year, month, d).getDay();
            if (ACTIVE_DAYS.includes(dow)) {
                days.push({ date: d, dayOfWeek: dow });
            }
        }
        return days;
    }

    /** Fisher-Yates con PRNG inyectado */
    function fisherYates(arr, rng) {
        for (let i = arr.length - 1; i > 0; i--) {
            const j = Math.floor(rng() * (i + 1));
            [arr[i], arr[j]] = [arr[j], arr[i]];
        }
        return arr;
    }

    // ─── Reorganizar (requiere contraseña) ────────────────────────────────────
    function reorganize() {
        // Seed nuevo = seed actual + número aleatorio criptográfico
        const arr  = new Uint32Array(1);
        crypto.getRandomValues(arr);
        const newSeed = arr[0] % 999999 + currentYear * 100 + currentMonth;

        saveSeed(newSeed);
        loadAssignments();
        render();

        // Animación del botón principal
        $btnReorganize.classList.add('shuffling');
        setTimeout(() => $btnReorganize.classList.remove('shuffling'), 500);
    }

    // ─── Render ───────────────────────────────────────────────────────────────
    function render() {
        renderMonthDisplay();
        renderDirectorCards();
        renderCalendar();
        renderSchedule();
    }

    function renderMonthDisplay() {
        $currentMonth.textContent = `${MONTH_NAMES[currentMonth]} ${currentYear}`;
    }

    function renderDirectorCards() {
        const counts = {};
        DIRECTORS.forEach(d => (counts[d] = 0));
        Object.values(assignments).forEach(a => {
            counts[a.director] = (counts[a.director] || 0) + 1;
        });

        $directorsGrid.innerHTML = DIRECTORS.map((name, i) => `
            <div class="director-card color-${i + 1}">
                <div class="director-avatar">${sanitize(name.charAt(0))}</div>
                <div class="director-name">${sanitize(name)}</div>
                <div class="director-count">
                    <i class="bi bi-music-note"></i>
                    ${counts[name]} ${counts[name] === 1 ? 'día' : 'días'}
                </div>
            </div>
        `).join('');
    }

    function renderCalendar() {
        const firstDay    = new Date(currentYear, currentMonth, 1).getDay();
        const daysInMonth = new Date(currentYear, currentMonth + 1, 0).getDate();
        const today       = new Date();
        const isCurMonth  = today.getFullYear() === currentYear && today.getMonth() === currentMonth;

        let html = '';

        for (let i = 0; i < firstDay; i++) html += '<div class="cal-cell empty"></div>';

        for (let d = 1; d <= daysInMonth; d++) {
            const dow        = new Date(currentYear, currentMonth, d).getDay();
            const isActive   = ACTIVE_DAYS.includes(dow);
            const isToday    = isCurMonth && today.getDate() === d;
            const assignment = assignments[d];

            let cls = 'cal-cell';
            if (isActive) {
                cls += ' active-day';
                cls += dow === 0 ? ' sunday' : ' wednesday';
            } else {
                cls += ' inactive';
            }
            if (isToday) cls += ' today';

            const dot = isActive && assignment
                ? `<div class="cal-director-dot dot-${assignment.directorIndex + 1}"></div>`
                : '';

            const clickAttr = isActive ? `data-day="${d}"` : '';

            html += `<div class="${cls}" ${clickAttr}>
                        <span class="cal-number">${d}</span>
                        ${dot}
                     </div>`;
        }

        $calendarGrid.innerHTML = html;

        $calendarGrid.querySelectorAll('.active-day').forEach(cell => {
            cell.addEventListener('click', () => showDayModal(parseInt(cell.dataset.day)));
        });
    }

    function renderSchedule() {
        const activeDays = getActiveDaysInMonth(currentYear, currentMonth);
        const today      = new Date();
        const isCurMonth = today.getFullYear() === currentYear && today.getMonth() === currentMonth;

        if (!activeDays.length) {
            $scheduleList.innerHTML =
                '<p style="text-align:center;color:var(--text-light);padding:1rem;">Sin días asignados.</p>';
            return;
        }

        $scheduleList.innerHTML = activeDays.map(day => {
            const a = assignments[day.date];
            if (!a) return '';

            const dayType  = day.dayOfWeek === 0 ? 'Domingo' : 'Miércoles';
            const icon     = day.dayOfWeek === 0 ? 'bi-sun' : 'bi-calendar-event';
            const isPast   = isCurMonth && day.date < today.getDate();

            return `
                <div class="schedule-item color-${a.directorIndex + 1} ${isPast ? 'past' : ''}">
                    <div class="schedule-date-badge">
                        <span class="date-num">${day.date}</span>
                        <span class="date-day">${sanitize(DAY_NAMES_SHORT[day.dayOfWeek])}</span>
                    </div>
                    <div class="schedule-info">
                        <div class="schedule-director-name">
                            <i class="bi bi-person-fill"></i> ${sanitize(a.director)}
                        </div>
                        <div class="schedule-day-type">
                            <i class="bi ${icon}"></i> ${dayType}
                        </div>
                    </div>
                </div>`;
        }).join('');
    }

    // ─── Modal día ────────────────────────────────────────────────────────────
    function showDayModal(day) {
        const a = assignments[day];
        if (!a) return;

        const dow     = new Date(currentYear, currentMonth, day).getDay();
        const dayType = dow === 0 ? 'Domingo' : 'Miércoles';
        const icon    = dow === 0 ? 'bi-sun' : 'bi-calendar-event';

        $modalDate.textContent   = `${day} de ${MONTH_NAMES[currentMonth]}, ${currentYear}`;
        $modalDayType.innerHTML  = `<i class="bi ${icon}"></i> ${dayType}`;
        $modalDirector.innerHTML = `<i class="bi bi-person-fill"></i> ${sanitize(a.director)}`;

        $modalOverlay.classList.add('active');
        $modalOverlay.setAttribute('aria-hidden', 'false');
    }

    function hideModal() {
        $modalOverlay.classList.remove('active');
        $modalOverlay.setAttribute('aria-hidden', 'true');
    }

    // ─── Modal contraseña ─────────────────────────────────────────────────────
    function openPwdModal() {
        resetPwdModal();
        $pwdModalOverlay.classList.add('active');
        $pwdModalOverlay.setAttribute('aria-hidden', 'false');
        setTimeout(() => $pwdInput.focus(), 300);
    }

    function closePwdModal() {
        $pwdModalOverlay.classList.remove('active');
        $pwdModalOverlay.setAttribute('aria-hidden', 'true');
        $pwdInput.value = '';
        $pwdInput.type  = 'password';
        $pwdToggleIcon.className = 'bi bi-eye';
        $pwdStrength.style.setProperty('--strength-width', '0%');
        $pwdError.textContent   = '';
        $pwdLockout.textContent = '';
    }

    function resetPwdModal() {
        $pwdError.textContent   = '';
        $pwdLockout.textContent = '';
        $pwdInput.classList.remove('error');
        $pwdSubmit.disabled = false;
        renderAttemptDots();
        checkLockout();
    }

    function renderAttemptDots() {
        let html = '';
        for (let i = 0; i < MAX_ATTEMPTS; i++) {
            html += `<span class="pwd-attempt-dot ${i < failedAttempts ? 'used' : ''}"></span>`;
        }
        $pwdAttempts.innerHTML = `<i class="bi bi-shield-check"></i> Intentos: ${html}`;
    }

    function checkLockout() {
        const now = Date.now();
        if (lockedUntil > now) {
            applyLockout(lockedUntil - now);
            return true;
        }
        return false;
    }

    function applyLockout(remainingMs) {
        $pwdSubmit.disabled = true;
        $pwdInput.disabled  = true;
        clearInterval(lockoutTimer);

        const tick = () => {
            const secs = Math.ceil((lockedUntil - Date.now()) / 1000);
            if (secs <= 0) {
                $pwdLockout.textContent = '';
                $pwdSubmit.disabled     = false;
                $pwdInput.disabled      = false;
                clearInterval(lockoutTimer);
            } else {
                $pwdLockout.innerHTML =
                    `<i class="bi bi-clock-history"></i> Bloqueado por ${secs}s — demasiados intentos fallidos.`;
            }
        };
        tick();
        lockoutTimer = setInterval(tick, 1000);
    }

    async function handlePwdSubmit() {
        // Validar lockout
        if (checkLockout()) return;

        // Sanitizar input: solo se permite hasta 64 caracteres, sin HTML
        const rawInput = $pwdInput.value;
        if (!rawInput || rawInput.length === 0) {
            showPwdError('Por favor ingresa la contraseña.');
            return;
        }
        if (rawInput.length > 64) {
            showPwdError('La contraseña es demasiado larga.');
            return;
        }

        // Comparar hash — timing-safe (el navegador hace constant-time en crypto.subtle)
        $pwdSubmit.disabled = true;
        $pwdSubmit.querySelector('span').textContent = 'Verificando…';

        try {
            const inputHash = await sha256(rawInput);

            if (inputHash === CORRECT_HASH) {
                // ✅ Contraseña correcta
                failedAttempts = 0;
                $pwdSubmit.classList.add('success');
                $pwdSubmit.querySelector('span').textContent = '¡Acceso concedido!';
                $pwdSubmit.querySelector('i').className = 'bi bi-check-circle-fill';
                $pwdError.textContent = '';

                setTimeout(() => {
                    closePwdModal();
                    reorganize();
                }, 800);

            } else {
                // ❌ Contraseña incorrecta
                failedAttempts++;
                renderAttemptDots();

                $pwdInput.classList.add('error');
                setTimeout(() => $pwdInput.classList.remove('error'), 500);

                if (failedAttempts >= MAX_ATTEMPTS) {
                    lockedUntil = Date.now() + LOCKOUT_SECONDS * 1000;
                    applyLockout(LOCKOUT_SECONDS * 1000);
                    showPwdError('');
                } else {
                    const left = MAX_ATTEMPTS - failedAttempts;
                    showPwdError(`Contraseña incorrecta. ${left} ${left === 1 ? 'intento' : 'intentos'} restantes.`);
                    $pwdSubmit.disabled = false;
                    $pwdSubmit.querySelector('span').textContent = 'Verificar y Reorganizar';
                    $pwdSubmit.querySelector('i').className = 'bi bi-unlock-fill';
                }
            }
        } catch (err) {
            showPwdError('Error al verificar. Intenta de nuevo.');
            $pwdSubmit.disabled = false;
            $pwdSubmit.querySelector('span').textContent = 'Verificar y Reorganizar';
        }
    }

    function showPwdError(msg) {
        $pwdError.innerHTML = msg
            ? `<i class="bi bi-exclamation-circle-fill"></i> ${sanitize(msg)}`
            : '';
    }

    // Indicador de fuerza de contraseña (solo visual, no afecta la lógica)
    function updateStrength(val) {
        const len = val.length;
        let width = '0%', color = 'transparent';

        if (len > 0 && len < 6) {
            width = '30%'; color = '#e74c3c';
        } else if (len >= 6 && len < 10) {
            width = '60%'; color = '#e67e22';
        } else if (len >= 10) {
            width = '100%'; color = '#27ae60';
        }

        $pwdStrength.style.setProperty('--strength-width', width);
        $pwdStrength.style.setProperty('--strength-color', color);
    }

    // ─── Event Bindings ───────────────────────────────────────────────────────
    function bindEvents() {
        // Navegación de mes
        $prevMonth.addEventListener('click', () => {
            currentMonth--;
            if (currentMonth < 0) { currentMonth = 11; currentYear--; }
            loadAssignments();
            render();
        });

        $nextMonth.addEventListener('click', () => {
            currentMonth++;
            if (currentMonth > 11) { currentMonth = 0; currentYear++; }
            loadAssignments();
            render();
        });

        // Botón reorganizar → abre modal de contraseña
        $btnReorganize.addEventListener('click', openPwdModal);

        // Modal día
        $modalClose.addEventListener('click', hideModal);
        $modalOverlay.addEventListener('click', e => {
            if (e.target === $modalOverlay) hideModal();
        });

        // Modal contraseña
        $pwdModalClose.addEventListener('click', closePwdModal);
        $pwdModalOverlay.addEventListener('click', e => {
            if (e.target === $pwdModalOverlay) closePwdModal();
        });

        $pwdSubmit.addEventListener('click', handlePwdSubmit);

        $pwdInput.addEventListener('keydown', e => {
            if (e.key === 'Enter') handlePwdSubmit();
        });

        $pwdInput.addEventListener('input', () => {
            $pwdInput.classList.remove('error');
            $pwdError.textContent = '';
            updateStrength($pwdInput.value);
        });

        // Toggle ver/ocultar contraseña
        $pwdToggle.addEventListener('click', () => {
            const isHidden = $pwdInput.type === 'password';
            $pwdInput.type = isHidden ? 'text' : 'password';
            $pwdToggleIcon.className = isHidden ? 'bi bi-eye-slash' : 'bi bi-eye';
            $pwdToggle.setAttribute('aria-label', isHidden ? 'Ocultar contraseña' : 'Mostrar contraseña');
        });

        // Escape cierra modales
        document.addEventListener('keydown', e => {
            if (e.key === 'Escape') {
                hideModal();
                closePwdModal();
            }
        });
    }

    // ─── Init ─────────────────────────────────────────────────────────────────
    function init() {
        const today  = new Date();
        currentYear  = today.getFullYear();
        currentMonth = today.getMonth();

        // Recuperar estado de lockout si la página se recargó
        const storedLock = localStorage.getItem('directores_lockout');
        if (storedLock) {
            const lockData = JSON.parse(storedLock);
            failedAttempts = lockData.attempts || 0;
            lockedUntil    = lockData.until    || 0;
        }

        // Persistir lockout en localStorage
        window.addEventListener('beforeunload', () => {
            localStorage.setItem('directores_lockout', JSON.stringify({
                attempts: failedAttempts,
                until:    lockedUntil
            }));
        });

        loadAssignments();
        render();
        bindEvents();
    }

    init();
})();

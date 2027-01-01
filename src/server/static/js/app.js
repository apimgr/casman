// casman - Universal Man Page Viewer

(function() {
    'use strict';

    const appConfig = document.currentScript;
    const appBasePath = appConfig ? appConfig.dataset.baseurl || '/' : '/';
    const appAPIBase = appConfig ? appConfig.dataset.apiBase || '/api/v1' : '/api/v1';

    // Initialize when DOM is ready
    let frontendMessages = {};
    try {
        frontendMessages = JSON.parse(appConfig && appConfig.dataset.messages || '{}');
    } catch (_) {
        frontendMessages = {};
    }
    const toastIcons = { success: '✓', error: '✗', warning: '⚠', info: 'ℹ' };
    const toastQueue = [];
    const activeToasts = new Map();
    let nextToastID = 1;
    const THEMES = ['dark', 'light', 'auto'];
    const submitButtonStates = new WeakMap();

    function nextTheme(current) {
        return THEMES[(THEMES.indexOf(current) + 1) % THEMES.length];
    }

    function setSubmitBusy(form, busy) {
        Array.from(form.elements).filter(function(element) {
            return element.type === 'submit';
        }).forEach(function(button) {
            if (busy) {
                if (submitButtonStates.has(button)) return;
                const state = {
                    children: button.tagName === 'BUTTON' ? Array.from(button.childNodes, child => child.cloneNode(true)) : [],
                    value: button.value,
                    minWidth: button.style.minWidth,
                    ariaBusy: button.getAttribute('aria-busy'),
                    ariaDisabled: button.getAttribute('aria-disabled'),
                    ariaLabel: button.getAttribute('aria-label'),
                    loadingLabel: null
                };
                submitButtonStates.set(button, state);
                button.style.minWidth = button.offsetWidth + 'px';
                button.setAttribute('aria-busy', 'true');
                button.setAttribute('aria-disabled', 'true');
                const loadingText = button.dataset.loadingText || (appConfig && appConfig.dataset.loadingText) || '';
                if (loadingText) {
                    if (button.tagName === 'INPUT') {
                        button.setAttribute('aria-label', loadingText);
                        const label = document.createElement('span');
                        label.className = 'text-muted';
                        label.setAttribute('role', 'status');
                        label.textContent = loadingText;
                        button.insertAdjacentElement('afterend', label);
                        state.loadingLabel = label;
                    } else {
                        button.textContent = loadingText;
                    }
                }
                return;
            }
            const state = submitButtonStates.get(button);
            if (!state) return;
            if (state.loadingLabel) state.loadingLabel.remove();
            if (button.tagName === 'INPUT') button.value = state.value;
            else {
                button.replaceChildren(...state.children);
            }
            button.style.minWidth = state.minWidth;
            if (state.ariaBusy === null) button.removeAttribute('aria-busy');
            else button.setAttribute('aria-busy', state.ariaBusy);
            if (state.ariaDisabled === null) button.removeAttribute('aria-disabled');
            else button.setAttribute('aria-disabled', state.ariaDisabled);
            if (state.ariaLabel === null) button.removeAttribute('aria-label');
            else button.setAttribute('aria-label', state.ariaLabel);
            submitButtonStates.delete(button);
        });
        if (busy) form.dataset.submitting = 'true';
        else delete form.dataset.submitting;
    }

    function prepareSubmitRetry(form) {
        setSubmitBusy(form, false);
    }

    document.addEventListener('submit', function(event) {
        const form = event.target;
        if (!(form instanceof HTMLFormElement) || form.method === 'dialog') return;
        if (form.dataset.submitting) {
            event.preventDefault();
            event.stopImmediatePropagation();
            return;
        }
        setSubmitBusy(form, true);
    }, true);

    window.addEventListener('pageshow', function(event) {
        if (event.persisted) {
            document.querySelectorAll('form[data-submitting]').forEach(function(form) {
                setSubmitBusy(form, false);
            });
        }
    });

    function appPath(value) {
        const prefix = appBasePath;
        if (prefix === '/' || !value.startsWith('/') || value.startsWith('//')) return value;
        const base = prefix.replace(/\/+$/, '');
        if (value === base || value.startsWith(base + '/')) return value;
        return base + value;
    }

    function apiPath(value) {
        return appPath(appAPIBase + value);
    }


    function tr(key, values) {
        let message = frontendMessages[key] || frontendMessages.translation_unavailable || '';
        Object.keys(values || {}).forEach(name => {
            message = message.split('{' + name + '}').join(String(values[name]));
        });
        return message;
    }

    function syncBannerDock() {
        const dock = document.getElementById('banner-dock');
        const hasBanner = dock && Array.from(dock.children).some(function(child) { return !child.hidden; });
        document.body.classList.toggle('has-banner-dock', Boolean(hasBanner));
    }

    function initBuildRecovery() {
        const stampMeta = document.querySelector('meta[name="build-stamp"]');
        const renderedStamp = stampMeta && stampMeta.content;
        if (!renderedStamp || typeof window.fetch !== 'function') return;

        const storageKey = (appConfig && appConfig.dataset.offlineApp || 'casman') + '_recovered';
        const dirtyForms = new Set();
        let activeRequests = 0;
        let newestStamp = '';
        let reloadQueued = false;
        const originalFetch = window.fetch.bind(window);

        function reloadOnce() {
            if (!newestStamp || reloadQueued || dirtyForms.size || activeRequests) return;
            try {
                if (window.sessionStorage.getItem(storageKey) === newestStamp) return;
                window.sessionStorage.setItem(storageKey, newestStamp);
            } catch (_) {}
            reloadQueued = true;
            window.location.reload();
        }

        function showReloadAction() {
            const dock = document.getElementById('banner-dock');
            if (!dock || dock.querySelector('[data-update-banner="build"]')) return;
            const banner = document.createElement('div');
            banner.className = 'site-banner site-banner-info';
            banner.setAttribute('data-update-banner', 'build');
            banner.setAttribute('role', 'status');
            banner.setAttribute('aria-live', 'polite');
            const message = document.createElement('span');
            message.className = 'site-banner-text';
            message.textContent = dock.dataset.updateAvailable || '';
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'btn btn-primary btn-sm';
            button.textContent = dock.dataset.updateNow || '';
            button.addEventListener('click', function() {
                dirtyForms.clear();
                reloadOnce();
            });
            banner.append(message, button);
            dock.append(banner);
            syncBannerDock();
        }

        function markDirty(event) {
            if (!(event.target instanceof HTMLElement)) return;
            const form = event.target.closest('form');
            if (form) dirtyForms.add(form);
        }

        document.addEventListener('input', markDirty, true);
        document.addEventListener('change', markDirty, true);
        window.fetch = function(input, init) {
            activeRequests += 1;
            const controller = new AbortController();
            const options = Object.assign({}, init || {}, { signal: controller.signal });
            const externalSignal = (init && init.signal) || (input instanceof Request && input.signal);
            const abortFromCaller = function() { controller.abort(); };
            if (externalSignal) {
                if (externalSignal.aborted) controller.abort();
                else externalSignal.addEventListener('abort', abortFromCaller, { once: true });
            }
            const timeout = window.setTimeout(function() { controller.abort(); }, 30000);
            return originalFetch(input, options).then(function(response) {
                const responseStamp = response.headers.get('X-Build');
                if (responseStamp && responseStamp !== renderedStamp) {
                    newestStamp = responseStamp;
                    if (dirtyForms.size) showReloadAction();
                }
                activeRequests -= 1;
                if (response.ok) {
                    dirtyForms.forEach(function(form) {
                        if (form.dataset.submitting) dirtyForms.delete(form);
                    });
                }
                window.setTimeout(reloadOnce, 0);
                return response;
            }, function(error) {
                activeRequests -= 1;
                throw error;
            }).finally(function() {
                window.clearTimeout(timeout);
                if (externalSignal) externalSignal.removeEventListener('abort', abortFromCaller);
            });
        };
    }

    function init() {
        initInstallPrompt();
        initCopyButtons();
        initGalleryModals();
        initToastFlash();
        initOfflineStrings();
        initOfflineIndicator();
        initBuildRecovery();
        initServiceWorker();
        initConsent();
        initAnnouncements();
        initThemeToggle();
        initPrintButton();
        initHealthAutoRefresh();
        initValidationErrorFocus();
    }

    document.addEventListener('DOMContentLoaded', init, { once: true });

    function initValidationErrorFocus() {
        const invalidField = Array.from(document.querySelectorAll('form [aria-invalid="true"]')).find(function(field) {
            return !field.matches(':disabled') && !field.closest('[hidden]') && field.getClientRects().length > 0;
        });
        if (invalidField) invalidField.focus();
    }

    function initHealthAutoRefresh() {
        const message = document.querySelector('[data-js-health-auto-refresh]');
        const pauseButton = document.querySelector('[data-js-health-auto-refresh-pause]');
        const marker = '__COUNTDOWN__';
        const text = message && message.dataset.message || '';
        const markerIndex = text.indexOf(marker);
        if (!message || !pauseButton || markerIndex < 0) return;

        let remaining = 30;
        let paused = Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
        const countdown = document.createElement('span');
        countdown.id = 'countdown';
        countdown.textContent = String(remaining);
        message.append(
            document.createTextNode(text.slice(0, markerIndex)),
            countdown,
            document.createTextNode(text.slice(markerIndex + marker.length))
        );
        message.hidden = false;
        pauseButton.hidden = false;
        pauseButton.setAttribute('aria-pressed', String(paused));
        pauseButton.textContent = paused ? pauseButton.dataset.resumeLabel : pauseButton.dataset.pauseLabel;
        pauseButton.addEventListener('click', function() {
            paused = !paused;
            pauseButton.setAttribute('aria-pressed', String(paused));
            pauseButton.textContent = paused ? pauseButton.dataset.resumeLabel : pauseButton.dataset.pauseLabel;
        });

        function tick() {
            if (!paused) {
                if (remaining <= 1) {
                    window.location.reload();
                    return;
                }
                remaining -= 1;
                countdown.textContent = String(remaining);
            }
            window.setTimeout(tick, 1000);
        }
        window.setTimeout(tick, 1000);
    }

    function initThemeToggle() {
        document.querySelectorAll('.theme-toggle-form').forEach(function(form) {
            form.addEventListener('submit', async function(event) {
                event.preventDefault();
                const live = (document.documentElement.className.match(/\btheme-(dark|light|auto)\b/) || [])[1] || 'dark';
                const next = nextTheme(live);
                form.elements.theme.value = next;
                try {
                    const response = await fetch(form.action, {
                        method: 'POST',
                        body: new URLSearchParams(new FormData(form)),
                        credentials: 'same-origin',
                        headers: { 'X-CSRF-Token': form.elements.csrf_token.value }
                    });
                    if (!response.ok) {
                    prepareSubmitRetry(form, response);
                    return;
                    }
                    document.documentElement.classList.remove(...THEMES.map(function(theme) { return 'theme-' + theme; }));
                    document.documentElement.classList.add('theme-' + next);
                    form.elements.theme.value = nextTheme(next);
                    setSubmitBusy(form, false);
                } catch (_error) {
                    prepareSubmitRetry(form);
                }
            });
        });
    }

    function initAnnouncements() {
        document.querySelectorAll('.site-banner .site-banner-dismiss').forEach(function(form) {
            form.addEventListener('submit', function(event) {
                event.preventDefault();
                fetch(form.action, {
                    method: 'POST',
                    body: new URLSearchParams(new FormData(form)),
                    credentials: 'same-origin',
                    headers: { 'Accept': 'text/html' }
                }).then(function(response) {
                    if (!response.ok) {
                        prepareSubmitRetry(form, response);
                        return;
                    }
                    const banner = form.closest('.site-banner');
                    if (banner) banner.remove();
                }).catch(function() {
                    prepareSubmitRetry(form);
                });
            });
        });
    }

    function initOfflineStrings() {
        if (!isInstalledApp() && !serviceWorkerRequired()) return;
        if (!('caches' in window) || !document.body) return;
        const strings = {
            lang: appConfig ? appConfig.dataset.offlineLang || 'en' : 'en',
            dir: appConfig ? appConfig.dataset.offlineDirection || 'ltr' : 'ltr',
            title: appConfig ? appConfig.dataset.offlineTitle || '' : '',
            heading: appConfig ? appConfig.dataset.offlineHeading || '' : '',
            message: appConfig ? appConfig.dataset.offlineMessage || '' : '',
            unavailable_title: appConfig ? appConfig.dataset.offlineUnavailableTitle || '' : '',
            unavailable_heading: appConfig ? appConfig.dataset.offlineUnavailableHeading || '' : '',
            unavailable_message: appConfig ? appConfig.dataset.offlineUnavailableMessage || '' : '',
            reload: appConfig ? appConfig.dataset.offlineReload || '' : ''
        };
        const appName = appConfig ? appConfig.dataset.offlineApp || 'casman' : 'casman';
        caches.open(appName + '-offline-strings').then(function(cache) {
            return cache.put(appPath('/offline-strings.json'), new Response(JSON.stringify(strings), {
                headers: { 'Content-Type': 'application/json' }
            }));
        }).catch(function() {});
    }

    function isInstalledApp() {
        return Boolean((window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || window.navigator.standalone === true);
    }

    function serviceWorkerRequired() {
        return document.querySelector('meta[name="service-worker"][content="required"]') !== null;
    }

    function initOfflineIndicator() {
        const indicator = document.getElementById('offline-indicator');
        if (!indicator) return;
        indicator.textContent = appConfig && appConfig.dataset.offlineIndicator || '';
        function update() {
            const offline = navigator.onLine === false;
            indicator.hidden = !offline;
            syncBannerDock();
        }
        window.addEventListener('online', update);
        window.addEventListener('offline', update);
        update();
    }

    function initToastFlash() {
        const flash = document.querySelector('[data-js-toast-flash]');
        if (flash) showToast(flash.textContent, flash.dataset.jsToastFlash || 'info');
    }

    function toastDurations() {
        const data = (document.getElementById('toast-container') || {}).dataset || {};
        function seconds(value, fallback) {
            const parsed = Number.parseFloat(value);
            return Number.isFinite(parsed) && parsed >= 0 ? parsed * 1000 : fallback * 1000;
        }
        return {
            success: seconds(data.toastDuration, 3),
            info: seconds(data.toastDuration, 3),
            warning: seconds(data.toastWarningDuration, 5),
            error: 0
        };
    }

    function showToast(message, type) {
        const container = document.getElementById('toast-container');
        if (!container) return '';
        const toastType = Object.prototype.hasOwnProperty.call(toastIcons, type) ? type : 'info';
        const toastID = String(nextToastID++);
        const duration = toastDurations()[toastType];
        toastQueue.push({ id: toastID, message: String(message), type: toastType, duration: duration });
        displayQueuedToasts();
        return toastID;
    }

    function displayQueuedToasts() {
        const container = document.getElementById('toast-container');
        while (container && activeToasts.size < 5 && toastQueue.length) {
            const item = toastQueue.shift();
            const toast = document.createElement('div');
            toast.className = 'toast toast-' + item.type;
            toast.dataset.toastId = item.id;
            const urgent = item.type === 'error';
            toast.setAttribute('role', urgent ? 'alert' : 'status');
            toast.setAttribute('aria-live', urgent ? 'assertive' : 'polite');
            toast.setAttribute('aria-atomic', 'true');
            const icon = document.createElement('span');
            icon.className = 'toast-icon';
            icon.setAttribute('aria-hidden', 'true');
            icon.textContent = toastIcons[item.type];
            const text = document.createElement('span');
            text.className = 'toast-message';
            text.textContent = item.message;
            const close = document.createElement('button');
            close.className = 'toast-close';
            close.type = 'button';
            close.setAttribute('aria-label', appConfig.dataset.toastCloseLabel || tr('close'));
            close.textContent = '×';
            const state = { element: toast, timer: 0, started: 0, remaining: item.duration };
            activeToasts.set(item.id, state);
            close.addEventListener('click', function(event) { event.stopPropagation(); dismissToast(item.id); });
            toast.addEventListener('click', function() { dismissToast(item.id); });
            toast.addEventListener('mouseenter', function() { pauseToast(item.id); });
            toast.addEventListener('mouseleave', function() { resumeToast(item.id); });
            toast.append(icon, text, close);
            if (item.duration > 0) {
                const progress = document.createElement('span');
                progress.className = 'toast-progress';
                progress.setAttribute('aria-hidden', 'true');
                toast.append(progress);
            }
            container.prepend(toast);
            requestAnimationFrame(function() { toast.classList.add('toast-visible'); });
            resumeToast(item.id);
        }
    }

    function pauseToast(id) {
        const state = activeToasts.get(String(id));
        if (!state || !state.timer) return;
        window.clearTimeout(state.timer);
        state.timer = 0;
        state.remaining = Math.max(0, state.remaining - (performance.now() - state.started));
    }

    function resumeToast(id) {
        const state = activeToasts.get(String(id));
        if (!state || state.timer || state.remaining <= 0) return;
        state.started = performance.now();
        state.timer = window.setTimeout(function() { dismissToast(id); }, state.remaining);
    }

    function dismissToast(id) {
        const key = String(id);
        const state = activeToasts.get(key);
        if (!state || state.closing) return;
        state.closing = true;
        window.clearTimeout(state.timer);
        state.element.classList.remove('toast-visible');
        state.element.classList.add('toast-removing');
        window.setTimeout(function() {
            state.element.remove();
            activeToasts.delete(key);
            displayQueuedToasts();
        }, 250);
    }

    function dismissAllToasts() {
        Array.from(activeToasts.keys()).forEach(dismissToast);
        toastQueue.length = 0;
    }

    window.showToast = showToast;
    window.dismissToast = dismissToast;
    window.dismissAllToasts = dismissAllToasts;
    document.addEventListener('keydown', function(event) {
        if (event.key === 'Escape') {
            const topToast = document.querySelector('#toast-container .toast');
            if (topToast) dismissToast(topToast.dataset.toastId);
        }
    });

    function initServiceWorker() {
        if (!('serviceWorker' in navigator)) return;
        const dock = document.getElementById('banner-dock');
        let updateAccepted = false;
        let reloading = false;
        let reloadTimer = 0;

        function publishOfflineVariant(worker) {
            const meta = document.querySelector('meta[name="offline-variant"]');
            const variant = meta && meta.content;
            if (worker && variant) worker.postMessage({ type: 'OFFLINE_VARIANT', variant: variant });
        }

        function publishNetworkState(worker) {
            if (worker) worker.postMessage({ type: 'NETWORK_STATE', online: navigator.onLine !== false });
        }

        window.addEventListener('online', function() { publishNetworkState(navigator.serviceWorker.controller); });
        window.addEventListener('offline', function() { publishNetworkState(navigator.serviceWorker.controller); });
        publishNetworkState(navigator.serviceWorker.controller);

        navigator.serviceWorker.addEventListener('controllerchange', function() {
            const worker = navigator.serviceWorker.controller;
            publishOfflineVariant(worker);
            publishNetworkState(worker);
            if (!updateAccepted || reloading) return;
            reloading = true;
            window.clearTimeout(reloadTimer);
            window.location.reload();
        });

        window.addEventListener('load', function() {
            if (!isInstalledApp() && !serviceWorkerRequired()) {
                removeServiceWorkers();
                return;
            }
            navigator.serviceWorker.register(appPath('/service-worker.js'), { scope: appBasePath, updateViaCache: 'none' }).then(function(registration) {
            const worker = navigator.serviceWorker.controller || registration.active;
            publishOfflineVariant(worker);
            publishNetworkState(worker);
            function showUpdate() {
                if (!registration.waiting || !navigator.serviceWorker.controller) return;
                if (isInstalledApp() && dock) showInstalledUpdate(registration.waiting);
                else activateWaitingWorker(registration.waiting);
            }
            function showInstalledUpdate(waiting) {
                if (!dock || dock.querySelector('[data-update-banner="worker"]')) return;
                const banner = document.createElement('div');
                banner.className = 'site-banner site-banner-info';
                banner.setAttribute('data-update-banner', 'worker');
                banner.setAttribute('role', 'status');
                banner.setAttribute('aria-live', 'polite');
                const message = document.createElement('span');
                message.className = 'site-banner-text';
                message.textContent = dock.dataset.updateAvailable || '';
                const update = document.createElement('button');
                update.type = 'button';
                update.className = 'btn btn-primary btn-sm';
                update.textContent = dock.dataset.updateNow || '';
                update.addEventListener('click', function() { activateWaitingWorker(waiting); });
                const later = document.createElement('button');
                later.type = 'button';
                later.className = 'btn btn-secondary btn-sm';
                later.textContent = dock.dataset.updateLater || '';
                later.addEventListener('click', function() {
                    banner.remove();
                    syncBannerDock();
                });
                banner.append(message, update, later);
                dock.append(banner);
                syncBannerDock();
            }
            function activateWaitingWorker(waiting) {
                if (updateAccepted) return;
                updateAccepted = true;
                waiting.postMessage({ type: 'SKIP_WAITING' });
                reloadTimer = window.setTimeout(function() {
                    if (reloading) return;
                    reloading = true;
                    window.location.reload();
                }, 5000);
            }
            if (registration.waiting && navigator.serviceWorker.controller) activateWaitingWorker(registration.waiting);
            showUpdate();
            registration.addEventListener('updatefound', function() {
                const worker = registration.installing;
                if (!worker) return;
                worker.addEventListener('statechange', function() {
                    if (worker.state === 'installed') showUpdate();
                });
            });
            let updateCheckTimer = 0;
            function checkForUpdate() {
                registration.update().catch(function() {});
                window.clearTimeout(updateCheckTimer);
                updateCheckTimer = window.setTimeout(checkForUpdate, 60 * 60 * 1000);
            }
            checkForUpdate();
            document.addEventListener('visibilitychange', function() { if (document.visibilityState === 'visible') checkForUpdate(); });
            window.addEventListener('online', checkForUpdate);
            }).catch(function() {});
        }, { once: true });
    }

    function removeServiceWorkers() {
        const scope = new URL(appBasePath, window.location.origin).href;
        const appName = appConfig && appConfig.dataset.offlineApp || 'casman';
        Promise.all([
            navigator.serviceWorker.getRegistrations().then(function(registrations) {
                return Promise.all(registrations.filter(function(registration) { return registration.scope === scope; }).map(function(registration) { return registration.unregister(); }));
            }),
            ('caches' in window ? caches.keys().then(function(names) { return Promise.all(names.filter(function(name) { return name.startsWith(appName + '-'); }).map(function(name) { return caches.delete(name); })); }) : Promise.resolve())
        ]).catch(function() {});
    }

    function initInstallPrompt() {
        const button = document.querySelector('[data-install-action]');
        if (!button) return;

        let deferredPrompt = null;
        window.addEventListener('beforeinstallprompt', function(event) {
            event.preventDefault();
            deferredPrompt = event;
            button.hidden = false;
        });

        button.addEventListener('click', function() {
            if (!deferredPrompt) return;
            const prompt = deferredPrompt;
            deferredPrompt = null;
            button.disabled = true;
            Promise.resolve().then(function() {
                return prompt.prompt();
            }).then(function() {
                return prompt.userChoice;
            }).then(function() {
                button.hidden = true;
            }).catch(function() {
                button.hidden = true;
            }).finally(function() {
                button.disabled = false;
            });
        });

        window.addEventListener('appinstalled', function() {
            button.hidden = true;
            deferredPrompt = null;
        });
    }

    function initPrintButton() {
        document.querySelectorAll('[data-js-print]').forEach(function(button) {
            button.addEventListener('click', function() {
                window.print();
            });
        });
    }

    function initConsent() {
        const dialog = document.getElementById('cookie-preferences-modal');
        if (dialog) dialog.addEventListener('keydown', function(event) {
            if (event.key !== 'Tab' || !dialog.open) return;
            const focusable = Array.from(dialog.querySelectorAll('a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])'))
                .filter(element => !element.hidden && element.getClientRects().length > 0);
            if (!focusable.length) {
                event.preventDefault();
                return;
            }
            const first = focusable[0];
            const last = focusable[focusable.length - 1];
            if (event.shiftKey && document.activeElement === first) {
                event.preventDefault();
                last.focus();
            } else if (!event.shiftKey && document.activeElement === last) {
                event.preventDefault();
                first.focus();
            }
        });
        document.querySelectorAll('[data-js-cookie-preferences]').forEach(function(trigger) {
            trigger.addEventListener('click', function(event) {
                if (!dialog || typeof dialog.showModal !== 'function') return;
                event.preventDefault();
                dialog.showModal();
            });
        });

        function enhanceForm(form, afterSuccess) {
            form.addEventListener('submit', function(event) {
                event.preventDefault();
                fetch(form.action, {
                    method: 'POST',
                    body: new URLSearchParams(new FormData(form)),
                    credentials: 'same-origin',
                    headers: { 'Accept': 'text/html', 'Content-Type': 'application/x-www-form-urlencoded' }
                }).then(function(response) {
                    if (!response.ok) {
                        prepareSubmitRetry(form, response);
                        return;
                    }
                    afterSuccess();
                }).catch(function() {
                    prepareSubmitRetry(form);
                    setSubmitBusy(form, true);
                    form.submit();
                });
            });
        }

        document.querySelectorAll('#cookie-consent form[action]').forEach(function(form) {
            enhanceForm(form, function() { window.location.reload(); });
        });
        document.querySelectorAll('#cookie-preferences-save[action]').forEach(function(form) {
            enhanceForm(form, function() { window.location.reload(); });
        });
    }

    function initGalleryModals() {
        document.querySelectorAll('[data-js-modal-open]').forEach(function(trigger) {
            const dialog = document.getElementById(trigger.dataset.jsModalOpen);
            if (!dialog || typeof dialog.showModal !== 'function') return;
            trigger.addEventListener('click', function() {
                dialog.showModal();
            });
            dialog.addEventListener('click', function(event) {
                if (event.target === dialog) dialog.close();
            });
        });
    }

    // Generic copy controls use the clipboard after a visitor's gesture.
    function initCopyButtons() {
        document.querySelectorAll('[data-js-copy][data-copy]').forEach(btn => {
            if (!btn.dataset.copiedLabel) btn.dataset.copiedLabel = appConfig && appConfig.dataset.copiedLabel || tr('copied');
            if (!btn.hasAttribute('aria-live')) btn.setAttribute('aria-live', 'polite');
            btn.addEventListener('click', () => copyText(visibleCopyText(btn), btn));
            btn.hidden = false;
        });
        document.querySelectorAll('[data-js-copy-visible]').forEach(btn => {
            const container = btn.closest('.copy-control');
            const value = container && container.querySelector('.copy-value');
            if (!value) return;
            if (!btn.dataset.copiedLabel) btn.dataset.copiedLabel = appConfig && appConfig.dataset.copiedLabel || tr('copied');
            if (!btn.hasAttribute('aria-live')) btn.setAttribute('aria-live', 'polite');
            btn.addEventListener('click', () => copyText(value.innerText, btn));
            btn.hidden = false;
        });
    }

    function visibleCopyText(btn) {
        const container = btn.closest('.code-block');
        const value = container && container.querySelector('.copy-value, .code-content, pre code, pre');
        return value ? value.innerText : '';
    }

    function copyIcon(value = '📋') {
        const icon = document.createElement('span');
        icon.className = 'copy-icon';
        icon.setAttribute('aria-hidden', 'true');
        icon.textContent = value;
        return icon;
    }

    function copyLabel() {
        const label = document.createElement('span');
        label.className = 'copy-text';
        return label;
    }

    function copyText(text, btn) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(() => showCopyFeedback(btn, true)).catch(() => fallback(text, btn));
        } else {
            fallback(text, btn);
        }
    }

    function fallback(text, btn) {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.className = 'clipboard-fallback';
        document.body.appendChild(ta);
        ta.select();
        let copied = false;
        try { copied = document.execCommand('copy'); } catch (_) {}
        document.body.removeChild(ta);
        showCopyFeedback(btn, copied);
    }

    function showCopyFeedback(btn, copied) {
        const icon = btn.querySelector('.copy-icon');
        const label = btn.querySelector('.copy-text');
        const message = copied ? (btn.dataset.copiedLabel || tr('copied')) : tr('copy_failed');
        const originalIcon = icon && icon.textContent;
        const originalLabel = label && label.textContent;
        const originalText = !icon && !label ? btn.textContent : '';
        const originalAriaLabel = btn.getAttribute('aria-label');
        if (icon) icon.textContent = copied ? '✓' : '✗';
        if (label) label.textContent = message;
        if (!icon && !label) btn.textContent = (copied ? '✓ ' : '✗ ') + message;
        if (originalAriaLabel !== null) btn.setAttribute('aria-label', message);
        if (copied) btn.classList.add('is-copied');
        setTimeout(() => {
            if (icon) icon.textContent = originalIcon;
            if (label) label.textContent = originalLabel;
            if (!icon && !label) btn.textContent = originalText;
            if (originalAriaLabel !== null) btn.setAttribute('aria-label', originalAriaLabel);
            btn.classList.remove('is-copied');
        }, 2000);
    }

    // -------------------------------------------------------------------
    // Cross-reference hover preview: hovering a SEE ALSO link fetches
    // /api/v1/whatis/{name} and shows a tooltip with the one-line
    // description. Per IDEA.md "Cross-references — Hover preview".
    // -------------------------------------------------------------------

    // Bookmark functionality








    window.casmanUI = {
        path: appPath,
        apiPath,
        translate: tr,
        setSubmitBusy,
        prepareSubmitRetry,
        toast: showToast,
        copyText,
        copyIcon,
        copyLabel,
        copiedLabel: appConfig && appConfig.dataset.copiedLabel || tr('copied')
    };
})();

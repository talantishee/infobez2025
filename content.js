// SecurityGuard - Content Script
(function() {
    'use strict';

    console.log('🛡️ SecurityGuard content script loaded for:', window.location.href);

    // Конфигурация
    const CONFIG = {
        // Ключевые слова майнинга
        MINING_KEYWORDS: [
            'coin-hive', 'cryptonight', 'miner', 'webassembly', 'wasm',
            'crypto', 'hash', 'coinimp', 'jsecoin', 'minero',
            'cryptoloot', 'deepminer', 'webmine', 'crypto-webminer',
            'cryptonight.wasm', 'mining', 'crypto-miner',
            'coinhive', 'authedmine', 'minr', 'cryptonight-js'
        ],

        // Фишинговые паттерны в доменах
        PHISHING_DOMAINS: [
            'login-', 'verify-', 'confirm-', 'update-', 'security-',
            'account-', 'password-', 'bank-', 'pay-', 'secure-',
            'facebook-', 'vk-', 'google-', 'yandex-', 'instagram-',
            'whatsapp-', 'telegram-', 'steam-', 'sberbank-', 'tinkoff-'
        ],

        // Подозрительные паттерны в URL
        SUSPICIOUS_URL_PATTERNS: [
            /login\.php$/i,
            /update\.(php|html)$/i,
            /secure-/i,
            /verify-account/i,
            /password-reset/i,
            /\.exe$/i,
            /\.zip$/i,
            /javascript:/i,
            /data:/i,
            /blob:/i
        ],

        // Опасные расширения файлов
        DANGEROUS_EXTENSIONS: [
            '.exe', '.msi', '.bat', '.ps1', '.scr', '.jar',
            '.apk', '.dmg', '.sh', '.vbs', '.js', '.hta'
        ],

        // Бренды для проверки подделок
        POPULAR_BRANDS: {
            'facebook': ['facebook.com', 'fb.com'],
            'вконтакте': ['vk.com', 'vkontakte.ru'],
            'vk': ['vk.com'],
            'google': ['google.com', 'google.ru', 'gmail.com'],
            'yandex': ['yandex.ru', 'ya.ru'],
            'яндекс': ['yandex.ru', 'ya.ru'],
            'instagram': ['instagram.com'],
            'whatsapp': ['whatsapp.com'],
            'telegram': ['telegram.org', 't.me'],
            'sberbank': ['sberbank.ru'],
            'tinkoff': ['tinkoff.ru'],
            'alfa': ['alfabank.ru'],
            'vtb': ['vtb.ru'],
            'paypal': ['paypal.com'],
            'steam': ['steampowered.com', 'steamcommunity.com']
        },

        // Подозрительные параметры в URL
        SUSPICIOUS_PARAMS: [
            { pattern: /[?&](token|auth|key|secret)=/i, severity: 35 },
            { pattern: /[?&](password|pass|pwd)=/i, severity: 40 },
            { pattern: /[?&](credit|card|cc|cvv|exp)=/i, severity: 45 }
        ],

        // Подозрительные слова для несоответствия
        MISMATCH_WORDS: {
            'видео': ['.exe', '.zip', '.msi', '.scr', '.bat'],
            'видеофайл': ['.exe', '.zip', '.msi'],
            'документ': ['.exe', '.zip', '.rar', '.7z'],
            'файл': ['.exe', '.msi', '.bat'],
            'картинка': ['.exe', '.scr'],
            'изображение': ['.exe', '.scr']
        }
    };

    class SecurityAnalyzer {
        constructor() {
            this.analysis = null;
            this.highlightedLinks = new Set();
            this.workerCount = 0;
            this.externalScriptCount = 0;
            this.popupCount = 0;
            this.formCount = 0;
            this.websocketConnections = [];
            this.isAnalyzing = false;
            this.analysisComplete = false;
            this.lastAnalysisTime = 0;
            this.ANALYSIS_COOLDOWN = 30000;
            this.isPageStable = false;
            this.stabilityCheckCount = 0;
            this.init();
        }

        init() {
            console.log('🔧 Initializing SecurityAnalyzer...');

            this.injectStyles();

            // Ждем полной стабильности страницы перед анализом
            this.waitForPageStability();

            this.setupMutationObserver();
            this.setupMonitors();

            // Отправляем статус готовности
            this.sendReadyStatus();
        }

        waitForPageStability() {
            console.log('⏳ Waiting for page stability...');

            // Ждем DOMContentLoaded
            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', () => {
                    console.log('✅ DOMContentLoaded fired');
                    this.checkPageStability();
                });
            } else {
                this.checkPageStability();
            }
        }

        checkPageStability() {
            const checkInterval = 1000;
            const maxChecks = 10;

            const stabilityCheck = () => {
                this.stabilityCheckCount++;

                // Проверяем стабильность страницы
                const isStable = this.isPageStableCheck();

                if (isStable || this.stabilityCheckCount >= maxChecks) {
                    console.log(`📊 Page ${isStable ? 'stable' : 'not stable after max checks'}, starting analysis...`);
                    this.isPageStable = true;

                    // Даем дополнительное время для загрузки контента
                    setTimeout(() => {
                        this.scheduleAnalysis(1000);
                    }, 2000);
                } else {
                    console.log(`🔍 Stability check ${this.stabilityCheckCount}/${maxChecks} - retrying...`);
                    setTimeout(stabilityCheck, checkInterval);
                }
            };

            // Первая проверка через 2 секунды после DOMContentLoaded
            setTimeout(stabilityCheck, 2000);
        }

        isPageStableCheck() {
            const checks = [];

            // 1. Есть ли основной контент
            checks.push(document.body && document.body.children.length > 5);

            // 2. Загружены ли основные скрипты
            const scriptCount = document.querySelectorAll('script').length;
            checks.push(scriptCount > 0);

            // 3. Есть ли контент в body
            const textContent = document.body.textContent || '';
            checks.push(textContent.length > 100);

            // 4. Загружены ли изображения
            const imgCount = document.querySelectorAll('img').length;
            const loadedImages = Array.from(document.querySelectorAll('img')).filter(img => img.complete).length;
            checks.push(imgCount === 0 || loadedImages > 0);

            // Страница считается стабильной, если выполнено большинство проверок
            const passedChecks = checks.filter(Boolean).length;
            const stabilityScore = passedChecks / checks.length;

            console.log(`Stability score: ${Math.round(stabilityScore * 100)}% (${passedChecks}/${checks.length} checks)`);

            return stabilityScore >= 0.6;
        }

        scheduleAnalysis(delay) {
            console.log(`⏰ Scheduling analysis in ${delay}ms`);
            setTimeout(() => {
                const now = Date.now();
                if (!this.isAnalyzing && (now - this.lastAnalysisTime > this.ANALYSIS_COOLDOWN)) {
                    this.startAnalysis();
                } else if (this.isAnalyzing) {
                    console.log('⚠️ Analysis already in progress');
                } else {
                    console.log(`⚠️ Analysis on cooldown, last was ${Math.round((now - this.lastAnalysisTime)/1000)}s ago`);
                }
            }, delay);
        }

        setupMonitors() {
            this.setupWebWorkerMonitor();
            this.setupWebSocketMonitor();
            this.setupPopupMonitor();
        }

        setupWebWorkerMonitor() {
            const originalWorker = window.Worker;
            const self = this;

            window.Worker = function(...args) {
                self.workerCount++;

                if (self.workerCount > 2) {
                    if (self.analysis) {
                        self.analysis.threats.push(`Создано много Web Workers (${self.workerCount})`);
                        self.analysis.score -= 20;
                    }
                }

                // Проверяем имя скрипта воркера
                if (args[0] && typeof args[0] === 'string') {
                    const workerScript = args[0].toLowerCase();
                    CONFIG.MINING_KEYWORDS.forEach(keyword => {
                        if (workerScript.includes(keyword)) {
                            if (self.analysis) {
                                self.analysis.threats.push(`Web Worker с подозрительным именем`);
                                self.analysis.score -= 25;
                            }
                        }
                    });
                }

                return new originalWorker(...args);
            };
        }

        setupWebSocketMonitor() {
            const originalWebSocket = window.WebSocket;
            const self = this;

            window.WebSocket = function(...args) {
                const ws = new originalWebSocket(...args);

                self.websocketConnections.push({
                    url: args[0],
                    timestamp: new Date().toISOString()
                });

                // Проверяем URL WebSocket
                const url = args[0].toLowerCase();
                CONFIG.MINING_KEYWORDS.forEach(keyword => {
                    if (url.includes(keyword)) {
                        if (self.analysis) {
                            self.analysis.websocketWarnings.push(`Подозрительное WebSocket соединение`);
                            self.analysis.score -= 25;
                        }
                    }
                });

                return ws;
            };
        }

        setupPopupMonitor() {
            const originalOpen = window.open;
            const self = this;

            window.open = function(...args) {
                self.popupCount++;

                if (args[0] && typeof args[0] === 'string') {
                    const url = args[0].toLowerCase();

                    // Проверяем социальную инженерию в URL
                    const sePatterns = [
                        /бесплатн[а-яё]+|даром|free/i,
                        /выигр[а-яё]+|победил|winner|приз/i,
                        /срочн[а-яё]+|немедленно|urgent|быстро/i
                    ];

                    sePatterns.forEach(pattern => {
                        if (pattern.test(url)) {
                            if (self.analysis) {
                                self.analysis.popupWarnings.push(`Всплывающее окно с социальной инженерией`);
                                self.analysis.score -= 20;
                            }
                        }
                    });
                }

                return originalOpen.apply(window, args);
            };
        }

        async startAnalysis() {
            if (this.isAnalyzing) {
                console.log('⚠️ Analysis already in progress');
                return;
            }

            this.isAnalyzing = true;
            console.log('🔍 Starting security analysis...');

            try {
                // Отправляем сообщение о начале анализа
                this.sendAnalysisStarted();

                await this.performAnalysis();
            } catch (error) {
                console.error('❌ Error during analysis:', error);
                this.isAnalyzing = false;
            }
        }

        async performAnalysis() {
            console.log('📊 Performing detailed analysis...');

            // Создаем предварительный анализ с нейтральной оценкой
            const preliminaryAnalysis = {
                score: 85,
                threats: ['Анализ выполняется...'],
                miningDetected: false,
                miningDetails: [],
                suspiciousLinks: [],
                suspiciousParams: [],
                websocketWarnings: [],
                popupWarnings: [],
                formWarnings: [],
                mixedContentWarnings: [],
                pageInfo: this.getPageInfo(),
                timestamp: new Date().toISOString(),
                status: 'checking',
                metrics: {
                    scriptCount: 0,
                    workerCount: this.workerCount,
                    formCount: 0,
                    popupCount: this.popupCount
                }
            };

            // Отправляем предварительные данные
            window.securityAnalysis = preliminaryAnalysis;
            this.sendToPopup(preliminaryAnalysis, false);

            // Даем время для полного анализа
            await new Promise(resolve => setTimeout(resolve, 500));

            // Теперь выполняем полный анализ
            this.analysis = {
                score: 100,
                threats: [],
                miningDetected: false,
                miningDetails: [],
                suspiciousLinks: [],
                suspiciousParams: [],
                websocketWarnings: [],
                popupWarnings: [],
                formWarnings: [],
                mixedContentWarnings: [],
                pageInfo: this.getPageInfo(),
                timestamp: new Date().toISOString(),
                status: 'safe',
                metrics: {
                    scriptCount: 0,
                    workerCount: this.workerCount,
                    formCount: 0,
                    popupCount: this.popupCount
                }
            };

            // Выполняем проверки
            this.checkHTTPS();
            this.checkDomainSafety();

            // Проверки, которые зависят от загрузки контента, делаем только если страница стабильна
            if (this.isPageStable) {
                this.checkMining();
                this.checkLongUrls();
                this.checkExternalScripts();
                this.checkHiddenElements();
                this.checkWebWorkers();
                this.checkWebSockets();
                this.checkPopups();
                this.checkForms();
                this.checkMixedContent();
                this.analyzeAllLinks();
                this.analyzeScripts();
                this.analyzeIframes();
            } else {
                this.analysis.threats.push('Анализ выполнен в упрощенном режиме (страница не полностью загружена)');
            }

            // Рассчитываем финальный балл
            this.calculateScore();

            // Если это первый анализ и страница не стабильна, ограничиваем минимальный балл
            if (!this.analysisComplete && !this.isPageStable) {
                this.analysis.score = Math.max(this.analysis.score, 60);
                this.calculateScore();
            }

            // Подсвечиваем опасные элементы
            if (this.isPageStable) {
                this.highlightDangerousElements();
            }

            // Сохраняем для popup
            window.securityAnalysis = this.analysis;
            this.analysisComplete = true;
            this.lastAnalysisTime = Date.now();

            // Отправляем финальные данные
            this.sendToPopup(this.analysis, true);

            console.log('✅ Анализ завершен. Оценка:', this.analysis.score);
            console.log('Статус страницы:', this.isPageStable ? 'стабильна' : 'нестабильна');
            this.isAnalyzing = false;

            // Если страница была нестабильна, планируем повторный анализ через 5 секунд
            if (!this.isPageStable) {
                console.log('🔄 Страница была нестабильна, планируем повторный анализ через 5 секунд');
                setTimeout(() => {
                    this.isPageStable = true;
                    this.startAnalysis();
                }, 5000);
            }
        }

        checkHTTPS() {
            if (!window.location.protocol.startsWith('https')) {
                this.analysis.threats.push('Сайт не использует HTTPS');
                this.analysis.score -= 30;
            }
        }

        checkDomainSafety() {
            const domain = window.location.hostname.toLowerCase();

            if (domain.length > 50) {
                this.analysis.threats.push('Слишком длинное доменное имя');
                this.analysis.score -= 15;
            }

            const hyphenCount = (domain.match(/-/g) || []).length;
            if (hyphenCount > 3) {
                this.analysis.threats.push('Много дефисов в домене');
                this.analysis.score -= 10;
            }

            CONFIG.PHISHING_DOMAINS.forEach(pattern => {
                if (domain.includes(pattern)) {
                    this.analysis.threats.push(`Подозрительный домен (содержит "${pattern}")`);
                    this.analysis.score -= 25;
                }
            });

            const idnMatch = domain.match(/[а-яА-ЯёЁ]/);
            if (idnMatch) {
                this.analysis.threats.push('Возможен IDN-фишинг');
                this.analysis.score -= 35;
            }
        }

        checkMining() {
            let detected = false;
            const details = [];

            const scripts = document.querySelectorAll('script');
            scripts.forEach(script => {
                const src = script.src?.toLowerCase() || '';
                const content = script.textContent?.toLowerCase() || '';

                CONFIG.MINING_KEYWORDS.forEach(keyword => {
                    if (src.includes(keyword) || content.includes(keyword)) {
                        detected = true;
                        details.push(`Скрипт с ключевым словом: ${keyword}`);
                    }
                });
            });

            if (typeof WebAssembly !== 'undefined') {
                const wasmCheck = this.checkWebAssembly();
                if (wasmCheck.detected) {
                    detected = true;
                    details.push(...wasmCheck.details);
                }
            }

            const iframes = document.querySelectorAll('iframe');
            iframes.forEach(iframe => {
                const style = window.getComputedStyle(iframe);
                if (style.display === 'none' || style.visibility === 'hidden') {
                    detected = true;
                    details.push('Обнаружен скрытый iframe');
                }
            });

            if (detected) {
                this.analysis.miningDetected = true;
                this.analysis.miningDetails = details;
                this.analysis.threats.push('Признаки майнинга обнаружены');
                this.analysis.score -= 40;
            }
        }

        checkWebAssembly() {
            const details = [];

            if (window.performance && window.performance.getEntriesByType) {
                const resources = performance.getEntriesByType('resource');
                const wasmResources = resources.filter(r =>
                    r.name.includes('.wasm') || r.name.includes('wasm')
                );

                if (wasmResources.length > 0) {
                    details.push(`Загружено ${wasmResources.length} WASM файлов`);
                }
            }

            return {
                detected: details.length > 0,
                details: details
            };
        }

        checkLongUrls() {
            const currentUrl = window.location.href;
            if (currentUrl.length > 200) {
                this.analysis.threats.push('Слишком длинный URL (>200 символов)');
                this.analysis.score -= 20;
            }
        }

        checkExternalScripts() {
            const scripts = document.querySelectorAll('script[src]');
            this.externalScriptCount = scripts.length;
            this.analysis.metrics.scriptCount = this.externalScriptCount;

            if (this.externalScriptCount > 20) {
                this.analysis.threats.push(`Много внешних скриптов (${this.externalScriptCount})`);
                this.analysis.score -= (this.externalScriptCount - 20) * 2;
            }

            scripts.forEach(script => {
                const src = script.src.toLowerCase();
                if (this.isSuspiciousDomain(src)) {
                    this.analysis.threats.push(`Скрипт с подозрительного домена: ${src.substring(0, 50)}...`);
                    this.analysis.score -= 15;
                }
            });
        }

        checkHiddenElements() {
            let hiddenElements = [];

            const canvases = document.querySelectorAll('canvas');
            canvases.forEach(canvas => {
                const style = window.getComputedStyle(canvas);
                if (style.display === 'none' || style.visibility === 'hidden') {
                    hiddenElements.push('Скрытый canvas элемент');
                }
            });

            const iframes = document.querySelectorAll('iframe');
            iframes.forEach(iframe => {
                const rect = iframe.getBoundingClientRect();
                if (rect.width === 0 || rect.height === 0) {
                    hiddenElements.push('Iframe с нулевыми размерами');
                }
            });

            if (hiddenElements.length > 0) {
                this.analysis.threats.push(...hiddenElements);
                this.analysis.score -= hiddenElements.length * 20;
            }
        }

        checkWebWorkers() {
            if (this.workerCount > 2) {
                this.analysis.threats.push(`Обнаружено ${this.workerCount} Web Workers`);
            }
        }

        checkWebSockets() {
            if (this.websocketConnections.length > 0) {
                this.analysis.threats.push('Обнаружены WebSocket соединения');
                if (this.analysis.websocketWarnings.length > 0) {
                    this.analysis.threats.push(...this.analysis.websocketWarnings.slice(0, 2));
                }
            }
        }

        checkPopups() {
            if (this.popupCount > 0) {
                this.analysis.threats.push('Обнаружены всплывающие окна');
                if (this.analysis.popupWarnings.length > 0) {
                    this.analysis.threats.push(...this.analysis.popupWarnings.slice(0, 2));
                }
            }
        }

        checkForms() {
            const forms = document.querySelectorAll('form');
            this.formCount = forms.length;
            this.analysis.metrics.formCount = this.formCount;

            forms.forEach((form, index) => {
                const action = form.action || '';
                if (action && !action.startsWith('https://') && !action.startsWith('mailto:')) {
                    this.analysis.formWarnings.push(`Форма отправляет данные по HTTP`);
                    this.analysis.score -= 25;
                }

                const inputs = form.querySelectorAll('input, textarea, select');
                if (inputs.length > 10) {
                    this.analysis.formWarnings.push(`Форма собирает много данных (${inputs.length} полей)`);
                    this.analysis.score -= 10;
                }
            });

            if (this.formCount > 0 && this.analysis.formWarnings.length > 0) {
                this.analysis.threats.push(...this.analysis.formWarnings.slice(0, 2));
            }
        }

        checkMixedContent() {
            const elements = document.querySelectorAll('[src], [href]');

            elements.forEach(element => {
                const src = element.src || element.href || '';
                if (src && src.startsWith('http://') && window.location.protocol.startsWith('https:')) {
                    this.analysis.mixedContentWarnings.push(`Смешанное содержимое`);
                    this.analysis.score -= 15;
                }
            });

            if (this.analysis.mixedContentWarnings.length > 0) {
                this.analysis.threats.push('Обнаружено смешанное содержимое (HTTP в HTTPS)');
                this.analysis.threats.push(...this.analysis.mixedContentWarnings.slice(0, 1));
            }
        }

        analyzeAllLinks() {
            const allLinks = document.querySelectorAll('a[href]');
            const suspiciousLinks = [];

            allLinks.forEach((link, index) => {
                const analysis = this.analyzeLink(link);

                if (analysis.dangerLevel > 20) {
                    suspiciousLinks.push({
                        element: link,
                        analysis: analysis,
                        index: index
                    });

                    this.highlightedLinks.add(link);
                }
            });

            this.analysis.suspiciousLinks = suspiciousLinks;
        }

        analyzeLink(link) {
            const href = link.href;
            const text = link.textContent?.trim() || '';
            const title = link.title?.trim() || '';

            const checks = [];
            let dangerLevel = 0;

            if (href.startsWith('javascript:')) {
                checks.push({
                    type: 'javascript',
                    message: 'JavaScript ссылка',
                    description: 'Выполняет код вместо перехода'
                });
                dangerLevel += 40;
            }

            if (href.startsWith('http://') && !href.startsWith('http://localhost')) {
                checks.push({
                    type: 'protocol',
                    message: 'Использует HTTP',
                    description: 'Нет безопасного соединения'
                });
                dangerLevel += 35;
            }

            if (href.length > 200) {
                checks.push({
                    type: 'long_url',
                    message: 'Очень длинный URL',
                    description: `Длина: ${href.length} символов`
                });
                dangerLevel += 20;
            }

            const domainCheck = this.checkLinkDomain(href);
            checks.push(...domainCheck.checks);
            dangerLevel += domainCheck.dangerLevel;

            const phishingCheck = this.checkLinkPhishing(text, href, title);
            checks.push(...phishingCheck.checks);
            dangerLevel += phishingCheck.dangerLevel;

            const fileCheck = this.checkDangerousFiles(href, text);
            checks.push(...fileCheck.checks);
            dangerLevel += fileCheck.dangerLevel;

            const seCheck = this.checkSocialEngineering(text);
            checks.push(...seCheck.checks);
            dangerLevel += seCheck.dangerLevel;

            const paramsCheck = this.checkSuspiciousParams(href);
            checks.push(...paramsCheck.checks);
            dangerLevel += paramsCheck.dangerLevel;

            return {
                href: href,
                text: text.substring(0, 100),
                dangerLevel: Math.min(100, dangerLevel),
                checks: checks,
                securityLevel: this.getSecurityLevel(dangerLevel)
            };
        }

        checkSuspiciousParams(href) {
            const checks = [];
            let dangerLevel = 0;

            CONFIG.SUSPICIOUS_PARAMS.forEach(({ pattern, severity }) => {
                if (pattern.test(href)) {
                    const param = href.match(pattern)[1];
                    checks.push({
                        type: 'suspicious_param',
                        message: `Параметр ${param} в URL`,
                        description: 'Передача конфиденциальных данных через URL'
                    });
                    dangerLevel += severity;

                    if (!this.analysis.suspiciousParams.includes(param)) {
                        this.analysis.suspiciousParams.push(param);
                    }
                }
            });

            return { checks, dangerLevel };
        }

        checkLinkDomain(href) {
            const checks = [];
            let dangerLevel = 0;

            try {
                const url = new URL(href);
                const domain = url.hostname.toLowerCase();

                if (domain.length > 50) {
                    checks.push({
                        type: 'long_domain',
                        message: 'Длинный домен',
                        description: `Домен содержит ${domain.length} символов`
                    });
                    dangerLevel += 25;
                }

                const ipPattern = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
                if (ipPattern.test(domain)) {
                    checks.push({
                        type: 'ip_address',
                        message: 'IP-адрес вместо домена',
                        description: 'Может использоваться для обхода блокировок'
                    });
                    dangerLevel += 30;
                }

                CONFIG.PHISHING_DOMAINS.forEach(pattern => {
                    if (domain.includes(pattern)) {
                        checks.push({
                            type: 'phishing_domain',
                            message: 'Подозрительный домен',
                            description: `Содержит "${pattern}"`
                        });
                        dangerLevel += 35;
                    }
                });

            } catch (e) {
                // Невалидный URL
            }

            return { checks, dangerLevel };
        }

        checkLinkPhishing(text, href, title) {
            const checks = [];
            let dangerLevel = 0;

            const combined = (text + ' ' + title + ' ' + href).toLowerCase();

            Object.entries(CONFIG.POPULAR_BRANDS).forEach(([brand, officialDomains]) => {
                if (combined.includes(brand.toLowerCase())) {
                    try {
                        const url = new URL(href);
                        const domain = url.hostname.toLowerCase();

                        const isOfficial = officialDomains.some(offDomain =>
                            domain.includes(offDomain.toLowerCase())
                        );

                        if (!isOfficial) {
                            checks.push({
                                type: 'brand_phishing',
                                message: `Подделка ${brand}`,
                                description: `Ведет на ${domain} вместо официального сайта`
                            });
                            dangerLevel += 45;
                        }
                    } catch (e) {}
                }
            });

            const phishingPatterns = [
                { pattern: /login|signin|auth/i, severity: 35 },
                { pattern: /verify|confirm|validation/i, severity: 30 },
                { pattern: /password|пароль/i, severity: 40 },
                { pattern: /bank|банк|payment/i, severity: 45 },
                { pattern: /update|upgrade|security/i, severity: 25 }
            ];

            phishingPatterns.forEach(({ pattern, severity }) => {
                if (pattern.test(combined)) {
                    checks.push({
                        type: 'phishing_pattern',
                        message: 'Фишинговая ссылка',
                        description: 'Имитирует страницу входа/проверки'
                    });
                    dangerLevel += severity;
                }
            });

            return { checks, dangerLevel };
        }

        checkDangerousFiles(href, text) {
            const checks = [];
            let dangerLevel = 0;

            CONFIG.DANGEROUS_EXTENSIONS.forEach(ext => {
                if (href.toLowerCase().endsWith(ext)) {
                    checks.push({
                        type: 'dangerous_file',
                        message: `Опасный файл ${ext}`,
                        description: 'Может содержать вредоносный код'
                    });
                    dangerLevel += 40;
                }
            });

            if (href.toLowerCase().match(/\.(zip|rar|7z|tar\.gz)$/)) {
                checks.push({
                    type: 'archive',
                    message: 'Архивный файл',
                    description: 'Может содержать скрытые угрозы'
                });
                dangerLevel += 25;
            }

            const textLower = text.toLowerCase();
            Object.entries(CONFIG.MISMATCH_WORDS).forEach(([promise, extensions]) => {
                if (textLower.includes(promise)) {
                    extensions.forEach(ext => {
                        if (href.toLowerCase().endsWith(ext)) {
                            checks.push({
                                type: 'mismatch',
                                message: `Несоответствие содержимого`,
                                description: `Обещает "${promise}", но ведет на файл ${ext}`
                            });
                            dangerLevel += 50;
                        }
                    });
                }
            });

            return { checks, dangerLevel };
        }

        checkSocialEngineering(text) {
            const checks = [];
            let dangerLevel = 0;
            const textLower = text.toLowerCase();

            const sePatterns = [
                { pattern: /бесплатн[а-яё]+|даром|free/i, severity: 20 },
                { pattern: /выигр[а-яё]+|победил|winner|приз/i, severity: 25 },
                { pattern: /срочн[а-яё]+|немедленно|urgent|быстро/i, severity: 20 },
                { pattern: /ограниченн[а-яё]+|последн[а-яё]+ шанс/i, severity: 15 },
                { pattern: /гаранти[а-яё]+|100%|верняк/i, severity: 20 },
                { pattern: /нажми|кликни|жми|тапни/i, severity: 15 }
            ];

            sePatterns.forEach(({ pattern, severity }) => {
                if (pattern.test(textLower)) {
                    checks.push({
                        type: 'social_engineering',
                        message: 'Социальная инженерия',
                        description: 'Использует психологические приемы'
                    });
                    dangerLevel += severity;
                }
            });

            return { checks, dangerLevel };
        }

        analyzeScripts() {
            const scripts = document.querySelectorAll('script');
            let suspiciousCount = 0;

            scripts.forEach(script => {
                const src = script.src?.toLowerCase() || '';

                if (src && this.isSuspiciousDomain(src)) {
                    suspiciousCount++;
                }
            });

            if (suspiciousCount > 5) {
                this.analysis.threats.push(`Много подозрительных скриптов (${suspiciousCount})`);
                this.analysis.score -= suspiciousCount * 2;
            }
        }

        analyzeIframes() {
            const iframes = document.querySelectorAll('iframe');
            let hiddenCount = 0;

            iframes.forEach(iframe => {
                const style = window.getComputedStyle(iframe);
                if (style.display === 'none' || style.visibility === 'hidden') {
                    hiddenCount++;
                }
            });

            if (hiddenCount > 0) {
                this.analysis.threats.push(`Обнаружены скрытые iframe (${hiddenCount})`);
                this.analysis.score -= hiddenCount * 5;
            }
        }

        highlightDangerousElements() {
            this.highlightedLinks.forEach(link => {
                this.applyLinkHighlight(link);
            });

            if (this.analysis.score < 60) {
                this.showPageWarning();
            }
        }

        applyLinkHighlight(link) {
            const linkData = this.analysis.suspiciousLinks.find(
                item => item.element === link
            );

            if (!linkData) return;

            const analysis = linkData.analysis;

            link.classList.remove('sg-danger-high', 'sg-danger-medium', 'sg-danger-low');

            const levelClass = `sg-danger-${analysis.securityLevel}`;
            link.classList.add(levelClass);

            let tooltipText = '🛡️ SecurityGuard\n';
            tooltipText += `Опасность: ${analysis.dangerLevel}/100\n`;

            if (analysis.checks.length > 0) {
                tooltipText += 'Проблемы:\n';
                analysis.checks.slice(0, 3).forEach(check => {
                    tooltipText += `• ${check.message}\n`;
                });
            }

            link.title = tooltipText;
        }

        showPageWarning() {
            const warningKey = `warning_${window.location.href}`;
            const lastWarning = localStorage.getItem(warningKey);
            const now = Date.now();

            if (lastWarning && (now - parseInt(lastWarning) < 300000)) {
                return;
            }

            localStorage.setItem(warningKey, now.toString());

            const warning = document.createElement('div');
            warning.className = 'sg-page-warning';
            warning.style.cssText = `
                position: fixed;
                top: 20px;
                right: 20px;
                background: #fff3cd;
                border: 2px solid #ffc107;
                border-radius: 8px;
                padding: 15px;
                max-width: 300px;
                z-index: 9998;
                box-shadow: 0 4px 12px rgba(0,0,0,0.15);
                font-family: Arial, sans-serif;
                font-size: 14px;
            `;

            warning.innerHTML = `
                <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 10px;">
                    <span style="font-size: 20px;">⚠️</span>
                    <span style="font-weight: bold;">Внимание!</span>
                </div>
                <div style="color: #856404;">
                    Этот сайт имеет низкую оценку безопасности (${this.analysis.score}/100).
                    Будьте осторожны!
                </div>
                <button id="sg-dismiss-warning" style="
                    margin-top: 10px;
                    padding: 8px 15px;
                    background: #ffc107;
                    color: #856404;
                    border: none;
                    border-radius: 4px;
                    cursor: pointer;
                    font-weight: bold;
                ">Понятно</button>
            `;

            document.body.appendChild(warning);

            document.getElementById('sg-dismiss-warning').addEventListener('click', () => {
                warning.remove();
            });

            setTimeout(() => {
                if (document.body.contains(warning)) {
                    warning.remove();
                }
            }, 15000);
        }

        getPageInfo() {
            return {
                url: window.location.href,
                domain: window.location.hostname,
                protocol: window.location.protocol,
                title: document.title,
                timestamp: new Date().toISOString()
            };
        }

        calculateScore() {
            this.analysis.score = Math.max(0, Math.min(100, this.analysis.score));

            if (this.analysis.score >= 80) {
                this.analysis.status = 'safe';
            } else if (this.analysis.score >= 60) {
                this.analysis.status = 'warning';
            } else {
                this.analysis.status = 'danger';
            }
        }

        getSecurityLevel(dangerLevel) {
            if (dangerLevel >= 60) return 'high';
            if (dangerLevel >= 30) return 'medium';
            return 'low';
        }

        isSuspiciousDomain(url) {
            const suspiciousPatterns = [
                /\.xyz$/i, /\.top$/i, /\.club$/i, /\.online$/i,
                /\.site$/i, /\.website$/i, /\.space$/i, /\.tech$/i
            ];

            try {
                const domain = new URL(url).hostname;
                return suspiciousPatterns.some(pattern => pattern.test(domain));
            } catch (e) {
                return false;
            }
        }

        setupMutationObserver() {
            const observer = new MutationObserver((mutations) => {
                let needsUpdate = false;

                mutations.forEach((mutation) => {
                    if (mutation.type === 'childList' && mutation.addedNodes.length > 0) {
                        needsUpdate = true;
                    }
                });

                if (needsUpdate && !this.isAnalyzing) {
                    console.log('🔄 DOM changed, scheduling update...');
                    setTimeout(() => {
                        if (!this.isAnalyzing) {
                            this.startAnalysis();
                        }
                    }, 2000);
                }
            });

            observer.observe(document.body, {
                childList: true,
                subtree: true
            });
        }

        sendAnalysisStarted() {
            try {
                chrome.runtime.sendMessage({
                    action: 'analysisStarted'
                });
            } catch (e) {
                // Игнорируем ошибки
            }
        }

        sendReadyStatus() {
            try {
                chrome.runtime.sendMessage({
                    action: 'contentScriptReady',
                    url: window.location.href
                });
            } catch (e) {
                // Расширение не готово
            }
        }

        sendToPopup(data, isFinal = true) {
            try {
                chrome.runtime.sendMessage({
                    action: 'securityAnalysis',
                    data: data,
                    isFinal: isFinal,
                    pageStable: this.isPageStable
                });
            } catch (e) {
                console.log('Не удалось отправить данные в popup');
            }
        }

        injectStyles() {
            const style = document.createElement('style');
            style.textContent = `
                /* Стили для подсветки опасных ссылок */
                a.sg-danger-high {
                    outline: 3px solid #e74c3c !important;
                    outline-offset: 2px !important;
                    background-color: rgba(231, 76, 60, 0.1) !important;
                    border-radius: 4px !important;
                    position: relative !important;
                    animation: sg-pulse-red 2s infinite;
                }

                a.sg-danger-medium {
                    outline: 2px solid #f39c12 !important;
                    outline-offset: 2px !important;
                    background-color: rgba(243, 156, 18, 0.1) !important;
                    border-radius: 4px !important;
                }

                a.sg-danger-low {
                    outline: 1px solid #f1c40f !important;
                    outline-offset: 1px !important;
                    background-color: rgba(241, 196, 15, 0.1) !important;
                    border-radius: 3px !important;
                }

                @keyframes sg-pulse-red {
                    0%, 100% { outline-color: #e74c3c; }
                    50% { outline-color: #ff6b6b; }
                }

                /* Стили для предупреждения страницы */
                .sg-page-warning {
                    animation: sg-slide-in 0.5s;
                }

                @keyframes sg-slide-in {
                    from { transform: translateX(100%); opacity: 0; }
                    to { transform: translateX(0); opacity: 1; }
                }
            `;
            document.head.appendChild(style);
        }
    }

    // Инициализация анализатора
    let analyzer;

    setTimeout(() => {
        analyzer = new SecurityAnalyzer();
        window.securityAnalyzer = analyzer;
    }, 100);

    // Обработчик сообщений от popup и background
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
        if (!analyzer && request.action !== 'ping') {
            analyzer = new SecurityAnalyzer();
            window.securityAnalyzer = analyzer;

            setTimeout(() => {
                handleMessage(request, sendResponse);
            }, 500);
            return true;
        }

        return handleMessage(request, sendResponse);
    });

    function handleMessage(request, sendResponse) {
        switch(request.action) {
            case 'ping':
                sendResponse({
                    status: 'ready',
                    url: window.location.href,
                    pageStable: analyzer ? analyzer.isPageStable : false
                });
                break;

            case 'getSecurityData':
                if (analyzer && analyzer.analysis) {
                    sendResponse(analyzer.analysis);
                } else {
                    sendResponse({
                        score: 85,
                        threats: ['Выполняется анализ безопасности...'],
                        miningDetected: false,
                        suspiciousLinks: [],
                        status: 'checking',
                        pageInfo: {
                            url: window.location.href,
                            domain: window.location.hostname,
                            protocol: window.location.protocol,
                            title: document.title
                        },
                        isPreliminary: true
                    });
                }
                break;

            case 'rescan':
                console.log('🔄 Manual rescan requested');
                if (analyzer) {
                    analyzer.startAnalysis();
                    sendResponse({ success: true, message: 'Анализ запущен' });
                } else {
                    analyzer = new SecurityAnalyzer();
                    window.securityAnalyzer = analyzer;
                    sendResponse({ success: true, message: 'Анализатор перезапущен' });
                }
                break;

            case 'autoScan':
                console.log('🤖 Auto-scan triggered');
                if (analyzer && !analyzer.isAnalyzing) {
                    setTimeout(() => analyzer.startAnalysis(), 1000);
                } else if (!analyzer) {
                    analyzer = new SecurityAnalyzer();
                    window.securityAnalyzer = analyzer;
                }
                sendResponse({ success: true });
                break;

            default:
                sendResponse({ error: 'Unknown action' });
        }

        return true;
    }

    setTimeout(() => {
        try {
            chrome.runtime.sendMessage({
                action: 'contentScriptLoaded',
                url: window.location.href,
                readyState: document.readyState
            });
        } catch (e) {
            // Игнорируем ошибки отправки
        }
    }, 3000);

})();
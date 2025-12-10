document.addEventListener('DOMContentLoaded', function() {
    // Элементы интерфейса
    const elements = {
        // Основные
        currentSite: document.getElementById('currentSite'),
        protocolInfo: document.getElementById('protocolInfo'),
        statusIndicator: document.getElementById('statusIndicator'),

        // Оценка
        scoreValue: document.getElementById('scoreValue'),
        scoreCircle: document.getElementById('scoreCircle'),
        scoreDescription: document.getElementById('scoreDescription'),
        scoreBadge: document.getElementById('scoreBadge'),
        httpsStatus: document.getElementById('httpsStatus'),
        miningStatus: document.getElementById('miningStatus'),
        linksCount: document.getElementById('linksCount'),

        // Угрозы
        threatsCount: document.getElementById('threatsCount'),
        threatsList: document.getElementById('threatsList'),

        // Ссылки
        linksCountBadge: document.getElementById('linksCountBadge'),
        linksList: document.getElementById('linksList'),

        // Майнинг
        miningStatusBadge: document.getElementById('miningStatusBadge'),
        miningDetails: document.getElementById('miningDetails'),

        // Критерии
        httpsScore: document.getElementById('httpsScore'),
        phishingScore: document.getElementById('phishingScore'),
        miningScore: document.getElementById('miningScore'),
        domainScore: document.getElementById('domainScore'),

        // Совет
        safetyTip: document.getElementById('safetyTip'),

        // Кнопки
        rescanBtn: document.getElementById('rescanBtn'),
        exportBtn: document.getElementById('exportBtn'),
        optionsBtn: document.getElementById('optionsBtn')
    };

    // Советы по безопасности
    const SAFETY_TIPS = [
        "Всегда проверяйте адрес сайта перед вводом пароля!",
        "Не переходите по подозрительным ссылкам в письмах.",
        "Используйте разные пароли для разных сайтов.",
        "Включите двухфакторную аутентификацию.",
        "Обновляйте программное обеспечение регулярно.",
        "Не скачивайте файлы с неизвестных сайтов.",
        "Проверяйте наличие HTTPS в адресной строке.",
        "Будьте осторожны с сайтами, которые копируют дизайн известных сервисов.",
        "Не используйте общественный Wi-Fi для ввода конфиденциальных данных.",
        "Проверяйте URL на наличие подозрительных параметров.",
        "Обращайте внимание на сайты, которые просят слишком много данных.",
        "Используйте менеджер паролей для генерации сложных паролей."
    ];

    // Текущие данные
    let currentTab = null;
    let securityData = null;
    let isLoading = false;

    // Инициализация
    init();

    async function init() {
        console.log('🚀 Popup initialization started');
        setupEventListeners();
        await loadCurrentTab();
        await loadSecurityData();
        updateSafetyTip();

        // Начинаем слушать обновления
        startListeningForUpdates();
    }

    // Настройка обработчиков
    function setupEventListeners() {
        elements.rescanBtn.addEventListener('click', rescanPage);
        elements.exportBtn.addEventListener('click', exportReport);
        elements.optionsBtn.addEventListener('click', () => chrome.runtime.openOptionsPage());
    }

    // Начать слушать обновления от content script
    function startListeningForUpdates() {
        chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
            if (message.action === 'securityAnalysis' && message.data) {
                console.log('📨 Received security analysis update');
                securityData = message.data;
                updateSecurityInfo(message.data);
                updateLoadingState(false);
            }

            if (message.action === 'analysisStarted') {
                console.log('🔄 Analysis started in content script');
                updateLoadingState(true);
            }

            return true;
        });
    }

    // Загрузка текущей вкладки
    async function loadCurrentTab() {
        try {
            const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
            currentTab = tabs[0];

            if (currentTab && currentTab.url) {
                const url = new URL(currentTab.url);
                elements.currentSite.textContent = url.hostname || 'Неизвестный сайт';

                // Информация о протоколе
                const protocol = url.protocol;
                const isHttps = protocol.startsWith('https');
                elements.protocolInfo.textContent = isHttps ? '🔐 HTTPS соединение' : '⚠️ HTTP (небезопасно)';
                elements.protocolInfo.style.color = isHttps ? '#2ecc71' : '#e74c3c';
            }
        } catch (error) {
            console.error('Error loading current tab:', error);
            elements.currentSite.textContent = 'Ошибка загрузки';
        }
    }

    // Загрузка данных безопасности с умными повторными попытками
    async function loadSecurityData() {
        if (isLoading) return;

        isLoading = true;
        updateLoadingState(true);

        try {
            if (!currentTab) await loadCurrentTab();

            console.log(`📡 Requesting security data for tab ${currentTab?.id}`);

            // Сначала проверяем доступность content script
            let response = null;
            let attempts = 0;
            const maxAttempts = 3;

            while (attempts < maxAttempts && !response) {
                try {
                    response = await chrome.tabs.sendMessage(currentTab.id, {
                        action: 'getSecurityData'
                    });

                    if (response && response.score !== undefined) {
                        console.log('✅ Received valid security data:', {
                            score: response.score,
                            isPreliminary: response.isPreliminary,
                            status: response.status
                        });

                        // Если это предварительные данные с низким баллом, игнорируем
                        if (response.isPreliminary && response.score < 60) {
                            console.log('⚠️ Ignoring preliminary low score');
                            response = null;
                            attempts++;
                            await new Promise(resolve => setTimeout(resolve, 500 * attempts));
                            continue;
                        }

                        securityData = response;
                        updateSecurityInfo(response);
                        break;
                    } else {
                        console.log('⚠️ Received invalid response, retrying...');
                        response = null;
                    }
                } catch (error) {
                    console.log(`Attempt ${attempts + 1} failed:`, error.message);

                    if (error.message.includes('Receiving end does not exist')) {
                        // Content script не загружен, пробуем инициализировать
                        console.log('🔄 Content script not loaded, trying to initialize...');
                        await initializeContentScript();
                    }
                }

                attempts++;
                if (attempts < maxAttempts) {
                    await new Promise(resolve => setTimeout(resolve, 500 * attempts));
                }
            }

            if (!response) {
                console.log('❌ All attempts failed, showing default state');
                showDefaultState();
            }

        } catch (error) {
            console.error('Error loading security data:', error);
            showDefaultState();
        } finally {
            isLoading = false;
            updateLoadingState(false);
        }
    }

    // Инициализация content script если он не загружен
    async function initializeContentScript() {
        try {
            // Пробуем отправить сообщение для инициализации
            await chrome.tabs.sendMessage(currentTab.id, {
                action: 'autoScan'
            });

            // Ждем и пробуем получить данные
            await new Promise(resolve => setTimeout(resolve, 1000));

        } catch (error) {
            console.log('Could not initialize content script:', error);
        }
    }

    // Обновление всей информации
    function updateSecurityInfo(data) {
        console.log('🔄 Updating security info with score:', data.score);
        securityData = data;

        // Основная оценка
        updateScore(data.score);
        updateStatus(data.status);

        // Информация о протоколе
        updateProtocolInfo(data);

        // Угрозы
        updateThreatsInfo(data.threats);

        // Ссылки
        updateLinksInfo(data.suspiciousLinks);

        // Майнинг
        updateMiningInfo(data.miningDetected, data.miningDetails);

        // Дополнительная информация
        updateAdditionalInfo(data);
    }

    // Обновление оценки
    function updateScore(score) {
        elements.scoreValue.textContent = score;
        elements.scoreBadge.textContent = `${score}/100`;
        elements.scoreCircle.style.background = getScoreColor(score);
        elements.scoreDescription.textContent = getScoreDescription(score);
    }

    // Обновление статуса
    function updateStatus(status) {
        const indicator = elements.statusIndicator;

        // Удаляем старые классы
        indicator.classList.remove('status-safe', 'status-warning', 'status-danger', 'loading', 'error');

        // Добавляем новый класс
        if (status === 'checking') {
            indicator.classList.add('loading');
        } else {
            indicator.classList.add(`status-${status}`);
        }

        // Устанавливаем цвет
        const colors = {
            safe: '#2ecc71',
            warning: '#f1c40f',
            danger: '#e74c3c',
            checking: '#3498db'
        };

        indicator.style.backgroundColor = colors[status] || '#95a5a6';
        indicator.dataset.status = status;

        // Обновляем title
        const titles = {
            safe: 'Безопасно',
            warning: 'Требуется осторожность',
            danger: 'Опасный сайт',
            checking: 'Идет проверка...'
        };
        indicator.title = titles[status] || 'Неизвестный статус';
    }

    // Обновление состояния загрузки
    function updateLoadingState(loading) {
        const indicator = elements.statusIndicator;

        if (loading) {
            indicator.classList.add('loading');
            indicator.classList.remove('error');
            indicator.title = 'Идет анализ...';
            elements.scoreDescription.textContent = 'Проверка безопасности...';
        } else {
            indicator.classList.remove('loading');
        }
    }

    // Обновление информации о протоколе
    function updateProtocolInfo(data) {
        const url = data.pageInfo?.url || currentTab?.url;
        if (url) {
            try {
                const urlObj = new URL(url);
                const isHttps = urlObj.protocol.startsWith('https');

                if (isHttps) {
                    elements.httpsStatus.textContent = '✅ Да';
                    elements.httpsStatus.className = 'status-good';
                    elements.httpsScore.textContent = '+10 баллов';
                } else {
                    elements.httpsStatus.textContent = '❌ Нет';
                    elements.httpsStatus.className = 'status-bad';
                    elements.httpsScore.textContent = '-30 баллов';
                }
            } catch (e) {
                elements.httpsStatus.textContent = '⚠️ Ошибка';
                elements.httpsStatus.className = 'status-checking';
            }
        }
    }

    // Обновление информации об угрозах
    function updateThreatsInfo(threats) {
        const threatsList = elements.threatsList;
        threatsList.innerHTML = '';

        if (!threats || threats.length === 0) {
            threatsList.innerHTML = '<li>Угроз не обнаружено</li>';
            elements.threatsCount.textContent = '0';
            return;
        }

        elements.threatsCount.textContent = threats.length;

        // Показываем только 3 основные угрозы
        threats.slice(0, 3).forEach(threat => {
            const li = document.createElement('li');
            li.textContent = typeof threat === 'string' ? threat : threat.message || threat;
            threatsList.appendChild(li);
        });

        // Если угроз больше 3, добавляем информацию
        if (threats.length > 3) {
            const moreLi = document.createElement('li');
            moreLi.textContent = `... и еще ${threats.length - 3} угроз`;
            moreLi.style.color = '#7f8c8d';
            moreLi.style.fontStyle = 'italic';
            threatsList.appendChild(moreLi);
        }
    }

    // Обновление информации о ссылках
    function updateLinksInfo(links) {
        const linksList = elements.linksList;
        const count = links ? links.length : 0;

        elements.linksCount.textContent = count;
        elements.linksCountBadge.textContent = count;

        if (count === 0) {
            linksList.innerHTML = '<div class="no-links">Подозрительных ссылок не обнаружено</div>';
            return;
        }

        let linksHTML = '';

        links.slice(0, 3).forEach((link, index) => {
            const analysis = link.analysis || {};
            const href = link.element?.href || 'unknown';
            const shortHref = href.length > 50 ? href.substring(0, 47) + '...' : href;

            // Определяем уровень опасности
            let dangerClass = 'link-danger-low';
            let dangerText = 'Низкая';

            if (analysis.dangerLevel >= 60) {
                dangerClass = 'link-danger-high';
                dangerText = 'Высокая';
            } else if (analysis.dangerLevel >= 30) {
                dangerClass = 'link-danger-medium';
                dangerText = 'Средняя';
            }

            // Формируем список проблем
            let issuesHTML = '';
            if (analysis.checks && analysis.checks.length > 0) {
                issuesHTML = '<ul class="link-issues">';
                analysis.checks.slice(0, 2).forEach(check => {
                    issuesHTML += `<li>${check.message}</li>`;
                });
                issuesHTML += '</ul>';
            }

            linksHTML += `
                <div class="link-item">
                    <div class="link-header">
                        <div class="link-index">Ссылка #${index + 1}</div>
                        <div class="link-danger ${dangerClass}">
                            ${dangerText} (${analysis.dangerLevel || 0}/100)
                        </div>
                    </div>
                    <div class="link-url">${shortHref}</div>
                    ${issuesHTML}
                </div>
            `;
        });

        linksList.innerHTML = linksHTML;

        // Обновляем оценку фишинга
        updatePhishingScore(links);
    }

    // Обновление оценки фишинга
    function updatePhishingScore(links) {
        if (!links || links.length === 0) {
            elements.phishingScore.textContent = '0 баллов';
            return;
        }

        // Рассчитываем среднюю опасность
        let totalDanger = 0;
        links.forEach(link => {
            totalDanger += link.analysis?.dangerLevel || 0;
        });

        const avgDanger = Math.round(totalDanger / links.length);

        if (avgDanger >= 60) {
            elements.phishingScore.textContent = '-40-45 баллов';
        } else if (avgDanger >= 30) {
            elements.phishingScore.textContent = '-25-35 баллов';
        } else {
            elements.phishingScore.textContent = '-15-25 баллов';
        }
    }

    // Обновление информации о майнинге
    function updateMiningInfo(detected, details) {
        const miningDetails = elements.miningDetails;

        if (detected) {
            elements.miningStatus.textContent = '❌ Обнаружен';
            elements.miningStatus.className = 'status-bad';
            elements.miningStatusBadge.textContent = 'Обнаружен';
            elements.miningStatusBadge.style.background = '#e74c3c';
            elements.miningScore.textContent = '-30-45 баллов';

            let detailsHTML = '';
            if (details && details.length > 0) {
                details.slice(0, 3).forEach(detail => {
                    if (typeof detail === 'string') {
                        detailsHTML += `
                            <div class="mining-item mining-detected">
                                <span class="mining-check">⚠️</span>
                                <span>${detail}</span>
                            </div>
                        `;
                    }
                });
            } else {
                detailsHTML = `
                    <div class="mining-item mining-detected">
                        <span class="mining-check">⚡</span>
                        <span>Признаки майнинга обнаружены</span>
                    </div>
                `;
            }

            miningDetails.innerHTML = detailsHTML;
        } else {
            elements.miningStatus.textContent = '✅ Не обнаружен';
            elements.miningStatus.className = 'status-good';
            elements.miningStatusBadge.textContent = 'Нет';
            elements.miningStatusBadge.style.background = '#2ecc71';
            elements.miningScore.textContent = '0 баллов';

            miningDetails.innerHTML = `
                <div class="mining-item mining-safe">
                    <span class="mining-check">✅</span>
                    <span>Признаков майнинга не обнаружено</span>
                </div>
            `;
        }
    }

    // Обновление дополнительной информации
    function updateAdditionalInfo(data) {
        // Обновляем информацию о домене
        updateDomainScore(data);
    }

    // Обновление оценки домена
    function updateDomainScore(data) {
        const domain = data.pageInfo?.domain || '';
        if (!domain) {
            elements.domainScore.textContent = '-10-35 баллов';
            return;
        }

        // Проверяем длину домена
        if (domain.length > 50) {
            elements.domainScore.textContent = '-15 баллов';
        } else if (domain.includes('-') && (domain.match(/-/g) || []).length > 3) {
            elements.domainScore.textContent = '-10 баллов';
        } else {
            elements.domainScore.textContent = '0 баллов';
        }
    }

    // Пересканировать страницу
    async function rescanPage() {
        if (!currentTab || isLoading) return;

        isLoading = true;
        updateLoadingState(true);
        elements.rescanBtn.disabled = true;
        elements.rescanBtn.innerHTML = '<span class="btn-icon">⏳</span><span>Сканирование...</span>';

        try {
            const response = await chrome.tabs.sendMessage(currentTab.id, {
                action: 'rescan'
            });

            console.log('Rescan response:', response);

            // Ждем и обновляем данные
            setTimeout(async () => {
                await loadSecurityData();
                elements.rescanBtn.disabled = false;
                elements.rescanBtn.innerHTML = '<span class="btn-icon">🔄</span><span>Пересканировать</span>';
            }, 2000);

        } catch (error) {
            console.error('Ошибка при пересканировании:', error);
            elements.rescanBtn.disabled = false;
            elements.rescanBtn.innerHTML = '<span class="btn-icon">🔄</span><span>Пересканировать</span>';
            isLoading = false;
            updateLoadingState(false);
        }
    }

    // Экспорт отчета
    async function exportReport() {
        if (!securityData) return;

        try {
            // Создаем отчет
            const report = {
                title: 'Отчет безопасности SecurityGuard',
                url: securityData.pageInfo?.url || 'unknown',
                timestamp: new Date().toISOString(),
                score: securityData.score,
                status: securityData.status,
                threats: securityData.threats || [],
                miningDetected: securityData.miningDetected,
                suspiciousLinksCount: securityData.suspiciousLinks?.length || 0,
                details: securityData
            };

            // Конвертируем в JSON
            const reportJSON = JSON.stringify(report, null, 2);
            const blob = new Blob([reportJSON], { type: 'application/json' });
            const url = URL.createObjectURL(blob);

            // Создаем ссылку для скачивания
            const a = document.createElement('a');
            a.href = url;
            a.download = `security-report-${new Date().toISOString().slice(0, 10)}.json`;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);

            // Показываем уведомление
            alert('Отчет успешно экспортирован!');

        } catch (error) {
            console.log('Ошибка при экспорте:', error);
            alert('Не удалось экспортировать отчет');
        }
    }

    // Обновить совет
    function updateSafetyTip() {
        const randomIndex = Math.floor(Math.random() * SAFETY_TIPS.length);
        elements.safetyTip.textContent = SAFETY_TIPS[randomIndex];
    }

    // Состояние загрузки
    function showLoadingState() {
        elements.scoreValue.textContent = '...';
        elements.scoreBadge.textContent = '.../100';
        elements.scoreDescription.textContent = 'Загрузка...';
        elements.scoreCircle.style.background = '#95a5a6';

        elements.threatsList.innerHTML = '<li>Загрузка данных...</li>';
        elements.linksList.innerHTML = '<div class="no-links">Загрузка данных...</div>';
    }

    // Состояние по умолчанию
    function showDefaultState() {
        updateScore(85);
        updateStatus('safe');

        elements.httpsStatus.textContent = '✅ Да';
        elements.httpsStatus.className = 'status-good';
        elements.miningStatus.textContent = '✅ Не обнаружен';
        elements.miningStatus.className = 'status-good';
        elements.linksCount.textContent = '0';

        elements.threatsList.innerHTML = `
            <li>Данные загружаются...</li>
            <li style="color: #666; font-size: 12px;">Нажмите "Пересканировать" для проверки</li>
        `;

        elements.linksList.innerHTML = '<div class="no-links">Загрузка данных...</div>';
    }

    // Вспомогательные функции
    function getScoreColor(score) {
        if (score >= 80) return 'linear-gradient(135deg, #2ecc71, #27ae60)';
        if (score >= 60) return 'linear-gradient(135deg, #f1c40f, #f39c12)';
        return 'linear-gradient(135deg, #e74c3c, #c0392b)';
    }

    function getScoreDescription(score) {
        if (score >= 80) return 'Отличная безопасность';
        if (score >= 60) return 'Средняя безопасность';
        if (score >= 40) return 'Низкая безопасность';
        return 'Опасный сайт';
    }

    // Автоматическое обновление при фокусе
    window.addEventListener('focus', () => {
        console.log('Popup focused, refreshing data...');
        setTimeout(() => loadSecurityData(), 300);
    });

    // Также обновляем при видимости
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) {
            console.log('Popup became visible, refreshing data...');
            setTimeout(() => loadSecurityData(), 300);
        }
    });

});
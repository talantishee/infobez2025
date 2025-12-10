// Background Service Worker
chrome.runtime.onInstalled.addListener(() => {
    console.log('SecurityGuard установлен');

    // Инициализация хранилища
    chrome.storage.local.get(['settings', 'stats'], (result) => {
        if (!result.settings) {
            chrome.storage.local.set({
                settings: {
                    protectionLevel: 'medium',
                    notifications: true,
                    autoScan: true,
                    highlightLinks: true
                }
            });
        }

        if (!result.stats) {
            chrome.storage.local.set({
                stats: {
                    totalScanned: 0,
                    threatsFound: 0,
                    blockedCount: 0
                }
            });
        }
    });
});

// Кэш для уведомлений (чтобы не спамить)
const notificationCache = new Map();
const NOTIFICATION_COOLDOWN = 5 * 60 * 1000; // 5 минут

// Трекер стабильности страниц по вкладкам
const pageStabilityTracker = new Map();

// Обработчик сообщений
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    console.log('Background received message:', message.action);

    switch(message.action) {
        case 'securityAnalysis':
            handleSecurityAnalysis(message.data, message.isFinal, message.pageStable, sender.tab?.id);
            sendResponse({ received: true });
            break;

        case 'contentScriptLoaded':
            console.log('Content script loaded for:', message.url);
            sendResponse({ status: 'acknowledged' });
            break;

        case 'contentScriptReady':
            console.log('Content script ready for:', message.url);

            // Если есть настройка автосканирования, запускаем анализ
            chrome.storage.local.get(['settings'], (result) => {
                if (result.settings?.autoScan !== false) {
                    setTimeout(() => {
                        try {
                            chrome.tabs.sendMessage(sender.tab.id, {
                                action: 'autoScan'
                            });
                        } catch (e) {
                            // Content script может быть еще не готов
                        }
                    }, 2000);
                }
            });

            sendResponse({ status: 'ok' });
            break;

        case 'analysisStarted':
            console.log('Analysis started in tab:', sender.tab?.id);

            // Уведомляем popup о начале анализа
            chrome.runtime.sendMessage({
                action: 'analysisStarted'
            }).catch(() => {
                // Popup не открыт
            });

            sendResponse({ status: 'notified' });
            break;
    }

    return true;
});

// Обработка анализа безопасности
function handleSecurityAnalysis(data, isFinal, pageStable, tabId) {
    console.log('Processing security analysis:', {
        score: data?.score,
        isFinal: isFinal,
        pageStable: pageStable,
        url: data?.pageInfo?.url
    });

    // Инициализируем трекер стабильности для вкладки
    if (!pageStabilityTracker.has(tabId)) {
        pageStabilityTracker.set(tabId, {
            analysisCount: 0,
            lastAnalysisTime: 0,
            lastScore: null,
            scores: [],
            isStable: false,
            stableAnalysisCount: 0
        });
    }

    const tracker = pageStabilityTracker.get(tabId);
    tracker.analysisCount++;
    tracker.lastAnalysisTime = Date.now();
    tracker.scores.push(data.score);

    // Ограничиваем историю последними 5 оценками
    if (tracker.scores.length > 5) {
        tracker.scores = tracker.scores.slice(-5);
    }

    // Проверяем стабильность оценок
    const isScoreStable = checkScoreStability(tracker.scores, data.score);
    const isPageReallyStable = pageStable && tracker.analysisCount >= 2;

    // Обновляем трекер стабильности
    tracker.isStable = isPageReallyStable && isScoreStable;
    if (tracker.isStable) {
        tracker.stableAnalysisCount++;
    }

    // Игнорируем предварительные результаты
    if (!isFinal) {
        console.log('⚠️ Ignoring preliminary result');

        // Отправляем в popup для отображения процесса
        sendToPopup(data, false, pageStable);
        return;
    }

    // Игнорируем нестабильные результаты с низким баллом
    if (!tracker.isStable && data.score < 60) {
        console.log('⚠️ Ignoring unstable page low score');
        sendToPopup(data, isFinal, pageStable);
        return;
    }

    // Требуем как минимум 2 стабильных анализа для низких баллов
    if (data.score < 60 && tracker.stableAnalysisCount < 2) {
        console.log(`⚠️ Requiring 2 stable analyses for low scores (have ${tracker.stableAnalysisCount})`);
        sendToPopup(data, isFinal, pageStable);
        return;
    }

    // Сохраняем последний анализ
    chrome.storage.local.set({
        lastAnalysis: data
    });

    // Обновляем статистику
    updateStats(data);

    // Показываем уведомление если сайт опасен и страница стабильна
    if (isFinal && tracker.isStable && data.score < 60) {
        showNotificationIfNeeded(data, tabId, tracker);
    }

    // Пересылаем в popup
    sendToPopup(data, isFinal, pageStable);
}

// Проверка стабильности оценок
function checkScoreStability(scores, currentScore) {
    if (scores.length < 2) {
        return false; // Нужно как минимум 2 оценки
    }

    // Вычисляем среднее значение
    const avgScore = scores.reduce((sum, score) => sum + score, 0) / scores.length;

    // Вычисляем стандартное отклонение
    const variance = scores.reduce((sum, score) => sum + Math.pow(score - avgScore, 2), 0) / scores.length;
    const stdDev = Math.sqrt(variance);

    // Проверяем колебания
    const maxScore = Math.max(...scores);
    const minScore = Math.min(...scores);
    const scoreRange = maxScore - minScore;

    // Критерии стабильности:
    // 1. Стандартное отклонение меньше 15
    // 2. Разброс оценок меньше 20
    // 3. Текущая оценка близка к средней (разница меньше 10)
    const isStable = stdDev < 15 &&
                     scoreRange < 20 &&
                     Math.abs(currentScore - avgScore) < 10;

    console.log('Score stability check:', {
        scores: scores,
        avg: avgScore.toFixed(1),
        stdDev: stdDev.toFixed(1),
        range: scoreRange,
        current: currentScore,
        diffFromAvg: Math.abs(currentScore - avgScore).toFixed(1),
        isStable: isStable
    });

    return isStable;
}

// Показать уведомление если нужно (с проверкой кэша и стабильности)
function showNotificationIfNeeded(data, tabId, tracker) {
    const url = data.pageInfo?.url;
    if (!url) return;

    // Извлекаем домен для кэширования
    let domain;
    try {
        domain = new URL(url).hostname;
    } catch (e) {
        domain = url;
    }

    const now = Date.now();
    const lastNotification = notificationCache.get(domain);

    // Проверяем кэш
    if (lastNotification && (now - lastNotification.time < NOTIFICATION_COOLDOWN)) {
        console.log(`Notification skipped (cooldown) for ${domain}`);
        return;
    }

    // Проверяем, что анализ действительно стабилен
    if (!tracker.isStable || tracker.stableAnalysisCount < 2) {
        console.log(`Notification skipped (page not stable enough)`);
        return;
    }

    // Обновляем кэш
    notificationCache.set(domain, { time: now, score: data.score });

    // Проверяем настройки уведомлений
    chrome.storage.local.get(['settings'], (result) => {
        if (result.settings?.notifications !== false) {
            showSecurityNotification(data, domain);
        }
    });
}

// Показать уведомление безопасности
function showSecurityNotification(data, domain) {
    const notificationId = `danger_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;

    chrome.notifications.create(notificationId, {
        type: 'basic',
        iconUrl: 'icons/icon128.png',
        title: '⚠️ SecurityGuard: Опасный сайт',
        message: `Оценка безопасности: ${data.score}/100`,
        priority: 1,
        buttons: [
            { title: 'Подробнее' }
        ],
        requireInteraction: false
    });

    // Автоматически закрыть через 8 секунд
    setTimeout(() => {
        try {
            chrome.notifications.clear(notificationId);
        } catch (e) {
            // Игнорируем ошибки
        }
    }, 8000);
}

// Обновление статистики
function updateStats(data) {
    // Обновляем статистику только для финальных результатов
    if (data.isPreliminary) return;

    chrome.storage.local.get(['stats'], (result) => {
        const stats = result.stats || {
            totalScanned: 0,
            threatsFound: 0,
            blockedCount: 0
        };

        stats.totalScanned = (stats.totalScanned || 0) + 1;

        if (data.threats && data.threats.length > 0) {
            stats.threatsFound = (stats.threatsFound || 0) + data.threats.length;
        }

        chrome.storage.local.set({ stats: stats });
    });
}

// Отправка данных в popup
function sendToPopup(data, isFinal, pageStable) {
    chrome.runtime.sendMessage({
        action: 'securityAnalysis',
        data: data,
        isFinal: isFinal,
        pageStable: pageStable
    }).catch(() => {
        // Popup не открыт, это нормально
    });
}

// Обработка кликов по уведомлениям
chrome.notifications.onButtonClicked.addListener((notificationId, buttonIndex) => {
    if (buttonIndex === 0) { // Кнопка "Подробнее"
        chrome.windows.create({
            url: chrome.runtime.getURL('popup.html'),
            type: 'popup',
            width: 520,
            height: 700
        });
    }

    // Закрываем уведомление
    chrome.notifications.clear(notificationId);
});

// Мониторинг вкладок для авто-сканирования
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    // Пропускаем служебные страницы и пустые URL
    if (!tab.url || tab.url.startsWith('chrome://') || tab.url.startsWith('about:')) {
        return;
    }

    // Когда страница полностью загружена
    if (changeInfo.status === 'complete') {
        console.log(`🌐 Tab ${tabId} loaded: ${tab.url}`);

        // Сбрасываем трекер стабильности для новой загрузки страницы
        pageStabilityTracker.delete(tabId);

        // Проверяем настройки автосканирования
        chrome.storage.local.get(['settings'], (result) => {
            if (result.settings?.autoScan !== false) {
                // Ждем чтобы страница полностью инициализировалась
                setTimeout(() => {
                    try {
                        chrome.tabs.sendMessage(tabId, {
                            action: 'autoScan',
                            url: tab.url
                        }).then(() => {
                            console.log(`Auto-scan initiated for tab ${tabId}`);
                        }).catch(error => {
                            console.log(`Content script not ready yet for tab ${tabId}`);
                        });
                    } catch (e) {
                        // Content script еще не загружен, это нормально
                    }
                }, 3000);
            }
        });
    }
});

// Очистка трекера при закрытии вкладки
chrome.tabs.onRemoved.addListener((tabId) => {
    notificationCache.delete(domain);
    pageStabilityTracker.delete(tabId);
    console.log(`Cleared stability tracker for tab ${tabId}`);
});

// Периодическая очистка старого кэша и трекера
setInterval(() => {
    const now = Date.now();
    const hourAgo = now - 60 * 60 * 1000;

    // Очищаем старые записи в кэше уведомлений
    for (const [domain, cacheData] of notificationCache.entries()) {
        if (cacheData.time < hourAgo) {
            notificationCache.delete(domain);
        }
    }

    // Очищаем старые трекеры стабильности
    for (const [tabId, tracker] of pageStabilityTracker.entries()) {
        if (tracker.lastAnalysisTime < hourAgo) {
            pageStabilityTracker.delete(tabId);
        }
    }

    console.log('Cache cleaned:', {
        notifications: notificationCache.size,
        trackers: pageStabilityTracker.size
    });
}, 60 * 60 * 1000);

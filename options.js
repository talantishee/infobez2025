document.addEventListener('DOMContentLoaded', function() {
    // Элементы формы
    const elements = {
        // Основные настройки
        protectionLevel: document.getElementById('protectionLevel'),
        autoScan: document.getElementById('autoScan'),
        highlightLinks: document.getElementById('highlightLinks'),

        // Уведомления
        enableNotifications: document.getElementById('enableNotifications'),
        notificationCooldown: document.getElementById('notificationCooldown'),

        // Проверки
        checkPhishing: document.getElementById('checkPhishing'),
        checkMining: document.getElementById('checkMining'),
        showTips: document.getElementById('showTips'),

        // Статистика
        totalScanned: document.getElementById('totalScanned'),
        threatsFound: document.getElementById('threatsFound'),
        blockedCount: document.getElementById('blockedCount'),

        // Кнопки
        saveBtn: document.getElementById('saveBtn'),
        resetBtn: document.getElementById('resetBtn'),
        resetStats: document.getElementById('resetStats'),
        backBtn: document.getElementById('backBtn'),

        // Информация
        version: document.getElementById('version')
    };

    // Инициализация
    init();

    async function init() {
        setupEventListeners();
        loadSettings();
        loadStats();
        updateVersion();
    }

    // Настройка обработчиков событий
    function setupEventListeners() {
        elements.saveBtn.addEventListener('click', saveSettings);
        elements.resetBtn.addEventListener('click', resetSettings);
        elements.resetStats.addEventListener('click', resetStatistics);
        elements.backBtn.addEventListener('click', goBack);

        // Сохранение при изменении некоторых настроек
        elements.enableNotifications.addEventListener('change', function() {
            if (!this.checked) {
                elements.notificationCooldown.checked = false;
            }
        });

        elements.notificationCooldown.addEventListener('change', function() {
            if (this.checked) {
                elements.enableNotifications.checked = true;
            }
        });
    }

    // Загрузка сохраненных настроек
    function loadSettings() {
        chrome.storage.local.get([
            'protectionLevel',
            'autoScan',
            'highlightLinks',
            'enableNotifications',
            'notificationCooldown',
            'checkPhishing',
            'checkMining',
            'showTips'
        ], function(result) {
            console.log('Загружаем настройки:', result);

            // Основные настройки
            if (result.protectionLevel) {
                elements.protectionLevel.value = result.protectionLevel;
            }

            elements.autoScan.checked = result.autoScan !== false;
            elements.highlightLinks.checked = result.highlightLinks !== false;

            // Уведомления
            elements.enableNotifications.checked = result.enableNotifications !== false;
            elements.notificationCooldown.checked = result.notificationCooldown !== false;

            // Проверки
            elements.checkPhishing.checked = result.checkPhishing !== false;
            elements.checkMining.checked = result.checkMining !== false;
            elements.showTips.checked = result.showTips !== false;
        });
    }

    // Загрузка статистики
    function loadStats() {
        chrome.storage.local.get(['stats'], function(result) {
            const stats = result.stats || {
                totalScanned: 0,
                threatsFound: 0,
                blockedCount: 0
            };

            elements.totalScanned.textContent = stats.totalScanned.toLocaleString();
            elements.threatsFound.textContent = stats.threatsFound.toLocaleString();
            elements.blockedCount.textContent = stats.blockedCount.toLocaleString();
        });
    }

    // Обновление версии
    function updateVersion() {
        chrome.runtime.getManifest(function(manifest) {
            elements.version.textContent = manifest.version;
        });
    }

    // Сохранение настроек
    function saveSettings() {
        const settings = {
            protectionLevel: elements.protectionLevel.value,
            autoScan: elements.autoScan.checked,
            highlightLinks: elements.highlightLinks.checked,
            enableNotifications: elements.enableNotifications.checked,
            notificationCooldown: elements.notificationCooldown.checked,
            checkPhishing: elements.checkPhishing.checked,
            checkMining: elements.checkMining.checked,
            showTips: elements.showTips.checked
        };

        console.log('Сохраняем настройки:', settings);

        chrome.storage.local.set(settings, function() {
            showMessage('Настройки успешно сохранены!', 'success');

            // Обновляем настройки в реальном времени
            updateRuntimeSettings(settings);
        });
    }

    // Обновление настроек в реальном времени
    function updateRuntimeSettings(settings) {
        // Отправляем сообщение background скрипту
        chrome.runtime.sendMessage({
            action: 'settingsUpdated',
            settings: settings
        });

        // Сообщаем content script об изменении настроек
        chrome.tabs.query({active: true, currentWindow: true}, function(tabs) {
            if (tabs[0]) {
                chrome.tabs.sendMessage(tabs[0].id, {
                    action: 'updateSettings',
                    settings: settings
                }).catch(() => {
                    // Content script может быть не загружен
                });
            }
        });
    }

    // Сброс настроек к значениям по умолчанию
    function resetSettings() {
        if (!confirm('Вы уверены, что хотите сбросить все настройки к значениям по умолчанию?')) {
            return;
        }

        const defaultSettings = {
            protectionLevel: 'medium',
            autoScan: true,
            highlightLinks: true,
            enableNotifications: true,
            notificationCooldown: true,
            checkPhishing: true,
            checkMining: true,
            showTips: true
        };

        // Применяем настройки по умолчанию
        elements.protectionLevel.value = defaultSettings.protectionLevel;
        elements.autoScan.checked = defaultSettings.autoScan;
        elements.highlightLinks.checked = defaultSettings.highlightLinks;
        elements.enableNotifications.checked = defaultSettings.enableNotifications;
        elements.notificationCooldown.checked = defaultSettings.notificationCooldown;
        elements.checkPhishing.checked = defaultSettings.checkPhishing;
        elements.checkMining.checked = defaultSettings.checkMining;
        elements.showTips.checked = defaultSettings.showTips;

        // Сохраняем
        chrome.storage.local.set(defaultSettings, function() {
            showMessage('Настройки сброшены к значениям по умолчанию!', 'success');
            updateRuntimeSettings(defaultSettings);
        });
    }

    // Сброс статистики
    function resetStatistics() {
        if (!confirm('Вы уверены, что хотите сбросить всю статистику? Это действие нельзя отменить.')) {
            return;
        }

        const resetStats = {
            totalScanned: 0,
            threatsFound: 0,
            blockedCount: 0
        };

        chrome.storage.local.set({ stats: resetStats }, function() {
            showMessage('Статистика успешно сброшена!', 'success');
            loadStats(); // Обновляем отображение
        });
    }

    // Возврат к расширению
    function goBack() {
        window.close(); // Закрываем страницу настроек
    }

    // Показать сообщение
    function showMessage(text, type) {
        // Удаляем старое сообщение, если есть
        const oldMessage = document.querySelector('.message');
        if (oldMessage) {
            oldMessage.remove();
        }

        // Создаем новое сообщение
        const message = document.createElement('div');
        message.className = `message message-${type}`;
        message.textContent = text;
        message.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            padding: 15px 25px;
            border-radius: 10px;
            color: white;
            font-weight: 600;
            z-index: 10000;
            animation: slideIn 0.3s ease-out;
            box-shadow: 0 6px 20px rgba(0,0,0,0.2);
        `;

        if (type === 'success') {
            message.style.background = 'linear-gradient(135deg, #2ecc71, #27ae60)';
        } else {
            message.style.background = 'linear-gradient(135deg, #e74c3c, #c0392b)';
        }

        document.body.appendChild(message);

        // Автоматически скрыть через 3 секунды
        setTimeout(() => {
            message.style.animation = 'slideOut 0.3s ease-in';
            setTimeout(() => {
                if (message.parentNode) {
                    message.remove();
                }
            }, 300);
        }, 3000);

        // CSS анимации
        const style = document.createElement('style');
        style.textContent = `
            @keyframes slideIn {
                from {
                    transform: translateX(100%);
                    opacity: 0;
                }
                to {
                    transform: translateX(0);
                    opacity: 1;
                }
            }

            @keyframes slideOut {
                from {
                    transform: translateX(0);
                    opacity: 1;
                }
                to {
                    transform: translateX(100%);
                    opacity: 0;
                }
            }
        `;
        document.head.appendChild(style);
    }
});
//! Runtime-switchable strings.
//!
//! The table is one row per key and one column per [`Language::ALL`] entry, so a
//! missing translation is a compile-time row count mismatch in a test, not a
//! blank label at runtime. A GUI re-reads the table when the language event
//! arrives; no restart and no toolkit locale state is involved.

use crate::model::Language;

/// The English fallback and the five translations, in `Language::ALL` order.
type Row = (&'static str, [&'static str; 6]);

macro_rules! table {
    ($($key:literal => [$en:literal, $fa:literal, $zh:literal, $ru:literal, $es:literal, $ar:literal]),* $(,)?) => {
        static TABLE: &[Row] = &[
            $(($key, [$en, $fa, $zh, $ru, $es, $ar])),*
        ];
    };
}

table! {
    "app" => ["Ferrox", "فروکس", "Ferrox", "Ferrox", "Ferrox", "فيروكس"],
    "connect" => ["Connect", "اتصال", "连接", "Подключить", "Conectar", "اتصال"],
    "disconnect" => ["Disconnect", "قطع", "断开", "Отключить", "Desconectar", "قطع"],
    "connecting" => ["Connecting", "در حال اتصال", "连接中", "Подключение", "Conectando", "جارٍ الاتصال"],
    "connected" => ["Connected", "متصل", "已连接", "Подключено", "Conectado", "متصل"],
    "disconnected" => ["Disconnected", "قطع شده", "未连接", "Отключено", "Desconectado", "غير متصل"],
    "disconnecting" => ["Disconnecting", "در حال قطع", "断开中", "Отключение", "Desconectando", "جارٍ القطع"],
    "failed" => ["Failed", "ناموفق", "失败", "Ошибка", "Fallido", "فشل"],
    "home" => ["Home", "خانه", "首页", "Главная", "Inicio", "الرئيسية"],
    "protected" => ["Protected", "محافظت‌شده", "已保护", "Защищено", "Protegido", "محمي"],
    "not_protected" => ["Not protected", "بدون محافظت", "未保护", "Не защищено", "Sin protección", "غير محمي"],
    "ready" => ["Ready", "آماده", "就绪", "Готово", "Listo", "جاهز"],
    "stopped" => ["Stopped", "متوقف", "已停止", "Остановлено", "Detenido", "متوقف"],
    "profiles" => ["Profiles", "پروفایل‌ها", "配置", "Профили", "Perfiles", "الملفات"],
    "subscriptions" => ["Subscriptions", "اشتراک‌ها", "订阅", "Подписки", "Suscripciones", "الاشتراكات"],
    "routing" => ["Routing", "مسیریابی", "路由", "Маршрутизация", "Enrutamiento", "التوجيه"],
    "dns" => ["DNS", "دی‌ان‌اس", "DNS", "DNS", "DNS", "DNS"],
    "settings" => ["Settings", "تنظیمات", "设置", "Настройки", "Ajustes", "الإعدادات"],
    "logs" => ["Logs", "گزارش‌ها", "日志", "Журнал", "Registros", "السجلات"],
    "add" => ["Add", "افزودن", "添加", "Добавить", "Añadir", "إضافة"],
    "edit" => ["Edit", "ویرایش", "编辑", "Изменить", "Editar", "تعديل"],
    "delete" => ["Delete", "حذف", "删除", "Удалить", "Eliminar", "حذف"],
    "import" => ["Import", "درون‌ریزی", "导入", "Импорт", "Importar", "استيراد"],
    "export" => ["Export", "برون‌ریزی", "导出", "Экспорт", "Exportar", "تصدير"],
    "backup" => ["Backup", "پشتیبان‌گیری", "备份", "Резервная копия", "Copia", "نسخ احتياطي"],
    "restore" => ["Restore", "بازیابی", "恢复", "Восстановить", "Restaurar", "استعادة"],
    "update" => ["Update", "به‌روزرسانی", "更新", "Обновить", "Actualizar", "تحديث"],
    "latency" => ["Latency", "تأخیر", "延迟", "Задержка", "Latencia", "الكمون"],
    "test" => ["Test", "آزمایش", "测试", "Тест", "Probar", "اختبار"],
    "search" => ["Search", "جستجو", "搜索", "Поиск", "Buscar", "بحث"],
    "save" => ["Save", "ذخیره", "保存", "Сохранить", "Guardar", "حفظ"],
    "cancel" => ["Cancel", "انصراف", "取消", "Отмена", "Cancelar", "إلغاء"],
    "close" => ["Close", "بستن", "关闭", "Закрыть", "Cerrar", "إغلاق"],
    "language" => ["Language", "زبان", "语言", "Язык", "Idioma", "اللغة"],
    "theme" => ["Theme", "پوسته", "主题", "Тема", "Tema", "المظهر"],
    "light" => ["Light", "روشن", "浅色", "Светлая", "Claro", "فاتح"],
    "dark" => ["Dark", "تیره", "深色", "Тёмная", "Oscuro", "داكن"],
    "system" => ["System", "سیستم", "系统", "Системная", "Sistema", "النظام"],
    "system_proxy" => ["System proxy", "پروکسی سیستم", "系统代理", "Системный прокси", "Proxy del sistema", "وكيل النظام"],
    "tun_mode" => ["TUN mode", "حالت TUN", "TUN 模式", "Режим TUN", "Modo TUN", "وضع TUN"],
    "autostart" => ["Start at login", "شروع با ورود", "开机启动", "Запуск при входе", "Iniciar al entrar", "البدء عند الدخول"],
    "start_minimized" => ["Start minimized", "شروع کوچک‌شده", "启动时最小化", "Запускать свёрнутым", "Iniciar minimizado", "البدء مصغراً"],
    "allow_lan" => ["Allow LAN", "اجازه شبکه محلی", "允许局域网", "Разрешить LAN", "Permitir LAN", "السماح بالشبكة المحلية"],
    "socks_port" => ["SOCKS port", "درگاه SOCKS", "SOCKS 端口", "Порт SOCKS", "Puerto SOCKS", "منفذ SOCKS"],
    "http_port" => ["HTTP port", "درگاه HTTP", "HTTP 端口", "Порт HTTP", "Puerto HTTP", "منفذ HTTP"],
    "engine" => ["Engine", "موتور", "内核", "Движок", "Motor", "المحرك"],
    "engine_path" => ["Engine path", "مسیر موتور", "内核路径", "Путь к движку", "Ruta del motor", "مسار المحرك"],
    "singbox_path" => ["sing-box path", "مسیر sing-box", "sing-box 路径", "Путь к sing-box", "Ruta de sing-box", "مسار sing-box"],
    "log_level" => ["Log level", "سطح گزارش", "日志级别", "Уровень журнала", "Nivel de registro", "مستوى السجل"],
    "traffic" => ["Traffic", "ترافیک", "流量", "Трафик", "Tráfico", "المرور"],
    "up" => ["Upload", "ارسال", "上传", "Отдача", "Subida", "رفع"],
    "down" => ["Download", "دریافت", "下载", "Загрузка", "Bajada", "تنزيل"],
    "active" => ["Active", "فعال", "活动", "Активных", "Activas", "نشط"],
    "total" => ["Total", "کل", "总计", "Всего", "Total", "الإجمالي"],
    "connections" => ["Connections", "اتصال‌ها", "连接", "Соединения", "Conexiones", "الاتصالات"],
    "no_profiles" => ["No profiles yet", "هنوز پروفایلی نیست", "尚无配置", "Профилей нет", "Sin perfiles", "لا توجد ملفات"],
    "add_profile" => ["Add profile", "افزودن پروفایل", "添加配置", "Добавить профиль", "Añadir perfil", "إضافة ملف"],
    "paste_link" => ["Paste a share link", "پیوند اشتراک را بچسبانید", "粘贴分享链接", "Вставьте ссылку", "Pega un enlace", "الصق رابط المشاركة"],
    "subscription_url" => ["Subscription URL", "نشانی اشتراک", "订阅地址", "URL подписки", "URL de suscripción", "رابط الاشتراك"],
    "auto_update" => ["Auto update", "به‌روزرسانی خودکار", "自动更新", "Автообновление", "Actualización automática", "تحديث تلقائي"],
    "minutes" => ["minutes", "دقیقه", "分钟", "мин", "minutos", "دقائق"],
    "never" => ["Never", "هرگز", "从不", "Никогда", "Nunca", "أبداً"],
    "name" => ["Name", "نام", "名称", "Имя", "Nombre", "الاسم"],
    "protocol" => ["Protocol", "پروتکل", "协议", "Протокол", "Protocolo", "البروتوكول"],
    "address" => ["Address", "نشانی", "地址", "Адрес", "Dirección", "العنوان"],
    "port" => ["Port", "درگاه", "端口", "Порт", "Puerto", "المنفذ"],
    "favorite" => ["Favorite", "محبوب", "收藏", "Избранное", "Favorito", "مفضل"],
    "profile" => ["Profile", "پروفایل", "配置", "Профиль", "Perfil", "الملف"],
    "connection" => ["Connection", "اتصال", "连接", "Соединение", "Conexión", "الاتصال"],
    "error" => ["Error", "خطا", "错误", "Ошибка", "Error", "خطأ"],
    "success" => ["Success", "موفق", "成功", "Успешно", "Éxito", "نجاح"],
    "warning" => ["Warning", "هشدار", "警告", "Внимание", "Aviso", "تحذير"],
    "info" => ["Info", "اطلاع", "信息", "Инфо", "Info", "معلومات"],
    "quit" => ["Quit", "خروج", "退出", "Выход", "Salir", "خروج"],
    "show" => ["Show", "نمایش", "显示", "Показать", "Mostrar", "إظهار"],
    "hide" => ["Hide", "پنهان", "隐藏", "Скрыть", "Ocultar", "إخفاء"],
    "about" => ["About", "درباره", "关于", "О программе", "Acerca de", "حول"],
    "version" => ["Version", "نسخه", "版本", "Версия", "Versión", "الإصدار"],
    "update_check" => ["Check for updates", "بررسی به‌روزرسانی", "检查更新", "Проверить обновления", "Buscar actualizaciones", "التحقق من التحديثات"],
    "raw_config" => ["Raw config", "پیکربندی خام", "原始配置", "Исходный конфиг", "Configuración cruda", "الإعداد الخام"],
    "validate" => ["Validate", "اعتبارسنجی", "验证", "Проверить", "Validar", "تحقق"],
    "valid" => ["Valid", "معتبر", "有效", "Корректно", "Válido", "صالح"],
    "invalid" => ["Invalid", "نامعتبر", "无效", "Некорректно", "Inválido", "غير صالح"],
    "mode" => ["Mode", "حالت", "模式", "Режим", "Modo", "الوضع"],
    "manual" => ["Manual", "دستی", "手动", "Вручную", "Manual", "يدوي"],
    "refresh" => ["Refresh", "تازه‌سازی", "刷新", "Обновить", "Actualizar", "تحديث"],
    "details" => ["Details", "جزئیات", "详情", "Подробности", "Detalles", "التفاصيل"],
    "speed" => ["Speed", "سرعت", "速度", "Скорость", "Velocidad", "السرعة"],
    "uptime" => ["Uptime", "زمان کار", "运行时间", "Время работы", "Tiempo activo", "مدة التشغيل"],
    "server" => ["Server", "سرور", "服务器", "Сервер", "Servidor", "الخادم"],
    "status" => ["Status", "وضعیت", "状态", "Статус", "Estado", "الحالة"],
    "select" => ["Select", "انتخاب", "选择", "Выбрать", "Seleccionar", "اختيار"],
    "all" => ["All", "همه", "全部", "Все", "Todos", "الكل"],
    "none" => ["None", "هیچ", "无", "Нет", "Ninguno", "لا شيء"],
    "add_rule" => ["Add rule", "افزودن قاعده", "添加规则", "Добавить правило", "Añadir regla", "إضافة قاعدة"],
    "rule_value" => ["Value", "مقدار", "值", "Значение", "Valor", "القيمة"],
    "action" => ["Action", "کنش", "动作", "Действие", "Acción", "الإجراء"],
    "direct" => ["Direct", "مستقیم", "直连", "Напрямую", "Directo", "مباشر"],
    "proxy" => ["Proxy", "پروکسی", "代理", "Прокси", "Proxy", "وكيل"],
    "block" => ["Block", "مسدود", "阻止", "Блок", "Bloquear", "حجب"],
    "domain" => ["Domain", "دامنه", "域名", "Домен", "Dominio", "النطاق"],
    "domain_suffix" => ["Domain suffix", "پسوند دامنه", "域名后缀", "Суффикс домена", "Sufijo de dominio", "لاحقة النطاق"],
    "domain_keyword" => ["Domain keyword", "کلیدواژه دامنه", "域名关键字", "Ключевое слово", "Palabra clave", "كلمة النطاق"],
    "ip" => ["IP", "آی‌پی", "IP", "IP", "IP", "IP"],
    "geoip" => ["GeoIP", "جغرافیای آی‌پی", "GeoIP", "GeoIP", "GeoIP", "GeoIP"],
    "geosite" => ["Geosite", "جغرافیای سایت", "Geosite", "Geosite", "Geosite", "Geosite"],
    "process" => ["Process", "فرایند", "进程", "Процесс", "Proceso", "العملية"],
    "network" => ["Network", "شبکه", "网络", "Сеть", "Red", "الشبكة"],
    "dns_servers" => ["DNS servers", "سرورهای DNS", "DNS 服务器", "DNS-серверы", "Servidores DNS", "خوادم DNS"],
    "doh" => ["DoH servers", "سرورهای DoH", "DoH 服务器", "DoH-серверы", "Servidores DoH", "خوادم DoH"],
    "dot" => ["DoT servers", "سرورهای DoT", "DoT 服务器", "DoT-серверы", "Servidores DoT", "خوادم DoT"],
    "fake_dns" => ["Fake DNS", "DNS جعلی", "Fake DNS", "Fake DNS", "Fake DNS", "DNS وهمي"],
    "cache" => ["Cache", "حافظه نهان", "缓存", "Кэш", "Caché", "ذاكرة مؤقتة"],
    "split_dns" => ["Split DNS", "DNS تفکیکی", "分流 DNS", "Разделённый DNS", "DNS dividido", "DNS منقسم"],
    "save_settings" => ["Save settings", "ذخیره تنظیمات", "保存设置", "Сохранить настройки", "Guardar ajustes", "حفظ الإعدادات"],
    "import_clipboard" => ["Import from clipboard", "درون‌ریزی از کلیپ‌بورد", "从剪贴板导入", "Импорт из буфера", "Importar del portapapeles", "استيراد من الحافظة"],
    "export_backup" => ["Export backup", "برون‌ریزی پشتیبان", "导出备份", "Экспорт копии", "Exportar copia", "تصدير نسخة"],
    "restore_backup" => ["Restore backup", "بازیابی پشتیبان", "恢复备份", "Восстановить копию", "Restaurar copia", "استعادة نسخة"],
    "no_logs" => ["No log lines", "خط گزارشی نیست", "暂无日志", "Журнал пуст", "Sin registros", "لا توجد سجلات"],
    "live" => ["Live", "زنده", "实时", "В реальном времени", "En vivo", "مباشر"],
}

/// Looks a key up for a language. An unknown key returns the key itself, which
/// makes a missing row visible in the UI instead of silently empty.
pub fn t(language: Language, key: &str) -> &'static str {
    let column = match language {
        Language::English => 0,
        Language::Persian => 1,
        Language::Chinese => 2,
        Language::Russian => 3,
        Language::Spanish => 4,
        Language::Arabic => 5,
    };
    for (candidate, translations) in TABLE {
        if *candidate == key {
            return translations[column];
        }
    }
    "?"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_language_answers_every_key() {
        for language in Language::ALL {
            for (key, translations) in TABLE {
                let value = t(language, key);
                assert!(!value.is_empty(), "{key} is empty in {language:?}");
                assert_eq!(value, translations[language_index(language)]);
            }
        }
    }

    #[test]
    fn an_unknown_key_is_visible() {
        assert_eq!(t(Language::English, "definitely-not-a-key"), "?");
    }

    fn language_index(language: Language) -> usize {
        match language {
            Language::English => 0,
            Language::Persian => 1,
            Language::Chinese => 2,
            Language::Russian => 3,
            Language::Spanish => 4,
            Language::Arabic => 5,
        }
    }
}

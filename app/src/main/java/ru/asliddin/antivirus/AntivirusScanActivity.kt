/*
 * Antivirus scanner module by Аслиддин.
 * Distributed as part of this GPL-3.0-or-later combined project.
 */
package ru.asliddin.antivirus

import android.app.Activity
import android.os.Bundle
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.net.TrafficStats
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.provider.Settings
import android.graphics.Typeface
import android.view.View
import android.widget.*
import java.io.File
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class AntivirusScanActivity : Activity() {
    private lateinit var output: TextView
    private lateinit var status: TextView
    private val PICK_APK = 4102
    private val PICK_DATABASE = 4103
    private val PICK_DOMAINS = 4104

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildUi()
    }

    private fun buildUi() {
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(20, 24, 20, 20)
            setBackgroundColor(0xFFF3F5F9.toInt())
        }
        page.addView(TextView(this).apply {
            text = "🛡 АНТИВИРУС"
            textSize = 28f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(0xFF14213D.toInt())
        })
        page.addView(TextView(this).apply {
            text = "Создатель: Аслиддин  •  NO ROOT  •  Android 10+"
            textSize = 13f
            setTextColor(0xFF526078.toInt())
            setPadding(0, 6, 0, 14)
        })
        status = TextView(this).apply {
            text = "Защита готова к проверке"
            textSize = 16f
            setTextColor(0xFF167D45.toInt())
            setPadding(0, 8, 0, 10)
        }
        page.addView(status)
        page.addView(makeButton("ПОЛНАЯ ПРОВЕРКА ПРИЛОЖЕНИЙ") { scanInstalledApps() })
        page.addView(makeButton("ПРОВЕРИТЬ APK-ФАЙЛ") { chooseApk() })
        page.addView(makeButton("ОБНОВИТЬ БАЗУ SHA-256 ИЗ TXT") { chooseDatabase() })
        page.addView(makeButton("ИМПОРТИРОВАТЬ СПИСОК ДОМЕНОВ") { chooseDomainDatabase() })
        page.addView(makeButton("ПРОВЕРИТЬ ОБНОВЛЕНИЕ БАЗЫ") { checkDatabaseUpdateReadiness() })
                        page.addView(makeButton("СОСТОЯНИЕ VPN") { showFirewallReadiness() })
        page.addView(makeButton("ПРОВЕРИТЬ НАСТРОЙКИ ЗАЩИТЫ") { showSecurityChecklist() })
        page.addView(makeButton("СЕТЕВАЯ АКТИВНОСТЬ ПРИЛОЖЕНИЙ") { showNetworkUsage() })
        page.addView(makeButton("ОТКРЫТЬ НАСТРОЙКИ БЕЗОПАСНОСТИ") { openSecuritySettings() })
        page.addView(makeButton("О ПРИЛОЖЕНИИ") {
            output.text = "АНТИВИРУС 2.0\nСоздатель: Аслиддин\nБез Root.\n\nЛокальный диагностический сканер. Не является гарантированной защитой от всех вредоносных программ."
        })
        val scroll = ScrollView(this)
        output = TextView(this).apply {
            text = "Запусти проверку. Результаты и рекомендации появятся здесь."
            textSize = 14f
            setTextColor(0xFF202938.toInt())
            setPadding(12, 14, 12, 18)
        }
        scroll.addView(output)
        page.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(page)
    }

    private fun makeButton(label: String, action: () -> Unit): Button =
        Button(this).apply { text = label; setOnClickListener { action() } }

    private fun scanInstalledApps() {
        status.text = "Сканирование…"
        output.text = "Анализ установленных приложений. Подожди…"
        Thread {
            val pm = packageManager
            val list = try {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(PackageManager.GET_PERMISSIONS or PackageManager.GET_META_DATA)
            } catch (_: Exception) { emptyList<PackageInfo>() }

            val report = StringBuilder()
            var marked = 0
            report.append("ОТЧЁТ ПРОВЕРКИ УСТАНОВЛЕННЫХ ПРИЛОЖЕНИЙ\n")
            report.append("Дата: ").append(now()).append("\n")
            report.append("Пакетов доступно для анализа: ").append(list.size).append("\n\n")

            for (p in list.sortedBy { it.packageName }) {
                val ai = p.applicationInfo ?: continue
                val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                val appName = try { ai.loadLabel(pm).toString() } catch (_: Exception) { p.packageName }
                val installer = getInstaller(p.packageName)
                val requested = p.requestedPermissions?.toList() ?: emptyList()
                val concerns = mutableListOf<String>()

                if (!isSystem && installer.isNullOrBlank()) concerns.add("источник установки не определён")
                if (!isSystem && "android.permission.REQUEST_INSTALL_PACKAGES" in requested)
                    concerns.add("разрешена установка других APK")
                if (!isSystem && "android.permission.SYSTEM_ALERT_WINDOW" in requested)
                    concerns.add("запрошено отображение поверх других окон")
                if (!isSystem && "android.permission.READ_SMS" in requested)
                    concerns.add("запрошено чтение SMS")
                if (!isSystem && "android.permission.RECEIVE_BOOT_COMPLETED" in requested &&
                    requested.any { it.contains("BIND_ACCESSIBILITY_SERVICE") })
                    concerns.add("сочетание фонового запуска и accessibility-разрешения требует проверки")

                val apkFile = File(ai.sourceDir)
                val apkHash = try { sha256(apkFile) } catch (_: Exception) { "недоступен" }
                val hashMatch = apkHash != "недоступен" && apkHash.lowercase(Locale.ROOT) in loadLocalHashes()
                val domainMatches = scanDomainIndicators(apkFile)
                if (hashMatch) concerns.add("SHA-256 совпал с локальной базой угроз")
                if (domainMatches.isNotEmpty()) concerns.add("найдены домены из локального списка")
                if (concerns.isNotEmpty()) marked++
                report.append(if (isSystem) "[СИСТЕМНОЕ] " else "[УСТАНОВЛЕНО ПОЛЬЗОВАТЕЛЕМ] ")
                    .append(appName).append("\n")
                report.append("Пакет: ").append(p.packageName).append("\n")
                report.append("Установщик: ").append(installer ?: "неизвестен").append("\n")
                report.append("SHA-256: ").append(apkHash).append("\n")
                report.append("Совпадение с базой SHA-256: ").append(if (hashMatch) "ДА — ПРОВЕРИТЬ" else "нет").append("\n")
                report.append("Домены из локального списка: ").append(domainMatches.joinToString().ifEmpty { "не найдены" }).append("\n")
                if (concerns.isNotEmpty()) {
                    report.append("ТРЕБУЕТ ПРОВЕРКИ: ").append(concerns.distinct().joinToString("; ")).append("\n")
                    report.append("Примечание: это признаки для ручной проверки, не доказательство вируса.\n")
                }
                report.append("\n")
            }
            report.insert(0, "Приложений с предупреждающими признаками: $marked\nВажно: эвристика может давать ложные срабатывания.\n\n")
            runOnUiThread {
                status.text = "Проверка завершена. Отметок: $marked"
                output.text = report.toString()
            }
        }.start()
    }


    private fun chooseDatabase() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "text/plain"
        }
        try { startActivityForResult(intent, PICK_DATABASE) }
        catch (_: Exception) { output.text = "Не удалось открыть выбор TXT-файла." }
    }

    private fun importDatabase(uri: Uri) {
        status.text = "Импорт базы угроз…"
        Thread {
            var message: String
            try {
                val hashes = contentResolver.openInputStream(uri).use { input ->
                    requireNotNull(input) { "Файл недоступен" }
                    input.bufferedReader(Charsets.UTF_8).readLines()
                        .map { it.trim().lowercase(Locale.ROOT) }
                        .filter { it.matches(Regex("[a-f0-9]{64}")) }
                        .toSet()
                }
                require(hashes.isNotEmpty()) { "В файле нет корректных SHA-256 (64 символа 0-9/a-f)." }
                File(filesDir, "bad_hashes.txt").writeText(hashes.sorted().joinToString("\n") + "\n")
                message = "БАЗА ОБНОВЛЕНА\nДобавлено уникальных SHA-256: ${hashes.size}\n\nТеперь можно проверять APK и установленные приложения. Импорт полностью заменяет предыдущую пользовательскую базу."
            } catch (e: Exception) {
                message = "Не удалось обновить базу: ${e.message ?: "ошибка чтения"}"
            }
            runOnUiThread {
                status.text = "Импорт базы завершён"
                output.text = message
            }
        }.start()
    }


    private fun chooseDomainDatabase() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "text/plain"
        }
        try { startActivityForResult(intent, PICK_DOMAINS) }
        catch (_: Exception) { output.text = "Не удалось открыть выбор TXT-файла." }
    }

    private fun importDomainDatabase(uri: Uri) {
        status.text = "Импорт списка доменов…"
        Thread {
            val message: String
            try {
                val domains = contentResolver.openInputStream(uri).use { input ->
                    requireNotNull(input) { "Файл недоступен" }
                    input.bufferedReader(Charsets.UTF_8).readLines()
                        .map { it.substringBefore("#").trim().lowercase(Locale.ROOT).trim('.') }
                        .filter { it.isNotBlank() && it.length <= 253 &&
                            it.matches(Regex("(?i)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}")) }
                        .toSet()
                }
                require(domains.isNotEmpty()) { "Нет корректных доменов. Один домен на строку; комментарии начинаются с #." }
                File(filesDir, "blocked_domains.txt").writeText(domains.sorted().joinToString("\n") + "\n")
                message = "СПИСОК ДОМЕНОВ ИМПОРТИРОВАН\nДоменов: ${domains.size}\n\nСписок используется для поиска совпадений в выбранных APK. Сетевые подключения не блокируются."
            } catch (e: Exception) {
                message = "Не удалось импортировать список: ${e.message ?: "ошибка чтения"}"
            }
            runOnUiThread { status.text = "Импорт списка завершён"; output.text = message }
        }.start()
    }

    private fun loadLocalDomains(): Set<String> = try {
        File(filesDir, "blocked_domains.txt").takeIf { it.isFile }?.readLines()
            ?.map { it.trim().lowercase(Locale.ROOT).trim('.') }
            ?.filter { it.isNotBlank() }?.toSet() ?: emptySet()
    } catch (_: Exception) { emptySet() }

    private fun scanDomainIndicators(file: File): List<String> {
        val domains = loadLocalDomains()
        if (domains.isEmpty()) return emptyList()
        return try {
            val content = String(file.readBytes().take(16 * 1024 * 1024).toByteArray(),
                Charsets.ISO_8859_1).lowercase(Locale.ROOT)
            domains.filter { content.contains(it) }.take(100)
        } catch (_: Exception) { emptyList() }
    }

    private fun chooseApk() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/vnd.android.package-archive"
        }
        try { startActivityForResult(intent, PICK_APK) }
        catch (_: Exception) { output.text = "Не удалось открыть выбор APK-файла." }
    }

    @Deprecated("Deprecated in Android, retained for API 23 compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        when (requestCode) {
            PICK_APK -> inspectApk(uri)
            PICK_DATABASE -> importDatabase(uri)
            PICK_DOMAINS -> importDomainDatabase(uri)
        }
    }

    private fun inspectApk(uri: Uri) {
        status.text = "Проверка выбранного APK…"
        Thread {
            val temp = File(cacheDir, "selected_scan.apk")
            var result: String
            try {
                contentResolver.openInputStream(uri).use { input ->
                    requireNotNull(input) { "Файл недоступен" }
                    temp.outputStream().use { output -> input.copyTo(output) }
                }
                val pm = packageManager
                @Suppress("DEPRECATION")
                val info = pm.getPackageArchiveInfo(temp.absolutePath, PackageManager.GET_PERMISSIONS)
                val hash = sha256(temp)
                val hashMatch = hash.lowercase(Locale.ROOT) in loadLocalHashes()
                val indicators = scanTextIndicators(temp)
                val domains = scanDomainIndicators(temp)
                result = if (info == null) {
                    "Не удалось прочитать APK как Android-пакет.\nSHA-256: $hash"
                } else {
                    val perms = info.requestedPermissions?.toList() ?: emptyList()
                    val flags = listOf(
                        "android.permission.REQUEST_INSTALL_PACKAGES",
                        "android.permission.SYSTEM_ALERT_WINDOW",
                        "android.permission.READ_SMS",
                        "android.permission.RECORD_AUDIO",
                        "android.permission.CAMERA",
                        "android.permission.ACCESS_FINE_LOCATION",
                        "android.permission.READ_CONTACTS"
                    )
                    val risky = perms.filter { it in flags }
                    "РЕЗУЛЬТАТ ПРОВЕРКИ APK\n" +
                        "Пакет: ${info.packageName}\n" +
                        "Версия: ${info.versionName ?: "не указана"}\n" +
                        "SHA-256: $hash\n" +
                        "Локальная база: ${if (hashMatch) "СОВПАДЕНИЕ — ТРЕБУЕТСЯ ПРОВЕРКА" else "совпадений нет"}\n" +
                        "Чувствительные разрешения: ${risky.joinToString { it.substringAfterLast('.') }.ifEmpty { "не обнаружены" }}\n" +
                        "Текстовые индикаторы: ${indicators.joinToString().ifEmpty { "не найдены" }}\n" +
                        "Домены из локального списка: ${domains.joinToString().ifEmpty { "не найдены" }}\n\n" +
                        "Локальная база SHA-256 изначально пуста. Список доменов нужно импортировать вручную.\n" +
                        "Совпадение домена — повод для проверки, не доказательство вредоносности.\n" +
                        "Сетевые соединения этим модулем НЕ блокируются."
                }
            } catch (e: Exception) {
                result = "Ошибка проверки: ${e.message ?: "неизвестная ошибка"}"
            } finally { temp.delete() }
            runOnUiThread { status.text = "Проверка APK завершена"; output.text = result }
        }.start()
    }


    private fun checkDatabaseUpdateReadiness() {
        output.text = "АВТООБНОВЛЕНИЕ БАЗЫ\n\n" +
            "Автоматический источник обновлений ещё не настроен: в проекте нет проверенного HTTPS-сервера и открытого ключа подписи издателя.\n\n" +
            "Загружать случайные списки угроз из интернета небезопасно: злоумышленник может подменить базу. Поэтому автоматическая загрузка пока отключена.\n\n" +
            "Сейчас безопасный способ — импортировать проверенный TXT вручную кнопками SHA-256 и доменов. Для настоящего автообновления нужен постоянный HTTPS-адрес и ключ проверки цифровой подписи."
        status.text = "Автообновление не настроено"
    }

    private fun showFirewallReadiness() {
        val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        val active = cm.activeNetwork
        val caps = if (active != null) cm.getNetworkCapabilities(active) else null
        val vpnActive = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        output.text = "СЕТЕВОЙ ЭКРАН / VPN\n\n" +
            "Активное VPN-подключение: ${if (vpnActive) "ОБНАРУЖЕНО" else "не обнаружено"}.\n\n" +
            "Полноценная фильтрация трафика требует отдельного VPN-сервиса Android. На телефоне одновременно обычно работает только один VPN: запуск сетевого экрана может отключить твой текущий VPN.\n\n" +
            "Чтобы не оборвать интернет и не повредить текущую настройку, фильтр пока не запускается и ничего не блокирует. Это только проверка готовности.\n\n" +
            "Для реального сетевого экрана потребуется отдельно реализовать и протестировать VPN-туннель с пересылкой трафика, DNS-фильтрацией и аварийным отключением."
        status.text = if (vpnActive) "Обнаружен активный VPN — фильтр не запускался" else "Сетевой экран пока не включён"
        try { startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) } catch (_: Exception) { }
    }

    private fun showSecurityChecklist() {
        val lines = mutableListOf<String>()
        lines.add("ПРОВЕРКА НАСТРОЕК ЗАЩИТЫ")
        lines.add("")
        lines.add("Android не разрешает обычному приложению без специальных полномочий читать все защищённые настройки других приложений.")
        lines.add("")
        lines.add("Проверь вручную в настройках телефона:")
        lines.add("1. Специальные возможности: отключи неизвестные службы.")
        lines.add("2. Администраторы устройства: проверь незнакомые приложения.")
        lines.add("3. Установка неизвестных приложений: запрети её браузерам и файловым менеджерам, если не нужна.")
        lines.add("4. VPN: проверь, что подключён только твой VPN.")
        lines.add("5. Защита Google Play: запусти Play Protect.")
        lines.add("6. Обновления безопасности: установи доступные обновления Android.")
        lines.add("")
        lines.add("Если найдёшь неизвестную службу или приложение — не удаляй системные компоненты наугад.")
        output.text = lines.joinToString("\n")
    }

    private fun openSecuritySettings() {
        try { startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) }
        catch (_: Exception) { showSecurityChecklist() }
    }

    private fun showNetworkUsage() {
        val pm = packageManager
        val report = StringBuilder()
        report.append("СЕТЕВАЯ АКТИВНОСТЬ ПРИЛОЖЕНИЙ\n")
        report.append("Показываются накопительные счётчики Android, если они доступны.\n")
        report.append("Это не перехват трафика и не проверка содержимого HTTPS.\n\n")
        val packages = try {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(0)
        } catch (_: Exception) { emptyList<PackageInfo>() }
        var shown = 0
        for (p in packages) {
            val ai = p.applicationInfo ?: continue
            val uid = ai.uid
            val rx = TrafficStats.getUidRxBytes(uid)
            val tx = TrafficStats.getUidTxBytes(uid)
            if (rx < 0 && tx < 0) continue
            val label = try { ai.loadLabel(pm).toString() } catch (_: Exception) { p.packageName }
            report.append(label).append("\n")
            report.append(p.packageName).append("\n")
            report.append("Получено: ").append(formatBytes(rx)).append(" | Отправлено: ").append(formatBytes(tx)).append("\n\n")
            shown++
            if (shown >= 100) break
        }
        if (shown == 0) report.append("Счётчики недоступны на этой версии/прошивке Android.")
        output.text = report.toString()
        status.text = "Просмотр сетевых счётчиков завершён"
    }

    private fun formatBytes(value: Long): String {
        if (value < 0) return "недоступно"
        val units = arrayOf("Б", "КБ", "МБ", "ГБ")
        var amount = value.toDouble()
        var index = 0
        while (amount >= 1024 && index < units.lastIndex) {
            amount /= 1024
            index++
        }
        return String.format(Locale.getDefault(), "%.1f %s", amount, units[index])
    }

    private fun loadLocalHashes(): Set<String> {
        val bundled = try {
            assets.open("bad_hashes.txt").bufferedReader().useLines { lines ->
                lines.map { it.trim().lowercase(Locale.ROOT) }
                    .filter { it.matches(Regex("[a-f0-9]{64}")) }.toSet()
            }
        } catch (_: Exception) { emptySet() }
        val imported = try {
            File(filesDir, "bad_hashes.txt").takeIf { it.isFile }?.readLines()
                ?.map { it.trim().lowercase(Locale.ROOT) }
                ?.filter { it.matches(Regex("[a-f0-9]{64}")) }?.toSet() ?: emptySet()
        } catch (_: Exception) { emptySet() }
        return bundled + imported
    }

    private fun scanTextIndicators(file: File): List<String> {
        val needles = listOf("frida-gadget", "xposed", "supersu", "magisk", "dexclassloader")
        return try {
            val bytes = file.readBytes().take(8 * 1024 * 1024).toByteArray()
            val content = String(bytes, Charsets.ISO_8859_1).lowercase(Locale.ROOT)
            needles.filter { content.contains(it) }
        } catch (_: Exception) { emptyList() }
    }

    private fun getInstaller(packageName: String): String? {
        return try {
            if (android.os.Build.VERSION.SDK_INT >= 30) packageManager.getInstallSourceInfo(packageName).installingPackageName
            else {
                @Suppress("DEPRECATION")
                packageManager.getInstallerPackageName(packageName)
            }
        } catch (_: Exception) { null }
    }

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val n = input.read(buffer)
                if (n <= 0) break
                digest.update(buffer, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun now(): String =
        SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date())
}

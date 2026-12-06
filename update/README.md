# JeekTools.Android — `update` 模块

面向 Android / Kotlin 应用的通用自动更新库（与 `JeekTools.NET/Update` 采用完全一致的版本号、固定 `latest` 清单与 CNB + GitHub 双源规范）。

## 核心能力
- **固定 `latest` 清单并行发现**：通过 `ManifestClient` 并行查询 CNB 与 GitHub 的 `android-latest.json`（含 400ms 宽限窗口择高版本与单源兜底）。
- **CNB + GitHub 测速选快与自动回退**：`UpdateDownload` 自动测速并记忆较快镜像（7 天 TTL），支持 Wi-Fi 绑定预下载、断 Wi-Fi 立刻终止、并发下载去重、原子落盘缓存复用。
- **APK 完整性与安全校验**：下载后校验字节大小、SHA-256、包名、`longVersionCode` 递增与签名证书一致性。
- **PackageInstaller 状态机**：`UpdateInstaller` 负责会话提交、防伪造能力回调、持久化 journal 断点恢复与隐私安全诊断 JSON。
- **零 DI/UI 框架绑定**：不依赖 Hilt 或 Compose，仅依赖 `androidx.core:core-ktx` 与 `kotlinx-coroutines-android`。

## 接入步骤

### 1. 添加 submodule 并在 Gradle 中引入
```bash
git submodule add https://github.com/tifish/JeekTools.Android JeekTools.Android
```

在 `settings.gradle.kts` 中引入：
```kotlin
include(":jeektools-update")
project(":jeektools-update").projectDir = file("../JeekTools.Android/update")
```

在 `app/build.gradle.kts` 中添加依赖：
```kotlin
dependencies {
    implementation(project(":jeektools-update"))
}
```

### 2. 注册安装回调 BroadcastReceiver（非导出）
在 `AndroidManifest.xml` 中注册宿主 Receiver：
```xml
<receiver
    android:name=".update.InstallResultReceiver"
    android:exported="false">
    <intent-filter>
        <action android:name="android.intent.action.MY_PACKAGE_REPLACED" />
    </intent-filter>
</receiver>
```

在 Receiver 中一行转发给 `UpdateInstaller`：
```kotlin
if (intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) installer.reconcile()
else installer.result(intent)
```

### 3. 装配 `UpdateInstaller`、`UpdateDownload`、`AppUpdater`
```kotlin
val config = UpdateConfig(
    sources = UpdateSources.forGitHubAndCnb(
        githubRepo = "owner/MyApp",
        cnbRepo = "cnb-org/MyApp",
        releaseTag = "latest",
        manifestFileName = "android-latest.json",
        apkFileName = "MyApp-android.apk",
    ),
    currentVersionCode = BuildConfig.VERSION_CODE,
    userAgent = "MyApp/${BuildConfig.VERSION_NAME}",
)
val installer = UpdateInstaller(context, InstallResultReceiver::class.java)
val downloads = UpdateDownload(context, installer, config.userAgent)
val updater = AppUpdater(config, preferencesStore, installer, downloads)
```

> 发布规范、JSON 清单 Schema 与 GitHub Actions + CNB 同步脚本参见 `JeekTools.NET/Update/README.md`。

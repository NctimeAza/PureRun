package io.github.purerun.ui

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.DrawableRes
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import io.github.purerun.R
import io.github.purerun.core.AppConstants
import io.github.purerun.core.AppContainer
import io.github.purerun.core.PureRunVpnService
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** 底部三栏导航定义。 */
private enum class PureRunTab(
    val title: String,
    val topBarTitle: String,
    @DrawableRes val iconRes: Int,
) {
    HOME("净跑控制台", "PureRun 净跑", R.drawable.ic_shield_notify),
    DEBUG("实时抓包调试", "实时抓包调试", R.drawable.ic_radar_debug),
    RULES("规则与设置", "规则与设置", R.drawable.ic_rules_tune),
}

/** 目标应用（运动世界校园）本机安装状态。 */
data class TargetAppStatus(
    val isInstalled: Boolean,
    val versionName: String? = null,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PureRunMainScreen() {
    val context = LocalContext.current
    val repository = AppContainer.repository
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    val vpnState by repository.vpnState.collectAsState()
    val dnsLogs by repository.dnsLogs.collectAsState()
    val settings by repository.settings.collectAsState()
    val ruleStats by repository.ruleStats.collectAsState()
    val userBlockedDomains by repository.userBlockedDomains.collectAsState()
    val userAllowedDomains by repository.userAllowedDomains.collectAsState()

    var currentTab by rememberSaveable { mutableStateOf(PureRunTab.HOME) }
    var targetAppStatus by remember { mutableStateOf(queryTargetAppStatus(context)) }
    var requestedNotificationPerm by rememberSaveable { mutableStateOf(false) }

    // 每次回到前台时刷新目标应用安装状态，确保用户刚安装或升级目标应用后立即反映在界面上。
    DisposableEffect(context) {
        val lifecycle = (context as? LifecycleOwner)?.lifecycle
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                targetAppStatus = queryTargetAppStatus(context)
            }
        }
        lifecycle?.addObserver(observer)
        onDispose { lifecycle?.removeObserver(observer) }
    }

    val showMessage: (String) -> Unit = remember(scope, snackbarHostState) {
        { message ->
            scope.launch {
                snackbarHostState.currentSnackbarData?.dismiss()
                snackbarHostState.showSnackbar(
                    message = message,
                    duration = SnackbarDuration.Short,
                )
            }
        }
    }

    val openTargetApp: () -> Unit = {
        val launchIntent = context.packageManager
            .getLaunchIntentForPackage(AppConstants.TARGET_PACKAGE)
            ?.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (launchIntent != null) {
            runCatching { context.startActivity(launchIntent) }
                .onFailure { showMessage("无法启动${AppConstants.TARGET_APP_NAME}：${it.message}") }
        } else {
            showMessage("未检测到安装${AppConstants.TARGET_APP_NAME}")
        }
    }

    val startVpnAndMaybeLaunch: () -> Unit = {
        PureRunVpnService.start(context)
        if (repository.settings.value.autoLaunchTargetApp && queryTargetAppStatus(context).isInstalled) {
            // 等待虚拟 TUN 网卡建立后再拉起目标应用，防止开屏首包 DNS 请求抢先走物理网卡漏网。
            scope.launch {
                delay(350L)
                openTargetApp()
            }
        }
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnAndMaybeLaunch()
        } else {
            showMessage("未授予 VPN 权限，无法启动本地 DNS 拦截")
        }
    }

    val prepareAndStartVpn: () -> Unit = {
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startVpnAndMaybeLaunch()
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) {
        // 通知权限仅用于展示常驻状态与快捷停止按钮，即使拒绝也不阻塞 VPN 启动。
        prepareAndStartVpn()
    }

    val toggleVpn: () -> Unit = {
        if (vpnState.isRunning) {
            PureRunVpnService.stop(context)
        } else {
            val needNotificationPerm = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                !requestedNotificationPerm &&
                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS,
                ) != PackageManager.PERMISSION_GRANTED
            if (needNotificationPerm) {
                requestedNotificationPerm = true
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                prepareAndStartVpn()
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = currentTab.topBarTitle,
                        fontWeight = FontWeight.SemiBold,
                    )
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface,
                ),
            )
        },
        bottomBar = {
            NavigationBar {
                PureRunTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = currentTab == tab,
                        onClick = { currentTab = tab },
                        icon = {
                            Icon(
                                painter = painterResource(tab.iconRes),
                                contentDescription = tab.title,
                            )
                        },
                        label = { Text(tab.title) },
                    )
                }
            }
        },
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            when (currentTab) {
                PureRunTab.HOME -> HomeScreen(
                    vpnState = vpnState,
                    settings = settings,
                    ruleStats = ruleStats,
                    targetAppStatus = targetAppStatus,
                    onToggleVpn = toggleVpn,
                    onOpenTargetApp = openTargetApp,
                    onAutoLaunchChange = { enabled ->
                        repository.updateSettings { it.copy(autoLaunchTargetApp = enabled) }
                    },
                    onAutoStopMinutesChange = { minutes ->
                        repository.updateSettings { it.copy(autoStopMinutes = minutes) }
                        PureRunVpnService.reloadIfRunning(context)
                    },
                )
                PureRunTab.DEBUG -> DebugScreen(
                    dnsLogs = dnsLogs,
                    userBlockedDomains = userBlockedDomains,
                    userAllowedDomains = userAllowedDomains,
                    repository = repository,
                    onShowMessage = showMessage,
                )
                PureRunTab.RULES -> RulesSettingsScreen(
                    settings = settings,
                    ruleStats = ruleStats,
                    userBlockedDomains = userBlockedDomains,
                    userAllowedDomains = userAllowedDomains,
                    repository = repository,
                    onReloadVpnIfRunning = { PureRunVpnService.reloadIfRunning(context) },
                    onShowMessage = showMessage,
                )
            }
        }
    }
}

private fun queryTargetAppStatus(context: Context): TargetAppStatus = runCatching {
    val pm = context.packageManager
    val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        pm.getPackageInfo(AppConstants.TARGET_PACKAGE, PackageManager.PackageInfoFlags.of(0))
    } else {
        @Suppress("DEPRECATION")
        pm.getPackageInfo(AppConstants.TARGET_PACKAGE, 0)
    }
    TargetAppStatus(isInstalled = true, versionName = pkgInfo.versionName ?: "未知版本")
}.getOrElse {
    TargetAppStatus(isInstalled = false, versionName = null)
}

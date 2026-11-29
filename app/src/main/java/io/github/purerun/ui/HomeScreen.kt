package io.github.purerun.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.purerun.R
import io.github.purerun.core.AppConstants
import io.github.purerun.core.AppSettings
import io.github.purerun.core.RuleStats
import io.github.purerun.core.VpnRunningState
import java.util.Locale
import kotlinx.coroutines.delay

private val AUTO_STOP_OPTIONS = listOf(
    0 to "不限时(0)",
    30 to "30分钟",
    60 to "60分钟",
    90 to "90分钟",
)

@Composable
fun HomeScreen(
    vpnState: VpnRunningState,
    settings: AppSettings,
    ruleStats: RuleStats,
    targetAppStatus: TargetAppStatus,
    onToggleVpn: () -> Unit,
    onOpenTargetApp: () -> Unit,
    onAutoLaunchChange: (Boolean) -> Unit,
    onAutoStopMinutesChange: (Int) -> Unit,
) {
    val nowEpochMs by produceState(
        initialValue = System.currentTimeMillis(),
        key1 = vpnState.isRunning,
        key2 = vpnState.autoStopAtEpochMs,
    ) {
        if (vpnState.isRunning && vpnState.autoStopAtEpochMs != null) {
            while (true) {
                value = System.currentTimeMillis()
                delay(1000L)
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        StatusControlCard(
            vpnState = vpnState,
            onToggleVpn = onToggleVpn,
        )

        val currentError = vpnState.lastError
        if (!currentError.isNullOrBlank()) {
            ErrorBannerCard(errorMessage = currentError)
        }

        TargetAppCard(
            targetAppStatus = targetAppStatus,
            onOpenTargetApp = onOpenTargetApp,
        )

        SessionMetricsCard(
            vpnState = vpnState,
            settings = settings,
            ruleStats = ruleStats,
            nowEpochMs = nowEpochMs,
        )

        QuickSettingsCard(
            settings = settings,
            onAutoLaunchChange = onAutoLaunchChange,
            onAutoStopMinutesChange = onAutoStopMinutesChange,
        )

        Spacer(modifier = Modifier.height(8.dp))
    }
}

@Composable
private fun StatusControlCard(
    vpnState: VpnRunningState,
    onToggleVpn: () -> Unit,
) {
    val isRunning = vpnState.isRunning
    val containerColor = if (isRunning) {
        MaterialTheme.colorScheme.primaryContainer
    } else {
        MaterialTheme.colorScheme.surfaceVariant
    }
    val contentColor = if (isRunning) {
        MaterialTheme.colorScheme.onPrimaryContainer
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = containerColor,
            contentColor = contentColor,
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_shield_notify),
                    contentDescription = null,
                    modifier = Modifier.size(40.dp),
                    tint = if (isRunning) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        contentColor
                    },
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (isRunning) "净跑防护已开启" else "净跑防护未开启",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = if (isRunning) {
                            "分应用双栈 DNS 净化中，仅接管${AppConstants.TARGET_APP_NAME}广告请求"
                        } else {
                            "仅拦截${AppConstants.TARGET_APP_NAME}开屏与摇一摇广告域名，不影响其他应用网络"
                        },
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }

            Button(
                onClick = onToggleVpn,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
                colors = if (isRunning) {
                    ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    )
                } else {
                    ButtonDefaults.buttonColors()
                },
            ) {
                Icon(
                    imageVector = if (isRunning) Icons.Default.Close else Icons.Default.Check,
                    contentDescription = null,
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = if (isRunning) "停止净跑防护" else "开启净跑防护",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
    }
}

@Composable
private fun ErrorBannerCard(errorMessage: String) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.errorContainer,
            contentColor = MaterialTheme.colorScheme.onErrorContainer,
        ),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Icon(
                imageVector = Icons.Default.Warning,
                contentDescription = null,
            )
            Text(
                text = errorMessage,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
            )
        }
    }
}

@Composable
private fun TargetAppCard(
    targetAppStatus: TargetAppStatus,
    onOpenTargetApp: () -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
        ),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Icon(
                imageVector = if (targetAppStatus.isInstalled) {
                    Icons.Default.Check
                } else {
                    Icons.Default.Warning
                },
                contentDescription = null,
                tint = if (targetAppStatus.isInstalled) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.error
                },
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = AppConstants.TARGET_APP_NAME,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = if (targetAppStatus.isInstalled) {
                        "已安装 · 版本 ${targetAppStatus.versionName}"
                    } else {
                        "未检测到安装 (${AppConstants.TARGET_PACKAGE})"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (targetAppStatus.isInstalled) {
                OutlinedButton(onClick = onOpenTargetApp) {
                    Icon(
                        imageVector = Icons.Default.PlayArrow,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("打开运动世界校园")
                }
            }
        }
    }
}

@Composable
private fun SessionMetricsCard(
    vpnState: VpnRunningState,
    settings: AppSettings,
    ruleStats: RuleStats,
    nowEpochMs: Long,
) {
    val countdownLabel = when {
        vpnState.isRunning && vpnState.autoStopAtEpochMs != null -> {
            val remainSec = ((vpnState.autoStopAtEpochMs - nowEpochMs).coerceAtLeast(0L)) / 1000L
            formatCountdown(remainSec)
        }
        vpnState.isRunning -> "不限时"
        settings.autoStopMinutes <= 0 -> "不限时"
        else -> "${settings.autoStopMinutes} 分钟"
    }
    val totalBlockRules =
        ruleStats.builtinBlockCount + ruleStats.remoteBlockCount + ruleStats.userBlockCount

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = "本次会话统计",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                MetricItem(
                    value = vpnState.blockedCount.toString(),
                    label = "已拦截请求",
                    highlight = vpnState.blockedCount > 0,
                    modifier = Modifier.weight(1f),
                )
                MetricItem(
                    value = vpnState.totalQueries.toString(),
                    label = "总 DNS 查询",
                    highlight = false,
                    modifier = Modifier.weight(1f),
                )
                MetricItem(
                    value = countdownLabel,
                    label = if (vpnState.isRunning && vpnState.autoStopAtEpochMs != null) {
                        "自动断开剩余"
                    } else {
                        "定时断开预设"
                    },
                    highlight = false,
                    modifier = Modifier.weight(1f),
                )
            }

            HorizontalDivider()

            Text(
                text = "已加载拦截域名 $totalBlockRules 条 · 核心业务保护 ${ruleStats.protectedAllowCount} 条",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun MetricItem(
    value: String,
    label: String,
    highlight: Boolean,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = value,
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = if (highlight) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.onSurface
            },
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun QuickSettingsCard(
    settings: AppSettings,
    onAutoLaunchChange: (Boolean) -> Unit,
    onAutoStopMinutesChange: (Int) -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                text = "快捷开关",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "开启屏蔽后自动打开运动世界校园",
                        style = MaterialTheme.typography.bodyLarge,
                    )
                    Text(
                        text = "启动 VPN 后自动跳转到目标应用，省去手动切桌面",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = settings.autoLaunchTargetApp,
                    onCheckedChange = onAutoLaunchChange,
                )
            }

            HorizontalDivider()

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "定时自动断开 VPN",
                    style = MaterialTheme.typography.bodyLarge,
                )
                Text(
                    text = "跑步结束后自动退出 VPN，避免长期占用系统 VPN 通道",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    AUTO_STOP_OPTIONS.forEach { (minutes, label) ->
                        val selected = settings.autoStopMinutes == minutes
                        FilterChip(
                            selected = selected,
                            onClick = { onAutoStopMinutesChange(minutes) },
                            label = { Text(label) },
                            leadingIcon = if (selected) {
                                {
                                    Icon(
                                        imageVector = Icons.Default.Check,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp),
                                    )
                                }
                            } else {
                                null
                            },
                        )
                    }
                }
            }
        }
    }
}

private fun formatCountdown(totalSeconds: Long): String {
    val hours = totalSeconds / 3600L
    val minutes = (totalSeconds % 3600L) / 60L
    val seconds = totalSeconds % 60L
    return if (hours > 0L) {
        String.format(Locale.US, "%d:%02d:%02d", hours, minutes, seconds)
    } else {
        String.format(Locale.US, "%02d:%02d", minutes, seconds)
    }
}

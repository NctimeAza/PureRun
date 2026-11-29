package io.github.purerun.ui

import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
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
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.purerun.core.AppConstants
import io.github.purerun.core.AppSettings
import io.github.purerun.core.BlockResponseMode
import io.github.purerun.core.ImportResult
import io.github.purerun.core.RuleRepository
import io.github.purerun.core.RuleStats
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlinx.coroutines.launch

private val SYNC_TIME_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")

@Composable
fun RulesSettingsScreen(
    settings: AppSettings,
    ruleStats: RuleStats,
    userBlockedDomains: Set<String>,
    userAllowedDomains: Set<String>,
    repository: RuleRepository,
    onReloadVpnIfRunning: () -> Unit,
    onShowMessage: (String) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        RuleStatsSummaryCard(ruleStats = ruleStats)

        SupplementBlocklistCard(
            repository = repository,
            onShowMessage = onShowMessage,
        )

        UserRulesManagementCard(
            userBlockedDomains = userBlockedDomains,
            userAllowedDomains = userAllowedDomains,
            repository = repository,
            onShowMessage = onShowMessage,
        )

        RemoteSyncCard(
            settings = settings,
            repository = repository,
            onShowMessage = onShowMessage,
        )

        DnsAdvancedSettingsCard(
            settings = settings,
            repository = repository,
            onReloadVpnIfRunning = onReloadVpnIfRunning,
            onShowMessage = onShowMessage,
        )

        Spacer(modifier = Modifier.height(8.dp))
    }
}

@Composable
private fun RuleStatsSummaryCard(ruleStats: RuleStats) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = "规则库统计",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                StatCell("内置黑名单", ruleStats.builtinBlockCount, Modifier.weight(1f))
                StatCell("远程黑名单", ruleStats.remoteBlockCount, Modifier.weight(1f))
                StatCell("自定义拉黑", ruleStats.userBlockCount, Modifier.weight(1f))
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                StatCell("手动放行", ruleStats.userAllowCount, Modifier.weight(1f))
                StatCell("核心保护", ruleStats.protectedAllowCount, Modifier.weight(1f))
                StatCell("IP 网段规则", ruleStats.ipBlockCount, Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun StatCell(
    label: String,
    count: Int,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = count.toString(),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun SupplementBlocklistCard(
    repository: RuleRepository,
    onShowMessage: (String) -> Unit,
) {
    val context = LocalContext.current
    var importInput by rememberSaveable { mutableStateOf("") }
    var importError by rememberSaveable { mutableStateOf<String?>(null) }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = "补充黑名单（域名列表 / 加密分享码）",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )

            Text(
                text = "支持每行输入一个域名（兼容 Hosts 格式与 # 注释），或直接粘贴 PURERUN1:... 加密分享码（密钥 PureRun，可自动从群聊消息中提取）。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            OutlinedTextField(
                value = importInput,
                onValueChange = {
                    importInput = it
                    importError = null
                },
                modifier = Modifier.fillMaxWidth(),
                minLines = 4,
                maxLines = 7,
                isError = importError != null,
                placeholder = {
                    Text("例如：\nwebcast-open.douyin.com\n或粘贴 PURERUN1:... 加密分享码")
                },
                supportingText = importError?.let { err -> { Text(err) } },
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = {
                        val result = repository.importRulesOrEncryptedText(importInput)
                        result.fold(
                            onSuccess = { res ->
                                importInput = ""
                                importError = null
                                val message = formatImportMessage(res)
                                Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
                                onShowMessage(message)
                            },
                            onFailure = { err ->
                                val errMsg = err.message ?: "未识别到有效域名或加密分享码"
                                importError = errMsg
                                Toast.makeText(context, errMsg, Toast.LENGTH_SHORT).show()
                            },
                        )
                    },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(
                        imageVector = Icons.Default.Add,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("导入补充")
                }

                OutlinedButton(
                    onClick = {
                        val clipText = readTextFromClipboard(context)
                        if (clipText.isNullOrBlank()) {
                            Toast.makeText(context, "剪贴板为空", Toast.LENGTH_SHORT).show()
                        } else {
                            importInput = clipText
                            importError = null
                        }
                    },
                ) {
                    Text("粘贴")
                }

                TextButton(
                    onClick = {
                        importInput = ""
                        importError = null
                    },
                    enabled = importInput.isNotBlank(),
                ) {
                    Text("清空")
                }
            }
        }
    }
}

private fun formatImportMessage(result: ImportResult): String {
    val head = when {
        result.addedCount == 0 && result.skippedProtectedCount == 0 -> {
            if (result.fromEncrypted) "已解密，规则已存在，无新增" else "规则已存在，无新增"
        }
        result.fromEncrypted -> "已解密并新增 ${result.addedCount} 条规则"
        else -> "已新增 ${result.addedCount} 条规则"
    }
    return if (result.skippedProtectedCount > 0) {
        "$head，已跳过 ${result.skippedProtectedCount} 条核心保护域名"
    } else {
        head
    }
}

@Composable
private fun UserRulesManagementCard(
    userBlockedDomains: Set<String>,
    userAllowedDomains: Set<String>,
    repository: RuleRepository,
    onShowMessage: (String) -> Unit,
) {
    val context = LocalContext.current
    var viewingBlockList by rememberSaveable { mutableStateOf(true) }
    var showAllEntries by rememberSaveable { mutableStateOf(false) }
    var allowDomainInput by rememberSaveable { mutableStateOf("") }

    val activeDomains = remember(viewingBlockList, userBlockedDomains, userAllowedDomains) {
        (if (viewingBlockList) userBlockedDomains else userAllowedDomains).sorted()
    }
    val displayedDomains = remember(activeDomains, showAllEntries) {
        if (showAllEntries || activeDomains.size <= 30) activeDomains else activeDomains.take(30)
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = "自定义规则管理 & 导出",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = {
                        val exported = repository.exportUserRulesText()
                        if (exported.isBlank()) {
                            Toast.makeText(context, "当前没有自定义规则可导出", Toast.LENGTH_SHORT).show()
                        } else {
                            copyTextToClipboard(context, "PureRun 明文规则", exported)
                            Toast.makeText(context, "已复制明文规则", Toast.LENGTH_SHORT).show()
                        }
                    },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(
                        imageVector = Icons.Default.Share,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("复制明文规则")
                }

                FilledTonalButton(
                    onClick = {
                        val encrypted = repository.exportEncryptedUserRules()
                        if (encrypted.isBlank()) {
                            Toast.makeText(
                                context,
                                "当前没有自定义黑名单可导出",
                                Toast.LENGTH_SHORT,
                            ).show()
                        } else {
                            copyTextToClipboard(context, "PureRun 加密分享码", encrypted)
                            Toast.makeText(
                                context,
                                "已复制加密分享码（密钥 PureRun），可直接发到群聊/社交平台",
                                Toast.LENGTH_SHORT,
                            ).show()
                        }
                    },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(
                        imageVector = Icons.Default.Lock,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("复制加密分享码")
                }
            }

            HorizontalDivider()

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = viewingBlockList,
                    onClick = {
                        viewingBlockList = true
                        showAllEntries = false
                    },
                    label = { Text("自定义黑名单 (${userBlockedDomains.size})") },
                    leadingIcon = if (viewingBlockList) {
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

                FilterChip(
                    selected = !viewingBlockList,
                    onClick = {
                        viewingBlockList = false
                        showAllEntries = false
                    },
                    label = { Text("自定义白名单 (${userAllowedDomains.size})") },
                    leadingIcon = if (!viewingBlockList) {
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

            if (!viewingBlockList) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = allowDomainInput,
                        onValueChange = { allowDomainInput = it },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                        label = { Text("添加手动放行域名") },
                        placeholder = { Text("例如 api.iydsj.com") },
                    )
                    OutlinedButton(
                        onClick = {
                            val cleaned = sanitizeDomainInput(allowDomainInput)
                            if (cleaned == null) {
                                onShowMessage("请输入有效的域名")
                                return@OutlinedButton
                            }
                            if (cleaned in userBlockedDomains) {
                                repository.removeUserBlockDomain(cleaned)
                            }
                            repository.addUserAllowDomain(cleaned)
                            allowDomainInput = ""
                            onShowMessage("已加入自定义白名单：$cleaned")
                        },
                        modifier = Modifier.padding(top = 6.dp),
                    ) {
                        Text("放行")
                    }
                }
            }

            if (activeDomains.isEmpty()) {
                Text(
                    text = if (viewingBlockList) {
                        "暂无自定义黑名单条目，可在上方粘贴域名列表或加密分享码导入"
                    } else {
                        "暂无自定义白名单条目"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(vertical = 4.dp),
                )
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    displayedDomains.forEach { domain ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = domain,
                                style = MaterialTheme.typography.bodyMedium.copy(
                                    fontFamily = FontFamily.Monospace,
                                ),
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(
                                onClick = {
                                    if (viewingBlockList) {
                                        repository.removeUserBlockDomain(domain)
                                    } else {
                                        repository.removeUserAllowDomain(domain)
                                    }
                                },
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Delete,
                                    contentDescription = "删除 $domain",
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                    if (!showAllEntries && activeDomains.size > 30) {
                        TextButton(
                            onClick = { showAllEntries = true },
                            modifier = Modifier.align(Alignment.CenterHorizontally),
                        ) {
                            Text("展开全部 (${activeDomains.size} 条)")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun RemoteSyncCard(
    settings: AppSettings,
    repository: RuleRepository,
    onShowMessage: (String) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var urlInput by rememberSaveable(settings.remoteRuleUrl) {
        mutableStateOf(settings.remoteRuleUrl)
    }
    var isSyncing by remember { mutableStateOf(false) }

    val lastSyncText = remember(settings.lastRemoteSyncEpochMs) {
        if (settings.lastRemoteSyncEpochMs <= 0L) {
            "上次同步：尚未同步远程规则"
        } else {
            val formatted = Instant.ofEpochMilli(settings.lastRemoteSyncEpochMs)
                .atZone(ZoneId.systemDefault())
                .format(SYNC_TIME_FORMATTER)
            "上次同步：$formatted"
        }
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = "远程规则同步（备选）",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                if (urlInput.trim() != AppConstants.DEFAULT_REMOTE_RULE_URL) {
                    TextButton(
                        onClick = {
                            urlInput = AppConstants.DEFAULT_REMOTE_RULE_URL
                            repository.updateSettings {
                                it.copy(remoteRuleUrl = AppConstants.DEFAULT_REMOTE_RULE_URL)
                            }
                        },
                    ) {
                        Text("恢复默认地址")
                    }
                }
            }

            Text(
                text = "适用于可直连 GitHub 或自建镜像源的网络环境；校园网连接受限时可直接使用上方粘贴导入。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            OutlinedTextField(
                value = urlInput,
                onValueChange = { urlInput = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("远程规则订阅 URL") },
                singleLine = true,
            )

            Text(
                text = lastSyncText,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            OutlinedButton(
                onClick = {
                    val trimmedUrl = urlInput.trim()
                    if (!trimmedUrl.startsWith("http://") && !trimmedUrl.startsWith("https://")) {
                        onShowMessage("请输入以 https:// 或 http:// 开头的有效规则链接")
                        return@OutlinedButton
                    }
                    isSyncing = true
                    repository.updateSettings { it.copy(remoteRuleUrl = trimmedUrl) }
                    scope.launch {
                        val result = repository.syncRemoteRules(trimmedUrl)
                        isSyncing = false
                        result.fold(
                            onSuccess = { count ->
                                val msg = "同步成功，已加载 $count 条远程规则"
                                Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                                onShowMessage(msg)
                            },
                            onFailure = { err ->
                                onShowMessage("同步失败：${err.message ?: "请检查网络连接"}")
                            },
                        )
                    }
                },
                enabled = !isSyncing,
                modifier = Modifier.fillMaxWidth(),
            ) {
                if (isSyncing) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("正在同步远程规则...")
                } else {
                    Icon(
                        imageVector = Icons.Default.Refresh,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("立即同步更新")
                }
            }
        }
    }
}

@Composable
private fun DnsAdvancedSettingsCard(
    settings: AppSettings,
    repository: RuleRepository,
    onReloadVpnIfRunning: () -> Unit,
    onShowMessage: (String) -> Unit,
) {
    var dnsInput by rememberSaveable(settings.fallbackDns) {
        mutableStateOf(settings.fallbackDns)
    }
    val trimmedDns = dnsInput.trim()
    val dnsValidationError = remember(trimmedDns) { validateFallbackIpv4(trimmedDns) }
    val hasUnsavedValidDns = dnsValidationError == null && trimmedDns != settings.fallbackDns

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = "DNS 高级设置",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )

            Text(
                text = "广告域名拦截响应方式",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
            )

            BlockModeOptionRow(
                selected = settings.blockResponseMode == BlockResponseMode.ZERO_IP,
                title = "返回空地址 0.0.0.0 / ::（推荐，快速拒连不卡开屏）",
                subtitle = "A 查询返回 0.0.0.0，AAAA 查询返回 ::，广告请求毫秒级失败返回",
                onClick = {
                    if (settings.blockResponseMode != BlockResponseMode.ZERO_IP) {
                        repository.updateSettings {
                            it.copy(blockResponseMode = BlockResponseMode.ZERO_IP)
                        }
                        onReloadVpnIfRunning()
                    }
                },
            )

            BlockModeOptionRow(
                selected = settings.blockResponseMode == BlockResponseMode.NXDOMAIN,
                title = "返回 NXDOMAIN（域名不存在）",
                subtitle = "返回标准 RCODE=3 域名不存在响应",
                onClick = {
                    if (settings.blockResponseMode != BlockResponseMode.NXDOMAIN) {
                        repository.updateSettings {
                            it.copy(blockResponseMode = BlockResponseMode.NXDOMAIN)
                        }
                        onReloadVpnIfRunning()
                    }
                },
            )

            HorizontalDivider()

            Text(
                text = "备用上游 UDP DNS",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
            )
            Text(
                text = "运行时优先自动采用物理网络（如校园网 Wi-Fi）下发的 DNS 服务器以兼容内网解析，仅在无法读取物理网络 DNS 时使用下方备用 IPv4 地址。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.Top,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = dnsInput,
                    onValueChange = { dnsInput = it },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                    isError = dnsValidationError != null,
                    label = { Text("备用 IPv4 DNS") },
                    placeholder = { Text("223.5.5.5") },
                    supportingText = if (dnsValidationError != null) {
                        { Text(dnsValidationError) }
                    } else {
                        null
                    },
                )

                Button(
                    onClick = {
                        repository.updateSettings { it.copy(fallbackDns = trimmedDns) }
                        onReloadVpnIfRunning()
                        onShowMessage("已更新备用上游 DNS：$trimmedDns")
                    },
                    enabled = hasUnsavedValidDns,
                    modifier = Modifier.padding(top = 8.dp),
                ) {
                    Text("保存")
                }
            }
        }
    }
}

@Composable
private fun BlockModeOptionRow(
    selected: Boolean,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .selectable(
                selected = selected,
                onClick = onClick,
                role = Role.RadioButton,
            )
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        RadioButton(
            selected = selected,
            onClick = null,
            modifier = Modifier.padding(top = 2.dp),
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

private fun sanitizeDomainInput(raw: String): String? {
    val cleaned = raw
        .trim()
        .lowercase()
        .removePrefix("https://")
        .removePrefix("http://")
        .removePrefix("domain:")
        .removePrefix("full:")
        .substringBefore('/')
        .substringBefore(':')
        .trim('.')
    if (cleaned.length < 3 || !cleaned.contains('.')) return null
    val validChars = cleaned.all { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' }
    if (!validChars || cleaned.contains("..")) return null
    return cleaned
}

/** 校验备用 IPv4 地址，排除空地址、本地回环及 VPN 虚拟网段自环地址。 */
private fun validateFallbackIpv4(ip: String): String? {
    val parts = ip.split('.')
    if (parts.size != 4) return "请输入四段式 IPv4 地址（如 223.5.5.5）"
    val octets = parts.map { part ->
        if (part.isEmpty() || part.length > 3 || !part.all { it.isDigit() }) {
            return "请输入合法的十进制 IPv4 地址"
        }
        if (part.length > 1 && part.startsWith('0')) {
            return "IPv4 段不应包含多余前导 0"
        }
        val num = part.toIntOrNull() ?: return "请输入合法的十进制 IPv4 地址"
        if (num !in 0..255) return "IPv4 每段范围须在 0~255 之间"
        num
    }
    return when {
        octets[0] == 0 -> "不能使用 0.x.x.x 未指定地址"
        octets[0] == 127 -> "不能使用 127.x.x.x 本地回环地址"
        octets[0] >= 224 -> "不能使用组播或广播保留地址"
        octets[0] == 10 && octets[1] == 99 && octets[2] == 0 -> {
            "不能填写本应用虚拟 TUN 网段地址 (10.99.0.x)"
        }
        else -> null
    }
}

private fun readTextFromClipboard(context: Context): String? {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    val item = clipboard?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)
    return item?.coerceToText(context)?.toString()
}

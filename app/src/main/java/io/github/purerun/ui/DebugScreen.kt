package io.github.purerun.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.github.purerun.core.DnsLogEntry
import io.github.purerun.core.RuleRepository
import io.github.purerun.core.RuleSource
import io.github.purerun.core.VerdictType
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

private enum class DebugFilter(val label: String) {
    ALL("全部"),
    UNBLOCKED("未拦截(排查漏网)"),
    BLOCKED("已拦截"),
    ALLOWLIST("白名单保护"),
}

private val LOG_TIME_FORMATTER: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss")

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DebugScreen(
    dnsLogs: List<DnsLogEntry>,
    userBlockedDomains: Set<String>,
    userAllowedDomains: Set<String>,
    repository: RuleRepository,
    onShowMessage: (String) -> Unit,
) {
    val context = LocalContext.current
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var selectedFilter by rememberSaveable { mutableStateOf(DebugFilter.ALL) }
    var selectedEntry by remember { mutableStateOf<DnsLogEntry?>(null) }

    // 统一按时间戳与序号倒序排列，确保最新抓包请求始终置顶。
    val filteredLogs = remember(dnsLogs, searchQuery, selectedFilter) {
        val trimmedQuery = searchQuery.trim().lowercase()
        dnsLogs
            .asSequence()
            .filter { entry ->
                when (selectedFilter) {
                    DebugFilter.ALL -> true
                    DebugFilter.UNBLOCKED -> entry.decision.verdict == VerdictType.ALLOWED_DEFAULT
                    DebugFilter.BLOCKED -> entry.decision.verdict == VerdictType.BLOCKED
                    DebugFilter.ALLOWLIST -> {
                        entry.decision.verdict == VerdictType.PROTECTED_ALLOW ||
                            entry.decision.verdict == VerdictType.USER_ALLOW
                    }
                }
            }
            .filter { entry ->
                trimmedQuery.isEmpty() || entry.domain.lowercase().contains(trimmedQuery)
            }
            .sortedWith(
                compareByDescending<DnsLogEntry> { it.timestampMs }
                    .thenByDescending { it.id },
            )
            .toList()
    }

    val unblockedCount = remember(dnsLogs) {
        dnsLogs.count { it.decision.verdict == VerdictType.ALLOWED_DEFAULT }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                placeholder = { Text("按域名子串筛选（如 sigmob / qq / baidu）") },
                leadingIcon = {
                    Icon(imageVector = Icons.Default.Search, contentDescription = null)
                },
                trailingIcon = if (searchQuery.isNotEmpty()) {
                    {
                        IconButton(onClick = { searchQuery = "" }) {
                            Icon(imageVector = Icons.Default.Clear, contentDescription = "清除")
                        }
                    }
                } else {
                    null
                },
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                DebugFilter.entries.forEach { filter ->
                    val selected = selectedFilter == filter
                    val chipText = if (filter == DebugFilter.UNBLOCKED && unblockedCount > 0) {
                        "${filter.label} ($unblockedCount)"
                    } else {
                        filter.label
                    }
                    FilterChip(
                        selected = selected,
                        onClick = { selectedFilter = filter },
                        label = { Text(chipText) },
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

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = {
                        val report = repository.exportUnblockedDomainsReport()
                        if (report.isBlank()) {
                            Toast.makeText(context, "暂无未拦截域名记录", Toast.LENGTH_SHORT).show()
                        } else {
                            copyTextToClipboard(context, "PureRun 未拦截域名", report)
                            Toast.makeText(
                                context,
                                "已复制未拦截域名列表，可直接用于排查或提交 Issue",
                                Toast.LENGTH_SHORT,
                            ).show()
                        }
                    },
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(
                        imageVector = Icons.Default.Share,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("复制未拦截域名")
                }

                OutlinedButton(
                    onClick = {
                        repository.clearLogs()
                        onShowMessage("已清空抓包日志")
                    },
                ) {
                    Icon(
                        imageVector = Icons.Default.Delete,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("清空")
                }
            }
        }

        HorizontalDivider()

        if (filteredLogs.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(32.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = if (dnsLogs.isEmpty()) {
                        "暂无实时抓包记录\n开启净跑防护并启动运动世界校园后，DNS 查询将在此实时列出"
                    } else {
                        "当前筛选条件下没有匹配的抓包记录"
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(items = filteredLogs, key = { it.id }) { entry ->
                    DnsLogRow(
                        entry = entry,
                        onClick = { selectedEntry = entry },
                    )
                }
            }
        }
    }

    val activeEntry = selectedEntry
    if (activeEntry != null) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { selectedEntry = null },
            sheetState = sheetState,
        ) {
            DnsLogActionSheet(
                entry = activeEntry,
                userBlockedDomains = userBlockedDomains,
                userAllowedDomains = userAllowedDomains,
                repository = repository,
                onDismiss = { selectedEntry = null },
                onShowMessage = onShowMessage,
            )
        }
    }
}

@Composable
private fun DnsLogRow(
    entry: DnsLogEntry,
    onClick: () -> Unit,
) {
    val timeText = remember(entry.timestampMs) {
        Instant.ofEpochMilli(entry.timestampMs)
            .atZone(ZoneId.systemDefault())
            .format(LOG_TIME_FORMATTER)
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = entry.domain,
                    style = MaterialTheme.typography.bodyMedium.copy(
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                    ),
                    modifier = Modifier.weight(1f),
                )
                VerdictBadge(verdict = entry.decision.verdict)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = "${entry.qtype} · ${entry.answerSummary}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = "×${entry.hitCount}  $timeText",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            val matchedRule = entry.decision.matchedRule
            if (!matchedRule.isNullOrBlank()) {
                Text(
                    text = "匹配规则：$matchedRule（${ruleSourceLabel(entry.decision.source)}）",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun VerdictBadge(verdict: VerdictType) {
    val isDark = isSystemInDarkTheme()
    val (bgColor, textColor, label) = when (verdict) {
        VerdictType.BLOCKED -> Triple(
            MaterialTheme.colorScheme.errorContainer,
            MaterialTheme.colorScheme.onErrorContainer,
            "已拦截",
        )
        VerdictType.PROTECTED_ALLOW -> Triple(
            MaterialTheme.colorScheme.primaryContainer,
            MaterialTheme.colorScheme.onPrimaryContainer,
            "核心保护",
        )
        VerdictType.USER_ALLOW -> Triple(
            MaterialTheme.colorScheme.tertiaryContainer,
            MaterialTheme.colorScheme.onTertiaryContainer,
            "手动放行",
        )
        VerdictType.ALLOWED_DEFAULT -> Triple(
            if (isDark) Color(0xFF4E3A00) else Color(0xFFFFECB3),
            if (isDark) Color(0xFFFFDF9E) else Color(0xFF5D4037),
            "未归类放行",
        )
    }

    Surface(
        color = bgColor,
        contentColor = textColor,
        shape = RoundedCornerShape(6.dp),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 3.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            if (verdict == VerdictType.PROTECTED_ALLOW) {
                Icon(
                    imageVector = Icons.Default.Lock,
                    contentDescription = null,
                    modifier = Modifier.size(12.dp),
                )
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Medium,
            )
        }
    }
}

@Composable
private fun DnsLogActionSheet(
    entry: DnsLogEntry,
    userBlockedDomains: Set<String>,
    userAllowedDomains: Set<String>,
    repository: RuleRepository,
    onDismiss: () -> Unit,
    onShowMessage: (String) -> Unit,
) {
    val context = LocalContext.current
    val domain = entry.domain.trim().lowercase()
    val isIpPacketLog = domain.startsWith("[")

    // 基于最新黑白名单状态重算该域名当前裁决，避免用户刚修改过规则时仍展示旧快照。
    val liveDecision = remember(domain, userBlockedDomains, userAllowedDomains) {
        if (isIpPacketLog) entry.decision else repository.evaluateDomain(domain)
    }
    val isProtected = entry.decision.verdict == VerdictType.PROTECTED_ALLOW ||
        (!isIpPacketLog && repository.isProtectedDomain(domain))

    val matchedUserBlockTarget = remember(domain, liveDecision, userBlockedDomains) {
        when {
            domain in userBlockedDomains -> domain
            liveDecision.matchedRule != null && liveDecision.matchedRule in userBlockedDomains -> {
                liveDecision.matchedRule
            }
            else -> null
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 20.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = entry.domain,
            style = MaterialTheme.typography.titleMedium.copy(
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
            ),
        )

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            VerdictBadge(verdict = liveDecision.verdict)
            Text(
                text = "${entry.qtype} · ${entry.answerSummary} · 累计 ${entry.hitCount} 次",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        if (!liveDecision.matchedRule.isNullOrBlank()) {
            Text(
                text = "当前生效规则：${liveDecision.matchedRule}（${ruleSourceLabel(liveDecision.source)}）",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        HorizontalDivider()

        OutlinedButton(
            onClick = {
                copyTextToClipboard(context, "PureRun 域名", entry.domain)
                Toast.makeText(context, "已复制：${entry.domain}", Toast.LENGTH_SHORT).show()
                onDismiss()
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("复制域名")
        }

        when {
            isIpPacketLog -> {
                Text(
                    text = "该记录为 IP 网段直连拦截报文（TCP RST），非域名请求。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            isProtected -> {
                Button(
                    onClick = {},
                    enabled = false,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(
                        imageVector = Icons.Default.Lock,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("核心业务保护域名（涉及定位/登录/成绩上传），已锁定防误拦")
                }
            }
            liveDecision.verdict == VerdictType.ALLOWED_DEFAULT ||
                liveDecision.verdict == VerdictType.USER_ALLOW -> {
                Button(
                    onClick = {
                        if (domain in userAllowedDomains) {
                            repository.removeUserAllowDomain(domain)
                        }
                        val added = repository.addUserBlockDomain(domain)
                        if (added) {
                            onShowMessage("已加入黑名单并立即生效：$domain")
                        } else {
                            onShowMessage("该域名属于核心业务保护范围，禁止拉黑")
                        }
                        onDismiss()
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text("一键加入黑名单并立即生效")
                }

                if (domain in userAllowedDomains) {
                    OutlinedButton(
                        onClick = {
                            repository.removeUserAllowDomain(domain)
                            onShowMessage("已从手动白名单移除：$domain")
                            onDismiss()
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("移出手动白名单")
                    }
                }
            }
            liveDecision.verdict == VerdictType.BLOCKED -> {
                Button(
                    onClick = {
                        repository.addUserAllowDomain(domain)
                        onShowMessage("已临时放行：$domain")
                        onDismiss()
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("临时加入白名单放行")
                }

                if (matchedUserBlockTarget != null) {
                    OutlinedButton(
                        onClick = {
                            repository.removeUserBlockDomain(matchedUserBlockTarget)
                            onShowMessage("已从自定义黑名单移除：$matchedUserBlockTarget")
                            onDismiss()
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("从自定义黑名单移除 ($matchedUserBlockTarget)")
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(12.dp))
    }
}

private fun ruleSourceLabel(source: RuleSource): String = when (source) {
    RuleSource.BUILTIN -> "内置规则"
    RuleSource.REMOTE -> "远程同步"
    RuleSource.USER_CUSTOM -> "自定义规则"
    RuleSource.PROTECTED -> "核心保护"
    RuleSource.NONE -> "未命中"
}

internal fun copyTextToClipboard(context: Context, label: String, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    clipboard?.setPrimaryClip(ClipData.newPlainText(label, text))
}

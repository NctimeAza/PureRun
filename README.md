# PureRun

> 给运动世界校园用的单应用本地 DNS 去广告工具。

给运动世界校园去广告，改包或注入一更新就容易失效，也有风控风险。开全局代理又可能把跑步流量带偏，触发异地异常。PureRun（`io.github.purerun`）只用 Android 的 `VpnService` 在本机拦截它的广告和统计域名，不改 APK、不申请位置权限，也不会碰定位坐标和跑步成绩。

要求 Android 8.0 及以上系统，基于 [MIT License](./LICENSE) 开源。预编译安装包见 [Releases](https://github.com/NctimeAza/PureRun/releases)。

## 原理

我们只用 `addAllowedApplication` 把接管范围限在 `com.zjwh.android_wh_physicalfitness`，手机上其他应用不受影响。`AndroidManifest.xml` 里的 `<queries>` 也只声明了这一个包名，不读取全机应用列表。

虚拟网卡配了 IPv4 和 IPv6 双栈（`10.99.0.1/32` 对应虚拟 DNS `10.99.0.2`，`fd00:99::1/128` 对应 `fd00:99::2`），防止校园网或 5G 下应用走 IPv6 DNS 绕开过滤。路由表只收这两个虚拟 DNS 和规则里的 `ip:<cidr>` 网段：

- 发往虚拟 DNS 的 UDP 53 查询命中黑名单时默认回空地址（`A` 回 `0.0.0.0`，`AAAA` 回 `::`，`HTTPS` 等其他记录回 `NODATA`），也能在规则与设置页改成 `NXDOMAIN`
- 未命中的查询经 `protect(socket)` 转发给物理网 DNS，取不到或超时时依次回退到备用 DNS
- 落入 TUN 的 TCP 连接（`ip:<cidr>` 直连或发往虚拟 DNS 的 TCP 53，不支持 DNS over TCP）由本地回写无状态 `TCP RST+ACK` 掐断，免得广告 SDK 等超时拖慢开屏
- 其余落入 TUN 的报文丢弃

业务域名解析出的真实 IP 不在路由表里，高德定位、极验验证码和成绩上报走物理网卡直连，不进用户态转发栈，不会拖慢定位或引起断流。

运动世界校园的广告和正常业务有不少撞在同一根域里。比如腾讯系广告和统计（`e.qq.com` `bugly.qq.com`）与微信登录（`weixin.qq.com`），或者友盟埋点与友盟一键登录（`ai.login.umeng.com`），按主域整段封杀会把正常功能一起拦掉。所以我们把必须放行的业务域名写进了 [`protected_allowlist.txt`](./app/src/main/assets/protected_allowlist.txt)，匹配排在最前，界面里也无法拉黑。

## 使用

跑步前打开防护，应用默认会自动拉起运动世界校园，服务 60 分钟后自动断开（可在首页改时长或设为不限时）。跑完确认成绩上传后，在 App 里或通知栏停掉服务。

Android 同一时刻只允许一个 `VpnService`，开 PureRun 会顶掉 Clash、NekoBox 这类代理工具，跑完关掉就能切回。如果你平时常驻代理且已经给校园跑配好直连分流，不用装这个 App，把 [`rules/yundong_ad_blocklist.txt`](./rules/yundong_ad_blocklist.txt) 里的域名转成对应格式写进现有分流规则就行。

第一次开防护如果还弹旧开屏广告，通常是之前已经缓存到本地了。去系统应用信息里清一次运动世界校园的缓存即可，别误点成清除数据把登录态删了。

## 抓包排错

运动世界校园更新后如果冒出新广告，复现完切到实时抓包调试页看未拦截记录。点可疑域名一键拉黑后，应用会重建一次 TUN 清掉 Android `netd` 的网络级 DNS 缓存，切回目标应用就能验证，不用重启手机。确认漏网后可以把未拦截列表导出贴到 [Issues](https://github.com/NctimeAza/PureRun/issues)，或者改 [`rules/yundong_ad_blocklist.txt`](./rules/yundong_ad_blocklist.txt) 提 PR。

要是正常页面加载异常，在同一页切到已拦截视图把刚拦掉的域名临时放行，确认误拦也可以到 Issues 反馈。

## 规则

[`rules/yundong_ad_blocklist.txt`](./rules/yundong_ad_blocklist.txt) 与打包进 APK 的 [`builtin_blocklist.txt`](./app/src/main/assets/builtin_blocklist.txt) 同步维护，Gradle 构建不会自动拷贝。匹配按下面顺序执行，先命中者生效：

1. 内置保护白名单
2. 自定义白名单
3. 自定义黑名单
4. 远程订阅规则
5. 内置黑名单

规则按行编写：

```text
# 后缀匹配，按点号边界匹配自身及子域名（如 e.qq.com 不匹配 fakee.qq.com）
sigmob.cn
e.qq.com

# 精确匹配（仅内置和远程规则生效）
full:ads.example.com

# 广告 IP 段，引入 TUN 并对 TCP 回 RST+ACK（仅内置和远程规则生效，也接受 ip-cidr:）
ip:203.0.113.10/32
```

内置、远程和文本导入都兼容常见的 Hosts 行和 `domain:` `||domain^` `*.domain` 写法。区别在于规则与设置页的文本补充导入按空白、逗号、分号分词，会跳过 `ip:` 行，也会把 `full:` 当成普通后缀写入自定义黑名单。命中内置保护白名单的条目会自动忽略。

校园网连不上 GitHub 或群聊屏蔽裸域名时，可以在规则与设置页把自定义黑名单导出成 `PURERUN1:` 加密分享码互传。对方把带聊天文字和折行的整段消息粘贴回来，应用能自动提取密文解密导入。第三方脚本如需对接编解码，看 [`RuleShareCodec.kt`](./app/src/main/java/io/github/purerun/core/RuleShareCodec.kt)。

网络能连上 GitHub 或镜像站时，也可以在规则与设置页用远程同步拉取在线规则，默认指向本仓库的 `rules/yundong_ad_blocklist.txt`。

## 构建

本地编译需要 JDK 17 和 Android SDK 34，在仓库根目录执行：

```bash
./gradlew testDebugUnitTest assembleRelease
# Windows: .\gradlew.bat testDebugUnitTest assembleRelease
```

产物输出在 `app/build/outputs/apk/release/app-release.apk`。正式签名通过环境变量 `PURERUN_KEYSTORE_PATH` `PURERUN_KEYSTORE_PASSWORD` `PURERUN_KEY_ALIAS` `PURERUN_KEY_PASSWORD` 传入。未配置时脚本默认回退 debug 签名，能装到手机上。

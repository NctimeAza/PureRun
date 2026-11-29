# PureRun（净跑）

PureRun（包名 `io.github.purerun`）是专为「运动世界校园」（`com.zjwh.android_wh_physicalfitness`）跑步时段设计的免 Root、零侵入本地 DNS 广告过滤工具，基于 MIT 协议在 [`https://github.com/NctimeAza/PureRun`](https://github.com/NctimeAza/PureRun) 开源，支持 Android 8.0（API 26）及以上系统。

## 项目边界

PureRun 不拆包重打包目标应用，不注入进程内存或挂钩函数，不申请位置权限，也不读取或修改任何定位坐标、步频与跑步成绩数据。工具仅调用 Android 系统标准接口 `VpnService`，在本机过滤目标应用内广告与统计 SDK 发起的域名请求。

## 工作原理

### 分应用隔离

建立本地虚拟网卡时，服务通过 `VpnService.Builder.addAllowedApplication("com.zjwh.android_wh_physicalfitness")` 仅接管运动世界校园单个应用，手机上其他应用的网络请求照常走系统默认通道。`AndroidManifest.xml` 仅通过 `<queries>` 声明目标应用的单一包名，不申请 `QUERY_ALL_PACKAGES` 权限读取全机应用列表。

### 双栈分流路由

虚拟网卡同时配置 IPv4（虚拟网卡 `10.99.0.1/32`、虚拟 DNS `10.99.0.2`）与 IPv6（虚拟网卡 `fd00:99::1/128`、虚拟 DNS `fd00:99::2`），系统路由表仅将这两个虚拟 DNS 地址及规则文件中显式声明的 `ip:<cidr>` 广告网段引入 TUN 接口。

高校校园网 Wi-Fi 与运营商 5G 网络普遍启用 IPv4/IPv6 双栈。同时接管双栈虚拟 DNS 可覆盖 `A`、`AAAA`、`HTTPS` 等查询类型，防止目标应用通过 IPv6 DNS 绕过本地过滤。命中黑名单的域名默认直接返回空地址（`0.0.0.0` / `::`，可在设置中切换为 `NXDOMAIN`）；命中 `ip:<cidr>` 规则的直连 TCP 握手包由本地直接回写无状态 `TCP RST+ACK` 立即断开连接，避免广告 SDK 因连接超时拖慢开屏启动。

未命中黑名单的业务域名请求由调用了 `protect(socket)` 的套接字转发至当前物理网络的上游 DNS（优先自动选取校园网或移动网络分配的物理 DNS，不可用时回退至 `223.5.5.5`）。域名解析完成后，高德定位、极验验证码与跑步业务接口的真实目标 IP 不在 TUN 路由表内，业务数据直接通过手机物理网卡原生传输，不经过用户态 TCP 转发栈，不会增加定位上报延迟或造成中途断流。

### 业务白名单锁定

客户端内置 39 条受保护白名单后缀（`app/src/main/assets/protected_allowlist.txt`），匹配优先级高于内置黑名单、远程订阅规则与用户自定义黑名单，防止实时调试或导入外部规则时误拦业务接口导致登录失败或成绩无法上传。

| 业务类别 | 默认锁定的域名后缀 | 涉及功能 |
| --- | --- | --- |
| 校园跑后端与存储桶 | `iydsj.com`、`lptiyu.com`、`boxkj.com`、华为云 OBS（`gxapp-*`、`iydsj-*`）、阿里云 OSS（`gxapp-*`） | 账号通信、跑步轨迹上报、成绩结算、图片与视频资源加载 |
| 定位与语音播报 | `amap.com`、`autonavi.com`、`nls-router-one.cn-shanghai.aliyuncs.com`、`ntp2.aliyun.com` | 高德 GPS 定位、地图渲染、跑步语音播报与时钟校准 |
| 人脸抽检与验证码 | `aip.baidubce.com`、`geetest.com`、`geevisit.com`、`gsensebot.com` | 跑步人脸识别抽检、极验登录验证码 |
| 一键登录与第三方组件 | `cmpassport.com`、`10010.com`、`189.cn`、`wosms.cn`、`id6.me`、`weixin.qq.com`、`alipay.com`、`getui.com` 等 | 运营商免密登录、微信与支付宝关联组件、消息推送通道 |

## 日常使用

跑步前打开 PureRun，在「净跑控制台」点击「开启净跑防护」。应用默认在本地隧道就绪后自动拉起运动世界校园，控制台支持设置 30 分钟、60 分钟或 90 分钟定时自动断开（默认 60 分钟）。跑步结束并确认成绩上传后，下拉系统通知栏点击净跑常驻通知上的「停止并退出」，即可关闭服务。

Android 系统同一时刻仅允许激活一个 VPN 服务，PureRun 不能与 NekoBox、Clash 等基于 `VpnService` 的代理工具同时运行。跑步前开启 PureRun 会自动接管 VPN 槽位，同时避免运动世界校园流量经过代理节点引发异地 IP 异常；跑完点击「停止并退出」释放 VPN 槽位后，即可切回 NekoBox 等日常工具。若习惯常驻挂载代理工具且已为校园跑配置直连分流，也可直接引用本仓库的 `rules/yundong_ad_blocklist.txt` 作为广告屏蔽规则。

首次安装开启防护后，如果启动运动世界校园仍显示旧的开屏广告，原因是目标应用此前已将广告图片或视频下载到了本地缓存目录。前往系统「设置 -> 应用 -> 运动世界校园 -> 存储」点击一次「清除缓存」即可清掉历史开屏素材；操作时不要误点「清除数据」或「清除存储空间」，以免退出当前登录账号。

## 抓包排错

当运动世界校园更新版本并引入新的广告 SDK 域名时，可在手机端直接抓包定位并验证：

1. 开启净跑防护并打开运动世界校园，复现广告后切回 PureRun 底部的「实时抓包调试」页。
2. 点击上方筛选标签「未拦截(排查漏网)」，列表会过滤出当前默认放行的域名、查询类型与请求次数。
3. 点击可疑域名条目，在弹窗中选择「一键加入黑名单并立即生效」。PureRun 会保存该规则并自动重建本地 TUN 接口以刷新 Android 系统 `netd` 的网络级 DNS 缓存，无需重启手机即可切回目标应用验证广告是否消失、定位与上传是否正常。受白名单保护的业务域名在弹窗中处于锁定状态，无法拉黑。
4. 若开启防护后遇到页面加载异常，可在该页切换至「已拦截」筛选视图，点击刚被拦截的域名选择「临时加入白名单放行」，排查是否存在误拦。
5. 确认漏网域名后，点击「实时抓包调试」页顶部的「复制未拦截域名」导出域名列表，前往 [`https://github.com/NctimeAza/PureRun/issues`](https://github.com/NctimeAza/PureRun/issues) 新建「上报漏拦广告域名」Issue，或将新域名补充至 `rules/yundong_ad_blocklist.txt` 发起 Pull Request。

## 规则说明

仓库公开维护的规则文件位于 [`rules/yundong_ad_blocklist.txt`](./rules/yundong_ad_blocklist.txt)，打包时与 APK 内置规则 `app/src/main/assets/builtin_blocklist.txt` 保持一致。v1.1.0 内置 182 条去重域名后缀，除拆包提取的各家广告联盟域名外，已合入校园跑实测捕获的 6 个字节跳动与抖音系域名（`webcast-open.douyin.com`、`webcast5-open-lf.douyin.com`、`tnc0-alisc1.zijieapi.com`、`vcs.zijieapi.com`、`lf-cdn-tos.bytescm.com`、`mssdk.volces.com`）。引擎匹配顺序从高到低依次为：内置业务保护白名单、用户自定义白名单、用户自定义黑名单、远程订阅黑名单、APK 内置黑名单。

### 规则格式

规则文件使用 UTF-8 编码与 LF（`\n`）换行，支持空行与 `#` 注释，每行一条规则：

```text
# 域名后缀：按点号边界匹配该域名及所有子域名
sigmob.cn
e.qq.com

# 可选固定广告 IP 段：引入本地路由并对 TCP 连接返回 RST
ip:203.0.113.10/32
```

域名条目填写不含协议头与通配符的小写域名后缀，例如 `e.qq.com` 会匹配 `e.qq.com` 与 `sdk.e.qq.com`，不会匹配 `service.qq.com` 或 `fakee.qq.com`。`ip:<cidr>` 仅在确认目标 IP 段专属于广告服务、不承载共用业务 CDN 时使用。

### 规则补充

考虑到部分校园网环境无法直连 GitHub，且群聊、贴吧等社交平台常会屏蔽裸域名或外部链接，底部「规则与设置」页将本地文本与加密分享码作为主要的规则补充入口：

- 多行域名批量导入：在「补充黑名单（域名列表 / 加密分享码）」输入框内直接填写或粘贴域名列表（支持换行、逗号、分号或空格分隔，兼容 `0.0.0.0` / `127.0.0.1` 开头的 Hosts 行、`domain:` / `full:` 前缀及 `#` 注释），点击「导入补充」即可写入自定义黑名单并立即重载生效，命中内置保护白名单的业务域名会自动跳过。
- 加密分享码互传：在「自定义规则管理 & 导出」卡片点击「复制加密分享码」，应用会将本地自定义黑名单编码为 `PURERUN1:...` 字符串复制到剪贴板，可直接发到群聊或社交平台。接收方复制整段群聊消息后粘贴至上述输入框并点击「导入补充」，客户端会自动剔除前后的聊天说明文字与消息折行，提取密文完成解密导入。

### 分享码规格

`PURERUN1:` 加密分享码采用纯标准库算法封装，第三方脚本可按以下规格生成或解析：

- 密钥派生：对默认口令字符串 `PureRun`（UTF-8）计算 `SHA-256` 摘要，生成 32 字节密钥。
- 加密封装：将 UTF-8 明文规则经 GZIP 压缩后，使用 `AES-256-GCM` 加密（12 字节随机 IV，16 字节认证标签），按 `IV (12B) + Ciphertext + Tag (16B)` 顺序拼接并进行无填充 Base64 URL-Safe 编码，头部添加 `PURERUN1:` 前缀。
- 解码规则：大小写不敏感检索 `PURERUN1:` 前缀，剥离外围非密文文本与内部空白字符后执行 `AES-256-GCM` 认证解密；若解密数据头部为 GZIP 魔数（`0x1F 0x8B`）则解压还原为 UTF-8 规则文本，未压缩载荷则直接按 UTF-8 读取。

### 远程同步

当手机所处网络可直接访问 GitHub 或静态镜像站时，可使用「规则与设置」页下方的「远程规则同步（备选）」卡片拉取在线规则库。默认同步地址为 `https://raw.githubusercontent.com/NctimeAza/PureRun/main/rules/yundong_ad_blocklist.txt`（旧版本保存的占位链接在升级启动时会自动迁移至该地址），点击「立即同步更新」即可下载并重载生效。

## 本地构建

编译需要 JDK 17 与 Android SDK 34。在仓库 `PureRun` 根目录下执行单元测试与 Release 打包：

```bash
./gradlew testDebugUnitTest assembleRelease
```

Windows PowerShell 或 CMD 下执行：

```powershell
.\gradlew.bat testDebugUnitTest assembleRelease
```

生成的安装包位于 `app/build/outputs/apk/release/app-release.apk`。未配置外部签名环境变量时，构建脚本默认使用 debug 密钥对开启了 R8 压缩与资源缩减的 Release APK 签名，可直接安装至手机；正式发布可通过环境变量 `PURERUN_KEYSTORE_PATH`、`PURERUN_KEYSTORE_PASSWORD`、`PURERUN_KEY_ALIAS`、`PURERUN_KEY_PASSWORD` 指定签名密钥。

## 开源许可

本项目采用 [MIT License](./LICENSE) 开源许可协议。

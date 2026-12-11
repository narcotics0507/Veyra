<p align="center">
  <img src="Resources/VeyraAppIcon.png" width="92" height="92" alt="Veyra 的纸鸢图标">
</p>

# Veyra

Veyra 是一款 **macOS 原生代理与分流客户端**。你可以让办公系统和局域网直连，让开发工具走指定节点，再用 Wi-Fi 决定何时切换这套规则。在「连接」里可以看到每个应用命中了哪条规则、用了哪个出口。

适用于 **Apple Silicon（M 系列）· macOS 14 及以上**。[下载安装包](https://github.com/narcotics0507/Veyra/releases/latest) · [中文使用手册](Resources/QuickStart.zh-CN.txt)

![Veyra 概览，展示系统代理开关、当前场景、活动连接和默认节点](Resources/Readme/overview.png)

*以下界面均来自 Veyra 0.6.15 的示例工作区，节点、Wi-Fi 和流量数据仅用于演示。*

## 第一次连接

1. 从 Releases 下载 `Veyra-版本号.pkg`，运行安装器。当前公开测试版使用本地代码签名，尚未经过 Apple 公证。
2. 打开 Veyra，选择「添加订阅…」或「导入节点…」，确认预览后创建第一个场景。
3. 到「代理」选好全局默认出口，回到「概览」点「开启代理」。遵循 macOS 系统代理设置的应用现在会通过 Veyra 连接。

默认 HTTP / SOCKS5 混合入口是 `127.0.0.1:7890`。端口被占用时，可选用临时端口，概览会显示实际地址。关闭系统代理或正常退出后，Veyra 会恢复启用前的系统代理设置。

## 选择连接走向

每个场景有一份**从上到下匹配**的规则表，第一条命中即生效。下图的办公场景让终端应用、办公域名和局域网直连，把开发文档交给东京节点，并阻止对追踪域名的请求。

![匹配顺序视图，应用、域名和网段按全场景序号排列，每行显示连接方式](Resources/Readme/rules.png)

- **调优先级**。拖动规则名称或行首手柄，松手保存，也可以撤销排序。按分类查看时，序号仍表示它在整个场景中的位置。未命中的连接使用全局默认出口。
- **写域名和网段**。`*.example.com` 匹配各级子域名。要同时覆盖根域名，填写 `example.com` 并打开「包含子域名」。IP 规则接受 IPv4、IPv6 和 CIDR，也可用 `192.168.0.*` 表示 `192.168.0.0/24`。
- **按应用分流**。普通应用规则可匹配经 Veyra 系统代理进入的连接，包括应用包内的辅助进程。对于自行联网的应用，可为它选择支持 TCP 和 UDP 的代理节点，开启「接管此应用的所有 TCP 和 UDP」。首次使用需要允许内置的 ProxyBridge 网络扩展。
- **迁移 Clash 规则**。「规则 → 导入」支持预览 Clash / Mihomo YAML，保留所导入规则的原始顺序。可导入 `DOMAIN-KEYWORD`、`GEOSITE`、`GEOIP` 和受支持条件组成的 `AND`、`OR`、`NOT`。预览中选择出口和新场景的 DNS，并处理无法转换的规则或代理组。地理数据库随安装包提供。

## 订阅、节点与测速

可以添加订阅、导入 Clash / Mihomo 节点文件、粘贴分享链接及 Base64 链接集合，也可以手动添加节点。导入预览会列出可用节点和被拒绝的原因。

在「代理」按订阅浏览节点，单独或批量测量 HTTPS 延迟。全局默认出口可以固定到一个节点，也可以选用订阅中支持的自动组，按延迟选优或按顺序回退。显式绑定了节点的规则会继续使用自己的出口。

![代理页，展示订阅、自动组、节点延迟及批量测速](Resources/Readme/proxies.png)

支持 SOCKS5、HTTP、HTTPS、Shadowsocks、VMess、VLESS、Trojan、Hysteria2 和 AnyTLS。具体传输方式及选项以导入预览为准。

## 随 Wi-Fi 切换场景

在「自动化 → 设置办公 Wi-Fi」指定一个办公网络，再分别选好办公和外出场景。系统代理开启时，**连上办公 Wi-Fi 就切到办公场景，连上其他 Wi-Fi 就切到外出场景**。读取 Wi-Fi 名称需要 macOS 定位权限；断网或暂时读不到名称时，会保留当前场景。

![自动化页，展示连接办公 Wi-Fi 和连接其他 Wi-Fi 时的两条切换规则](Resources/Readme/automation.png)

**每个场景都能单独配置 DNS。** 例如，让 `internal.example` 只向办公 DNS 查询，普通网站使用公共 DNS。也可以设置内网优先，在指定上游不可达时使用备用解析器。

## 看清哪条规则正在生效

「连接」可以按应用或目标搜索，查看当前连接命中的规则和实际出口。「流量」显示上传、下载速率，也可以按应用、规则或出口汇总当前连接的字节数。图表保留最近 120 次内存采样。「活动」记录代理开关、配置应用和场景切换的结果。

![流量页，上方展示上传与下载曲线，下方按应用列出连接数和传输量](Resources/Readme/traffic.png)

## 菜单栏与日常维护

| <img src="Resources/VeyraAppIcon.png" width="64" height="64" alt="关闭状态的天青纸鸢"> | <img src="Resources/VeyraProxyOn.png" width="64" height="64" alt="开启状态的蓝紫纸鸢"> |
| :---: | :---: |
| 系统代理关闭 | 系统代理开启 |

Dock 和菜单栏都使用上面这对彩色图标，待机时为天青色，开启后为浅蓝紫色。「切换场景」旁显示当前场景，子菜单用勾号标出对应项。从菜单也可以显示 Veyra、开关系统代理、打开设置或退出。

- **备份与恢复**。在「设置 → 数据与诊断」备份节点设置、规则、场景和 DNS。备份会移除密码、订阅地址等凭据，换机恢复后需重新填写。
- **更新**。发行版会在打开时检查更新，也可在「设置 → 关于」手动检查。安装前会验证更新清单签名、安装包大小和 SHA-256。

<details>
<summary>从源码构建与运行检查</summary>

源码构建需要 Apple Silicon Mac、Swift 6、macOS 26 SDK 和 Python 3。在仓库根目录运行以下命令。

```bash
swift package resolve --force-resolved-versions
bash Scripts/fetch-engines.sh
bash Scripts/build-app.sh debug
```

应用生成在 `.build/Veyra.app`，脚本会输出可安装的 `.pkg` 路径。需要磁盘映像时运行 `bash Scripts/build-dmg.sh`。引擎版本和校验记录见 [EngineManifest.json](Resources/EngineManifest.json)。

```bash
swift run NetworkClientChecks
swift run NetworkImportChecks
swift run NetworkMigrationChecks
swift run NetworkRouteChecks
bash Scripts/check-product-core.sh
```

有 XCTest 的环境可运行 `swift test`。正式安装包、签名更新清单和对应源码材料由 [GitHub Actions](.github/workflows/package.yml) 构建与发布。

</details>

## 许可

Veyra 使用 [GPL-3.0-only](LICENSE)。Mihomo、CoreDNS、ProxyBridge、Yams、libyaml 和地理规则数据库的许可及来源见 [第三方许可](LicenseTexts)。

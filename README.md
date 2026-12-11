<img src="Resources/VeyraAppIcon.png" width="112" height="112" alt="Veyra 应用图标">

# Veyra

Veyra 是面向 Apple Silicon Mac 的代理和分流客户端，可以导入订阅和节点、开关 macOS 系统代理、按应用、域名或 IP 分流，也能随 Wi-Fi 自动切换场景。

## 安装与首次连接

需要 **Apple Silicon（M 系列）和 macOS 14 Sonoma 或更新版本**。从 [GitHub Releases](https://github.com/narcotics0507/Veyra/releases/latest) 下载 `Veyra-版本.pkg`。当前为公开测试版，尚未经过 Apple 公证。

1. 运行 `Veyra.pkg`，按 macOS 提示安装 Veyra 和系统代理服务。如果旧版 Veyra 正在运行，先退出旧版。
2. 打开 Veyra，在欢迎页选「添加订阅…」或「导入节点…」。检查预览后确认导入，Veyra 会创建第一个场景。也可以在「其他方式」手动添加代理，或先看看示例。
3. 在「代理」确认「全局默认出口」，可以选单个节点或自动组。点击测速可检查节点的 HTTPS 延迟。
4. 回到「概览」，打开「系统代理」。需要添加例外时，在「规则」选择「应用」「域名」或「IP 地址」，再设置直连、代理或阻止。
5. 关闭「系统代理」或从菜单栏退出 Veyra，应用会恢复启用前的系统代理设置。关闭主窗口后，仍可通过菜单栏打开 Veyra 或切换场景。

默认混合代理地址为 `127.0.0.1:7890`，兼容 HTTP 和 SOCKS5。独立的 SOCKS5 和 HTTP 入口分别是 `127.0.0.1:7891` 和 `127.0.0.1:7892`。如果另一个代理客户端占用端口，可在冲突提示中确认使用空闲端口，或让原客户端释放端口后重试。完整操作见 [中文快速上手](Resources/QuickStart.zh-CN.txt)。

## 系统代理与分流

| 选项 | 覆盖范围 |
| --- | --- |
| **系统代理** | 遵循 macOS 系统代理设置的应用。进入 Veyra 的连接按当前场景的规则分流，未命中规则时使用「代理」页选定的全局默认出口。 |
| **普通应用规则** | 选定应用及其应用包内辅助进程中，经 Veyra 系统代理进入的连接。域名、域名后缀、单个 IP 地址和 IP 网段也可设例外。 |
| **应用全流量** | 指定应用的 TCP 和 UDP，包含该应用自行建立的连接。本机回环连接仍走原路径，例如登录回调。全流量接管以单条应用规则为单位。 |

设置应用全流量时，在「规则」选定应用，将动作设为代理，选择支持 TCP 和 UDP 的节点，再打开「接管此应用的所有 TCP 和 UDP」。首次使用需要在 macOS 中允许随安装包提供的 ProxyBridge 网络扩展。可以在规则页查看启动状态。普通系统代理可以独立使用。

切换默认出口会影响未命中规则的连接，显式指定节点的规则继续使用各自的节点。HTTP 和 HTTPS 默认出口只承载 TCP，其他协议会被阻止。

域名规则支持 `*.example.com`、`api?.example.com` 等通配写法。`*.example.com` 匹配各级子域名。IP 规则可以输入单个 IP、显式 CIDR，或用 `192.168.0.*`、`192.168.0.0` 表示 `192.168.0.0/24`。

「匹配顺序」显示启用规则在场景中的实际次序，从上到下匹配，第一条命中即生效。拖动规则名称或行首手柄调序，松手保存，可在列表底部撤销这次排序。也可从操作菜单上移或下移。应用、域名、IP 地址和高级是查看规则的分类，分类视图仍保留全场景序号。

## 导入订阅与规则

- **节点**支持 Clash / Mihomo YAML 的 `proxies`、分享链接及其 Base64 集合。支持 SOCKS5、HTTP、HTTPS、Shadowsocks、VMess、VLESS、Trojan、Hysteria2 和 AnyTLS 的已适配选项，具体以导入预览为准。普通订阅只提取节点，遇到不支持的关键选项会在预览列出原因。
- **Clash 规则**在「规则 → 导入 Clash 规则」选择 YAML 文件或粘贴内容。审阅规则，选择代理组出口与默认 DNS，再导入新场景。动态代理组和暂不支持的规则需要在预览中处理。
- 支持 `DOMAIN-KEYWORD`、`GEOSITE`、`GEOIP` 及由受支持条件组成的 `AND`、`OR`、`NOT`。这些条件可以在「规则 → 按分类 → 高级」中查看和编辑，按原顺序交给 Mihomo 执行。系统代理模式使用安装包内附的固定地理数据库。
- **Veyra 配置备份**可在「设置 → 数据与诊断 → 配置备份」导出和恢复。默认导出移除订阅链接、密码、UUID 等凭据，迁移后需重新提供所用节点或订阅的凭据。

## 场景、DNS 与 Wi-Fi

场景保存一组分流规则和 DNS 策略。例如，可以让办公域名在办公场景里直连，并指定该域名的 DNS 上游。规则和 DNS 页面侧栏用于选择编辑对象，应用场景后才会切换运行配置。

办公和外出需要不同场景时，在「自动化」点「设置办公 Wi-Fi…」，填写办公 Wi-Fi 名称，选择办公与外出场景，再点「保存并启用」。连到办公 Wi-Fi 时使用办公场景，连到其他 Wi-Fi 时使用外出场景。需要针对家中 Wi-Fi 单独匹配时，可通过「自定义规则」添加「连接指定 Wi-Fi」。系统代理开启后，自动切换才会生效。

macOS 需要定位权限才能读取当前 Wi-Fi 名称。按界面提示授权后，可在自动化页面核对读到的名称。断网、相关条件未知或同优先级规则冲突时，Veyra 保留当前场景。手动锁定场景可以暂停自动切换。

## 从源码构建

准备 Apple Silicon Mac、Swift 6、macOS SDK（Xcode 或 Command Line Tools）和 Python 3。在项目根目录执行：

```bash
swift package resolve --force-resolved-versions
bash Scripts/fetch-engines.sh
bash Scripts/build-app.sh debug
```

构建生成 `.build/Veyra.app`，并在输出中列出对应的 `.build/app-package.*/Veyra.pkg` 路径。安装使用 `.pkg`。如需包含 App、离线说明及对应源码材料的磁盘映像，可以再运行 `bash Scripts/build-dmg.sh`，产物在 `Dist/`。

构建使用 [锁定的 Yams 依赖](Package.resolved)和[固定引擎版本及校验记录](Resources/EngineManifest.json)。打包会校验并提取固定版本的官方 ProxyBridge 安装包，保留其原有签名。也可通过 `VEYRA_PROXYBRIDGE_PACKAGE` 指定同版本官方安装包的本地路径。原先单独安装过 ProxyBridge 时，可用 `VEYRA_ARCHIVE_STANDALONE_PROXYBRIDGE=1` 生成迁移包，安装期间归档已退出且通过身份校验的旧 App。

Finder 使用[待机纸鸢](Resources/VeyraAppIcon.png)。Dock、侧栏和「关于」随 Veyra 的系统代理开关切换到[开启纸鸢](Resources/VeyraProxyOn.png)。待机图标在 16、32 点使用[小尺寸矢量原稿](Resources/VeyraProxyOff.svg)。菜单栏使用 18 点的单色纸鸢模板，关时浅、开时实，由 macOS 适配明暗背景。

### 开发检查

```bash
swift run NetworkClientChecks
swift run NetworkImportChecks
swift run NetworkMigrationChecks
swift run NetworkRouteChecks
bash Scripts/check-product-core.sh
```

带 XCTest 的开发环境可以运行 `swift test`。如需检查打包后的引擎和退出清理，可运行 `swift run NetworkEngineChecks --app "$PWD/.build/Veyra.app" --exit-repetitions 5`。

### 自动打包与更新

向 `main` 推送会触发 [Package Veyra](.github/workflows/package.yml)，可以在 Actions 运行结果下载测试安装包。推送与 [Info.plist](Resources/Info.plist) 中版本一致的 `v版本号` 标签会自动发布 GitHub Release，附带安装包、更新验证清单和对应源码材料。

发行工作流使用 GitHub 仓库变量 `VEYRA_UPDATE_PUBLIC_KEY` 和仓库 Secret `VEYRA_UPDATE_PRIVATE_KEY`。可用 `swift Scripts/sign-release.swift keygen /path/to/private-key` 生成密钥，并将私钥备份在仓库外。

首次从 GitHub 安装后，Veyra 在打开时检查更新，也可在「设置 → 关于」手动检查。新版可通过窗口工具栏安装。下载的包通过清单签名、大小和 SHA-256 校验后，交由 macOS 安装。

## 许可

Veyra 应用使用 [GPL-3.0-only](LICENSE)。Mihomo、CoreDNS、ProxyBridge、Yams 和 libyaml 的原始许可和来源记录见 [LicenseTexts](LicenseTexts)。单独构建的组件遵循各自源码目录中的许可。分发时请随附所需许可、声明与对应源码材料。

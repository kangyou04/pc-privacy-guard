<p align="center">
  <img src="../assets/icon_preview.png" width="84" alt="PC Privacy Guard Icon" />
</p>

<h1 align="center">PC Privacy Guard (中文)</h1>

<p align="center">
  <strong>零第三方依赖 · Windows 实时隐私、USB 防泄密与局域网监控工具</strong><br/>
  纯 Python 3.12 标准库 + Windows 官方 API 构建
</p>

<p align="center">
  <a href="../README.md">English</a> |
  <a href="README.ko.md">한국어</a> |
  <a href="README.ja.md">日本語</a> |
  <b>中文</b> |
  <a href="README.es.md">Español</a>
</p>

---

## 界面预览

![实时监控面板](../promo_shots/01_live_alert_ko.png)
![允许应用与网站管理](../promo_shots/02_allowlist_ko.png)

---

## 安装与运行方法

### 方式 1：Windows 一键安装包（`PCPrivacyGuard-Setup.exe` · 无需 Python · 推荐）
1. 在 [Releases](https://github.com/kangyou04/pc-privacy-guard/releases) 页面下载 **`PCPrivacyGuard-Setup.exe`** 并双击运行。
2. 点击 **下一步 → 安装** 即可自动完成安装、桌面/开始菜单快捷方式、开机自启选项及 Windows“已安装的应用”一键卸载注册（无需解压、无需 Python、无需管理员 UAC）。

### 方式 2：免安装便携版 ZIP（`PCPrivacyGuard-Windows.zip`）
1. 在 [Releases](https://github.com/kangyou04/pc-privacy-guard/releases) 下载 **`PCPrivacyGuard-Windows.zip`** 解压后双击 **`PCPrivacyGuard.exe`**。

> **关于 Windows SmartScreen（“Windows 已保护你的电脑”）提示**  
> 由于本项目为个人开源软件、未购买付费代码签名证书，首次运行可能出现蓝色安全提示。点击 **“更多信息” → “仍要运行”** 即可。  
> 所有安装包与 EXE 均由 **GitHub Actions** 直接从本仓库公开源码（零第三方依赖）自动构建，并附带 `SHA256SUMS.txt` 供校验。

### 方式 3：通过源码运行 (Python 3.10+)
1. 点击 **Code → Download ZIP** 下载并解压。
2. 双击 **`install_and_run.bat`** 即可创建桌面快捷方式并启动；卸载时双击 **`uninstall.bat`** 后删除文件夹即可。

---

## 核心功能

- **麦克风与摄像头实时监控**：未允许的应用或网页开启设备时立即告警；支持按权限细分放行及真实地址栏 URL 验证（防止网页标题伪装绕过）。
- **右下角悬浮小组件与一键强杀**：异常时小组件**整体红灯闪烁**，点击“查看”即可直接查看原因并执行**立即强杀 / 防火墙拦截 / 放行 / USB 审批或锁定**。
- **USB 移动存储管控、管理员 PIN 审批与拷贝审计 (CSV)**：实时检测新 U 盘接入与文件写入；支持管理员 PIN（PBKDF2 加密 + 5次错误锁定）按部门与事由临时放行 10/30/60 分钟并自动复锁，完整记录**时间、盘符、文件名/路径、大小与审批状态**，支持一键导出 CSV。
- **常驻隐藏金丝雀诱饵文件与敏感文件夹防泄密**：在桌面与文档目录自动放置用户不可见的隐藏诱饵文件（`.pg_canary_aws_keys.env` 等），勒索软件、窃密木马或恶意 AI 蠕虫一旦修改、加密或删除即以零误报触发最高告警；同时通过 `ReadDirectoryChangesW` 实时监测压缩包创建、密钥变更与外泄关联。
- **外网 TCP/UDP · 局域网连入 · 开发/AI服务对外暴露(`0.0.0.0`) · 启动项监控**：监测内网 RDP/SMB/SSH 连入，并在 Vite(`5173`)、SGLang(`30000`)、Ollama(`11434`)、ComfyUI(`8188`) 等本地服务误绑定到 `0.0.0.0` 对外开放时立即告警并支持一键终止。
- **Downloads 下载目录实时安全扫描**：对浏览器直接下载的文件进行 1 秒内无解压预检，识别 ZIP 内藏的 `.exe`/脚本/AI 钩子/VBA 宏/恶意下拉器、Office 宏文档(`.docm`/`.xlsm`/`.pptm`)及高危 Pickle AI 模型（`.pt`/`.ckpt`/`.pkl`），打开前立即弹窗警告。
- **窃密木马 IoC 与 Windows `hosts` 篡改实时监控**：实时检测 LeaderboardCoup 等已知窃密木马进程与 `%LOCALAPPDATA%` 残留文件（支持一键强杀），并即时告警 Windows `hosts` 文件的未授权增删或阻断规则清除。
- **内置 5 种语言**：支持韩语、英语、日语、中文、西班牙语实时切换（面板与小组件同步）。
- **独立桌面窗口 · 屏幕中央弹窗 · 应用内反馈**：以无地址栏的独立应用窗口打开，可在设置中开启异常时屏幕正中央自动弹出告警，并支持顶部一键向开发者（`kangyou04@naver.com`）发送反馈与改进建议。
- **Trivy 自动化安全与密钥扫描 (CI)**：每次 `main` 提交与 Windows EXE 发布构建前，均自动通过 **Aqua Security Trivy** 检查高危漏洞、密钥泄漏与配置缺陷，通过后才打包发布。

---

## 局限性说明（请务必了解）

- **不能替代杀毒软件（如 Windows Defender）**：建议与杀毒软件配合使用，专门补足正常软件、AI 工具、浏览器及 USB 外拷的隐私行为监控。
- **用户态 (Ring 3) 实时检测（1~2秒）**：属于事发后即时告警与一键阻断架构，并非内核级前置拦截驱动。
- **只读小流量外泄与 HTTPS 明文**：无法解密 HTTPS 流量内容，也难以捕获不修改文件、仅静默读取几百 KB 并在 0.3 秒内结束的高级窃密木马。
- **管理员权限**：一键 Windows 防火墙拦截与系统级 USB 只读锁 (`WriteProtect`) 需以管理员权限运行；普通权限下强杀进程与实时告警/审计日志均可正常工作。


## 许可证 (License)

**免费使用 · 禁止转售与商业变现许可证** — 完整条款请参阅 [LICENSE](../LICENSE)。

- **免费使用**：个人电脑以及企业/组织内部自用的安全监控均可免费下载与使用。
- **禁止未经授权的变现与转售**：未经原作者（`kangyou04`）事先书面许可，严禁将本软件（或其修改衍生版本）用于**出售、转售、付费下载、订阅收费、捆绑广告软件，或打包进商业产品/付费服务中进行盈利**。


---

## 单独使用 AI 编程代理安全预检技能（仅 `SKILL.md` · Win / macOS / Linux）

如果您不需要 Windows 桌面程序，只想在 **Antigravity / Claude Code / Codex / Cursor** 中使用下载前安全预检技能，只需复制单个 `SKILL.md` 文件即可：

- **本仓库内路径:** [`skills/external-repo-preflight-audit/SKILL.md`](../skills/external-repo-preflight-audit/SKILL.md)
- **技能独立仓库:** https://github.com/kangyou04/ai-preflight-audit-skill
- **覆盖范围:** 克隆前 `gh api` 零字节远程文件树检查、AI 钩子/MCP/不可见 Unicode/恶意下拉器(`surge.sh`, `irm|iex`)、源码混淆与凭据窃取特征、Hugging Face Pickle RCE/`auto_map`/`chat_template` SSTI 预检。

| AI 工具 | 放置路径 |
| :--- | :--- |
| **Antigravity** | `~/.gemini/config/skills/external-repo-preflight-audit/SKILL.md` |
| **Codex** | `~/.codex/skills/external-repo-preflight-audit/SKILL.md` |
| **Claude Code** | `~/.claude/skills/external-repo-preflight-audit/SKILL.md` |
| **Cursor** | `<项目目录>/.cursor/rules/external-repo-preflight-audit.mdc` |

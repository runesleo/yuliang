# 余量 · Yuliang

macOS 磁盘空间归因与安全清理工具（公开内测发布页）。

看清 Mac「系统数据」被谁吃了，按绿 / 黄 / 红标出每一项能不能动，再安全回收。专为重度使用 AI 与开发工具的 Mac 用户设计：不乱删、不盲清，先算清账再动手。

- 内测页：https://runesleo.github.io/yuliang/
- 最新内测版：https://github.com/runesleo/yuliang/releases/tag/v0.1.0-beta.1
- 直接下载：https://github.com/runesleo/yuliang/releases/download/v0.1.0-beta.1/Yuliang-0.1.0-beta.1-arm64.dmg

## 系统要求

- macOS 13 或更高版本
- Apple Silicon（M 系列芯片）

## 安装

1. 下载 `Yuliang-0.1.0-beta.1-arm64.dmg`。
2. 打开 DMG，把「余量」拖进「应用程序」。
3. 打开「余量」。App 已完成 Developer ID 签名与 Apple 官方公证（Notarized Developer ID），可直接打开。

校验下载完整性（可选）：

```bash
shasum -a 256 Yuliang-0.1.0-beta.1-arm64.dmg
# 62d1f0be5596dbe5851a49d4157a8c844ada99b588cc69647a0fc39eee6c0d4b
```

## 内测版能做什么

- **15 秒内只读扫描**：列出缓存、模型文件等占用空间的项目，默认不删除任何文件。
- **绿 / 黄 / 红安全分级**：绿色为可重建的安全项，黄色需确认，红色切勿手动删除；判断不了的一律标为「未知 · 保留」。
- **绿色安全项移入废纸篓 + 一键撤销**：不会直接永久删除，随时可以还原。
- **SQLite WAL 占锁识别 + 无损截断**：写入日志膨胀时，先识别是否有进程占着锁；没有占锁时再用 SQLite 官方检查点把日志刷回主库并截断，不损坏数据库。

## 开发工具

[Yuliang Guard](Tools/YuliangGuard/README.md) 是独立的 Python 命令行工具，可扫描 AI 与开发工具缓存、预览清理计划。工具文档包含测试命令和 Swift 接入约定。本仓库提供内测发布页和该工具，不包含 macOS App 源码。

## 反馈

免费公开内测中，欢迎反馈：

- 工作微信：**LeolabsAI**
- GitHub Issues：https://github.com/runesleo/yuliang/issues

希望你告诉我们：扫出多少可回收空间、实际清出多少、有没有踩坑、哪个功能最有用或最想补。

## 路线图

先验证同一版本的首次安装、扫描、授权恢复和撤销。区分预计与实际释放空间。后续按用户设定的余量预测空间压力，只在明确许可内维护可恢复资源。

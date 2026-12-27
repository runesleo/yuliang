# 余量 · Yuliang Guard

独立的缓存扫描工具，支持 macOS 和 Linux，仅依赖 Python 3.9+ 标准库。在仓库根目录运行以下命令，将 `ROOT` 设为用户选定的目录。

```bash
python3 -B Tools/YuliangGuard/yuliang_guard.py --root "${ROOT:?}" --scan --json
python3 -B Tools/YuliangGuard/yuliang_guard.py --root "${ROOT:?}" --clean --dry-run --json
```

以上两条命令均不修改扫描目录。**命令行的 `--apply` 会直接删除文件，无法通过废纸篓撤销。** 它要求显式指定 `--threshold-pct N`，仅在磁盘使用率严格大于 N 时执行，每个文件执行前都会重新检查。

**缩小 `--root` 不会降低文件保护等级。** 例如，`/tmp/repo-old` 含有 `.git` 时，无论从仓库根目录、`.cache` 还是 `.cache/codex` 扫描，`.cache/codex/old.tmp` 都继承临时仓库（`temp_repo`）的 `confirm` 保护，不进入删除计划。执行前会再次检查祖先目录。若发现新增的临时仓库标记或检查出错，工具会保留该文件。

## Swift 接入约定（JSON v1）

建议 App 仅调用扫描和预览。用 Foundation 的 `Process` 启动已配置的 Python 解释器，将脚本路径、参数和目录路径作为独立的 `arguments` 传入。后台分别读取 stdout 和 stderr，仅解码 stdout。返回的路径和错误可能包含本机信息，避免写入日志或上传。

用 `JSONDecoder` 的 `.convertFromSnakeCase` 解码成功响应。以下模型只列出展示和预览所需的字段。

```swift
struct GuardReport: Decodable {
    struct Item: Decodable {
        let category, risk, path: String
        let bytes: Int64
    }

    struct Action: Decodable {
        let path, status: String
        let bytes: Int64
    }

    let schemaVersion: Int
    let mode, root: String
    let usagePct: Double
    let thresholdPct: Double?
    let thresholdPassed: Bool?
    let bytesByRisk: [String: Int64]
    let items: [Item]
    let actions: [Action]
    let errors: [String]
    let deletedBytes: Int64
}
```

- 仅接受退出码 0、`schema_version == 1`、模式与请求一致、`errors` 为空且 `deleted_bytes == 0` 的结果。退出码 1 表示运行出错，可能只返回版本和错误列表。退出码 2 表示参数错误，提示写入 stderr。失败或解码异常时丢弃计划。
- `scan` 的 `items` 按类别、风险和目录汇总逻辑字节，同一目录可出现多行。目录路径不能作为删除目标。`safe` 对应绿色候选，`confirm` 对应黄色待确认，未知分类或风险一律保留。受保护项可能被跳过。
- `dry-run` 的 `actions` 列出具体文件。仅预览 `would_delete`，忽略其他状态。未设阈值时两个阈值字段均为 `null`。预览不授权删除，用户确认后仍需由 App 复核文件并走移入废纸篓和撤销流程。

## 测试

测试在临时目录中生成样本，包含实际删除样本的用例。在仓库根目录运行与 CI 相同的命令。

```bash
python3 -B -Werror Tools/YuliangGuard/test_yuliang_guard.py -v
```

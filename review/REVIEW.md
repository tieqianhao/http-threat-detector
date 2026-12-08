# Review 记录：agent 生成的 `normalize.py`（T3 小任务）

> 时间：2026-12-08 13:02 → 13:08
> 生成方式：`codex exec -s workspace-write --skip-git-repo-check "Create src/normalize.py ... Also create tests/test_normalize.py with 5 unittest cases ..."`
> 原文件保留在 `review/agent_v1_normalize.py` 与 `review/agent_v1_test_normalize.py`，git 历史里也有两版对比。

## 逐行审查结论

| # | 位置 | 问题 | 判定 | 修正 |
| --- | --- | --- | --- | --- |
| 1 | `tests/test_normalize.py::test_double_encoding` | 断言 `url_normalize("%%32%65") == ".."` **事实错误**：实测 `%%32%65` 第一轮 decode 得 `%2e`、第二轮得 `.`，最终是 `.` 而不是 `..`。agent 把 W3 笔记里 `.%2e/.%2e/` → `../../` 的例子记串了 | **阻断合入** | 断言改为 `"."`，并补一条真实绕过样本 `/.%2e/.%2e/` → `/../../` |
| 2 | `normalize.py` 用 `unquote(..., errors="replace")` | 安全检测里 `replace` 会把畸形 UTF-8 字节吞成 U+FFFD：攻击者用非法字节打乱编码时，特征会凭空消失 | 需修 | 先严格解码，失败则回退 `unquote_to_bytes(...).decode("latin-1")` 逐字节保留 |
| 3 | `test_fixed_point_stops` 用 `patch("src.normalize.unquote")` | 测试与实现内部函数名硬耦合：一改实现就假失败；且 mock 场景只验证了「解码结果等于输入」这一平凡情形 | 需修 | 换成黑盒断言，另加「超过 5 层不再继续解」的真实边界用例 |
| 4 | `from src.normalize import ...`，但项目没有 `src/__init__.py` | 导入路径不成立，`python -m unittest discover` 会直接 ImportError | 需修 | 补 `src/__init__.py`；`detector.py` 做包/脚本双模式兼容导入 |
| 5 | 无类型注解、无 docstring、`5` 是魔法数字 | 违反「每行代码都能自己解释」的协作约定 | 需修 | 加 `MAX_ITERS = 5`、类型注解、逐函数 docstring |

## 本机验证（review 不是凭感觉，是实跑）

```text
unquote('%%32%65') -> '%2e' -> '.' -> '.'   （最终 '.'）
unquote(unquote('.%2e/.%2e/')) -> '../../'  （W3 真实绕过样本）
```

## 这次练习要记住的一句话

**agent 生成的骨架可以加速，但它写的「断言」必须由本机实跑验证后才能信。** 这条错误的测试如果直接合入，检测器会把只解出一个点的请求当成路径穿越，正是 Raven 误报研究（0.189 → 0.044）里「看似合理、实则错误」的同类错误。

# 推送到 GitHub 公开仓库（唯一需要本人一次性授权的步骤）

本地仓库已完成（4 次提交、工作树干净、`.gitignore` 排除了 134MB 原始 pcap）。
推送需要 GitHub 账号凭据：本机 Git Credential Manager 首次使用会弹登录窗，非交互会话里取凭据被系统终止，因此这一步不能由 AI 在无授权状态下代做。以下两种方式任选其一，执行后验收标准①即完成。

## 方式 A：GitHub CLI（推荐）

```bash
gh auth login                      # 浏览器授权一次
gh repo create http-threat-detector --public --source=. --remote=origin --push
```

## 方式 B：网页 + git

1. 打开 <https://github.com/new>，新建**公开**仓库 `http-threat-detector`（不要勾选 README，避免冲突）。
2. 在项目目录执行：

```bash
git remote add origin https://github.com/tieqianhao/http-threat-detector.git
git branch -M main
git push -u origin main
```

3. 推送后在仓库 About 里写上「HTTP 威胁请求检测器 · W5 mini-project」，并把链接写进简历项目栏。

## 推送前自查

```bash
git status --short                 # 应为空
git ls-files | head -20            # 应含 README / src / tests / reports / FALSE_POSITIVES
du -sh .git                        # 约 556KB,不含大 pcap
```

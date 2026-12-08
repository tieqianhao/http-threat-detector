# GitHub 推送状态：已完成

- **仓库**：<https://github.com/tieqianhao/http-threat-detector>（public，`main` 分支）
- **推送时间**：2026-12-08 13:39（GMT+8），对应 GitHub `pushed_at` 2026-12-08T05:39:02Z
- **一致性校验**：`git ls-remote origin refs/heads/main` 与本地 `git rev-parse HEAD` 返回同一 SHA（`37a09b0` 起），匿名读取即可复核
- **本地 remote**：`https://github.com/tieqianhao/http-threat-detector.git`（干净 URL，不含任何凭据）

## 实际采用的方式

本机未安装 `gh`，且 Git Credential Manager 首次使用需 GUI 授权，因此未使用原计划的两种方式，改为：

1. GitHub REST API `POST /user/repos` 创建公开仓库（`private:false`、不初始化 README，避免冲突）；
2. `git remote add origin` 配置干净 HTTPS URL；
3. 推送时用 `git -c http.extraheader="AUTHORIZATION: basic <base64(x-access-token:PAT)>"` 一次性注入凭据，配合 `GIT_TERMINAL_PROMPT=0` 杜绝交互式挂起。

凭据仅从一次性环境变量 `GH_PUSH_TOKEN` 读取，通过 `curl --config -`（stdin）与 git 单次 `-c` 参数传递；**未写入** `.git/config`、任何报告、记忆文件或仓库文件。推送后自查：`.git/config` 与工作区均不含 `ghp_` 字符串。

排查记录：本机经 HTTP 代理，`curl -i` 的首行是隧道响应 `HTTP/1.1 200 Connection Established`，状态解析必须取最后一个 `HTTP/` 行，否则会把建仓成功误判为失败。

## 简历用法

项目栏可写：`HTTP 威胁请求检测器（个人项目）｜Python / tshark / Suricata / Zeek｜github.com/tieqianhao/http-threat-detector`，并附「三份真实恶意流量、六方交叉验证、8 条误报分析」三个要点。

## 安全提醒

本次使用的 Personal Access Token 曾在对话中明文出现过，**建议在 GitHub → Settings → Developer settings → Personal access tokens 中撤销（revoke）该 token**，如后续还需自动推送，再生成仅含 `public_repo` 最小权限的新 token。仓库已推送完成，撤销不会影响任何已上传内容。

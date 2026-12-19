# iptv-https-direct

每天通过 GitHub Actions 自动从多个公开 GitHub IPTV 仓库采集国内电视直播源，严格筛选**浏览器可纯直连的 HTTPS + CORS 直播流**（自动拦截无 CORS、非 HTTPS、AES 加密、点播循环、纯音频以及全灰/黑屏加扰流）。

## 目录结构

- `config/sources.txt`：上游公开 GitHub IPTV 源列表（支持 M3U / TXT）
- `config/seed.m3u`：已人工核验台标的种子源（每次都会重新校验，失效自动剔除）
- `config/blacklist.txt`：已知无 CORS / 灰屏 / 错标 / 录像循环的特征黑名单
- `scripts/update_iptv.py`：核心采集与校验脚本（纯 Python 标准库 + `ffmpeg`/`ffprobe`）
- `.github/workflows/update.yml`：每天北京时间 06:00 自动运行并提交更新
- `output/live.m3u`：生成的标准 M3U 播放列表（同频道最多保留 3 条线路自动合并）
- `output/live.txt`：生成的 TXT 播放列表
- `output/stats.json`：最近一次运行时间与失败原因统计

## 部署步骤

1. 在 GitHub 新建一个仓库（例如 `iptv-https-direct`），把本目录文件推送上去（默认分支 `main`）。
2. 进入仓库 **Settings → Actions → General → Workflow permissions**，勾选 **Read and write permissions**。
3. 进入 **Actions** 标签页，选择 **Daily HTTPS CORS IPTV Update**，点击 **Run workflow** 手动触发首次生成。
4. 之后每天北京时间 **06:00** 会自动更新并提交 `output/`。

## 订阅与 GitHub 加速地址

### 1. 国内加速订阅地址（实测返回 `200`、无重定向且带 `Access-Control-Allow-Origin: *`，可直接填进 `car-cinema`「频道源」订阅）

- **首选（gh-proxy.com）**：
  ```text
  https://gh-proxy.com/https://raw.githubusercontent.com/xfbbb/iptv-https-direct/main/output/live.m3u
  ```
- **备用（gh-proxy.org）**：
  ```text
  https://gh-proxy.org/https://raw.githubusercontent.com/xfbbb/iptv-https-direct/main/output/live.m3u
  ```
- **CDN 备用（jsDelivr，可能有数小时缓存）**：
  ```text
  https://cdn.jsdelivr.net/gh/xfbbb/iptv-https-direct@main/output/live.m3u
  ```

### 2. GitHub 原始直链

```text
https://raw.githubusercontent.com/xfbbb/iptv-https-direct/main/output/live.m3u
```

## 本地运行

```bash
# 快速仅复检种子源（约 15 秒，默认仅保留 720P 及以上）
python3 scripts/update_iptv.py --seed-only

# 完整扫描所有上游 GitHub 源
python3 scripts/update_iptv.py

# 只保留 1080P 及以上（如需更高清晰度）
python3 scripts/update_iptv.py --min-height 1080
```

## 注意事项

- **海外 CI IP 限制**：GitHub Actions 运行在海外节点，少数国内 CDN 可能在海外返回 403 或超时。若发现某些国内可播的频道在 Actions 里被剔除，可以改为在家里电脑/NAS 的定时任务跑同一脚本再推送到 GitHub，或自建国内 `self-hosted` runner。
- **空结果保护**：若某次运行因上游波动导致通过数为 0，脚本会直接退出并保留上一版 `output/live.m3u`，不会清空现有列表。
- **台标误标**：自动化校验能确保「HTTPS + 双端 CORS + 真视频 + 非灰屏/黑屏」，无法 100% 识别上游把 A 台标成 B 台的情况；发现错标或广告台时把对应 URL 特征加进 `config/blacklist.txt` 即可。

# HZNU-Srun

HZNU（杭州师范大学）宽带自动认证桌面应用 —— 深澜（Srun）协议系统托盘客户端。

舍友抱怨学校宽带每天打开都要认证，因为懒得每次都认证网络，于是我写了这个玩意，随便写的导致体积有点大......技术力还是不足啊......

## 功能

- 插线即连 — 检测到网线插入自动登录，无需任何操作
- 掉线重连 — 链路断开/恢复自动处理，保活检查不掉线
- 凭据托管 — 密码存入 Windows 凭据管理器，安全存储
- 开机自启 — 注册表自启，开机即在线（托盘可随时开关）
- 套餐切换 — 移动 @cmcc / 联通 @cuc / 电信 @ctc / 无后缀（无线网）
- 状态可见 — 托盘图标颜色反映当前状态
- 零配置 — 没有配置文件，首次启动弹窗输入学号密码即可

## 安装

### 直接使用（推荐）

1. 从 Releases 下载 `HZNU-Srun.exe`
2. 双击运行，输入学号和密码，完成

可以勾选保存密码和开机自启。

### 设置

所有操作通过**托盘右键菜单**完成：

| 菜单项 | 说明 |
|--------|------|
| 连接 / 断开 | 手动控制登录状态 |
| 输入凭据 | 修改学号或密码 |
| 套餐种类 | 切换运营商（移动/联通/电信） |
| 开机自启 | 勾选开关 |
| 保存密码 | 勾选后下次自动登录 |
| 打开日志 | 用记事本查看运行日志 |

## 图标说明

| 颜色 | 含义 |
|------|------|
| 绿色 | 在线 |
| 黄色 | 连接中 |
| 红色 | 冷却中（登录失败，等待重试） |
| 灰色 | 离线 |
| 半透明 | 手动暂停 |

## 开发

```bash
# Python 3.13，Windows
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt

# 运行
.venv/Scripts/python.exe app.py

# 测试
.venv/Scripts/python.exe test_auth.py
.venv/Scripts/python.exe test_config_manager.py
.venv/Scripts/python.exe test_monitor.py
.venv/Scripts/python.exe test_controller.py

# 打包
.venv/Scripts/python.exe build.py
```

## 架构

```
app.py      — 入口：装配模块、单实例锁、日志
tray.py     — 系统托盘图标 + 右键菜单 + 凭据弹窗
controller  — 状态机（IDLE -> CONNECTING -> ONLINE -> COOLDOWN -> PAUSED）
monitor.py  — 网络感知（网卡状态 + 网关可达性）
auth.py     — 深澜 Srun 认证协议（XXTEA/HMAC-MD5/自定义Base64）
config_manager.py — 配置 + Windows 凭据管理器
build.py    — PyInstaller 一键打包（含 UPX 压缩）
```

事件驱动：monitor -> controller -> auth，托盘与 controller 通过队列解耦。

## 适用范围

- 学校：杭州师范大学（HZNU）
- 场景：
  - 宿舍有线宽带（@cmcc / @cuc / @ctc）
  - 校园无线网（无后缀，选「无后缀」套餐即可）
- 平台：Windows 10/11，Python 3.13



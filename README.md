# yaesu_toolkit

Yaesu 多机型**离线分析 / 复现**工具链（与运行时桌面工具 `yaesu_hedden_cat`、
浏览器工具 `webYPTC` 相互独立）。把各机型研究中可复用或稍加修改即可兼容
多机型的脚本集中到一处。

- 每个工具**自包含**：机型常量内置于脚本，用 `--model <id>` 选择；不依赖外部
  profile / models 文件，也不依赖共享传输模块。`simulator.py` 是例外：无参数
  默认报告 `0670` 并按该 ID 仿真，`--id` 用于切换已知 ID 或测试未知 ID；
  `pty_link.sh` 仅用于把 PTY 暴露成 Chrome Web Serial 可见的 ttyS 节点。
- 只保留**可复现产物**的脚本：解码、扫描、提取、生成；不含验证 / 回归脚本，
  也不在工具里内置自检。

**用法文档见 [`用法.md`](用法.md)。**

## 目录

```
yaesu_toolkit/
  sfl.py            # SFL 容器编解码（standard / AH065，逐字节往返）
  h8.py             # H8/300H 反汇编清单浏览器
  fram_scan.py      # FRAM/EEPROM 访问扫描（rx / h8 双后端）
  cat_tables.py     # CAT 命令表 / EX 菜单 / 服务菜单
  band_tables.py    # 区域 ID → TX 频段表（FT-710 / FTX-1）
  power.py          # 功率档位 + 每频段 RF/MAX（FT-891 / FTDX10）
  ts.py             # TS / 频段表模式 / EXP（FT-891 / FTDX10）
  simulator.py      # PTY 串口模拟器（5 机型，ID/VE/FRAM7/区域码）
  pty_link.sh       # 将 PTY 映射为 /dev/ttyS31（Chrome Web Serial 可见）
  README.md         # 本文件
  用法.md            # 各工具参数与示例
```

## 支持

| 工具 | FT-710 | FT-891 | FTDX10 | FTX-1 / SPA-1 |
|---|:---:|:---:|:---:|:---:|
| `sfl.py` | ✔ | ✔ | ✔ | ✔ |
| `fram_scan.py` | ✔ | ✔ | ✔ | △ `FTX-1/tools/fram_scan_ftx1.py` |
| `cat_tables.py` | ✔ | ✔ | ✔ | ✔ |
| `band_tables.py` | ✔ | — | — | ✔ |
| `power.py` | — | ✔ | ✔ | △ `FTX-1/tools/yaesu_ftx1_cat.py` |
| `ts.py` | — | ✔ | ✔ | △ 同上（region 命令） |
| `simulator.py` | ✔ | ✔ | ✔ | ✔ |

`simulator.py` 另支持 FT-991A（`0670`，无参数默认）。

FT-710 的功率模型不同（区域 ID → 上限表、`PC` 命令），单独保留在
`FT-710/tools/yaesu_ft710_cat.py`。FTX-1 使用 8 B 单字节 `SPR/SPW`，与
`power.py` / `ts.py` 的 9 B 成对帧不兼容，因此区域/功率工具单独放在
`FTX-1/tools/yaesu_ftx1_cat.py`；离线表仍由本工具链生成。

## 快速示例

```bash
python3 yaesu_toolkit/sfl.py decode --all FT-891/original -o /tmp/dec
python3 yaesu_toolkit/fram_scan.py   --model ft710
python3 yaesu_toolkit/cat_tables.py  --model ftdx10
python3 yaesu_toolkit/band_tables.py --model ft710
python3 yaesu_toolkit/cat_tables.py  --model ftx1 --outdir /tmp/ftx1_cat
python3 yaesu_toolkit/band_tables.py --model ftx1
python3 yaesu_toolkit/power.py --model ftdx10 -p /dev/ttyUSB0 show
python3 yaesu_toolkit/ts.py    --model ft891  -p /dev/ttyUSB0 set --ts 2 --apply

# 串口模拟器：无参数默认 0670（FT-991A）
python3 yaesu_toolkit/simulator.py
# 另开终端，用 root 把 PTY 映射为 Chrome 可见的 ttyS31
sudo yaesu_toolkit/pty_link.sh /dev/pts/N
# 测试结束恢复
sudo yaesu_toolkit/pty_link.sh --restore
```

## 说明

- 重新生成即可逐字节复现各机型目录中已提交的 CSV（见 [`用法.md`](用法.md) 末节）。
- 所有 CAT 写入通道未在真机验证；写入前先备份，并遵守所在国家 / 地区的法规。

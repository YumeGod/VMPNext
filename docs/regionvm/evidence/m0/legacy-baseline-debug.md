# M0.2 Debug x64 普通 CLI 基线

`m02-legacy-debug-01` 复跑固定提交 `dd40a8303afbd73a60471ef6d604d68aa37b03eb`。使用 Debug x64 `VMProtectCon.exe`、SDK、MSVC `/Od /MTd /Z7 /D_DEBUG` 以及同次构建的 Win64 夹具、MAP 和 PDB。公开工程集 `m0.2-engineering-v1` 的 23 个输入和预期行为保持一致。原生与六组保护项目使用同一个输入 PE。以 `--configuration Debug` 重放的完整命令见 [公开工程开发集](../../../../tests/regionvm/baseline/README.md)。

## 行为与边界实测

用户指定的仓库原样 SDK 配置实际显示注册横幅，无配置的独立部署实际显示未注册横幅。两处 Debug CLI SHA-256 均为 `a06917bd7ecbc7d4c0db1ed10d48f3c3754e7f51b613e03a11cc94106303acbc`。每个保护项目显式请求 `Options=332744`（`cpMaximumProtection`）和 `VMOptions=0`，普通 CLI 的选择日志对账了四个 MAP 项和一个通用 SDK 标记，各模式均为 5/5。结论限定于本次运行配置，M6 另测 `LockToKey` 和产品策略矩阵。

| 环境 / 模式 | 编译退出码 | 编译毫秒 | PE 字节 | 用例通过 | 成功进程样本 | 运行毫秒中位数 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| N 原生 | 0 | 349.627 | 426496 | 23/23 | 69 | 7.408 |
| 用户配置 Virtualization | 0 | 44717.469 | 6158336 | 23/23 | 69 | 620.787 |
| 用户配置 Ultra | 0 | 53236.660 | 6241792 | 23/23 | 69 | 534.649 |
| 用户配置 Mutation | 0 | 56246.976 | 6020608 | 23/23 | 69 | 625.308 |
| 未注册 Virtualization | 0 | 9536.634 | 1682944 | 0/23 | 0 | 未取得 |
| 未注册 Ultra | 0 | 8382.608 | 1695232 | 0/23 | 0 | 未取得 |
| 未注册 Mutation | 0 | 8185.218 | 1661440 | 0/23 | 0 | 未取得 |

混合运行退出 1。无配置的 Virtualization、Ultra、Mutation 每个制品各观察到一次明确的拒绝通知 `This application is protected with unregistered version of VMProtect and cannot be executed on this computer.` 同批还分别记录 17、4、8 次无通知启动超时，超时样本和未执行条目分别保留。处理已终止自有进程留下的通知后，复核已知匹配窗口数为零。

当前重放器的停测规则在独立小样本 `m02-debug-startup-stop-check` 上验证。用同字节的三个未注册 Debug 制品，每臂请求三次采样，每臂首次启动均观察到拒绝，后续 22 条输入逐项记 `not_run`，无重复启动。记录已终止进程后确认通知，窗口剩余为零。用户配置 Virtualization 的两个业务输入同时重放通过。该小样本与完整运行分别存档。

CDB 在同一 Debug CLI 上直接观察到用户配置的 Virtualization、Ultra、Mutation 各构造 10 个 Advanced 主 VM（ID 1–10），无配置各构造 1 个 Classic 主 VM（ID 1）。六组项目及产物 SHA-256 与普通 CLI 对应制品逐一相同。业务运行命中的 VM 实例全集和完整指令覆盖待测。构造记录与逐行原始观察在 `tmp/regionvm/m02-debug-construction/`，其中 `ordinary-product-comparison.json` 的 SHA-256 为 `595c65fbd5a6b65b76b3adbd8e8d37392d5dd8e1c2e7e81b4b0ef6c43ac64680`。

两个有数据保护页的帧用例在 N 与三个用户配置模式各重复三次，业务字节逐项相同且每次观察到一次原生 `rep movsb`。下表是 `frame-guard-capacity` 首次观察。Virtualization 和 Ultra 在发布 PE 的可执行 `.vmp0` 节命中原生转出，Mutation 是原生变异路径。

| 模式 | 装载基址 | 现场 PC | RVA | 节 |
| --- | --- | --- | --- | --- |
| N | `0x7ff7e50d0000` | `0x7ff7e50d1264` | `0x1264` | `.text` |
| Virtualization | `0x7ff739980000` | `0x7ff739d42d00` | `0x3c2d00` | `.vmp0` |
| Ultra | `0x7ff6a6700000` | `0x7ff6a6ad6d6d` | `0x3d6d6d` | `.vmp0` |
| Mutation | `0x7ff6ea670000` | `0x7ff6eaa15da3` | `0x3a5da3` | `.vmp0` |

## 证据与回归

原始制品、实测命令、退出码和逐次报告归档于 `tmp/regionvm/m02-legacy-debug-01/`。小样本证据位于 `tmp/regionvm/m02-debug-startup-stop-check/startup-stop-check.json`。所有样本共用 `cases.json` 的 SHA-256 `b0491f87653772244923813c3f246623a75a055990b336b91aeb8297c5bab871`。

| 制品或报告 | SHA-256 |
| --- | --- |
| `baseline-native.exe` | `00f336a82744b24597a384ffa003265693d2f011307c7c514201a61b981ac064` |
| `baseline-native.map` | `32787b9e0da83dff9d78e82c771c6faa8f744c0e146143bf3f7aa352b4da7a4b` |
| `baseline-native.pdb` | `81433a9240cdbacda3da5b273dc8b7c306073d3376d656424034cea2d56e9199` |
| `debug-user-config-virtualization.exe` | `ef219bb32450ea5f85a72b00dbe20e25e09cfb9c404aede29950c3c67a56dcde` |
| `debug-user-config-ultra.exe` | `10e2b489f45aa72a3d2979f229d2db88a12926457b9508ab2f0f7047d8b2c7ca` |
| `debug-user-config-mutation.exe` | `1976775a8c2329225890ecf15aa788eaf4833b59f8ae8af5244c0cc2e000677a` |
| `debug-unregistered-virtualization.exe` | `34b0ffbf823f0465a590c1edcfa12e2e653b1aef9841b7d37611b2c3f07e10d2` |
| `debug-unregistered-ultra.exe` | `13d0b7e15599cf8d72c0f8eb24866529fc869f5d10e14681b371d7fe352ed7f1` |
| `debug-unregistered-mutation.exe` | `0d95272d58ac261698a8a8774d0ce010c65cfb2ddbde14978054912445c78824` |
| `legacy-baseline.json` | `b0c041cdb36e4e8b584a80fcfe6d8ea77df8944eda67abc656b1289bc121c11a` |
| `evidence.json` | `ee71cbe7b04a00571080b8badfc6bf0bb7f06b544cf59f3683a615f0a324a2da` |
| `coverage.json` | `4050b0b101f87308a1aacda1656245eec02285e05aceddc934cdf494f9ebf91f` |
| `security-report.json` | `cccd1a4c65c4026385631569f7bfbb9a586053a5876f8b14c6427dc8625bbbf3` |
| `startup-stop-check.json` | `3c42acbf527644537361d16a23120e833623da5517ccdeb562fb9d3871366d9a` |

正式 Debug 产品对照使用的两处 a069 开头 CLI 各自另跑全部五项既有 `ConsoleTests`，均退出 0。Debug M0.1 的官方 `-Target Test` 使用独立检出的同一固定源码基线，CLI SHA-256 为 `8370274f8268cf58a8b83023c48d4fec102536061e41ccc463359013b1d24bac`。核心 65、运行时 23、CLI 5 均通过，含 `CoreTest.OpenAndCompile` 与 `PEFileTest.Compile_x64`。分别绑定至 `cli-regression-debug-user-config.json`、`cli-regression-debug-unregistered.json` 和 M0.1 运行 `20261203T114219Z-m0.1-windows-debug-x64-dd40a83`。独立强度实验本阶段均记录 `not_run`，主 B 的强度选择待 M0.3。

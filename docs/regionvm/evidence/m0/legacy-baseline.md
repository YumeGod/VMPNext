# M0.2 普通 CLI 基线

基线为 `dd40a8303afbd73a60471ef6d604d68aa37b03eb` 的 Windows Release x64 Ultimate。开发集 `m0.2-engineering-v1` 使用一个 Win64 PE 的四个工作负载，包含 23 个固定输入，其中 18 个业务正例和 5 个参数拒绝例。构建、预期行为及重放入口见 [公开工程开发集](../../../../tests/regionvm/baseline/README.md)。

## 实测行为

两条入口的 `VMProtectCon.exe` 同为 `9ddb5837d7f27ff03da8434f931c194cf6475931bb076385bd08d4b3f3c656fb`。标准部署入口 `bin/win-x64/VMProtectCon.exe` 使用用户指定的仓库原样 SDK 配置，实际显示注册横幅。无该配置的独立部署显示未注册横幅。交付记录仅保存横幅类别。本次结果限定于实际运行配置，M6 单独验证 `LockToKey`、打包、加载器及其他产品策略组合。

同一个输入 PE 用 `cl /O2 /MT` 编译，原生构建退出 0，耗时 337.704 毫秒。各保护臂均通过普通 CLI 显式项目入口 `-pf`，请求 `Options=332744`（`cpMaximumProtection`）和 `VMOptions=0`，CLI 日志显示实际执行了打包。每组 5 个匹配的选择为 `shipping_charge`、`stock_batch`、`post_stock_change`、`write_frame` 的 MAP 项及通用 SDK 标记 `VMProtectMarker "baseline payment rebate"`。日志逐一记录所选模式、输入地址及名称。

以下数据来自 `m02-legacy-01`。运行时每用例目标样本为三次，耗时中位数包含进程启动及装载器。在有效输入上比较业务输出与效果，在无效输入上比较退出码、标准输出和标准错误。帧观察在测试进程内记录合法的源页首次读取故障，比较输出字节及所观察的读取次数。

| 环境 / 模式 | 编译退出码 | 编译毫秒 | PE 字节 | 业务用例通过 | 成功进程样本 | 毫秒中位数 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| N 原生 | 0 | 337.704 | 152064 | 23/23 | 69 | 7.104 |
| 标准部署 Virtualization | 0 | 3787.093 | 6092800 | 23/23 | 69 | 510.908 |
| 标准部署 Ultra | 0 | 3649.310 | 6165504 | 23/23 | 69 | 501.938 |
| 标准部署 Mutation | 0 | 3635.658 | 5964288 | 23/23 | 69 | 535.655 |
| 未注册 Virtualization | 0 | 1147.895 | 1626112 | 0/23 | 0 | 未取得 |
| 未注册 Ultra | 0 | 1237.493 | 1646080 | 0/23 | 0 | 未取得 |
| 未注册 Mutation | 0 | 1046.215 | 1611776 | 0/23 | 0 | 未取得 |

未注册三模式均实际产生 PE，且均观察到启动许可通知 `This application is protected with unregistered version of VMProtect and cannot be executed on this computer.` 当次无业务输出。Virtualization 录得一次明确通知。Ultra 录得六次 `0xDEADC0DE` 加载器退出、一次未取得通知的超时和一次明确通知。Mutation 录得五次未取得通知的超时和一次明确通知。`0xDEADC0DE` 也用于其他加载器错误，单独登记。取得明确通知后，因同一启动条件而未运行的用例分别为 22、20、21 个。观察到通知的进程先等待至测试超时，随后由测试运行器终止。单独正向重放 `m02-legacy-replay-02` 退出 0，N、Virtualization、Ultra、Mutation 再各通过 23/23，四个制品与首次运行逐项 SHA-256 相同。

## 旧 VM 与原生转出

同一 CLI 上的只读构造器观察以输入和输出 SHA-256 对账。三个未注册项目均各构造一个 Classic 主 VM（ID 1），三个标准部署项目均各构造十个 Advanced 主 VM（ID 1–10）。六个观察过程的输出各与普通 CLI 输出字节一致。构造事件和重放命令按模式归档至 `tmp/regionvm/m02-legacy-construction/`。对用户函数，Virtualization 编译到旧 VM，Ultra 先变异再进旧 VM，Mutation 采用原生变异。Mutation 的主 VM 构造也覆盖产物运行时所需用途。实际业务命中的 VM 实例全集、完整 VM 指令覆盖及其他原生转出位置尚未测得。

N 和标准部署三个模式的两个有数据保护页用例各采集三次。每个样本均产生一次已恢复的读取故障，现场为 `rep movsb`。下面是首轮的 `frame-guard-capacity` 实测现场。Virtualization 和 Ultra 的现场位于已发布 PE 的可执行 `.vmp0`，印证选中 `write_frame` 后老后端仍通过原生 `rep movsb` 执行这一读操作。Mutation 现场为原生变异路径。

| 模式 | 装载基址 | 现场 PC | RVA | 节 |
| --- | --- | --- | --- | --- |
| N | `0x7ff6e0300000` | `0x7ff6e03019af` | `0x19af` | `.text` |
| Virtualization | `0x7ff751c20000` | `0x7ff751f9fa33` | `0x37fa33` | `.vmp0` |
| Ultra | `0x7ff63d810000` | `0x7ff63dba1dd7` | `0x391dd7` | `.vmp0` |
| Mutation | `0x7ff6ccca0000` | `0x7ff6cd00634d` | `0x36634d` | `.vmp0` |

## 来源、制品与回归

| 记录或制品 | SHA-256 |
| --- | --- |
| `cases.json` | `b0491f87653772244923813c3f246623a75a055990b336b91aeb8297c5bab871` |
| `native.cpp` | `7d82d78ef4f5f25eaca6e08d1b1aff321598afd838556177cdcf3f40665d7596` |
| 两次 Release 实测使用的首版 `run_baseline.py` | `5b876e0dc7da4ddda9c9e4ab277c78b62a51e7ef6d5ad6378dd741cc268ab868` |
| `baseline-native.exe` | `285d6eeec602358a725fda33fc57e7252190128dc42698c9a51f4f2bca94716a` |
| `baseline-native.map` | `3fbbca82bd44742ac561f56b1b2cb524fd5944c2ec9902ace0197088f2469540` |
| `standard-deployment-virtualization.exe` | `0a67460fae29a07efcb9922188863c8643185a0c15aea7e347da1f4d42a99794` |
| `standard-deployment-ultra.exe` | `a98d4a2f194dfc375fb9f25a8d390165337af05f61975396bf4d2a6f744624a2` |
| `standard-deployment-mutation.exe` | `c248d710c5d66f2b1330ef5eb2b424b031611ae1f57575bacdd86675fb0951a1` |
| `unregistered-virtualization.exe` | `debfb61d1e91adbb8c1cf22cf751621fb899b07d2e4854948e29b69fd794bf27` |
| `unregistered-ultra.exe` | `b03d867455a0c3bc0bee354302d42a1b1b7120ad57336a09c70b7a302a4c19a7` |
| `unregistered-mutation.exe` | `859f8bfde1204652188a8e61a9518b377cf62870fb781a2c6a1d7c820979efd1` |
| `m02-legacy-01/legacy-baseline.json` | `308ab55a8079a02656ed59052d85a1e5985370005240f9aaaccda44a920f489c` |
| `m02-legacy-01/evidence.json` | `1b6b6c465ebae2cb852bf9ffe1fd55361cf4ff20ac93eee581d90b4f9e9bb1ec` |
| `m02-legacy-01/coverage.json` | `782ce2f787f29ce44e35229adf361fe725133fbd20895523d85a3485efb7c92c` |
| `m02-legacy-01/security-report.json` | `42d62af5d55af6b7a303997596cb2c3a865124dc4eb5221f1ba565a912d49d00` |
| `m02-legacy-replay-02/legacy-baseline.json` | `0fbcb88c6b658a1767deb0f3662a6a4f9777ad3da12d4c6217093c119431f595` |

原始制品和逐用例 JSON 归档于 `tmp/regionvm/m02-legacy-01/`。同批 `evidence.json`、`coverage.json` 关联 CLI、制品、CDB 与行为复核，`security-report.json` 登记独立强度 `not_run`。正向重放原始记录为 `tmp/regionvm/m02-legacy-replay-02/legacy-baseline.json`。两份 `legacy-baseline.json` 均保存实际绝对命令、工作目录、时限、退出码、PE 大小与摘要、工具链、选择诊断和逐次观察。首次混合运行退出 1，原因是未注册配置中录得的无通知超时和通用加载器退出。以下形式可对每个模式重放实际 CLI 转换和业务启动，`<mode>` 替换为 `virtualization`、`ultra` 或 `mutation`，`<profile>` 替换为对应部署标签，调用工作目录为首次测量目录。单次复查同一未注册输入时，用 5 秒限时观察通知。

```powershell
& $RegionVmCon baseline-native.exe "<profile>-<mode>.exe" -pf "<profile>-<mode>.vmp"
& ".\<profile>-<mode>.exe" shipping 0 1 0
& ".\<profile>-<mode>.exe" frame 1 0 255 1 254 16 32 64 128
```

M0.1 标准 `build.bat -Target Test` 同一基线的 `CoreTest.OpenAndCompile`、`PEFileTest.Compile_x64` 及 Python CLI 5 项均通过，标准 Test 入口退出 0。独立部署同哈希 CLI 的五项套件再次通过并退出 0。证据运行 ID 为 `20261203T111636Z-m0.1-windows-release-x64-dd40a83`，详见其 `windows-build-test.log` 第 145–146、276–277、376–380 行和 `windows-console-deployed-tests.log`。

这组样本支持同输入、同项目策略下的工程对照，已确认标准部署 V 和 U 两个候选都覆盖登记业务输出及观察点。主 B 所需的独立恢复率和强度资格待 M0.3。未注册 Classic 的共同业务执行分母为零。

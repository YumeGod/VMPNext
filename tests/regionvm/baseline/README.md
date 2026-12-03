# M0.2 公开工程开发集

`m0.2-engineering-v1` 冻结一个 Win64 控制台程序的四个工作负载及 23 个公开输入。输入、程序退出码、标准输出、标准错误和适用的首次保护页读取次数固定在 `cases.json`。这些预期值独立于受保护产物。测量记录同时保存样本表、原生源码、运行器、原生 PE、MAP、SDK 和每个保护产物的 SHA-256。

| 工作负载 | 输入合同和可观察结果 |
| --- | --- |
| 运费 | `shipping zone weight fuel` 接收 0–5 区、1–100 单位重量和 0–10 整数燃油费率。基础运费为 `120 + 31 × zone`，前 5 单位每单位 11，超出部分每单位 7。燃油费按运费小计乘百分比后向上取整。输出含燃油费的整数费用。 |
| 库存 | `stock initial capacity [delta ...]` 接收 0–1000 的初始库存与容量、最多 8 个 −1000–1000 的增减量。初始库存须在容量内。循环调用 `post_stock_change`，仅接纳让库存留在 0–capacity 区间的变更。输出最终库存及每条输入按序产生的库存事件，`+` 表示接纳，`!` 表示拒绝。 |
| 支付优惠 | `payment total tier` 接收 0–10000 的总额与 0–3 的等级。享受折扣的金额上限为 `1000 + 500 × tier`，费率为 `2 + tier` 个百分点，优惠向下取整。输出优惠和实付。有效计算使用通用 `VMProtectBegin` 标记，由项目选择 `CompilationType`。 |
| 字节帧 | `frame guard [byte ...]` 接收 0/1 保护页观察开关和至多 8 个 0–255 字节，输出一个长度字节及逐字节负载的十六进制。观察开启且负载非空时，测试源页首次读取必须产生一次真实保护页异常。观察记录包含实际异常地址、装载基址、RVA、可执行节及 `rep movsb` 现场标志。空负载的观察次数为零。 |

参数由十进制数字和可选前导负号组成。参数个数、整数格式或取值无效时，进程退出 2，标准错误输出 `invalid arguments`。逐用例的文本、换行和参数顺序以 JSON 为准。运行器单独提取帧现场记录，并比较业务标准错误。

## 重放

先以目标 Windows x64 配置构建 `VMProtectCon.exe` 和 `VMProtectSDK64`。从 x64 Visual Studio 开发者命令行执行下列命令。`--output` 指定新目录。每个 `--console` 绑定相应配置的真实 CLI 路径及其现有 SDK 环境。默认运行每条输入三次。独立验证 N 时使用 `--native-only`，报告范围为 `native_only`。

```powershell
python .\tests\regionvm\baseline\run_baseline.py `
  --configuration Debug --source-root . --output <new-evidence-directory> `
  --sdk-dir <build-directory-with-VMProtectSDK64-dll-and-lib> `
  --console unregistered <unregistered-VMProtectCon.exe> `
  --console standard-deployment <standard-deployment-VMProtectCon.exe> `
  --samples 3 --run-timeout 5
```

运行器构建一个 AMD64 PE32+ 和符号 MAP。`--configuration Debug` 使用 `cl.exe /Od /MTd /Z7 /D_DEBUG` 并保存 PDB，`--configuration Release` 使用 `cl.exe /O2 /MT`。N 直接执行所选配置的原生 PE。每个 CLI 用同一 PE 和同一组 MAP 及 SDK 选择生成 Virtualization、Ultra 与 Mutation 产物。项目显式请求 `cpMaximumProtection`（`Options=332744`）和 `VMOptions=0`。每臂的共同输入 SHA-256、项目文件、CLI 命令、退出码和选择诊断随证据保存。授权环境来自运行位置，注册横幅中的身份内容从记录中移除。

`legacy-baseline.json` 保存每个真实运行的业务输出、退出码、耗时、PE 摘要和帧保护页观察。耗时是进程启动到结束的墙钟时间，包含装载器和业务。每个工作负载另报正例数量及已通过数量。首个明确的启动许可拒绝、无业务输出的启动超时或通用加载器退出会结束该制品的后续抽样。每个剩余用例记 `not_run`，失败的样本和原因逐项保留。运行器可在终止自己的测试进程之后确认与该制品文件名及已识别通知匹配的残留提示。`0xDEADC0DE` 作为通用加载器退出单列，无明确通知的超时也单列。退出码 0 表示所选范围通过，1 表示实际检查失败，2 表示参数或样本登记无效，3 表示检测到启动许可通知且其余已执行检查通过。

VM 类型和主实例数依据固定提交 `core/core.cc` 的注册分支与 `core/intel.cc` 的 VM 创建规则登记。Mutation 对所选业务函数走原生变异，记录中的 VM 创建形态也适用于保护器生成的运行时。实际在运行中命中的 VM 实例编号及全业务指令级覆盖状态为未测。保护页现场只覆盖探测的读指令，现场观察与对应产物摘要一同保存。

这些用例供 M7.1 的跨版本候选比较、功能重放和现有编译器回归使用。每次扩充输入或改变业务预期时更新开发集版本。独立实验的样本承诺、主 B 冻结和隐藏判卷沿 M0.3 登记。

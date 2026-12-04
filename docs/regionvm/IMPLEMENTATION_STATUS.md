# RegionVM 实施状态

## 八组工作与原规格验收

原规格共 24 项，正式验收已完成 6 项，4 项进行中，1 项等待独立评估材料，13 项待正式验收。下表按交付内容归组，逐项状态和前置依赖见下方里程碑。

当前先按依赖开发第 3 至第 6 组。开发期间使用 Debug 构建，并针对当次修改核对直接受影响的行为。功能收齐后，第 7 组统一运行工程回归及四项机制的成品验收。第 8 组的保护强度由用户后续独立评估。

第 3 组的原始 PE 读取器现在能报告固定栈帧里的寄存器保存位置。主仓 x64 Debug 读取同一个 DLL，与原机器指令逐项核对了两种布局。普通 C 函数 `Settle` 在 72 字节的帧中用五条 PUSH 保存寄存器。`SavedLedger` 的两条 MOV 分别在分配栈空间前后写入，换算到分配后的 RSP，偏移为 48 和 32 字节。同一 DLL 的纯分配帧仍报告 40 字节，使用动态帧指针的函数保持未建模。异常跨越保存了寄存器的两层调用后能否恢复原值，仍待实现和实测。原输入、反汇编、七处保存指令的逐项对照及构建测量见 `tmp/regionvm/win64-unwind-registers-dev-05/input/`、`pe-frames-main.json` 和 `pe-registers-metrics.json`。

普通 C 调用方现在可以通过只读函数表选取外部 DLL 函数，把局部变量借给它，再读回修改后的值。回放器核对调用点、原 DLL 和 PDB、借用范围及被调方实际访存，再让原被调函数在同一块内存上执行。在 `ApplyPosting(0,5)` 中，原调用方忽略外部返回值。被调方把 5 写成 22，调用方在 `0x1028` 从同一个地址读回 22，最后返回 25。两个表项合计四组原生和回放返回均为 25、−3、20、24。缩窄借用范围、缺少借用声明、被调方另写全局变量的三个项目均在调用绑定处停止。普通严格 CLI 到达后端后返回 `backend-not-ready` 并保全已有 DLL。本批次目录为 `tmp/regionvm/win64-unwind-registers-dev-05/`。源文件、原 DLL 和正例工程在其中的 `external-borrow-input/`。逐次记录见 `external-borrow-main.jsonl`、`external-borrow-main.json`、`borrow-limits-main.json`、`strict-borrow-main/result.json` 和 `finite-borrow-metrics.json`。

| 工作组 | 原规格任务 | 已有结果与下一道验收 |
| --- | --- | --- |
| 1. 基线与旧产品对照 | M0.1、M0.2 | 已完成。固定了构建环境，用相同业务输入复跑了原生和旧后端产物。 |
| 2. 项目入口与选区 | M1.1、M1.2、M1.3、M2.1 | 已完成。配置、严格分派、CLI/Lua 和原始指令归属已用真实工程核对。 |
| 3. 源语义与等价验证 | M2.2、M2.3、M3.1、M3.2 | 进行中。指令语义和外调绑定的开发已收齐，编译器能从只读函数表确认多个调用目标。原 DLL 与源回放已对上两个线程更新同一计数器，以及外调借用栈局部、三层重入后写回原局部。普通直线整数代码现在能按原始 PE 核对标量读写、返回值，以及任一次访存首先失败时已提交的写入。仍有三处开发缺口：按原指令核对普通分支的两个去向，跨私有调用处理异常时从已解析的栈槽恢复非易失寄存器，以及把各段证明组合成覆盖整个区域的等价判定。 |
| 4. 区域重构与电路 | M4.1、M4.2 | 74 个基本块的区域已有四种不同分区。逐位和分组进位已在同一算术窗口各生成并运行 EXE、DLL。两种 DLL 上均观察到一处实际控制分支。两种全区域结构及各算术结果的完整使用路径仍待验收。 |
| 5. 双臂求值与私有内存 | M4.3 | 在映射的机器码上验证了双臂开关对照 12/12，也观察到两个索引均扫描 32 字节全容量。双臂 EXE 在两轮正式构建中都走到结构检查并被拒绝发布，另有两次双臂请求超时。私有扫描的两个格式均在后端被拒绝。两项仍缺成品执行证据。 |
| 6. EXE/DLL 集成与发布 | M5.1、M5.2、M6.1、M6.2 | 开发版注册 Debug 工具已从两种普通入口发布算术 EXE、DLL。针对固定算术样本的构建分别实测了逐位及分组进位。主仓 `fd7efb5` 已接入暂存 PE 校验，但没有代码给 `BuildContext::verify_max_profile` 设置最终结构验证器。普通严格请求到达该检查时会以 `unsupported-regionvm-structure-proof` 拒绝发布。 |
| 7. 成品回归与复现 | M6.3、M7.1、M7.2、M8.1 | 固定种子并发生成过相同的算术 EXE。另两个种子也已生成 EXE，72 次新增成品公开返回均正确。八候选随机转固定重放已在 EXE、DLL 请求中复现，两例均在发布前被严格拒绝。内部线程数、随机转固定的最终成品及全工程验收仍待验证。 |
| 8. 独立保护强度评估 | M0.3、M8.2、M8.3 | 由用户后续负责。此前演练过准备和收件流程，独立收件数为零，强度尚未实测。 |

主仓库提交 `b849b9b` 的 Windows x64 Debug 通过 136 项核心、23 项运行时和 15 项控制台用例。71 个原生输入的 672 项源语义对照一致。34 个业务用例分别用原生 EXE 和 DLL 执行，全部 68 次都与源参考执行一致。

**当前验收点**包括两种电路在最终文件中的完整使用路径，以及全区域重构、双臂求值和私有内存扫描的成品执行证据。四项机制的完整产品验收为 **0/4**，独立保护强度尚未实测。

第 3 组有一条待修的分支验证反例。在 `f2431a1` 上，原 DLL 的 `MakeTotals` 及其源回放均产生 `[12, 23, 40]`。对调源图在 `0x1011` 的两个后继并同步调换对应合流输入后，回放结果变成 `[10, 20, -30]`，当时的结构检查仍报告通过。M3.2 的原程序分支接线验收继续保持进行中。见 `tmp/regionvm/ordinary-win64-debug-semantics-01/source-branch-baseline.json`。

同一冻结版注册 Debug 控制台（SHA-256 前缀 `3168e609`）分别通过项目入口和输入文件加 `-pf` 生成了算术 EXE 与 DLL。主审从两个最终文件的公开入口复跑，3 个进位/溢出样本在两种格式上全部吻合。按各自运行 ID 核对发布回执、暂存散列、覆盖报告和最终文件后，读回的两份选取记录均为候选 6、逐位进位。EXE 为 37,336,064 字节，DLL 为 51,922,944 字节。原测量脚本从启动 CLI 计时到读回报告及首轮公开复跑结束，分别为 1,291.89 和 1,449.54 秒，未单独计编译耗时。

两份报告分别列出 78 和 87 个源阶段。逐项检查后，每个登记的活跃位均有对应记录，共 1,408 和 1,585 项。同一编译器对固定返回 7 的独立算术样本拒绝全部八个候选，旧输出得以保留。该次运行覆盖一个电路族及其公开业务结果。最终文件、原始回执、重跑输出和逐位清单在 `tmp/regionvm/ordinary-arithmetic-per-bit-publication-review/`。

同一对逐位进位成品另跑了 18 对公开输入，原始 EXE、原始 DLL、成品 EXE、成品 DLL 各执行 36 次，144 个结果均与独立整数计算吻合。12 对输入保持返回低 32 位相同，观察进位如何改变高 32 位。其余 6 对保持返回高 32 位相同，观察进位引起的有符号溢出如何改变低 32 位。这项测量只覆盖公开返回值，最终内部指令位置和直接读取的标志仍待验证。输入、实际结果和文件散列见 `tmp/regionvm/public-carry-pairs-review/evidence.json`。

对同一原始算术样本，专用注册 Debug 工具（SHA-256 前缀 `e4a392fb`）在项目入口和 `-pf` 入口选择已验证的 7 号分组进位候选，并分别发布 EXE 和 DLL。最终字节数分别为 39,277,056 和 39,048,192；从 CLI 启动至首次公开复跑结束合计 1,456.37 秒和 1,597.53 秒，这两项时间包括复跑。主审重新加载两份成品，6 个登记用例均吻合。另用 18 对输入，在两个原程序和两个分组成品上共核对 144 个公开返回值。产物、回执和结果见 `tmp/regionvm/fixture-grouped-arithmetic-publication-review/`、`tmp/regionvm/grouped-public-carry-pairs-review/`。

按原始文件与源指令逐项对账，两份 EXE 有两个相同的算术窗口，两份 DLL 也有两个，各窗口均有独立的逐位及分组发布记录。用同一专用 Debug 工具关闭测试选择，还实际生成并运行了选取 6 号的 EXE。对两种已发布的 DLL，逐条复核原始调试记录，在三个公开输入上读到原程序的进位与溢出标志，以及成品中消费溢出结果的一处条件跳转。逐位 DLL 的跳转地址为 RVA `0x12a124a`，分组 DLL 为 `0x12ae985`，两处读取的 AL 均依次为 1、0、0，对应 ZF 为 0、1、1。EXE 缺该位置的直接观察，所有结果的完整定义和使用路径仍未验齐。按窗口的清单、同工具对照和原始记录分别在 `tmp/regionvm/registered-two-carry-same-window-review/`、`tmp/regionvm/same-debug-tool-two-carry-exe-review/`、`tmp/regionvm/public-arithmetic-dll-guard-review-02/`。

同一开发版注册编译器也从普通入口处理了私有对象扫描工程。两种格式各完成 43 条原指令的源分析，每种列出 8 个候选。两次请求随后均返回 `backend-not-ready`，未选择候选、未发布新文件，旧输出内容和修改时间保持一致。逐请求报告位于 `tmp/regionvm/public-window-memory-per-bit-compiler-02/`。私有内存全扫描仍缺少最终 PE 执行证据。

同批次的双臂窗口工程保留了原始 EXE 和 DLL 的完整选区。两次普通 CLI 请求分别在 3,600.074 秒和 3,600.048 秒被观察程序终止，均未取得 CLI 自行退出的状态、构建报告或发布回执。两个旧目标的散列、字节数和修改时间均与启动前相同。每个目录各留下一个暂存文件，其长度和 SHA-256 与对应原始输入相同，未取得可执行双臂的新成品。两次超时未提供合流或业务效果是否正确的结论。进程结束前的观察和结束后的逐文件复核在同目录 `before-pure-window-deadline.json`、`files-and-receipts-reviewed.json`。

另两轮注册 Debug 全套工程测试均已跑过双臂 EXE 分项。两次使用相同的原始 EXE 和工程文件，工具分别为 `e17f4cc6` 和 `59e461b9`。两次均从 8 个候选中选出 6 号，区域报告各记录 53,033,062 字节原生代码、10 条已生成的转换。第一轮另定位到 19 号窗口仍需连接原程序的可见效果。两个暂存 PE 的散列分别以 `53f93573`、`426fd5eb` 开头，随后均因缺少完整结构证明被严格拒绝，原有目标与输入逐字节一致，正式产品散列与发布回执均为空。这里只记录已结束的 EXE 请求。证据见 `tmp/regionvm/ordinary-original-window-staging-review/evidence.json` 和 `second-cohort.json`。

固定算术样本的注册 Debug 工具 `e4a392fb` 已补齐四格实物对照。同一原始 EXE 和同一原始 DLL 在各自相同的两个窗口上分别选中 6 号逐位或 7 号分组候选。四份成品均有独立的发布回执。主审重新启动 EXE 或加载 DLL，先完成每份的 3 个登记用例，再对每份执行 18 对输入，144 次公开返回均与独立整数计算吻合。最新默认 DLL 的运行 ID 是 `98f6c3a633bd8567ba71622b132ea631`，文件为 51,913,728 字节，SHA-256 为 `ca29d6a9452051f3b8832206bf4f1305c0003af814b214b465dc37e5bf633474`。单独测得 CLI 用时 1,461.595 秒，首次三个用例用时 1.630 秒。计时脚本最初误判注册横幅，已按原始进程退出码 0、构建报告的注册状态和发布回执更正。四份成品、逐窗口核对、原始测量与主审公开复跑见 `tmp/regionvm/same-compiler-four-arithmetic-products/`。本次验证覆盖成品选取及公开结果，电路机制验收仍缺每个结果在最终指令中的定义和使用证据。

对上述默认 EXE 工程另启两个独立注册 CLI 进程，同时使用工程内的同一固定种子。两次用时分别为 1,349.898 和 1,344.681 秒，观察到的峰值工作集分别为 1,231,720,448 和 1,231,007,744 字节。两个进程各选中 6 号候选，生成 37,332,480 字节的相同 EXE（SHA-256 `fd6308bf7d7b9acc67f6183697a9346b0b1a8b9686a29938dceb3231a444843f`）。两个成品的三个公开用例均吻合。与先前同工具、同工程的串行构建比较，三次运行对八个候选逐项比较，原生摘要、窗口、进位电路等九个字段均相同，最终选取序号也相同，较早的最终 EXE 字节不同。三份构建覆盖报告的 `build_seed` 字段均为空，本次固定种子的依据为实跑工程文件。内部工作线程数未受控。命令、耗时与内存测量、原始报告及三次运行的逐项对照见 `tmp/regionvm/concurrent-fixed-public-arithmetic-01/`。

对已发布的两份算术成品，成品回归从各自的原程序字节核对参与运算的源窗口，再以同次构建回执和最终 PE 散列核对选取记录。两种格式各找到两个算术窗口，四处均只观察到逐位进位电路。另起进程执行两个成品的公开入口，6 次结果符合预期。重复登记同一文件没有增加覆盖数，对同一文件给出相互冲突的电路名称时，两条记录都失去证明效力。原始报告、独立运行和按窗口对账在 `tmp/regionvm/registered-arithmetic-same-window-review/`。

加入上述对账后，主仓库注册 Debug x64 的 `--phase unit` 用时 381.28 秒，退出 0。实际执行 Core 161 项、runtime 23 项、CLI 15 项。751 个原生用例的 12,052 项源参考对照均一致。主审按原始 XML 和散列重验 222 个夹具及 847 项求解结果。证据在 `tmp/regionvm/same-window-main-unit/`，独立复核在同级 `same-window-main-unit-command/independent-unit-review.json`。

构建侧现将实际取得的 32 字节根种子及取种模式写入私有覆盖报告。主审从普通 DLL 的导出函数验证了 7 个加 3 的边界输入。使用主仓注册 Debug x64 工具（SHA-256 前缀 `49214d7c`）先按随机模式编译，再以报告中的根值固定重跑，两个进程的八份完整候选记录及选取的 0 号候选均相同。两次编译分别用时 134.826 和 112.676 秒，随后均因原函数入口空间不足而退出 1，旧 DLL 字节和修改时间保持一致。另一个含 `BSR` 的普通 DLL 在取种之前被拒，两项种子字段均为空。主仓正式 Debug 单元入口退出 0，用时 335.04 秒，核心 163 项、运行时 23 项、控制台 15 项。独立复核 238 份夹具文件和 847 项求解结果。原件、复跑与拒绝证据在 `tmp/regionvm/acquired-seed-small-original/`、`tmp/regionvm/acquired-seed-main-small-replay/`、`tmp/regionvm/acquired-seed-main-early-rejection/`，当次构建在 `tmp/regionvm/acquired-seed-main-unit/`。

同一公开算术 EXE 工程只替换固定种子，经过同一注册 Debug 工具 `e4a392fb` 的默认选取，两次均从 8 个候选选中 6 号逐位进位并发布。种子首字节 `39` 的成品为 37,223,936 字节，单独 CLI 用时 1,496.545 秒，首次独立复跑的 36 次公开调用共 27.356 秒。首字节 `a7` 的成品为 37,194,240 字节，CLI 用时 1,400.192 秒，同组调用共 26.836 秒。每轮还在原始 EXE 和既有种子 `56` 的成品执行相同输入，合计 216 次，与独立整数计算全部吻合。按两份发布回执重验实物散列。对比 `56` 的选中候选，两个新种子的窗口成员、5 个转换位置、源边和电路家族都相同。报告里的入口布局编号分别有 3 处与 2 处变化，目标布局分别有 5 处与 3 处变化。最终运行中各个逻辑槽的对应关系仍待观测。对 `39` 进程取得的工作集峰值观察为 1,229,606,912 字节，对 `a7` 未取得内存峰值。详见 `tmp/regionvm/public-arithmetic-alternate-fixed-seeds/alternate-a/independent-product-review.json`、`alternate-b/independent-product-review.json` 和同目录的构建记录。

Windows 普通工程入口现在从编译进程取得操作系统记录的峰值工作集，写入可选字段 `peak_working_set_bytes`。获取失败时记录空值。主审在同一进程上用另一项 Windows 查询核对了三个真实注册请求的 16,834,560、43,094,016 和 41,140,224 字节，各自均由 CLI 正常返回严格拒绝码 1，旧输出得以保全。另一次到达观察时限时读到 7,983,104 字节，该请求的自行退出状态仍为空。旧归档中的 `a7` 算术成品没有内存字段，重新以发布回执核验字节并执行三个公开输入，返回值均匹配，实跑时间分别为 1,088.754、755.739、744.459 毫秒。实测见 `tmp/regionvm/normal-cli-peak-main-check/evidence.json` 与 `archived-arithmetic/public-replay.json`。

另一份注册 Debug 算术 EXE 工程从随机模式的私有覆盖报告取得实际 32 字节种子，转为固定模式运行。主审核过两个原项目只在种子字段有别，两份候选计划仅剔除各自运行编号便逐项相同，包括 8 份候选及所选的 6 号。两次均完成暂存检查，随后以 `unsupported-regionvm-structure-proof` 拒绝发布。复跑程序最初将节打包的实测结果也列入策略相等断言，因而未写出初次汇总。保留原记录逐项核验，配置的策略字段相同，5 条节记录的实测长度或位置有差异，两份暂存 PE 散列也有差异，两个旧目标均与原始输入逐字节相同。此组证据见 `tmp/regionvm/strict-arithmetic-random-fixed-main-review/evidence.json`。

此前重建 `bin/64/Debug` 会覆盖旧测试报告引用的工具。标准 Test 现在保留当次 CLI、两份测试程序和 SDK 的副本、相对路径、长度及 SHA-256。后续产品请求从核过散列的副本执行，注册配置只随临时执行目录使用。旧版报告仍可复读 XML、夹具和日志，其未保存的工具身份标为 `not_run`。包含六条符号扩展指令的主仓库注册 Debug 回归用时 393.37 秒，退出 0。实际执行 Core 162、runtime 23、CLI 15 项，独立复核了四份工具、222 个夹具和 847 项求解结果。证据在 `tmp/regionvm/archived-tools-main-unit/`。

使用本次归档的注册 CLI 重新处理一份缺少回调证明的工程，程序给出预期拒绝，旧输出保持完整。另取一份真实 Debug SDK 单独替换部署副本，CLI 仍能启动并打印用法，验收器正确报告 SDK 与标准 Test 不同。两项复验的实际命令和散列在 `tmp/regionvm/archived-tools-main-sdk-control/`。归档回归和两项工程复验均未产生独立保护强度数据。

前一版工程验收入口 `python tests/regionvm/run.py --phase unit` 已在主仓库以 Debug x64 运行，耗时 363.08 秒，退出 0。标准 Test 执行核心 158 项、运行时 23 项、控制台 15 项。按清单独立复核了 222 个夹具文件和 847 项固定求解查询。测试 XML 中另有一个禁用的辅助用例，计数按实际执行数。证据目录为 `tmp/regionvm/signed-division-registered-unit/`。

同次注册控制台分别拒绝畸形项目、畸形脚本和含未解析成员的双区域请求，三次都保留了旧输出。最后一个请求的两个成员均在报告里。实跑产品 GTest 过滤器时，其进程退出 0、匹配和执行均为 0，验收器据此给出失败。另行部署控制台时，冻结的标准 Test 文件散列与部署文件吻合才通过；替换为另一份散列的对照失败。这些记录在 `tmp/regionvm/m63-main-unit-review/`。单元阶段的独立保护强度报告保持 `not_run`。

同一版验收脚本在独立检出执行 `--phase all`。调试运行对每个产品请求观察 12 秒，共登记 23 个请求，其中 9 个按预期拒绝、10 个正例失败、4 个观察超时。完整入口退出 1，未授予任何机制产品通过。该次部署文件与同次标准 Test 的控制台散列相同。命令及报告摘要保存在 `tmp/regionvm/m63-main-unit-review/independent-all/`。默认产品观察时间仍为每个请求 3,600 秒。

本次主仓库 x64 Debug 通过 143 个核心、23 个运行时、15 个控制台用例。71 个原生输入共核对 672 项观察，业务 EXE/DLL 共 68/68，私有对象访问 64/64，源语义求解 39/39。实际命令和日志散列在 `tmp/regionvm/packed-region-main-debug/commands.json`。

通过相同 50 份源码文件的独立 Debug 构建，对原样的两个公开多输出电路工程运行注册控制台。EXE 用时 872.42 秒，DLL 用时 855.75 秒。两者均按默认保护策略生成并验证了暂存 PE，随后在 `structure-verification` 返回 `unsupported-regionvm-structure-proof`。两份旧输出的散列和修改时间一致，均无发布回执及遗留暂存文件。暂存文件散列、各成员实际地址、构建耗时和原始报告在 `tmp/regionvm/packed-region-main-debug/frozen-debug-transactions/`。第五版工程样品与原程序、默认打包样品的实际体积、三轮业务耗时在 `tmp/regionvm/business-default-pack-control/trial-05-costs/`。

同一源码的主仓库控制台随后重做这两个工程，EXE 和 DLL 分别用时 931.83 秒和 872.91 秒，均在结构检查严格拒绝。对同一格式和固定种子，两次独立构建各 8 个候选的原生散列、窗口图、证明记录和选取结果逐项一致。EXE 选中第 6 号逐位进位候选，DLL 选中第 7 号分组进位候选。独立构建目录还完成了全套 20 次注册 CLI 请求。14 个要求出产品的请求中，4 个验证了暂存文件后因缺少结构证明停止，10 个因后端尚未接通所需的控制或效果停止。6 个有意错误的请求均命中预期拒绝原因。所有旧输出均保全。完整记录在 `tmp/regionvm/packed-region-main-debug/evidence.json`，候选复现在同目录 `fixed-seed-candidates.json`。

对尚在开发的结构检查另保留两个负例。两个原始导出分别返回 `ECX & 0` 和 `ECX & 1`。每个导出用真实 CPU 跑 8,192 个输入，前者只返回 0，后者只返回 0 或 1。早期检查把完整 RCX 的 1,025 种取值记入了每个样本的 7 个阶段，超过了实际影响返回值的位数。两个样本的整体结构检查都未通过，这些阶段也不计入结构证明。原始代码、现场观察与逐阶段结果在 `tmp/regionvm/frame-value-livebits-negative/evidence.json`。

第一版位掩码修复把上述两例的错误计数都降至零。第三例将同一输入异或两次后固定返回 7，4,096 个实际输入均符合这一结果；该版仍误计了 28 个阶段中的 19 个。这个版本的结构判定没有纳入主仓库的严格发布条件。对照轨迹与编译器散列在 `tmp/regionvm/frame-value-livebits-negative/bit-mask-review/evidence.json`。

源语义测试另覆盖条件分支、置位、条件搬移以及不同位宽的移位和旋转。初版对 672 个窄位宽旋转用例报不支持，首次修复后仍有 224 个高八位寄存器用例报不支持。再次修复后，固定开发版参考执行器与原样的两个样本 DLL 逐条重跑，5,120/5,120 和 2,560/2,560 次返回值及所有定义的算术标志均与实际 CPU 一致。此修复使用单独的开发版工具，其散列和逐次观察在 `tmp/regionvm/c01-rotate-repaired-ah/results/evidence.json`。

集成窄位宽旋转后，主仓库 Debug 通过 145 个核心、23 个运行时、15 个控制台用例。相同原始 DLL 的条件和移位两组分别通过 5,120/5,120 和 2,560/2,560。第三个 DLL 的 ADD、ADC、SUB、SBB、CMP、INC、DEC、NEG、AND、OR、XOR、TEST 涵盖 AL、AH、AX、EAX、RAX，各次检查整个 RAX 及所有应定义的算术标志，共通过 11,220/11,220。另用主仓库的核心库从原始指令生成 6 份 Win64 机器码，在真实 CPU 执行到返回交接点，逐次读回结果与定义掩码，AL、AH、AX 的 ROL/ROR 共通过 672/672。构建、输入、工具散列及各项原始记录见 `tmp/regionvm/rotate-primitives-main-debug/evidence.json`。

同一核心库随后对全部 165 个导出分别生成机器码并执行。在返回交接点逐条读回完整 RAX、有效位、算术标志及其定义掩码，18,900/18,900 次与真实 CPU 原程序及参考执行相符。每份生成代码的散列、体积、生成和执行总耗时以及逐次比较见 `tmp/regionvm/rotate-primitives-main-debug/native-matrix/evidence.json`。

C01 的内存移位和旋转已接入正常的 Debug 源指令分析。五种运算覆盖 8、16、32、64 位。516 次真实 CPU 执行平均分布于可写页、只读页和禁止访问的页。可写页中有 55 例的有效计数为零，Windows WriteWatch 仍观察到写入。其余两类页面各有 172 例在原指令处报告写访问故障，保留原字节。主仓库正式 Test 和 Console 分别用时 339.49 秒和 0.81 秒，均退出 0。原生夹具共 587 例，源参考核对 9,444 项，未发现差异。727 项固定求解查询均得到预期结果，含这批夹具的故障路径及故意改错的对照。

使用同次构建的已注册 Debug 控制台读取同一份原始 DLL，601 条源指令对应的结构对账通过 472 项检查，其中 264 项涉及新指令位置。严格请求在后端报告 `backend-not-ready`，保留旧输出。该轮证明原指令和参考执行的内存语义，完整产品的对应机器码执行仍待取得。主仓库和独立检出的命令、原始 DLL、源指令报告、CPU 观察和参考结果分别在 `tmp/regionvm/memory-shift-main-debug/evidence.json` 和 `tmp/regionvm/memory-shifts-code-review/evidence.json`。

C01 的有符号整数除法已接入源指令分析及参考执行。来自原始 DLL 的 164 次 Windows 执行中，104 次返回正常，8 次除零，40 次商溢出，12 次在读取除数时出错。独立复核逐例核对双宽被除数、正常返回的完整 RAX/RDX、故障前后输出缓冲区及内存访问顺序。8 位除法另用整数算术穷举，每种符号模式各 16,777,216 组输入，核对能否完成以及成功时的商和余数。

本次标准 Debug 回归包含 751 个原生用例、11,932 项源参考检查和 847 项求解查询。注册控制台对同一 DLL 的 713 条源指令完成 564 项结构检查，其中 92 项涉及有符号除法。严格产品请求保留原输出并返回 `backend-not-ready`。这一版的源参考记录将除零和溢出统一记为 `divide`，故障现场只独立对比了源 RAX；两种 Windows 异常子类和源 RDX 的直接对照另行验收。原始数据、命令和位宽分布见 `tmp/regionvm/signed-divide-main-debug/evidence.json`。

后续参考执行器按实际执行的除法操作数区分除零和商溢出。显式请求详细记录时，8 个除零、40 个商溢出、12 个读故障与 Windows 的原始状态逐项吻合，60 个故障现场的完整 RDX 及其定义掩码也均相符。已知除数为零时，即使被除数含未确定位仍能判定故障；当未确定位确实会改变能否完成时，结果记录为未定义。原有默认回放的 751 行输出逐字节复验一致。交换异常类型、将读故障改报除零、篡改 RDX 值或定义掩码的五个反例均被检出。两份 Debug 标准测试和独立数据核对见 `tmp/regionvm/division-fault-subtypes-main-debug/evidence.json`。

原样 MSVC Debug DLL 中的普通 C 函数 `Ratio32`、`Ratio64` 曾分别停在除法前的 `CDQ` 和 `CQO`。加入六条符号扩展指令后，主仓库 Debug 源参考可完整执行两个函数，同一 DLL 的 14 次返回均与 Windows 执行相符。另对六条指令各取 8 组输入，在真实 CPU 和源参考上逐次比对完整 RAX、RDX 和指令前后的标志。48 次全部吻合，核心测试另覆盖 24 组符号位已知或未定义的组合。最初的失败、原始 DLL 与 MAP 在 `tmp/regionvm/compiled-signed-divide-original-map/`，本次原生输入和复跑结果在 `tmp/regionvm/compiled-division-sign-extension-main/`。本项度量源程序和参考执行器的算术行为。

对同一 DLL 的两个公开函数，另按固定位宽和种子各取 512 组正常输入，涵盖正负组合、最大值、最小值和有余数的结果。主仓库重新调用原始 DLL 和当次 Debug 参考工具，1,024 个返回值均与精确整数除法吻合。两份参考构建在同一输入下还逐字节输出相同的记录。逐例数据见同目录 `range-review/`。这组输入未触发除零及商溢出。

随后从已经归档的主仓库注册 Debug CLI 分别编译这两个普通项目。源报告中的 `CDQ`、`CQO` 和两处 `IDIV` 在原始 DLL 的地址、偏移及机器字节逐项吻合，两份源分析及提升均完成。严格后端分别在 0.59 和 0.60 秒后以 `backend-not-ready` 退出 1，均保留旧输出字节和时间，无发布回执。命令、各自的源报告及原件散列在同目录 `registered-cli/`。

普通 MSVC Debug DLL 的无符号乘法及最高有效位另用同一原件核对。64 位乘法取积的高 64 位，64 对输入的 Windows 返回值、源参考结果与整数计算全部吻合。注册 Debug CLI 读完该函数的 13 条指令，在后端给出 `backend-not-ready`。原始 32 位和 64 位扫描函数的 65 和 129 个公开输入均与预期一致。对这两个函数，源执行器和严格 CLI 分别在同一条 `BSR`（RVA `0x1408`、`0x13c9`）报告 `unsupported-source-lift`。三个严格请求均退出 1，旧 DLL 散列、修改时间保持一致。命名的 MAP 和导出符号同时存在时，源回放工具按名称选择遇到歧义，复验改用相同 PE 字节的独立副本并仅按导出名选择。逐例记录及实际命令在 `tmp/regionvm/msvc-unsigned-functions-normal-debug/`。

随后在主仓补上 `BSR` 源语义，重新调用同一原始 DLL。194 个最高有效位用例与 64 个乘法用例的 Windows 返回值、源参考结果和独立整数计算全部吻合。另对 16、32、64 位操作数核对了 12 次寄存器和标志观察，用 4 个可观察返回确认零输入时保留目的寄存器低 32 位。内存读故障在原 RVA `0x1026` 报出，基于未定义进位标志作决定的样例被拒。三份原项目从注册 Debug CLI 进入后均读完 13/13 条指令，在后端退出 1 并保全旧 DLL。主审首次验证误用了缺少低位观测导出名的旧探针，随后按对照记录的散列选取正确探针复跑。原始结果在 `tmp/regionvm/bsr-preserved-original-main-native-02/` 和 `tmp/regionvm/bsr-preserved-main-ordinary/`。零输入时的寄存器语义与跨处理器标志约束见 [Intel 手册 BSR 页](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=809) 和 [AMD64 卷三 BSR 页](https://docs.amd.com/api/khub/documents/j44LvPXzuuXgM0WyHKQfeQ/content#page=160)。

上述三个普通请求共用正式 Debug 单元入口归档的注册控制台（SHA-256 前缀 `bce9ec90`）。这次主仓构建和回归用时 370.980 秒，退出 0，核心 164 项、运行时 23 项、控制台 15 项通过。主审逐项核验 238 份夹具文件和 871 项求解记录。见 `tmp/regionvm/preserved-bsr-main-unit-command/independent-unit-review.json`。

C02 的普通业务 EXE、DLL 和各自的 MAP 在加入递归测试前后逐字节一致。单独的 Debug 观测程序从两个调用位置进入，取四个算术初值和 0、1、2、4、6 五种深度，每种文件有 40 组调用路径。逐层选取观察位置后，每种文件得到 184 次 CPU 与源参考对照。两种格式合计 368 次，逐项核对了调用压入、返回读出的槽位、恢复后的栈指针、调用点对应的返回位置及各层保存值和结果。主审还重新调用两个公开观测入口各 10 次，直接核对实际返回、该层保存的输入及运算结果。这批观测覆盖五种深度和测试程序。受保护文件中的调用路径仍待验证。

主仓随后将原业务 EXE 和 DLL 中的 `FixtureControlRecursive` 接入正式证明入口。两份原件的 MAP、展开表、整段 28 字节机器码和前端给出的十条指令逐项吻合。对任意已定义的 32 位初值和深度，在栈连续可读写、空间足够、原代码与栈分离且正常返回的条件下，返回值等于初值加八倍深度再取低 32 位，每层调用返回到自己的续点，外层返回槽得以保留。主审以固定 Z3 重跑全部 24 项检查，各前提都可满足。两份原件共 14 项正常推导没有反例，另 10 项故意改错加数、深度变化、返回槽、续点或退出条件时均产生可重放反例。独立 Debug 重链的同一函数与两份原件的机器码及展开字节一致，公开调用 60 次，六个初值、十个深度，最大深度 4,096。又用十份反例的输入核对了原函数在 CPU 上的返回值。归纳证明覆盖该原函数的正常路径。主仓 Debug 单元入口用时 377.41 秒，核心 163、运行时 23、控制台 15 项，固定求解查询合计 871 项。证据在 `tmp/regionvm/original-recursion-proof-main-unit/standard-test/fixtures/proof/`、`tmp/regionvm/original-recursion-proof-main-unit-command/` 和 `tmp/regionvm/recursion-linked-worker-independent/`。

普通 EXE 和 DLL 中的主入口 `FixtureControl` 现已用各自的机器码、原地址、控制边和前端状态连接证明循环行为。每种格式含 71 条原始指令、123 条边和 1,975 个合流状态值。在栈和代码满足已记录的正常 Win64 调用条件时，对任意已定义的 32 位输入，计数为零就直接返回，选择提前结束时只做一轮，其余每次回到循环头都会将计数减一。结果按该函数的整数递推计算，两处调用各回到对应续点。主审用固定求解器重跑 18 项，每项前提均可满足。14 项正常推导均无反例，另 4 项在分别改错计数守卫或寄存器交换后得到反例，并在两份原件上复核对应返回。另对普通及替代入口各取 8 种策略、4 对初值和多种计数，两格式合计 832 次公开调用与独立模型一致。替代入口的这组结果属于有限实跑。主仓 Debug 单元入口退出 0，耗时 380.983 秒。核心 164 项、运行时 23 项、控制台 15 项通过。主审核验 238 份夹具与 889 项求解结果。证据在 `tmp/regionvm/original-control-loop-main-unit/standard-test/fixtures/proof/`、`tmp/regionvm/original-control-loop-main-unit-command/independent-loop-review/` 及 `tmp/regionvm/original-control-loop-main-native/`。

现已将同一原始 EXE、DLL 的第二个公开入口 `FixtureControlAlternate` 纳入同一份证明。这个叶函数先分别将两个输入与 2 和 4 做异或，再直接跳到第一个公开入口。每种格式的正式源图包含 74 条原指令、127 条边和 2,075 个合流状态值。主审在当次 Debug 归档上重跑 22 项求解，16 项正常推导前提可满足且未发现反例，6 项故意接错输入或控制条件均得到反例。六份反例的原样公开返回均在 EXE 和 DLL 上复核，误将替代入口跳转到主入口第二条指令的两处变体也都被拒绝。主仓 Debug 单元入口用时 365.373 秒，核心 164 项、运行时 23 项、控制台 15 项通过。归档含 238 份夹具与 893 项求解记录。证据在 `tmp/regionvm/original-control-dual-main-unit/standard-test/fixtures/proof/` 与 `tmp/regionvm/original-control-dual-main-unit-command/independent-loop-review/`。

第 2 版业务清单把观测程序、原样业务文件及编译记录关联起来，旧归档仍可从正常入口重放 68 项已有业务，并把当时没有记录的递归观察标为 `not_run`。四种改错的新版归档都被拒绝，包括缺失观测记录、缺失对应构建、单独降级清单及替换 DLL 身份。真实归档兼容对照在 `tmp/regionvm/legacy-c02-regression-probe-v2-with-sdk/`。主仓库逐例原始数据、独立复跑和差错检查在 `tmp/regionvm/fixed-recursion-frame-main-replay/`。

本次主仓库注册 Debug x64 的 `--phase unit` 用时 381.61 秒，退出 0。Core 162 项、runtime 23 项、CLI 15 项均执行通过。751 个原生用例的 12,052 项源参考检查未见差异。本次标准 Test 直接执行了 368 项调用帧对照，主审按 SHA-256 复核 238 个夹具文件、847 项求解结果及两份 GTest XML。记录在 `tmp/regionvm/call-frames-main-unit/` 及同级 `call-frames-main-unit-command/`。

集成开发版已从该函数的原入口跳入新机器码，再从真实返回指令退出。调试器在两个文件上分别观察到 3 组输入的完整路径和返回值。修复入口参数在栈中滞留后，同一位置的三个栈槽在全部 6 次执行中均已清零。整个函数内部所有机器指令位置的明文投影仍待核对。记录见 `tmp/regionvm/host-circuit-engineering-clean/evidence.json`。

第五版工程样品已经在同一对 EXE 和 DLL 上同时通过三项检查。

- 34 个公开业务用例每种文件各跑一遍，共 68/68 次结果一致。每种文件的 3 例执行了此次替换的函数，另 31 例检查了同一文件的其他业务。
- 原代码中需要留在磁盘的入口仅占一页。逐页读取最终文件后，EXE 的 81 页和 DLL 的 64 页均只有这 1 页保留原位置的文件数据。早期版本分别多留了 80 页和 63 页。
- 两个最终 PE 的公开导入表都没有额外列出 `VirtualAlloc` 和 `VirtualFree`。原程序在区外也使用这两个函数。此前第四版虽然通过逐页检查，但仍在导入表公开了这两个名称。

原始记录保存在 `tmp/regionvm/business-default-pack-control/` 下的 `trial-05-*/public-business.json`、`registered-*/narrow-pages-trial-05.json` 和 `registered-*/protected-imports-trial-05.json`。对应 EXE 的 SHA-256 为 `31cc2702260054ae7890e2f66c27b23beb31310e0b83915b4359597fe2b68b5d`，DLL 为 `a8983186ed7d6b77254cbb3628e7cda2944f1722d37094d61c34012bfcad4c8f`。这两份文件由工程装配程序和真实的旧 PE 打包流程生成。正式 Debug 控制台发布仍单独验收。

对同一第五版 EXE 正常启动三个公开输入，Windows 采样分别在最终文件已核对的新机器码范围内记录到 21、22、23 个执行位置，三个返回值均正确。完整采样及模组基址在 `tmp/regionvm/business-default-pack-control/trial-05-exe/gate-check/context-sampling/observations.json`。入口和返回指令的连续轨迹仍单列。

随后对加入宿主指令映射的工程 EXE、DLL 重放全部 34 个公开样本，各通过 34/34，各有 3 次命中新代码。最终文件分别为 100,958,720 和 103,940,096 字节，分别核对了 353,554 和 356,223 个宿主指令位置。两个格式各 3 次在进入区域计算时观察到预先写入的固定栈槽、易失寄存器和临时区均已清除。DLL 的 9 个真实系统展开位置通过检查，EXE 另测了分配、释放资源失败后的现场。样本文件与重跑记录在 `tmp/regionvm/packed-host-lifetimes-review-02/evidence.json`。

双臂样本在同一原始分支和合流位置分别生成启用、禁用版本。对两个格式各测两种分支结果及一个连续四轮的循环。启用时两臂各自的机器指令都执行后才提交一次结果，禁用时只进入已选原臂。所有 12 次业务返回值和每次循环合流时的两个寄存器均与原始结果一致。证据含四份机器指令轨迹和对应输入散列，见 `tmp/regionvm/predication-mapped-pairs-03/evidence.json`。执行范围为从 EXE、DLL 生成并映射到测试进程的区域机器码。

主仓库按相同入口重编并运行。Debug Test、Console 分别用时 353.28 秒、0.84 秒，核心 147 项、运行时 23 项、控制台 15 项均通过。专用 Predication 目标用时 941.22 秒，两个格式各运行启用和禁用两种候选，共 12/12。验收器另从仓库登记的三组输入独立计算每次选边、合流和最终结果，再核对本次真实机器轨迹。清空或重复登记、漏掉原样本、篡改输入或删除必需的机器轨迹等 9 种对照均被拒绝。实测范围、命令和逐例记录在 `tmp/regionvm/predication-window-main-debug/evidence.json`。

第 6 组另保留一对由开发版注册控制台正常发布的算术样品。EXE、DLL 各自的发布回执与最终文件 SHA-256 一致，从公开入口独立重跑的 6 个业务结果均正确。这版结构检查曾把恒定结果误计为有效业务数据，因此只登记发布与执行流程。两份文件、回执和本次运行结果保存在 `tmp/regionvm/ordinary-arithmetic-publication-review/evidence.json`。后续检查器在原样 DLL 上已能识别固定返回 0、只保留最低位及固定返回 7 的三个负例，也能在 `(x+y)-x` 的入口识别真正影响返回值的 y。工程记录在 `tmp/regionvm/frame-value-livebits-negative/frozen-source-dependency-review/evidence.json`，整份产品的结构验收仍待完成。

第四个独立算术负例的返回值仅由输入的最低位决定。在同一原始 DLL 上用真实 CPU 执行 8,192 次，返回 6 和 7 各 4,096 次。上一版检查在 40 个阶段中错误计入了 31 个，最新开发版在同一文件上计入 0 个。原始输入输出和两份检查记录在 `tmp/regionvm/frame-value-livebits-negative/one-bit-return-review/evidence.json`。

<details>
<summary>展开规格编号、依赖和验收明细</summary>

整轮状态为 **In Progress**。基线提交为 `dd40a8303afbd73a60471ef6d604d68aa37b03eb`，源树为 `01a76359ee04f2f391082fd935a658ce75c0ba4d`。开始时 `main` 与本地 `origin/main` 一致，暂存区和已跟踪文件干净。唯一未跟踪文件为 `docs/regionvm/VMPNext_RegionVM_Implementation_Spec.md`。原件保留在原路径；指定名称下的规格是其逐字节副本。规格原始字节的 SHA-256 为 `cba9d2776097fce068f4ab2244d5ada99e998a4fd40fb27858a1aa6c886d0530`。

## 里程碑

| 阶段 | 状态 | 可核对结果与剩余条件 |
| --- | --- | --- |
| M0.1 基线环境 | Completed | 最初 Release x64 基线提交 `daa98b7`。依用户更新另以 Debug x64、指定的本地 INI 和同一基线源代码复跑。两配置分别记账。 |
| M0.2 旧产品基线 | Completed | Debug x64 同一原生 PE、四种公开业务、23 个用例。注册配置 N/V/U/M 均逐例验证；未注册拒绝、未知超时、未执行分别留档。六份旧后端 PE 的实际构造和普通 CLI 产物散列一致。 |
| M0.3 独立协议 | Blocked | M0.2 基线提交 `b947275`。公开样本、实验臂、校准和统计规则已登记；尚无独立分析者清单、隐藏样本承诺、独立判分端和用于选主 B 的独立实测。[协议草案](VALIDATION_PROTOCOL.json) |
| M1.1 项目配置往返 | Completed | 提交 `d72b81e`。Debug x64 已核验 Core 往返、模板、重复打开、接口表、错误输入及正常 CLI 三种入口。运行目录和适用范围见下文。 |
| M1.2 请求锁定与分派 | Completed | 提交 `672ad83`。Windows Debug 已实测来源合并、SDK 锁定、严格分派及暂存事务，三种 legacy 模式各通过 23 个业务用例。 |
| M1.3 CLI 与 Lua | Completed | 提交 `0a63eb6`。两个存活 Core 交替执行及嵌套异常、真实 CLI 暂存视图、最终钩子交接与构建报告均已按本阶段验证。正常生成的 RegionVM PE 仍由 M5 验收。 |
| M2.1 入口与所有权 | Completed | 真实 Debug CLI 已核对 EXE 和 DLL。9 个 DLL 工程的 257 项断言通过。运费及库存两份工程另核对 35 和 65 条所选指令。 |
| M2.2 指令与效果 | In Progress | 本项的源语义开发已收齐，待第 7 组统一复验。已有原生对照覆盖整数位宽与标志、访存、故障和原子更新。直接编码的 `LOCK SUB` 仍待单项原生复验。规格所列的旧 `IntelTest.Virtualization*` 算术、分支、栈和锁用例仅在非 Win64 配置编译，Debug x64 的结果未覆盖这些用例。 |
| M2.3 外调与回调绑定 | In Progress | 本项的调用绑定开发已收齐，待第 7 组在合入版本统一复验。固定和可变参数的调用、只读表中的多个目标及回调的重叠指针均有源级实证。历史提交 `2480f84` 的 Debug x64 已实际执行 `IntelTest.x86_ParseSDK`、`PEFileTest.Compile_DLL`。见 `tmp/regionvm/verified-committed-debug-replay/standard-test/core.xml`。 |
| M3.1–M3.2 语义验证 | In Progress | 标准源回放现在覆盖跨 DLL 的 C 回调、除零和调用方捕获。原 EXE 和 DLL 中的递归、计数循环的两个公开入口均在有效栈条件下完成归纳，包含两处私有调用续点、提前退出及各入口的参数变换。其他调用和效果合同、候选全区域等价仍待验收。 |
| M4.1–M4.3 区域生成 | Pending | 依赖 M3 全部语义门禁。两种进位电路已有同一源窗口的实际 EXE、DLL 及公开运行结果。各个算术结果的最终使用路径、两种全区域结构、双臂和私有扫描的完整成品证据仍待取得。 |
| M5.1–M5.2 PE 与公开入口 | Pending | 依赖 M4。固定算术样本已通过发布回执及成品公开入口复跑。所有要求的入口、最终权限、展开和其余业务场景待验证。 |
| M6.1–M6.3 策略与事务 | Pending | 依赖 M5。许可、发布故障、完整覆盖对账待验证。 |
| M7.1–M7.2 筛选与复现 | Pending | 依赖 M5、M6。不同固定种子的算术成品已实跑；随机转固定在两个严格请求中完全复现 8 份候选。真实区域结构的跨种子证据、不同内部线程数、随机转固定的最终成品及完整工程集仍待验收。 |
| M8.1 工程复跑 | Pending | 依赖 M0.1、M0.2 与 M1–M7。 |
| M8.2–M8.3 独立评估 | Pending | 依赖有效冻结协议、独立采集与判分。无实测保护强度结论。 |

## 需求、验收与证据

M3.1 的标准夹具能从 C 源文件构建调用方和外部 DLL，然后执行同一组输入。原生观察程序记录公开返回与除零的地址和异常码，并把异常交回 Windows 继续分派。主仓 Debug 的正常输入返回 142，除零输入在原 RVA `0x1023` 触发 `0xc0000094`，调用方捕获后返回 150，两项与源回放一致。非恒定过滤器在原生返回 17，回放标为未建模。单独把回放输入的除数从 4 改为 7 后，比较器在原返回指令 `0x10bb` 报出 142 与 136 的首个公开差异。原生未逐条观察清理代码。构建命令在 `tmp/regionvm/win64-unwind-registers-dev-05/standard-command.json`，当次清单、回放、故意改变输入的对照及复现命令在同目录的 `standard/source-exception/`。

| 需求 | 状态 | 所需验收与所属阶段 |
| --- | --- | --- |
| RVM-01 | In Progress | M1.1 项目配置已通过往返和拒绝测试。完整产品分派及 M6 策略待验证。 |
| RVM-02 | In Progress | M2.1 入口、闭包与边冲突已通过。C02、C07 和生成区域的实际控制流待验证。 |
| RVM-03 | In Progress | 已对照具名原生指令的位宽和标志定义。完整 C01 差分、定义位和活位证明待验证。 |
| RVM-04 | In Progress | 已对照源表示的访存顺序、局部别名、原子读写与故障；跨外调、语言处理器和最终产物仍待核验。 |
| RVM-05 | In Progress | 已检查局部双射、保护字的布局、版本、生命期和两臂选边，并在 Windows 实际执行生成的机器码。完整区域的跨边证明、最终 PE 及有限物理投影待验证。 |
| RVM-06 | In Progress | M2.1 已核对原程序分支、回边、私有调用及返回续点，生成代码的对应执行路径待验证。 |
| RVM-07 | In Progress | 已按跨块数据或分支条件构造候选。固定算术样本已生成两个电路族各自的 EXE 和 DLL，并执行了四个公开入口。两份全区域等价证明及所有真实算术输出在最终文件中的使用路径待验证。 |
| RVM-08 | Pending | M4/M5/M7/M8，双臂及合流的执行轨迹、单次效果提交，两个索引下含容量尾部的完整物理访问序列与逐字节结果。 |
| RVM-09 | In Progress | 两个真实跨 DLL 调用的原生结果已和源参考执行对照，包括回调访问共用内存。生成代码的递归、线程、ABI 和展开仍待实测。 |
| RVM-10 | Pending | M5/M6，许可、SDK、最终 PE 公开入口与策略覆盖。 |
| RVM-11 | In Progress | M7 已复核两个并发进程中的固定种子计划。私有覆盖报告已记录实际取得的根种子及其模式，一个普通 DLL 的随机转固定计划重放成功。两种模式的最终成品执行、内部线程数变化及 M8 陌生业务迁移待测。 |
| RVM-12 | In Progress | 重复声明及无法定位的成员均能对应到具体请求，保留已解析的前序成员。严格请求被拒时保全旧输出并记录原目标状态。暂存验证后的目标变化及重命名失败均有终态回执。所有成员在成品中的对应关系及完整发布故障矩阵仍待验收。 |
| RVM-13 | In Progress | M0/M8，已取得旧产品对照。冻结、独立采集和判分仍缺。 |
| RVM-14 | In Progress | M0–M8，本页登记各阶段、运行证据和缺口。 |

</details>

<details>
<summary>展开构建命令、实测数据和历史反例</summary>

## 当前配置与 Debug x64 基线

后续工程使用用户指定的 Debug x64 配置。正式构建入口的 `-Configuration Debug` 将 Core、Console 和 Test 都指向相同的配置，并选择 `debug/lib/ffi.lib`。脚本在执行 Debug 测试前把本地 `core/VMProtectLicense.ini` 放到实际 CLI 旁，默认部署目录为 `bin/win-x64-debug`。许可内容和横幅中的身份字段不写入报告。

用户明确指定 Debug 后，早期构建入口验证中还执行过一次省略 `-Configuration` 的兼容性命令，实际选中了 Release。该条运行在 M0.1 记录中标为 `historical_release_compatibility`。本页的 Debug 验收数字均来自显式传入 `-Configuration Debug` 的运行。

```powershell
.\build.bat -Configuration Debug -Target Core
.\build.bat -Configuration Debug -Target Console
.\build.bat -Configuration Debug -Target Test
```

独立基线检出执行最后一条命令时另传入原仓库的 `-LibffiDirectory`。本地配置在位的 Debug Test 用时 104.642 秒，退出 0，核心 65/65、运行时 23/23、CLI 5/5。适用范围与下文的 GTest 限制相同。核过 Debug CRT 导入及本地配置文件一致性。该检出的 CLI SHA-256 为 `8370274f8268cf58a8b83023c48d4fec102536061e41ccc463359013b1d24bac`。同一基线源代码在另一独立检出生成的 Debug CLI 为 `a06917bd7ecbc7d4c0db1ed10d48f3c3754e7f51b613e03a11cc94106303acbc`；M0.2 的注册与未注册对照均使用后一份实际文件。两套证据分别绑定自己的工具。

在主仓库单独执行 Debug Core 和默认 Console 部署，均退出 0，Console 对应的本地运行目录为 `tmp/regionvm/m0-debug-main-deploy/`。构建前后的源 INI 按字节比对一致。初始检查之后，Git 显示此跟踪文件相对基线已有修改；它保留在用户工作树，未纳入本次提交。

## M0.2 旧产品行为与公开工程集

当前 Debug 配置下，原生及三个用户配置的产品各 23/23 项通过，每项三次。逐例核对输出、退出码、适用的内存效果和真实读取现场。编译器运行中观察到未注册配置每次创建一个 Classic，用户指定的注册配置每次创建十个 Advanced。对未注册环境，完整运行观察到的业务用例通过数为 0；逐样本保留了系统拒绝、无通知超时和未运行结果。构建时间、进程运行时间和大小随对应 PE 记录。[Debug 实测与复跑](evidence/m0/legacy-baseline-debug.md) · [公开工程开发集](../../tests/regionvm/baseline/README.md) · [先前 Release 实测](evidence/m0/legacy-baseline.md)

Debug 构建入口提交为 `f870a19`。M0.1 的 Debug 三份报告与日志位于 `tmp/regionvm/20261203T114219Z-m0.1-windows-debug-x64-dd40a83/`。M0.2 的 Debug 制品及三份报告位于 `tmp/regionvm/m02-legacy-debug-01/`，逐制品构造观察在 `tmp/regionvm/m02-debug-construction/`，停止重复启动的独立复验在 `tmp/regionvm/m02-debug-startup-stop-check/`。主代理复核的配置、实际类构造、输出散列与原始业务对照，均以同次输入和相应制品匹配；编译期创建的 VM 实例数不代表每个业务用例运行时命中了全部实例。

## M0.1 的 Release x64 基线

从干净的独立检出执行以下命令，使用仓库已有的 x64 静态 libffi 依赖。测试入口退出 0，耗时 36.294 秒。核心 GTest 报告 65/65，运行时 GTest 23/23，CLI 5/5。部署入口退出 0，耗时 0.817 秒。另从部署目录的实际可执行文件复跑公开 CLI 套件，5/5，退出 0。

```powershell
$ffi = 'C:\Users\Yume\Desktop\VMPNext\.deps\libffi'
.\build.bat -Target Test -LibffiDirectory $ffi
$deploy = Join-Path $PWD 'bin\m0-console'
.\build.bat -Target Console -LibffiDirectory $ffi -DeployDirectory $deploy
python tests\console\test_console.py (Join-Path $deploy 'VMProtectCon.exe') -v
```

Windows 11 x64 25H2，构建 26200.9974。MSBuild 18.12.3.55912，v145，MSVC 14.52.37025，SDK 10.0.26100.0，libffi 3.8.2，Python 3.14.7。

| 当次构建产物 | 字节 | SHA-256 |
| --- | ---: | --- |
| VMProtectCon.exe | 11964928 | `9ddb5837d7f27ff03da8434f931c194cf6475931bb076385bd08d4b3f3c656fb` |
| unit-tests.exe | 16664576 | `56814ed2b1c0b58e4d68eee3685e6ce7fce6c0a0292af1710f2e8d4d109e8f26` |
| win_runtime.Tests.exe | 313344 | `d9ec0bae224c1455b14e34359b253563d7abec500d57d8ef75300f018f1607e0` |
| VMProtectSDK64.dll | 138240 | `df94b128b1d3ab7ce8e38853388e1f609f28f5d55643a6b58d721abfdc981480` |

完整记录位于 `tmp/regionvm/20261203T111636Z-m0.1-windows-release-x64-dd40a83/`。复核了命令日志、三个报告的关联字段和当前产物散列。工程证据 `evidence.json` 的 SHA-256 为 `b943c74d0bc31d678c3dc692fdcef37d9f5010706e289c8b1c12541e0871d8ad`。六项 Gate 中，功能实现对基线取证不适用；真实构建、已有功能回归、普通 CLI 集成、Windows 回归及证据已通过。当地运行目录保留逐项记录，以上摘要与 Git 一并保存。

`IntelTest.x86` 在读取指令语料前提前返回；该语料未执行。32 位 Windows 专用指令差分未编入 x64 测试。Linux 和 Intel macOS 宿主未取得，本次未运行其 `make test`。自定义 Console 部署显示未注册，另经构建脚本的默认部署得到同哈希 CLI，其原样 SDK 配置显示注册横幅。两者具体业务效果归 M0.2。

### 旧产品严格请求误报反例

对基线 CLI 的三次调用均退出 0。输入为仓库 `tests/fixtures/win64-app-msvc-amd64`（41,472 字节，SHA-256 `c0c5e1818b517b4578de3381bb72b22b016c64e58ea7ce23a0e064fc11ae415f`）。在隔离运行目录经位置参数传入声明 RegionVM 的空选区项目，再用 `fixture.exe output.exe -pf explicit-member.vmp` 形式传入声明 `entry` 区域和 `RVA="0x13ec"` 的项目，最后移除 RegionVM 声明作 legacy 对照。三者均显示 `[V] 1400013EC EntryPoint` 及 `Compilation completed`，生成的文件逐字节相同（1,664,512 字节，SHA-256 `f35e97a1bf97f4f701ae1ca247da46268687a5c57a25d1848aadad5b7088aa29`）。项目、日志和 PE 在 `tmp/regionvm/m0-strict-dd40a830/`。该结果是 RVM-12 在固定基线上的失败见证。

## 独立验收的当前边界

M0.2 的主代理复核记录保存在 `tmp/regionvm/m02-legacy-debug-01/review.json`。其中绑定原始取证时的状态和散列。可运行的 Debug 原生、Virtualization、Ultra 为独立实验提供工程输入。已登记工程集内相同覆盖下的主 B 决策规则：比较同预算下的独立重建率，实测同分时选择 Virtualization，另列 Ultra。当前两项重建率均未知，主 B 尚未选定。规则、四项消融、样本分层、预算和门槛见协议草案。

尚未取得独立方控制的至少 24 个隐藏工作负载、6 个业务域、至少 5 位独立分析者或小组、分配承诺和判卷资料。草案中这些字段保留为空，协议状态为 `not_frozen`。工程开发集的 23 个公开输入只用于工程验证。M8.2 与 M8.3 缺少实测，未报告恢复率、置信区间或保护强度。

从 `tests/regionvm/run.py --phase security --action prepare` 收取当前协议草案，程序退出 3，记录 22 项材料缺失，独立评估状态为 `not_run`。另从正常入口复跑两组公开对照，每组逐字节复核了本地候选压缩包中的 8 个文件。第一组核对了原生和旧后端的执行记录，以及四个算术成品与原件、工程和种子的对应关系。因为缺少各成品完整机制证据及正式封存材料，程序保留候选包并退出 3。第二组仅调换一个工程种子，程序定位到该成品并退出 2。这两组均未产生可发放的盲包。Python 回归 25/25。主仓正式 Debug 单元入口耗时 367.451 秒，核心 163 项、运行时 23 项、控制台 15 项通过，主审核对 238 份夹具文件及 871 项求解结果。证据见 `tmp/regionvm/prepare-main-draft-independent/`、`tmp/regionvm/prepare-main-task-origin-replays/`、`tmp/regionvm/protocol-preparation-main-unit-command/`。

普通入口 `--phase security --action collect` 现在按原运行编号追加收件步骤，登记提交、时间、环境与审计文件。主审在同一未冻结协议上先复现旧入口的 `action-not-implemented`，再用新入口收取一份 3,162 字节的公开样本清单。新入口记录实际文件散列，退出 3，四份原准备报告逐字节保持一致。另从正常入口提交 172 条明确标注为软件演练的惰性记录，演练退出 0；同样的 172 条记录改称独立提交，退出 3，独立接收 0 条。两个流程的强度评估状态均为 `not_run`。对同一尝试的幂等重放、并发、冲突、历史原件变动和批次授权的工程测试均已运行。当前本地保管凭据适配器核对冻结的保管身份、准备产物以及该批交接记录的来源；本次没有可实证的独立交接，也没有实测远端交接的身份。主仓库 Python 工程与收件测试 39/39。正式 Debug 单元入口耗时 332.634 秒，核心 164、运行时 23、控制台 15 项通过，主审核验 238 份夹具与 893 项求解记录。见 `tmp/regionvm/independent-collection-main/`、`tmp/regionvm/offline-collection-model-scope-main/independent-results.json` 和 `tmp/regionvm/offline-collection-and-resources-main-unit-command/`。

## M1.1 项目与严格请求

实现位于 `core/core.cc`、`core/regionvm_config.*`、`core/regionvm_project_xml.*` 和 `core/regionvm_interfaces.*`。在 Core 验证 XML 默认值及固定 seed、区域成员与接口表往返、模板隔离、未知项目数据保留、SaveAs 路径重基、失败后的状态和后续 Open。发现 TinyXML 在 Debug 对无法打开的存盘路径触发断言，已改为向调用方返回写入失败，并验证失败后仍可保存原工程。[Core 用例](../../tests/core/regionvm_config_tests.cc) · [接口表用例](../../tests/core/regionvm_interfaces_tests.cc) · [CLI 用例](../../tests/console/test_console.py)

主仓库最终执行上列 Debug Test 和 Console 命令，退出码均为 0，耗时分别为 97.330 秒和 0.827 秒。核心套件报告 74 项，运行时 23 项，CLI 10 项。既有 x86 语料及宿主限制同 M0.1。保留测试目录再次执行两组 RegionVM 专用 GTest，9/9，保存了 GTest XML、规范化项目和反例。首次主仓库集成时复制的源文件时间戳早于已有 `core.obj`，MSBuild 复用了旧对象，4 个配置测试失败。刷新输入后确认实际重新编译 `core.cc`。另在部署版发现包含未声明实体的严格工程误报 `backend-not-ready`，现已在解析配置时报告 `invalid-project-xml`。最终报告与日志在 `tmp/regionvm/m11-debug-final/`，两个修正前的运行在 `tmp/regionvm/m11-debug-main/` 和 `tmp/regionvm/m11-debug-main-fresh/`，实体反例在 `tmp/regionvm/m11-markup-probe/`。

实际部署的 Debug CLI 为 22,049,792 字节，SHA-256 为 `e14af5c621d2cd6cd96fbab82f3f823b09ff5c995a6b79216218cb552cacba28`。沿用 M0 的误报输入，以项目位置参数、显式 `-pf` 及自动关联工程分别对新目标和已有可执行文件调用，共 6/6 次退出 1 并报告 `backend-not-ready`。新路径仍不存在，原目标的字节与最后写入时间均一致，随后实跑输出 `shipping 131` 并退出 0。逐次记录在 `tmp/regionvm/m11-debug-final-public/review.json`。该组数据用于项目配置与拒绝验收；RegionVM 区域实产物数仍为 0。各项产品能力待验范围见[能力矩阵](CAPABILITIES.json)。

## M1.2 成员分派与输出事务

同一个 Core 打开严格工程失败后会保留本次失败，直到调用方显式 `Close` 或再次 `Open`。此前，项目 XML 截断或成员不存在时，随后两个 `Compile` 重载竟都能返回成功并执行调用方设入的脚本，`AnalyzeRegionVMSource` 会覆盖原诊断，`SaveAs` 也会在未写出工程时返回成功。修复后，两种编译调用、源分析、`Save` 和 `SaveAs` 均返回失败，原报告 ID、旧输出和已有另存工程得以保全。成功重开严格工程或合法的纯脚本工程也已核对。主仓注册 Debug CLI 对上述两种打开失败均退出 1，分别报告 `invalid-project-xml` 和 `unresolved-member`。修前反例、主仓定向结果和普通 CLI 记录在 `tmp/regionvm/strict-request-state-dev-01/`。

严格构建的 `coverage.json` 单独计数暂存 PE 布局。对同一份 `invoice.dll`，修前修后均因缺少最终结构证明退出 1，原目标字节一致，均无发布回执。旧报告把 1 个成员计入 `verified`。修复后 `staged_layout_verified` 为 1，`verified` 为空，保留已核对的入口和代码范围。只有最终结构验证通过的成员才计入 `verified`，文件实际发布仍需同次运行的 `publication.json`。前后报告见同目录 `ordinary-cli-comparison.json`。该项独立工作树的 Debug `-Target Test` 退出 1，有 1 个既有 XML 控制台用例先遇到未建模异常元数据，与期望的外调诊断不同。该差异已在改动前的 `45f3f16` 单独复现。第 7 组的统一回归仍待运行。

严格 Win64 编译保留 `backend-not-ready` 原因码，并在控制台和报告中指出第一个不支持的区域入口或源操作。主仓 Debug 的同步回调工程指向第二个入口 `0x1008`，结构体工程指向 `0x1062` 的 64 位读取。两次拒绝都保全旧输出。同一 Core 在拒绝后成功分析原工程时，先前的失败位置已清空。记录见 `tmp/regionvm/backend-source-diagnostic-dev-01/`。

`core/regionvm_selection.*` 在平台和资格筛选前取得原始选择，用实际映像、成员 RVA、Procedure、SDK 类型和 LockToKey 来源进行核对。严格请求经 Core、PE 克隆、IFile 和架构进入独立分支，架构钩子后的状态再次接受校验。区域成员发生删除、同址替换、类型或必要策略冲突时拒绝编译。`core/regionvm_transaction.*` 在正式目标所在目录取得暂存文件，校验通过后使用同一文件对象发布。现阶段的真实严格请求到达 `backend-not-ready` 即终止。[选择测试](../../tests/core/regionvm_selection_tests.cc) · [事务测试](../../tests/core/regionvm_transaction_tests.cc)

对同一函数用 MAP 和地址各写一个兼容 Procedure 的初次复核发现，交换两条声明的 XML 顺序会改变结果，且 `CompilationType="0junk"` 会进入分派。修正后，两个排列保留同样的选项和外部入口，冲突的目录或断点、含尾随文本的类型、选项或地址都能定位到原声明。7 项普通 CLI 用例全部符合预期，正式目标逐字节保全。原反例在 `tmp/regionvm/m12-raw-procedure-probe/`，修正后的记录在 `tmp/regionvm/m12-debug-final/procedure-cases/`。

主仓库 Debug Test 和 Console 分别耗时 122.953 秒和 0.799 秒，均退出 0。Core 88 项、runtime 23 项、CLI 12 项，包括实际工程往返后的顺序无关性检查。单独保留的选择与事务 GTest 为 13/13。部署 CLI 为 22,562,304 字节，SHA-256 为 `091082045aa666c09dce28b13bb6303aa36c5f5bd0bca01afb37745be4c8a046`。同一 CLI 在 24 项严格入口检查中全部按预期拒绝，其中 23 个已有 PE 的哈希和写入时间不变，逐个仍能输出 `shipping 131`。另一个原先不存在的目标仍不存在。各次调用均未留下暂存文件。

同一 Debug CLI 使用注册配置，从 M0 冻结的原生输入分别生成 Virtualization、Ultra、Mutation，各产物 23/23 项实跑通过。实物及资源数据在 `tmp/regionvm/m12-debug-final-legacy/`，工程证据和三份关联报告在 `tmp/regionvm/m12-debug-final/`。六项事务单测直接验证校验句柄、发布文件身份、替换前的旧文件、目标占用和换件拒绝。它们未运行 RegionVM 机器码；正常 RegionVM PE 的发布、全部写入故障与跨进程矩阵在 M5/M6 验收。独立保护强度仍为 `not_run`。

## M5.1–M5.2 DLL 的公开名称与序号

Windows PE 允许多个公开名称指向同一个导出序号。原读写器只保存其中一个名称。对同一份 Win64 计价 DLL 运行普通 Debug CLI 打包，修复前命令返回成功，但 Windows 已无法通过第二个名字 `InvoiceTotalAlias` 调用函数。修复后，按 `InvoiceTotal`、`InvoiceTotalAlias` 和序号 10 查到同一地址；输入 789，两个名称均返回 5986。仅按序号 13 调用的函数返回 23，公开数据读得 2026，转发函数返回当前进程号，空序号 12 仍查不到。独立的带首尾空槽 DLL 也保住了从 9 开始的全部 11 个序号位置。更改主名称、清除主名称和删除整个导出项在重写后仍有各自原有的效果。

实现位于 `core/pefile.cc` 和 `core/pefile.h`。普通 PE 名称查询、克隆及写出均保留别名。记录在 `tmp/regionvm/public-export-abi-dev-07/` 下的 `ordinary-before/result.json`、`ordinary-main/result.json` 和 `writer-independent/`。复现时用 `.\build.bat -Target Console -Configuration Debug` 构建 CLI，再对 `input/check_public_export_in_cli.py` 依次传入该 CLI、`input/invoice.dll`、新的结果目录。主仓的 `PEFileTest.CompileDLLWithExportAlias` 还通过真实 PE 保存后重新打开，核对名字与序号。

严格 RegionVM 现在从冻结输入和最终暂存 DLL 分别读取公开名称、序号和目标。实际打包时，只装入检查器、仍用旧写出逻辑的对照构建在验证阶段识别出丢失的别名。主仓合入写出修复后，同一项目通过导出核对并得到暂存 DLL 的 SHA-256，随后在 Max 结构验证处以 `unsupported-regionvm-structure-proof` 停止。在同一份 Debug 工具和输入上，让最终 Lua 钩子清除暂存 DLL 的导出目录，机器可读报告准确记录了 `verification / regionvm-final-export-abi`。两次严格编译均保住原目标，发布回执和残留暂存文件均为零。此检查覆盖 Windows 可查到的公开入口、数据地址及转发目标。函数行为与可写数据仍需实际运行核对。

上述三次编译的记录分别为同目录 `strict-before-writer/result.json`、`strict-main/result.json` 和 `strict-hook-main/result.json`。以 `input/check_invoice_strict_save.py` 依次传入 Debug CLI、`input/strict`、新的结果目录、打包选项 `256`，即可重跑正常编译。再传 `input/strip-exports.lua` 即可重跑拒绝情形。普通编译记录了输入和输出大小，各次 CLI 调用均记录了耗时。工具构建见 `build-summary.json`，五项相关 Debug 核心检查的结果见 `focused.xml`。

同一 DLL 的两个公开名称也可用于外调绑定。主仓 Debug CLI 分别按主名和别名读取了同一被调 DLL 及 PDB，均把调用位置 `0x1012` 绑定到被调入口 `0x1000`。Windows 从别名调用得 25。两个严格项目随后同样返回 `backend-not-ready`。两次签名核对和原生返回值存于 `call-binding-main/result.json`。

## M6.2 输出文件并发修改

主仓 Windows Debug 命令行在 Ctrl+Break 取消后，用同一项目和同一输出路径再次编译。重试成功取得输出锁，生成了有 SHA-256 记录的暂存 PE，随后在最终结构验证阶段返回 `unsupported-regionvm-structure-proof`。此版本尚未提供 `verify_max_profile` 的实现。旧目标的 SHA-256 保持一致，目录中没有遗留暂存文件或发布回执。实际重试记录见 `tmp/regionvm/publication-workflow-dev-06/retry-main.json`。

两项现有 CLI 输出保留检查已按原 PE 的不同入口校正。通过项目文件直接调用或用 `-pf` 指定项目，入口 `0x1150` 均在 `0x1156` 处报外部调用缺少描述符，入口 `0x1000` 均报告关联 `0x8be0` 的 C++ 异常元数据。Lua 用例在不修改选择时保留 `0x1000/0x2820` 的原始诊断。主仓 Debug 复跑这两项检查均通过，记录见同目录 `console-config-main.log`。

Windows 严格 CLI 收到第一次 Ctrl+C 或 Ctrl+Break 后，会在下一个编译安全点退出，记录当时的阶段并清理暂存。原先控制台直接退出，主仓实测留下暂存文件，未生成报告。修复后，在编译前钩子发出 Ctrl+Break，命令返回 1 并记录 `before-compilation / regionvm-cancelled`。在最终 Lua 钩子另跑 Ctrl+C 和 Ctrl+Break，各覆盖有、无旧文件；四次都观察到真实暂存件，最后均记录 `after-compilation / regionvm-cancelled`，保住旧文件内容和属性，原本没有目标的仍为空，锁与暂存文件均已移除。尚未取得正式成品改名成功后再收到信号的实证。单次长计算或钩子会等到下一个检查点，连续第二次中断仍可强制停止进程。普通 legacy 工程的具名输出也已从 CLI 复跑。记录见 `tmp/regionvm/publication-workflow-dev-06/` 下的 `interrupt-baseline/result.json`、`interrupt-main/result.json`、`last-hook-reviewed.json`、`last-hook-main/`、`cancel-cli.log`、`cancel-transaction.xml` 和 `cancel-metrics.json`。

在正式文件已经完成原子替换后，写发布回执失败会显示警告。修复前，CLI 的 `-we` 会把该警告提升为异常，导致文件已经换新、命令却报失败，水印使用次数也漏记。现在已提交结果保持成功，缺失的回执仍报告失败，进程内使用次数增加一次。发布前的普通警告继续适用 `-we`。定向检查使用真实同卷替换、真实控制台日志和受控文件，覆盖可写回执及人为占用回执路径，未使用通过最终结构门的 RegionVM 成品。水印通知抛出标准异常时也已核对进程内计数；真实用户配置的写盘结果未实测。配置往返用例原先期待 `0x1033` 的指令错误。原 PE 的运行时函数表显示，入口 `0x1000` 所在区间已由 `0x2820` 的 C++ 展开信息覆盖，编译器会先在入口拒绝。原项目与另存后的项目现在分别核对这一诊断、成员和两个原始地址。主仓 Debug 对配置往返、报告与 Lua 的 16 项定向检查均通过。修前记录、原 PE 及合入结果见 `tmp/regionvm/publication-workflow-dev-06/receipt-before.xml`、`receipt-main.xml`、`config-before.xml`、`config-original.txt`、`config-main.xml` 和 `receipt-state-metrics.json`。

主仓在 NTFS 上修复了两个可经普通 Debug CLI 复现的问题。修复前，用户显式选择本进程默认的暂存名作新目标时，Lua 的 `OnBeforeCompilation` 已能打开正式输出。现在暂存、锁文件的长名及其系统短名都避开当前请求的目标扩展，原钩子观察到目标不存在。大小写敏感目录内，两个 CLI 现在能分别持有 `Totals.dll` 和 `totals.dll`，同时进入编译钩子。在普通目录中这两个拼写仍是同一文件，第二个请求在暂存阶段被拒绝。钩子主动终止后，两例均保全所有旧文件。Debug x64 的 18 项文件事务定向检查另覆盖实际 8.3 短名及成功替换。旧版 Windows 的目录信息兼容路径尚未实测。前后对照、构建和用例记录见 `tmp/regionvm/publication-workflow-dev-06/` 下的 `visibility-baseline/result.json`、`visibility-main/result.json`、`spelling-baseline/result.json`、`spelling-main/result.json`、`namespace-metrics.json` 和 `namespace.xml`。

原目标被等长改写并恢复原修改时间时，旧版会把新内容覆盖。Windows NTFS 的 Debug 版现在同时核对文件标识、大小、写入时间和更改时间。相同用例能保住外部写入的内容，并报告 `transaction-target-changed`。主仓库连续十轮执行 11 项文件事务用例，全部通过。120 次子进程调用覆盖新旧目标的路径别名冲突、不同目标同时发布、取消和重试。独立构建还实测了 4 次刷写故障和两种持续持有写句柄的情形。

如果暂存验证已经写入报告，之后目标变化或文件被占用，`publication.json` 现在以同一运行 ID 记录最终失败、具体系统错误和已验证的暂存散列，产品散列为空。主仓 Debug 的文件事务定向检查实际触发 `transaction-target-changed` 和 `transaction-target-replace (Win32 5)`，两例均保留旧文件内容。此前已写的阶段报告保持可读。普通注册 Debug CLI 的回调工程在后端拒绝时仍返回 1，保留旧输出，未生成发布回执。上述文件事务使用测试数据；CLI 用例在后端阶段结束。见 `tmp/regionvm/ordinary-win64-debug-semantics-01/publication-main.xml`、`strict-main-publication.json`。

事务失败时，报告记录实际出错的操作，以及 Windows 返回的错误号。主仓 Debug CLI 在输出锁冲突时报告错误 80，分别记录已有文件的原始标识和目标不存在。父目录不存在时报告错误 2，目标状态为未能观察。第四次从同一 CLI 进入源分析，在原始 RVA `0x1000` 被拒，报告仍保留旧文件标识。四次均退出 1。文件事务的两项定向检查另外核对了暂存验证后的终态回执。目标被外部改写时，身份比较失败且系统错误号为空。改名被 Windows 拒绝时，记录错误 5。两例都保留了原目标的字节。见 `tmp/regionvm/win64-call-development-02/identity-main-cli/result.json`、`identity-main.xml` 和 `identity-metrics.json`。

同一个项目请求三个成员，如果第二项出错，覆盖报告现在保留全部三项。主仓 Debug CLI 实跑中，跨区域重复声明在第二个 XML 节点报 `duplicate-member`，前两项已解析，第三项尚未解析。另一个项目的第二个符号没有找到，报告在该成员行给出 `unresolved-member`，同时保留第一项已经找到的 RVA `0x1000`。这两个项目均退出 1，旧输出散列保持一致。共享指令或区域级失败只有在能确认唯一成员时才归入该行。见 `tmp/regionvm/win64-call-development-02/member-main/result.json`、`member-main.xml`、`member-metrics.json` 及修改前的 `member-before/`。

实测范围是 NTFS 普通文件及使用本事务的发布进程。外部程序在最后一次核对与改名之间再次更换路径的行为尚未取得保证，其他文件系统及完整产品发布验收仍待验证。主仓库的命令、日志和计数在 `tmp/regionvm/ntfs-target-state-main-debug/evidence.json`。

同批普通文件事务另在主仓库 x64 Debug 执行 14 项用例，连续十轮全部通过。以同一路径作输入和输出时，打开的输入句柄使发布失败，原文件与内存快照一致，关闭后同一事务重新验证并成功。验证拒绝、异常和最终改名失败均保留原文件内容、属性和 DACL。目录实际拒绝创建文件时，新目标保持不可见，已有目标保全，还原权限后两者重试成功。独立构建在 D 盘使用临时目录、向 C 盘发布，分别验证新旧目标的暂存件与目标同卷，且验证句柄与发布后的文件标识相同。命令、原始日志和逐项结果在 `tmp/regionvm/ntfs-target-state-main-debug/followup/evidence.json`。

## M1.3 Lua 绑定与构建报告

`core/script.*` 为每个 Script 绑定其所属 Core。顶层脚本、回调以及 Lua 状态关闭时临时安装该绑定，退出后恢复先前的对象。旧基线的两个活 Core 用例出现过打印和嵌套回调路由到错误 Core 的行为。现已验证交替调用、内层抛错后外层继续、顶层脚本出错后的恢复和 legacy 钩子顺序。[Lua 用例](../../tests/core/regionvm_lua_tests.cc)

正常 CLI 支持 `-rvm-report <目录>`。默认目录在当前用户 LocalAppData 下，每次运行创建新目录。Core 在报告中关联实际读取的项目、输入与生效脚本，两个编译侧 JSON 含 `scope=build`。其中一次实测在 Lua 顶层覆盖测试目录中的原始 PE、VMP 和脚本，结果仍对应读取时的三份摘要。畸形工程在解析出声明之前失败时，未知分母和 profile 保留为 null。对不可写的报告根，CLI 返回错误，旧 EXE 仍可执行。[报告实现](../../core/regionvm_report.cc) · [CLI 验收用例](../../tests/console/test_console.py)

主仓库正式 Debug Test、Console 退出码均为 0，耗时分别为 128.445 秒和 0.776 秒。核心 97 项、runtime 23 项、CLI 15 项。另用同次 Core 测试产物保留 Lua 和报告套件的 9/9 GTest XML。部署 CLI 为 22,703,104 字节，SHA-256 为 `d5d5da37b7a339b044244b89ff885f6b0e81aedfce6d68ffbad51216f0a8a04e`。在两种 CLI 工程入口验证内嵌及外置脚本、独立报告和旧输出。严格 CLI 的 `OnBeforeCompilation` 能观察同目录暂存件，正式目标保持原样。以真实良性 PE 驱动同一末端事务函数，验证写流关闭后 `outputFile()==nil`、最终钩子同步写入可被验证句柄读到，以及钩子抛错时清理暂存并保全原文件。

复核数据位于 `tmp/regionvm/m13-debug-main/` 和 `tmp/regionvm/m13-debug-main-public/`。此阶段的严格后端在发射前返回 `backend-not-ready`；完整 RegionVM 产品走过所有写盘钩子、最终校验和实际发布仍待 M5/M6。发布前验证过暂存文件与完成正式改名是两个阶段，后续须同时核验具名目标和发布结果。

## 源程序归属的工程验证

第 3 组的源值检查现能按原指令核对 `MOVSX` 和 `MOVSXD` 的符号位、目标寄存器高位和内存读取宽度。原先 64 位解码器把 `66 63` 的 16 位内存源读成了 32 位，现已按实际操作数宽度处理。在保留的 `call-frames.exe` 中，主仓 Debug 对 `__crt_strtox::parse_digit(char)` 的 30 条原指令进行了源结构检查。9 条符号扩展均与 EXE 的原始字节和检查结果逐一吻合。源回放对 `0`、`7`、`Z`、`a` 以及字节 `80`、`FF` 的结果分别为 0、7、35、10、`0xffffffff`、`0xffffffff`。该函数的成品等价性仍待验证。[操作数宽度见 Intel 指令手册](https://cdrdv2-public.intel.com/782151/253667-sdm-vol-2b.pdf#page=128)

直接证据在 `tmp/regionvm/strict-request-state-dev-01/signed-source.json`，输入工程和源回放在 `digit-source/`。从该目录运行 `regionvm-source-replay.exe --reviewed request.vmp reports call`，标准输入见 `replay-input.txt`。主仓使用 `build.bat -Configuration Debug -Target Console` 构建控制台，耗时 21.846 秒，文件为 28,306,944 字节。含严格请求修复的主仓定向检查通过 55/55，见同一证据目录的 `main-focused.xml`。

M3.2 现从操作种类核对访存方向和故障类别，并核对参数与结果。旧版把真实加载或存储的访问标志清零、反转均可通过，清零后源回放会把原本的访存故障判为环境错误。三个新增用例在旧版均失败，现均通过。主仓 Debug 定向检查共 53 项通过，其中包括独立检出因工作目录缺夹具而失败的 16 项。对原始业务 DLL 的两次源回放共经过 3 次外调和 1 次回调重入，公开结果及外调记录与原生观测一致。两份报告对尚待证明的外部边界均保留 `unresolved-boundary`。旧版反例、本次实测和构建耗时见 `tmp/regionvm/whole-source-obligations-dev-01/contracts-baseline.xml`、同目录 `integrated-main.xml`、`reviewed-calls/result.json` 和 `integrated-build.json`。

M3.2 的源结构核对现在从原程序的指令归属清单出发，要求每条指令恰有一个主块，每个已声明的副作用恰好进入所属块的执行顺序一次。原始 Debug DLL 有两个各含 5 条指令的例程。旧版对每个例程都放行了两种错误：重复一个原地址并遗漏另一个地址，或者登记一次没有进入执行顺序的存储。修复后两个原图均通过，四个改坏的图均在对应 RVA 被拒绝。注册 Debug CLI 另在一个工程同时读取复制、填充两例程，分别核对 14 和 8 条原始指令、7 和 4 次已登记效果。两条 REP 指令各自的额外子步只计入源块数。原始机器码、旧版记录及本次运行见 `tmp/regionvm/whole-source-obligations-dev-01/original-pe/`、`domain-fixed-probe.log`、`domain-cli/result.json`。两区域均通过源结构检查，严格编译随后因后端未就绪保留旧输出。整区域行为等价仍待实现。

结构校验器现在逐项核对故障出口上的寄存器、标志、XMM 和效果令牌。此前一次同宽错接把故障时的 RAX 从 17 换成 28672，旧校验器仍接受该图。主仓 Debug 的两个定向用例确认错接被拒，也确认了重复复制和返回指令的故障现场：第二次复制写入失败时保留第一次写入，返回地址读取失败时 RSP 保持原值。记录见 `tmp/regionvm/source-fault-port-state-debug-01/two-cases.xml`。

原工程的 ABI 回放现通过 `Core::AnalyzeRegionVMSource()` 读取同一套选区、原指令及调用合同。无脚本项目允许正式目标目录不存在；启用 Lua 的项目仍在隔离的暂存文件上执行冻结前钩子。分析在源结构核对后返回 `analyzed`。主仓 Debug 实测一个原 C 工程的三个字段与原生一致，回放与原生均返回 75。另一个工程从真实 Lua 钩子修改冻结配置，得到 `frozen-regionvm-config`，原目标保全。无外调的工程完成源分析后，要求调用帧的回放模式给出缺帧诊断。三例均未开始候选生成。普通严格编译复跑仍报 `backend-not-ready`，无发布回执。构建、输入和结果在 `tmp/regionvm/original-source-inspection-dev-01/`。

源参考现在分别记录访存起点和环境报告的故障字节。主仓 Debug 回放原始 `M3RepMove` DLL 时，模拟权限在读区的 `0x6002` 和写区的 `0x5002` 首次拒绝访问，两次回放均报告了该字节。复制长度为零时没有故障。三个定向核心用例覆盖了操作数内部字节、访问方向和无效环境应答。输入、回放输出和构建耗时见 `tmp/regionvm/source-memory-fault-detail-dev-01/`。本记录对应源参考模型。

源结构校验器现在按寄存器、标志、XMM 半部和效果令牌核对每条入边传入的值。此前两个同宽寄存器互换仍可能通过结构检查。现在入口、普通分支、重复指令回边和外调续点上的同宽错接均会指出目标 RVA、入边和错接端口。打乱 phi 记录的存放顺序仍可通过。主仓 Debug 的真实变参 DLL 完成了 8 个基本块、17 条边、5 个效果的结构检查，原有未证明的外调效果仍记录为 `unresolved-boundary`。见 `tmp/regionvm/win64-scalar-source-dev-01/phi-ports-ordinary-call/structure.json` 和 `phi-ports.xml`。

普通只读回放现在能按映像基址从原始 PE 的只读初始化数据读取标量常量。同一 `.rdata` 节的非对齐 64 位常量与 Windows 原生结果相同，导入表槽的磁盘字节仍需装载时的实际值。在真实 `/Od` DLL 上，两处浮点加载及两处写入均与原指令的地址、宽度对上，最终返回 13，写出的两个缓冲字逐位吻合。主仓结果在 `tmp/regionvm/win64-scalar-source-dev-01/ordinary-rdata-replay/` 及 `constant-and-iat.json`。

第 3 组的只读源参考工具按实际地址合并同址符号。相同名称确实对应多个地址时，使用 `--symbol-rva <名称> <0xRVA>` 从该名称的候选中选定入口。保留原 MSVC Debug DLL 和 MAP 后，同一次回放可分别指定 32 位与 64 位最高置位函数以及高半乘积函数，三个结果均与 Windows 原生调用相符。将第一个名称配上第二个函数的 RVA 会退出 2。主仓定向复跑见 `tmp/regionvm/source-symbol-main-debug-01/named-rva-main.json`。

普通 Debug 控制台在 Lua 执行前从打开的 PE 和 MAP 取样。前端逐地址记录原始指令、文件偏移和来源，所有权检查识别跨成员的私有调用、回边和同一区域共享的尾块，并指出哪些入口来自区域外。分别核对导出、DIR64、CFG、TLS 和展开记录。有限跳表的重复槽位分别记录。选区内无法给出完整目标集合的间接转移会终止构建。三个接纳样本各自记录了 56 条未证明的区域外间接转移。[前端](../../core/regionvm_frontend.cc) · [区域归属](../../core/regionvm_regions.cc) · [产品入口](../../core/regionvm_product.cc) · [可复跑工程](../../tests/regionvm/fixtures/source-ownership/README.md)

在主仓库执行 Debug Test 和 Console 均退出 0，用时 122.215 秒和 0.804 秒。部署的 CLI 为 23,422,464 字节，SHA-256 为 `082f58473695bcff1946bb63c3a0955b09ec3e414ba27c0ce98399feea612a7c`。以同一工具从原生源码重建 DLL，核对 18 个数值输入、TLS 回调和重定位。九个项目验收通过 257 项断言。三个项目通过源归属检查后以 `backend-not-ready` 退出，六个项目按预期原因被拒绝。九份旧 DLL 的字节与修改时间均保全。另在冻结的业务 EXE 上逐地址比对运费 35 条和库存 65 条机器指令，包括跨函数调用和回边。两份工程均未生成保护产品。

首次 DLL 验证中有三项不符，前端把 MAP 尾部符号处的对齐填充当成函数入口。修正入口来源和共享尾块的成员记录后，用原工程复跑。正式运行与原始数据保存在 `tmp/regionvm/m2-ownership-debug-main/`，其中 `first-attempt.json` 保留首轮失败。业务样本复验位于 `tmp/regionvm/m2-ownership-debug-main-business/`。

## 源语义与外部调用

正式编译器现逐条核对原始普通整数 MOV/MOVZX 的数据传送。它从块入口的寄存器和该次访存结果推导有效地址、待写值、目标寄存器的每一位，以及应当保留的其他寄存器和标志。局部证明完成的原指令地址列于 `source-lift.json` 的 `checked_scalar_move_rvas`。错误的地址或数据会被拒绝。遇到无法建立局部等价关系的普通搬运指令，严格请求以 `source-scalar-move-unproved` 停止。另有独立帧合同的异常清理路径不在这份指令清单中。

主仓注册版 x64 Debug 处理真实的 `UpdateRecordWindow` 工程时，反汇编中的 11 条 MOV/MOVZX 全部出现在核对清单里。该函数先用带比例的索引更新缓冲区，再按相对指令指针的地址读取全局值，同时包含 AH 部分寄存器写入和符号扩展的立即数。原 DLL 用三个合法索引执行，三个返回值和每次调用后的全部 64 个缓冲字节都与独立计算一致。构建侧工具在同一份当次 CLI 存档上从原始 PE 字节和源 SSA 分别计算，将映像基址作为共同符号输入，证明全部 12 条指令的正常访存与返回，并逐一验证 9 个可能的首次访存失败位置。另一个既有双区域工程的 8 个入口合计核对了 24 条普通 MOV/MOVZX。两个严格请求均在后端以 `backend-not-ready` 退出，原目标文件得到保留。

本轮 CLI 为 28,306,944 字节，最终一次成功的增量 Debug 构建用时 2.427 秒。27 项直接相关的 Debug 单测通过，其中一项确认了即使没有后续指令读取结果，也必须处理实际调度中可能失败的运算。首次合并构建因 C++14 不支持 `std::optional` 失败，该次尝试目录中的 CLI 是较早的二进制，已从整段验证证据中排除。成功构建、源存档、求解输入、原生观测与旧版反例见 `tmp/regionvm/ordinary-move-state-dev-01/main-debug-console.json`、`main-debug-unit.xml`、`final-cli/result.json`、`final-proof/proof.json`、`native-reviewed.json` 及 `before-proof/proof.json`。完整编译与回放命令随工程包保存。数据搬运局部证明和该直线业务函数的证明覆盖不同范围。普通分支、循环、跨调用异常及任意整区仍待验收。

AMD64 原始指令解码现在按实际地址宽度读取 ModR/M。64 位模式下带 32 位地址前缀的寄存器间接寻址与指令指针相对寻址各自消费正确的位移字节，A0–A3 的直接内存操作数也记录地址宽度。四项静态译码检查中，旧版三项失败，主仓 x64 Debug 的四项均通过。举例而言，旧版将三字节的普通寄存器间接读取误记为七字节，又将八字节的指令指针相对 MOVZX 误记为四字节。对不同的普通数组业务 DLL，注册 CLI 读出的 12 处原始指令边界与反汇编全部一致。低地址原始 DLL 的原生执行没有取得证据。译码日志、Debug 构建计时、普通业务 CLI 结果分别在 `tmp/regionvm/ordinary-move-state-dev-01/decoder-build/` 和 `decoder-cli/result.json`。[AMD64 指令编码手册 §1.7.3](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24594.pdf#page=67)

正常 Debug CLI 现在将原始 PE 解码结果交给源结构验证器。对显式从内存读取的标量 MOV、MOVZX，以及将寄存器或立即数写入内存的标量 MOV，每条原指令应当恰有一次相应方向和宽度的普通有序访问，允许未对齐。把原来的一字节读取换成两字节读取、写操作、零次访问或两次访问，或人为要求两字节对齐，都会在该原指令地址得到 `source-scalar-move-memory`。主仓 x64 Debug 的 18 项源 IR 测试通过。注册 CLI 从普通项目入口处理同一原始 DLL 的 8 个入口，两个区域覆盖 32 条指令。严格模式随后以 `backend-not-ready` 退出，保留了原有目标。构建命令、计时、测试和源存档见 `tmp/regionvm/scalar-memory-prefix-dev-01/main-debug-console.json`、`main-debug-unit.xml` 和 `main/ordinary-input/result.json`。

同一次 Debug 构建的源存档还可以用 `verify_straightline_source.py --memory-faults` 逐入口核对成功访问和首次失败。工具分别从原始 PE 字节和 SSA 推导 8、16、32、64 位标量读写，在共享的初始字节数组上按顺序计算，允许两个指针部分或完全重叠。任意一次访问失败时，它比较失败请求的位置、读写方向、宽度、地址、待写值和此前已经生效的写入。主仓用锁定的 Z3 5.3.3 对 8 个入口的正常路径和 32 个可能的首次失败位置逐一求解，各自的输入域均可满足，各项差异查询均无解。普通原 DLL 的 26 次实际调用也按字节核对了成功读写。失败路径使用符号模型，Windows 实际异常地址、寄存器现场和展开仍待验证。

将第二次读取错误地连到第一次读出的值后，求解器给出了两个八字节范围相差两字节的输入。按初始内存重算，原程序读到的六个重叠字节已经改变，错误版本仍使用旧值。第五次访问失败时，该反例能区分待写的值。第六次访问失败时，它能区分已提交的值。把失败位置记在下一条指令也会给出反例，失去正确的失败令牌会报告未证明。源存档、按入口的查询和反例分别见 `tmp/regionvm/scalar-memory-prefix-dev-01/main/ordinary-input/`、`main-proof/proof.json`、`stale-read/proof.json`、`fault-rva/proof.json`、`fault-token/proof.json` 和 `swapped-stores/proof.json`。复现命令见 [源回放说明](../../tests/regionvm/replay/README.md)。

早先版本的构建侧工具在普通直线整数代码上核对了正常执行路径。它读取注册 Debug 构建存档，对照原始 PE 字节和源 SSA，从每个公开入口分别推导访存及返回结果。主仓用锁定的 Z3 5.3.3 在 3 个原始 DLL 的 5 个入口上核对了有序写入、RAX 和 RET 读取。各入口的输入域均可满足，没有找到使两侧这些观察不同的输入。证明假设顺序执行、访存成功和入口通用寄存器各位已定义。循环、异常、外调和保护候选的等价仍待证明。

一个例程向同一地址写两次。只在存档副本中改动第一次写入的源值后，求解器找到了首次写入不同的输入，第二次写入、最终 RAX 和 RET 读取仍逐位相同。另从两个区域的源存档副本中删去整区，工具返回未证明。主仓注册 Debug CLI 的构建计时、严格请求退出码和求解记录分别见 `tmp/regionvm/public-return-observations-dev-01/build-debug.json`、`committed-input/result.json`、`integrated-proof/result.json`。首次写入的模型与可重跑的 SMT-LIB 查询在 `integrated-proof/ordered-write/`。复现命令和参数见 [源回放说明](../../tests/regionvm/replay/README.md)。

普通业务回放现在核对 64 位返回值的每一位是否已确定。读故障样例则核对输出缓冲区原有的 64 位哨兵。Debug 主仓重跑原 EXE 和 DLL，各核对一次正常返回和一次故障，两种格式的原值和完整位掩码均一致。对同一整数 DLL，固定进位的两次调用分别给出确定的 0 和 1；进位未定义时这次返回 1，但工具同时报告最低位未知。回归用例保留原数值，仅将返回值或哨兵的一位设为未知，两种情况都停止报告匹配。记录见 `tmp/regionvm/arithmetic-defined-bits-dev-08/reference-returns/targeted.json` 和同目录上一级的 `business-mask-negative.log`。

加减系列指令的结构检查现会追溯算术标志使用的结果、左右操作数和进位来源。针对 10 种指令形式，每种分别替换四处输入之一，旧版放行的 40 个错误连接现均以 `source-arithmetic-flag` 拒绝，原始连接均可接受。主仓 Debug 直接覆盖此修改和整数回放的 16 项用例通过。记录在 `tmp/regionvm/arithmetic-defined-bits-dev-08/regionvm-arithmetic-flag-baseline.txt`、同目录 `regionvm-arithmetic-flag-debug.txt` 和 `numeric-focused.xml`。

第 3 组的整数加减回放现在按位保留可确定的结果及标志。两个操作数引用同一个源值时，回放会保留这一约束。在同一个原始 Win64 DLL 上以 Debug 工具核对 276 组输入，其中 184 组固定进位，92 组允许进位取两种值。在这 92 组中，旧版有 87 组丢失了可确定的信息，修复后为 0 组。两种合法进位产生不同结果的位仍记为未知。记录位于 `tmp/regionvm/arithmetic-defined-bits-dev-08/native-before/evidence.json` 和同目录 `native-main/evidence.json`。可用 `python tmp/regionvm/arithmetic-defined-bits-dev-08/oracle/run_oracle.py --tool bin/64/Debug/regionvm-source-replay.exe --fixture-dir tmp/regionvm/arithmetic-defined-bits-dev-08/oracle/fixture --output tmp/regionvm/arithmetic-recheck --expect fixed` 复算。对同一 DLL 的严格项目，注册 Debug CLI 读完所选函数的 10 条指令，在后端以 `backend-not-ready` 退出，保留原目标文件；成品证据仍待取得。见同目录 `strict-main/result.json`。

C06-E 的原 Win64 固定栈分配支持 `UWOP_ALLOC_LARGE` 的两种编码。前端核对展开记录、指令边界和原 `sub rsp` 的立即数。普通帧和清理函数共用分配大小解码。在 Debug 工具读取的原 C DLL 中，父函数分配 232 字节，除数 4、0、7 的原生和回放返回依次为 79、158、70。除零发生在 `0x104a`，原清理运行后进入 `0x1060`。普通严格 CLI 已在 `source-analysis.json` 记录 232 字节，并在后端原生异常能力处停止。包含栈探测的 4728 字节帧以及 GS 包装处理器仍在源阶段拒绝。该正例实际运行了父函数及其清理，没有单独实跑大型清理函数自身的局部帧。证据见 `tmp/regionvm/win64-private-unwind-dev-04/large-main.json`、`large-before-direct.json`、`cli-large-main/result.json`、`fixed-boundaries.json` 和 `fixed-frame-metrics.json`。两份原件及 C 源文件保存在该目录的 `fixed-input` 和 `recursive-input`。

普通的严格 Debug CLI 已与源分析入口共用 Win64 C 异常作用域的读取和调用绑定。同一份跨 DLL 回调工程的源分析、源 IR 和外调绑定报告，除本次运行 ID 外逐字段相同。原 DLL 与回放在正常和除零输入分别返回 142、150。正式编译在后端报告 `unsupported-backend-win64-eh`，给出成员 `FixtureSync`、原作用域 `[0x1058, 0x109d)` 和记录 `0x2240`，保全既有文件。移除外调证据在 `0x106e` 的调用绑定阶段被拒，未建模的过滤器、清理及 GS 处理器仍在源分析阶段被拒。这一变化更新了下文较早版本的普通 CLI 停点。主仓原始报告和构建记录见 `tmp/regionvm/win64-private-unwind-dev-04/cli-comparison-main/result.json`、`cli-private-before/result.json`、`cli-private-main/result.json` 和 `cli-source-metrics.json`。

C06-E 的私有递归现在按每次实际调用保留调用者的现场。在同一条指令反复调用自己时，除零可以越过多个已验证的固定栈帧，到达外层 C 调用者的原处理块。主仓 Debug 直接运行原 DLL 和源回放，五组输入的公开返回分别为 46、134、100、153、234。深度 9 的故障从 `0x1049` 回到 `0x10cc`，轨迹含九次递归调用的 `0x1064/0x1069` 及外层的 `0x10b9/0x10be`。较早的单层调用也实跑返回 130。此例覆盖同一二进制内、共享一个原处理器的私有固定帧。输入散列、复现命令、实际续点和构建测量见 `tmp/regionvm/win64-private-unwind-dev-04/recursive-main.json`、`recursive-main.log`、`recursive-before.json`、`recursive-prior.log` 和 `recursive-metrics.json`。

M3.1 可在普通 `--reviewed … call` 入口按首选基址读取原 PE 中经过核对的只读函数表。主仓 Debug 用两份正常 C 项目实跑，分别从两个、四个表项中取出原始指针，按实际地址认出外部函数，再按原指令完成调用处后续的加法。环境输入取自直接运行对应外部函数得到的整数结果。四目标样例的四次公开返回依次为 25、−12、18 和 28，均与直接运行调用方 DLL 一致。将实际选中的 `Credit` 标成 `Debit` 会退出 4。这里核对的是由相同外部返回驱动的调用方，外部函数的全局计数另由原生 DLL 观测。定参整数应答不能表达通过指针写回内存。原 DLL 将 5 改为 22 并返回 25 的指针用例，现会在这一应答模式退出 4。见 `tmp/regionvm/win64-shared-source-dev-03/finite-source-two.json`、`finite-source-quad.json`、`finite-source-pointer-before.json`、`finite-source-pointer-final.json` 和 `finite-source-final-metrics.json`。

C03-E 已将重叠栈借用和同一公开入口同步重入放进同一次业务调用。普通 C 包装函数先写入外层 4 字节局部，再回调原入口，最后经 `p+2` 写入 2 字节。主仓 Debug 直接运行原 DLL 并从相同映像回放，深度 0、1、3 的返回逐项一致。深度 3 的三个包装调用都在各自的原局部地址上先写 `0x11223344`、后写高半字 `0x6677`，调用者读回 `44 33 77 66`。四个公开入口栈帧的局部地址各不相同。尾窗口声明缩为 1 字节时，调用绑定仍报 `unverified-effect-claim`。本次覆盖重入入口接收标量参数。严格产品请求报 `backend-not-ready` 并保全原输出。记录见 `tmp/regionvm/win64-shared-source-dev-03/combined-main.json`、`combined-main.jsonl`、`combined-before.json`、`combined-narrow.json`、`combined-strict.json` 和 `combined-metrics.json`。

M2.3 的普通 C 项目可从只读函数指针表中选定一个业务函数调用。主仓 Debug 从原指令、重定位和只读表确认两项或四项完整目标，再逐项核对外调声明和 PDB。四目标原 DLL 用同一业务输入 5 分别返回 25、−3、18 和 28，每次只有对应函数的计数增加一次。缺少目标声明或目标 ABI 不一致会在调用绑定阶段失败，可写表和不明函数指针在源分析阶段失败。两个正向严格工程均在后端报告 `backend-not-ready`，保留原输出。直接覆盖调用目标选择和导入跳板的两个核心用例均已执行通过。原生命令、源分析、错误和构建记录见 `tmp/regionvm/win64-shared-source-dev-03/finite-main/result.json`、`finite-four-main/result.json`、`finite-main.xml` 和 `finite-metrics.json`。

C05-E 还覆盖了同一公开业务入口经外部 DLL 同步回调再次进入自己的情形。主仓 Debug 直接运行两份原生业务 DLL，再用相同输入回放。首份的五次公开返回均一致。另一份使用有界整数累加，重入 17 层和 300 层分别返回 2684 和 215500。逐层核对了 17 和 300 次重入的原返回续点，以及调用前后仍保留原值的局部栈槽。两个源模块共用回放预算。现覆盖一个已核对的外调接口及固定帧标量参数。已有的指针回调和跨 DLL 异常样例仍分别返回 `0x6677334466773344` 和 150。严格产品编译以 `backend-not-ready` 退出 1，保留旧 DLL。主仓证据见 `tmp/regionvm/win64-shared-source-dev-03/reentry-main.json`、`reentry-add-main.json`、`reentry-previous.json` 和 `reentry-strict/result.json`。

双线程业务的原始 C、Windows 驱动和参考核对程序已进入标准夹具工程。主仓 `regionvm-fixtures.proj` 的 Debug x64 目标 `BuildSharedWorkers;ReplaySharedWorkers` 从空目录重建并运行，退出 0。本次生成的 `shared-workers-manifest.json` 记录两个业务入口和四个原子操作的原始字节及地址。`shared-workers-reference.json` 以散列关联当次清单和回放工具，并分别登记两次原生运行及仅参考执行的指令交错。见 `tmp/regionvm/win64-shared-source-dev-03/standard-workers/shared-workers/` 及同批 `standard-workers-build.json`。

C05-E 的源回放可以让两个工作者使用各自的寄存器和栈，按原指令地址指定它们访问同一块内存的先后顺序。主仓 Debug 在原业务 DLL 上运行了两种顺序，每次都由两个实际 Windows 线程更新计数和发布标志。发布者先执行时，接收者读到标志 1、更新前计数 1。接收者先执行时，两项都是 0。两次最终计数均为 11，标志为 1。回放中的四个原子操作与原 DLL 返回的旧值逐项对应。另一个指令交错顺序仅在参考工具中重放，尚无该顺序的原生观测。指令地址不匹配、线程提前结束和试图读取另一线程的栈均结束回放并报错。逐步结果和构建测量见 `tmp/regionvm/win64-shared-source-dev-03/shared-workers/main/result.json` 和 `workers-metrics.json`。并发压力和受保护成品仍待统一验收。

M2.2 的私有 `source-lift.json` 按原始指令形式统计整个已确认选区，区分已提升、尝试后失败和未到达。主仓注册 Debug CLI 的一个工程有 19 条指令、15 种形式，19 条都完成源提升。另一个有 4 条指令，第一条完成，`CPUID` 在 `0x102a` 被拒，后两条从未进入提升阶段。重复指令产生的两个 IR 子步骤只算一个原地址。两份工程均未发布新产品。原始报告、命令及散列见 `tmp/regionvm/win64-call-development-02/form-main/result.json`，构建测量见 `form-metrics.json`。

C03-E 的双 DLL 工程通过 PDB、原调用点和实际栈窗口绑定 `p` 与 `p+2`。包装函数先在 `0x1018` 向 `p` 写入 `0x11223344`，回调进入后在自己的 `0x1014` 向 `p+2` 写入 `0x6677`。包装函数和外层调用者随后都从原对象读到字节 `44 33 77 66`。主仓 Debug 的源回放和 Windows 原 DLL 均返回 `0x6677334466773344`。第二个窗口缩至 1 字节时，接口检查拒绝这次 2 字节写入。普通严格编译在后端以 `backend-not-ready` 退出 1，保留旧 DLL。见 `tmp/regionvm/win64-call-development-02/c03-main.json`、`c03-main.stdout`、`c03-native.json`、`c03-strict/result.json` 及 `c03-metrics.json`。

普通 C 计数器和位标记经 MSVC 优化后会使用带 `LOCK` 的加法、自增、自减以及按位与、或、异或。源模型现在把这些指令各记为一次原子读改写。主仓 Debug 在同一原 DLL 上核对了七个正常输入和两个访问受限的输入。32 位运算保留相邻的高四字节，64 位按位或也与原程序一致。后两例在同一原指令处发生写访问故障，保留原内存及标志。严格 CLI 进入后端后以 `backend-not-ready` 退出 1，保全旧 DLL。另有普通 C++ 原件将原子减法编译为取负后执行锁定加法，直接编码的 `LOCK SUB` 尚无单独的 Win64 原生对照。成品和多线程争用均待统一工程验收。主仓数据见 `tmp/regionvm/win64-call-development-02/atomic-fixture/result.json`、`atomic-fixture/strict.json` 和 `atomic-metrics.json`。

仓库自带的 `regionvm-source-replay --reviewed <工程> <报告目录> callback` 可以直接回放已支持的普通整数同步回调。标准输入每行写十六进制公开入口 RVA 和参数。对同一原 C 工程输入 `1008`，主仓 Debug 工具返回 28，并记录回调入参 11、回调返回 23、包装函数返回 26。JSON 另列回放用的模块基址、导入槽和值、共享栈上的读写。该入口只读取原工程，报告状态为 `analyzed`。结果见 `tmp/regionvm/win64-callback-source-dev-01/cli/trace.json`。

关闭优化的普通 C 调用方现在可以把回调指针存入栈槽，再由跨 DLL 包装函数经栈间接调用。前端按源指令顺序追踪槽中每个字节的来源，回放在同一份栈内存执行这些读写。主仓 Debug 工具从公开入口 `0x1020` 处理 7、−9、23，与直接加载原 DLL 同得 28、−4、60。三次均在包装函数的 `0x1026` 调用回调，从 `0x102a` 继续。源分析报告、输入和工具散列见 `tmp/regionvm/ordinary-win64-debug-semantics-01/callback-main.json`，该工程的成品回调执行仍待验收。

具有固定原型的同步回调可以混合传递整数、`float` 和 `double`。源回放从实际调用点按参数位置取值，以 XMM0 传回浮点值。两个 MSVC `/Od` 工程分别从同一组混合参数中返回单精度或双精度数。主仓 Debug 的六次公开返回与直接调用各自原 DLL 逐位相同，包括两种宽度的负零及保有原位模式的 NaN。三项回调参数的宽度、顺序及有效位均已直接核对。项目分析状态为 `analyzed`。执行命令、两个模块的散列及原始轨迹见 `tmp/regionvm/win64-call-development-02/mixed-main-float.json`、`mixed-main-double.json` 和同目录的两个 `.stdout` 文件。

当参数多于四个时，源回放按编译器签名和调用点的实际写入宽度，从共享栈读取后续参数。一个七参数的 MSVC 原 DLL 把第 5 项整数、第 6 项单精度数和第 7 项双精度数都用于计算返回值。主仓 Debug 的三次结果与原 DLL 逐位一致，三项参数都能在包装函数写入及回调读取时对应到同一组栈地址。此前同一原件在调用证据检查处被拒绝。另一个使用 16 位第 5 参数的原 DLL 已在独立 Debug 构建中核对。严格产品入口在浮点后端阶段拒绝发布。主仓记录见 `tmp/regionvm/win64-call-development-02/stack-before.json`、`stack-after.json`、`stack-after.stdout` 和 `stack-metrics.json`。

固定栈帧上的一类 C `__finally` 已能在源回放中执行。对原 DLL 的 `NeedsCleanup`，输入 4 走正常路径，只在 `0x10c7` 执行一次清理，原生与源回放均返回 64。输入 0 先除零，再在 `0x11dd` 执行一次清理，进入外层 catch，两者均返回 144。主仓 Debug 返回值和带原指令地址的轨迹见 `tmp/regionvm/local-c-finally-source-dev-01/`。

对调用 `AbnormalTermination()` 的原 DLL，源回放按 Win64 的 CL 参数执行清理函数原有的分支。除数为 4 时，正常路径在 `0x10a8` 写一次 37 并返回 58。除数为 0 时，异常清理在 `0x1118` 暂存 CL，经 `0x111b` 读回，在 `0x1123` 写一次 19，随后进入 `0x10b2` 的 catch 并返回 119。两项均与原 DLL 相同。该用例覆盖同一固定栈帧内的有界读写和向前分支。复现命令与输入位于 `tmp/regionvm/ordinary-win64-debug-semantics-01/finally-main.json`。

父函数和它直接调用的私有函数均在选区内时，源回放可沿一层已核实的普通 Win64 C 固定栈帧展开。原 DLL 的 `DivideNested` 先把父函数的局部量写成 11，再在 `0x1028` 除零。回放核对栈上保存的实际续点，将故障后的效果令牌直接传给父函数的异常清理，进入原 catch 并返回 130。除数为 4 时，子函数从 `0x102e` 返回，父函数在 `0x1066` 继续，最终返回 65。两项均和 Windows 原 DLL 相同。主仓 Debug 构建日志、命令、输入及轨迹见 `tmp/regionvm/ordinary-win64-debug-semantics-01/cross-frame-main.json` 和同目录的 `cross-frame-main.stdout`、`cross-frame-build-metrics.json`。

当多个调用点或不同层数的私有函数汇入同一个 C 处理块时，源回放按当前活动的调用记录逐帧读取续点，核对已建立的栈帧和非易失寄存器。两版普通 `FinalInvoice` 原 DLL 走三条不同路径，各运行三次正常返回和三次除零后清理。主仓 Debug 的 12 次结果均与直接调用相应 DLL 相同。首版的两条嵌套路径故障后均返回 129，直接路径返回 126。另一版先成功调用同一函数再故障，嵌套结果均为 134。两版的故障都在 `0x102e`，回放记录了这次实际经过的各个调用点，父函数继续使用故障前已写的业务值。命令、输入、跟踪和构建测量见 `tmp/regionvm/win64-call-development-02/invoice-original-main.json`、`invoice-repeated-main.json` 及同目录的 `invoice-metrics.json`。

一次跨 DLL 同步回调在原代码 `0x1023` 除零时，源回放现在会核对两层固定栈帧、非易失寄存器和两个保存的续点，然后执行调用方原有的清理和处理块。样例会在重复清理时写入 213，使错误体现在公开返回值中。主仓 Debug 的输入 4、0、−4 分别返回 142、150、92，与直接运行原 DLL 一致。三次都只清理一次，正常时写入 37，异常时写入 19。正式 CLI 对同一工程在 `source-analysis` 阶段以 `unmodeled-source-exception-transfer` 退出 1，保留旧 DLL。见 `tmp/regionvm/win64-call-development-02/callback-fault-count-main.json`、`callback-fault-count.stdout`、`callback-fault-strict/result.json` 和 `callback-fault-metrics.json`。其他回调故障、递归展开、清理中的二次故障和成品异常路径仍待实现或验收。

普通 C 包装函数的一次同步回调可通过原始 DLL、两份 PDB、实际调用指令与返回续点绑定。主仓实跑中，回调收到 11、返回 23，包装函数返回 26，外层返回 28，与直接调用原 DLL 一致。源参考 API 的显式环境核验回放映像身份，内层调用和返回通过共享内存实际写入和读取返回槽；缺失或错位的映射会被拒绝。内层写故障保留在子轨迹，外层报告未建模。此路径当前限已证明的一次同步整数回调。严格产品请求报 `backend-not-ready` 并保全旧输出。主仓记录见 `tmp/regionvm/win64-callback-source-dev-01/`。

源回放现支持一类同帧 C 捕获：原函数具有可核对的固定栈帧，只有一个无清理的作用域，过滤器可证明总是接受。对普通 C 函数 `ConstantCatch`，主仓直接调用 Windows 原 DLL 并回放了同样两个输入。输入 0 在 `0x1028` 除零，源回放进入原处理块 `0x1037`，读回故障前已写的局部值，原生与回放均返回 133。输入 4 正常返回 27，跳过处理块。源模型仅向处理块传入已核实的栈指针和效果令牌，其余端口保持未定义。正式产品仍在所选作用域拒绝生成，旧目标散列和修改时间保持一致。记录见 `tmp/regionvm/local-c-eh-source-dev-01/`。

前端能从普通 MSVC x64 C DLL 的展开表识别已知 C 语言处理器、异常保护范围、过滤函数和处理入口。两条 `__except` 记录和一条 `__finally` 记录的范围与入口逐一对上 `dumpbin`。请求触及这三个作用域时，当前实现指出原指令和展开表记录并停止。另一处带 GS 包装的处理器保持未建模。同一 DLL 中的普通函数仍能独立回放，输入 41 得到 43。主仓 Debug 记录见 `tmp/regionvm/original-c-eh-scope-debug-01/results/result.json`。异常分派、清理以及成品展开仍待实现和验收。

结构体返回的来源追踪也覆盖了跨指令、跨分支传递的 XMM 高低半部，并在出口检查非易失 XMM 寄存器。含三个 `double` 的普通 C 返回值通过前端核对。另一个输入将局部地址经 XMM 写入返回缓冲，前端在实际写入点 `0x1019` 拒绝了效果声明。前者随后在 XMM 后端能力检查退出。主仓 Debug 原始报告见 `tmp/regionvm/win64-aggregate-debug-source-01/xmm/result.json`。

关闭优化（MSVC `/Od`）后，同一 C 函数会先把返回指针存入栈槽，再从不同局部缓冲复制三个字段。前端现按原程序顺序追踪寄存器与栈字节。在 `0x1047` 和 `0x1087` 两处分别核对了从入口 RSP 减 72、减 48 处向调用方复制 24 字节，并在 `0x1094` 核实返回指针。原 DLL 和主仓 Debug 源回放均读得 `[12, 23, 40]`、`[-10, 20, -30]`，返回 75、−20。两个严格项目均以 `backend-not-ready` 退出 1，原输出的散列和修改时间保持一致，发布回执为零。主仓 Debug 增量构建耗时 35.05 秒，CLI 为 27,274,752 字节。输入、原始阻塞、复跑及构建记录在 `tmp/regionvm/win64-aggregate-debug-source-01/`。

普通 Win64 C 函数返回结构体时，前端能从匹配的 PDB 识别简单标量字段结构体，并从无调用、无循环的原函数核对隐藏返回缓冲。实际样例含三个 64 位字段。被调函数两条分支共有五处缓冲写入，在正常出口 `0x1040` 都把传入的首地址放回 RAX。调用方的 24 字节局部窗口从入口 RSP 减 40 开始。主仓回放使用原 DLL 的真实应答；两次调用都在同一窗口观察到三次后续字段读取，原程序和源回放分别返回 75、−20。此次使用带 PDB 的 MSVC `/O1` 原始 C 夹具和 Debug 控制台；另一个 `/Od` 被调版本的返回指针仍未获证。错误大小、普通指针与结构体混用、写出缓冲或无法证明局部窗口等请求被拒。正确项目完成源核对后仍报 `backend-not-ready`。主仓增量构建耗时 33.73 秒，CLI 为 27,211,776 字节。原始记录在 `tmp/regionvm/win64-aggregate-source-dev-01/source-binding/result.json`、`native-reference.log` 和 `source-reference.xml`。

调用帧现在按字节保留局部栈中尚未证明宽度的 XMM 来源。旧实现在只读槽的一部分、覆盖另一半或两条分支仅有一条写入时，曾误认参数宽度已得到证明。主仓 Debug 中七个此类试次均被拒绝，两例覆盖全部读取字节的试次均获证。原始 DLL 中经分支和局部变量传参的调用也仍在 `0x106d` 完成调用帧核对。见 `tmp/regionvm/win64-scalar-source-dev-01/stack-source-bytes.xml` 和 `stack-source-bytes-real-join/result.json`。

Debug 控制台现能从 MSVC 变参函数的实际 PDB 读出省略号和固定参数前缀。普通整数尾部的两个项目中，编译器分别认出两项固定参数加变参，以及四项固定参数。更换前缀数量、类型或变参模式均在签名匹配处失败。源码调用 `ConsumeVariadic(12, 2.5) + 1` 的原始 DLL 返回 74。在该 DLL 的实际调用点 `0x1016`，控制台核对了固定参数 `int`、调用点上的 `double` 和 XMM1 到 RDX 的实际复制，未认证外调副作用。源参考用这份真实签名和调用帧回放，以明确给定的外调应答 73 得到 74。严格请求仍在 XMM 后端能力检查退出 1，旧输出的内容和修改时间保持原样。该次主仓 Debug 增量构建耗时 35.08 秒，控制台为 27,098,624 字节。复跑结果分别见 `tmp/regionvm/win64-scalar-source-dev-01/varargs-signature-main-01/result.json`、`varargs-float-bound-main-01/result.json` 和 `varargs-main-reference.log`。

普通 MSVC C 函数的 PDB 即使模块级 `TypeInfo` 为零，也可在准确导出地址带有完整的函数类型。主仓 Debug CLI 在未改源码的 `ConsumeScalars` 上读到三个参数和返回类型，核对签名后到达 XMM 后端能力检查。绑定仍要求匹配 PDB 摘要和 RSDS 标识。错 PDB、剥离类型、错摘要、错导出位置、同宽错参数、同宽错返回六种输入均在签名检查阶段被拒。原 DLL 返回 74。各次诊断及正确签名的实际文件摘要见 `tmp/regionvm/win64-scalar-source-dev-01/simple-c-pdb-main-01/result.json`。

两个实际 C 调用分别在 RVA `0x1016` 和 `0x106d` 同时用 XMM1 和 RDX 传递一个 `double`。第二个调用的值经条件分支和局部栈槽传递。两处报告均定位了实际复制指令。在分支中重新加载 XMM 或单独重写 RDX 会丢失副本证明，未知宽度原样经过栈槽或通用寄存器也不能建立证明。原程序三个返回值为 74、74、0。提交 `622fa48` 记录了当时变参 PDB 还不能绑定的结果。主仓构建使用 `build.bat -Target Console -Configuration Debug`，两项副本用例及固定参数回归均通过。记录见 `tmp/regionvm/win64-scalar-source-dev-01/varargs-caller-main-01/result.json` 与 `mirror-focused.xml`。

Windows x64 Debug 前端可以读取 `MOVSS`、`MOVSD` 标量移动，并记录 XMM 寄存器的低、高 64 位及各自的定义位。普通 C 程序调用 `ConsumeScalars(1.25f, 12, 2.5)` 后加一，原生返回 74。注册 CLI 对照被调 DLL 的 PDB 核实了原始调用和参数来源。源参考从 XMM0、EDX、XMM2 取到实际参数位，参考环境显式给出应答 73，调用方执行至返回也得到 74。对易失和非易失 XMM 已分别核对调用后两半的值和定义位。缺一个需传出的有效位时，参考执行在外调之前停止。`float`、`double` 返回落在 XMM0 的定宽低位，另有定向单元检查。

同一前端的 32/64 位加载、寄存器间移动、存储及访存故障均已核对。缺少签名、宽度错误、没有写入所选寄存器及缺少变参副本，分别在对应检查处被拒绝。通过签名和源结构检查的工程随后以 `unsupported-backend-xmm-state` 拒绝生成并保留旧文件。编译记录、原始报告、源参考回放 `reviewed-reference/result.log` 和 `reference-focused.xml` 位于 `tmp/regionvm/win64-scalar-source-dev-01/`。

Win64 变参调用现保留 `CallSite/Arg` 指定的回调身份。实际 Debug DLL 中，两个调用分别用 RDX 和第 5 个实参的栈槽传回调。主仓 CLI 在这两处均核实了预期入口，改成同一 DLL 中的另一个入口时均报 `unproved-callback-target`。两个正确声明随后都在回调生命周期检查被拒绝。原生调用分别返回 20 和 89，主仓回放在 `tmp/regionvm/vararg-callback-main-focused-01/result.json`。

主仓注册 Debug CLI 现能在源程序中定位两类不支持的操作。实测局部栈地址减去外部地址在原始 RVA `0x1061` 报 `stack-address-observed`，把返回槽当数据读取在 `0x1069` 报 `stack-return-address-observed`。旧的栈实参别名用例仍在调用处 `0x10aa` 报 `stack-outgoing-alias`。四个正常对照全部通过新增检查，包括返回前仍留有临时栈地址的 void 函数。七份旧输出字节与修改时间均保全。命令、原指令和报告在 `tmp/regionvm/registered-c03r-main-focused-01/evidence.json`。动态栈与其他未建模的地址观察仍待处理。

主仓库候选 Debug 控制台 SHA-256 为 `db9857e6a5b6784c917339078a5e037b8e7784c38f465d3c38c0fca729c5842b`，大小 23,838,720 字节。用原始 DLL 检查所选 249 条指令、157 个具有外部可见后果的操作，208 项结构对账通过。运费和库存业务分别核对 35 和 65 条指令，逐项比对 900 和 1,725 个前驱状态绑定以及 20 和 47 个可能故障的位置。库存原始回边、私有调用及其返回地址均对上。两份业务仍以 `backend-not-ready` 退出。原始调用及报告保存在 `tmp/regionvm/source-semantics-main/` 和 `tmp/regionvm/source-semantics-main-business/`。

另从公开汇编与 C++ 重建原生 Debug DLL，使用相同初值复跑 71 个输入，595 项源表示对照一致。比较覆盖局部寄存器、标志定义掩码、重叠访存、正常及故障原子操作和故障现场。首次复核发现五个故障例的输出槽初值与原生不同，反例保存在 `tmp/regionvm/source-semantics-reference-main/first-fault-comparison/`。修正的重放输入使用原生记录的逐字节初值。另分别改动一个哨兵字节和一个标志定义位，两次检验均返回 1 并定位具体差异。正常和故意出错的三次结果均保存在 `tmp/regionvm/source-semantics-main-v4/replay/`。本次差分使用研制用的 Debug 源表示执行程序，仓库内可重建的参考执行器、求解器义务和最终产物执行仍在推进。

随后用同一套原生输入复核集成候选的两个跨 DLL 调用。原始调用方和仅以 `/VERSION:7.1` 独立重新链接的调用方都通过源合同校验。两份声明分别对应同一块调用者内存的两个重叠区间，以及外部函数同步回调调用者。逐例核对真实 IAT、被调函数、回调入口和源效果编号。两份调用方各运行十个普通项目，四次正向源绑定完成，二十次调用在发射之前退出，原 DLL 的字节与修改时间均保持。另从原始文件字节和 Win64 展开表复核三个函数范围与十四处调用相关位置。该候选工具 SHA-256 为 `6eb539cb39bc79fdd8871f152fb3602e2267f628b386c435330953e73da9e55c`。

同批复核固定的 Z3 5.3.3 对 33 份源表示查询给出 22 个 `unsat`、10 个 `sat` 和 1 个空前提，均与各提交查询的预期相符。私有调用返回分派的这份查询假设返回值已处于列出的集合，相应结论限于该前提。真实调用帧和生成产物的等价证明仍须另外建立。源绑定、参考运行与求解器复核记录在 `tmp/regionvm/source-and-call-debug-review/engineering-review.json`。首轮发现指针留存负例的证明文件缺必填字段，修复后把真实留存和材料缺损分别测到预期结果。

## 产品与强度结论

主仓库合并后的正式 Debug Test 用时 155.537 秒，Console 增量构建用时 0.892 秒，均退出 0。控制台为 24,595,968 字节，SHA-256 为 `17cba73d45e2dafc4aeffbcf186bc706de03002fc55ef923e28c9be288ec1bb4`。71 个原生输入的 672 项对照无差异，另有 6 个循环与调用、6 个 REP 字符串操作、7 个外调合同正反例分别对上。刻意改错的一个输出字节和一个标志定义位均被定位。运费和库存工程通过普通 CLI 重跑，分别核对 35 和 65 条指令，严格请求均以 `backend-not-ready` 退出。合并验证记录在 `tmp/regionvm/source-reference-integrated-main/`，业务结果在 `tmp/regionvm/source-reference-integrated-business/`。

随后在独立检出验证了包含真实业务和机器码生成的合并版本。Debug 控制台为 24,712,704 字节，SHA-256 为 `e918703774f14d9309228879ebb8fc56b2f5b0bda012c2791e35d4d9b150d6d6`，Test 用时 197.678 秒，Console 增量构建用时 0.862 秒。标准入口通过 131 项核心、23 项运行时和 15 项控制台测试，同时在 EXE 和 DLL 上分别执行了 34 个原生业务用例。另用相同输入重放，其中每种格式已实现参考执行的 22 例均匹配。两种局部布尔表示覆盖 512 次带选边的机器执行，另有 256 个状态实际通过前向或反向原生跳转到达目标布局。源语义的 39 项求解查询得到预期结果。14 次普通严格请求中，10 次到达后端待就绪，4 次在外调帧证明处停止，原有输出均保留。

对同一批原生输入，独立解码发现反汇编工具把过长指令的字节分到下一行，两种格式原先各有 5 条指令的清单缺末尾字节。修正后重新从 PE 的物理偏移解码，EXE 和 DLL 各 37 处指令全部一致。在真实记账 DLL 的入口与调用方也实测了 5 次外调。四个寄存器参数逐项吻合，在两次同步回调处复核了实际目标及返回地址。三次带第五参数的记账调用分别传入 9、1、17，记账错误用例从外部函数得到返回码 1。该原程序观测位于 `tmp/regionvm/source-reference-integrated-business/win64-real-call-observations-final/`，指令修正前后对照在同一上级目录。

主仓库首次增量链接报 `LNK1235`，已保留失败日志与当时的 Core 和控制台中间文件。移开这些构建缓存后，使用相同源文件复跑正式 Debug Test 和 Console，两次退出码均为 0，分别用时 180.276 秒和 0.873 秒。主仓库控制台大小为 24,602,112 字节，SHA-256 为 `5cf9c6d7f0e114b9f5e73de04f8ec777cb17dbb76b425980e0d3803a639a4eb0`。该文件的 14 次普通请求、当次原生业务、44 项双格式源参考对照、10 项编码与原生机器码测试的 XML 以及三类正式证据在 `tmp/regionvm/native-region-integration-main-clean/`，失败初次构建在 `tmp/regionvm/native-region-integration-main/`。上一阶段 `bc6ead0` 的工程报告另校正了 16 个子命令的实际工作目录，修订前后散列在 `tmp/regionvm/source-reference-integrated-main/command-cwd-correction.json`。

四项机制均缺少生成产品的执行证据，全区域候选证明和独立保护强度实测也仍待取得。当前成熟度为 `Bootstrap`。性能、体积和编译耗时按实测产物登记。

## 同一业务在 EXE 和 DLL 上的候选规划与外调

主仓库的 Debug 控制台使用本地注册配置，经普通工程入口运行 20 次。14 次正向请求完成原程序分析和候选规划，以 `backend-not-ready` 结束。六个阴性工程在 EXE 和 DLL 上分别验证了缺少回调证据、替换调用方 PDB、未知回调生存期的严格拒绝。20 次均保留旧输出。基于原始机器码、入口和 Win64 栈的 108 项核对均通过。旧 ABI 的原文件和带附加数据的副本分别通过 263 和 66 项检查。

在 74 块的 C02 用例上，早期控制台枚举八个候选，但每个都分成相同的 39 个窗口。随后按真实数据依赖及分支条件划分，独立从返回值和效果参数反向核对原程序的值流，并按原边核对每个寄存器合流。两种格式现在都得到 39、43、46、50 个窗口的四种分区。C02 有四处数据依赖到达返回值，158 块的 C07 有三处到达外部可见操作的参数。每个候选均覆盖原区域的块和边。本次报告的所选候选和产品摘要仍为空。全区域等价、最终机器码与保护强度各自保留独立门禁。

正式 Debug Test 和 Console 构建分别用时 173.025 秒与 0.885 秒。控制台大小为 25,730,560 字节，SHA-256 为 `7644e28050aa283bd4ebd44717119ed82074d5af213aaf64a10a97ae3d64f38f`。同次构建取得 68/68 项业务源语义对照和 39/39 项固定求解器结果。故意改错一项业务返回值后，成品比较工具在原生 EXE 和 DLL 对照上均定位到相同的失败用例。工程原始记录位于 `tmp/regionvm/business-observed-main/`，其中普通控制台记录的 SHA-256 为 `c902dd9368ddacfb2a2d059585a1289c87be85168d339bb038cc00d9924e3475`，独立窗口核对记录为 `090d1f419a7ed8c67f8b9155004ef2b52068795ff6464fdee13c2aff7a16cdd1`。比较工具的阴性对照位于 `tmp/regionvm/business-rewrite-abi-main/checker-controls/`。

可在仓库根目录运行 `build.bat -Configuration Debug -Target Test` 与 `build.bat -Configuration Debug -Target Console`。将测试输出中 `RegionVM replay evidence` 给出的目录记为 `$run`，以下命令复跑同批业务工程。运行日志、固定求解器及 libffi 的实际参数保存在上述目录的 `commands.json` 和 `review-commands.json`。

```powershell
python -B tests/regionvm/fixtures/source-ownership/run_fixture.py --suite business --manifest "$run/business/native-business-manifest.json" --console bin/win-x64-debug/VMProtectCon.exe --output tmp/regionvm/business-local-replay
```

</details>

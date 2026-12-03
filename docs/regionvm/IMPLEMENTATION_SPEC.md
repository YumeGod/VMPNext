# VMPNext RegionVM 实施规格

> **文档版本：1.0 · 日期：2026-12-03 · 状态：可进入实施的工程规格**  
> **基线仓库：** `YumeGod/VMPNext`  
> **已复核提交：** `dd40a8303afbd73a60471ef6d604d68aa37b03eb`  
> **建议入库位置：** `docs/regionvm/IMPLEMENTATION_SPEC.md`  
> **实施目标：** 重构 VM 执行模型，提高完整业务区域的语义恢复和跨构建攻击迁移成本。编译耗时、产物体积和运行耗时不作为限制性优化目标。  
> **交付状态声明：** 本文件交付的是设计、实现合同与验收方法；RegionVM 尚未实现，本文件没有宣称取得任何保护强度测量结果。

**目录**

- [1. 给实施 Codex 的总任务](#1-给实施-codex-的总任务)
- [2. 已冻结的架构决定与目标](#2-已冻结的架构决定与目标)
- [3. 基线事实、研究依据与未知项](#3-基线事实研究依据与未知项)
- [4. 实施范围、能力矩阵与发布标签](#4-实施范围能力矩阵与发布标签)
- [5. 源语义和保护表示](#5-源语义和保护表示)
- [6. Max 布局和原生转移生成](#6-max-布局和原生转移生成)
- [7. 跨边、调用与效果边界](#7-跨边调用与效果边界)
- [8. 必须补齐的生成与运行机制](#8-必须补齐的生成与运行机制)
- [9. 产物、内部 ABI 与构建证据的边界](#9-产物内部-abi-与构建证据的边界)
- [10. 产品接入与项目合同](#10-产品接入与项目合同)
- [11. 语义合同与正确性门禁](#11-语义合同与正确性门禁)
- [12. 保护强度的预注册实验](#12-保护强度的预注册实验)
- [13. 状态、证据文件与停止条件](#13-状态证据文件与停止条件)
- [14. 交接文件与文档自身的检查要求](#14-交接文件与文档自身的检查要求)
- [15. 参考来源](#15-参考来源)

## 1. 给实施 Codex 的总任务

在上述仓库中实现独立的 `regionvm` 后端。它把用户明确选择的业务区域编译成区域专用的有状态转移图，生成原生机器码执行这些转移。区域可以跨基本块、已解析的内部调用和循环；内部数据、必要条件和控制续点在联合表示中延续。只有真实宿主操作需要某些值时才提交必要投影。

本次任务包括语义 IR、区域规划、表示生成、转移综合、内存与效果、内部调用与异常、原生代码生成、PE 集成、项目配置、Core/CLI 与 Lua 生命周期、测试工具、证据格式及独立抗还原验收。不得仅扩大现有融合窗口、增加 handler 数量、改变 opcode 或添加表达式噪声后宣布完成。

**实施顺序以本文件的 M0–M8 为准。** 先建立真实基线，再实现可执行语义和引用执行器，然后实现强度后端、产品集成与独立验证。引导阶段可使用简单表示验证链路，但它不能以 `max` 模式的身份交付。

### 1.1 规范用语与执行规则

- **必须 / 禁止**：行为或验收合同，不得为通过测试自行降低。
- **默认**：本文件已经作出的工程选择，实施者可以直接采用；修改它需要记录技术理由、影响和回归证据，不应反复询问普通实现细节。
- **建议接口**：类名和函数拆分可以适配当前代码；字段表达的语义、失败行为和验收范围保持不变。
- **研究假设**：有待产物评估的保护收益，不能由单元测试或编译成功证明。
- 用户后续明确要求优先。当前仓库的 `AGENTS.md` 继续约束工作方式、代理分工、构建、提交和状态报告。本文件不授权绕过审批、访问控制或远程推送。
- 实施前检查实际 HEAD、Git 状态、适用的 `AGENTS.md` 及已有用户修改。基线不同则先生成差异清单并调整定位，不覆盖用户工作。
- 功能任务状态只使用 `Pending / In Progress / Blocked / Completed`。任何未运行、失败或外部受阻的适用 Gate 都不能写成通过。
- 每块独立工作按仓库规则构建、验证和提交。文档中的未来任务不是已经发生的提交或测试。

### 1.2 可直接使用的启动指令

```text
请在 YumeGod/VMPNext 中实施 docs/regionvm/IMPLEMENTATION_SPEC.md。
先读取适用的 AGENTS.md，检查当前 HEAD 与工作树，保护已有用户修改。
以本规格的架构合同、能力矩阵、M0–M8 依赖和验收条件为执行依据。
先完成 M0 的基线和状态登记，再按依赖推进；按仓库规定分派代理、审查、
构建、验证并逐块提交。禁止把 Bootstrap、旧 VM 回退、占位生成器或只跑
参考执行器的结果当作新后端完成。禁止为通过测试删减约定场景。
目标是完整 RegionVM 产品路径与可重复的证据，不是只写设计或演示代码。
性能、体积和编译耗时只记录，不作为缩减保护目标的理由。
未获得实际测量，不得宣称保护强度达标。独立评估、授权产品配置或工具链
确实不可用时，把对应 Gate 标为 Blocked，继续完成其他可实施任务并报告
精确阻塞。不要擅自推送远程、发布或合并。
```

## 2. 已冻结的架构决定与目标

### 2.1 架构决定

| ID | 决定 | 不允许的替代交付 |
| --- | --- | --- |
| AD-01 | 新增 `regionvm` 后端、独立规划及产物协议；保留现有 Virtualization/Mutation/Ultra 与 Classic/Advanced VM 的回归基线 | 改传统 opcode、叠加旧 mutation 或仅增加 handler 后称为新后端 |
| AD-02 | 保护单位是明确声明并验证的业务区域；纳入真实依赖的内部调用、循环和后续消费者 | 仅把无依赖函数拼成更大容器 |
| AD-03 | 分开保存源语义 IR、保护 IR 和最终产物；完整源映射、证明关系与调试信息留在构建侧，真实 EH/ABI 所需最小恢复信息单独保留 | 把源级 CFG、值映射、handler 语义目录作为运行格式 |
| AD-04 | 用区域专用转移直接连接前后物理表示；状态可以同时承载多个活值、条件和续点 | 共享完整规范帧上的通用 Decode→单操作→Encode 协议 |
| AD-05 | 所有运行参数、seed、生成器规则和进程数据都允许被攻击者知道 | 把 seed、布局数或同进程多份额当作密码学隔离 |
| AD-06 | 循环通过有限状态转移推进；每次 activation 有独立逻辑帧；内部调用不用恢复完整宿主状态 | 通过无限展开执行历史实现“动态”布局，或单个全局可覆盖 VM 上下文 |
| AD-07 | 精确区分纯计算和效果；只有能证明无额外可观察行为的窗口才能复制、重排或求值多候选 | 未选路径上的真实访存、外调或异常仍然发生 |
| AD-08 | 未证明为私有的内存均按可观察内存保守建模；源对象的别名、地址观察、重叠访问与故障是合同的一部分 | 任意指针都替换成新对象地址、破坏地址比较或别名 |
| AD-09 | 默认强模式为 `max`，所有用户声明的区域必须实际进入新后端；无法满足则失败并给出具体原因 | 静默退回 legacy/native 后仍输出“保护成功” |
| AD-10 | 不因本任务关闭许可、绑定、加载器策略、系统 ABI、展开或其他已有产品条件 | 用 Demo 成功替代正常注册产品成功，绕过策略前导 |
| AD-11 | 编译预算用于多个等价候选、验证和攻击反馈；最终只选择通过合同的候选 | 用多执行无关代码、随机排列或产物膨胀代替复杂度收益 |
| AD-12 | 正确性、产品集成、实测保护收益分别验收 | `Compiled`、`Functional` 自动等同 `SecurityValidated` |
| AD-13 | 初始发布主线是本地 Windows 用户态 AMD64 PE32+；编译器宿主能力单独登记 | 用测试进程位数替代目标架构判断，或声称其他平台已经支持 |
| AD-14 | RegionVM 原生片段和运行常量按正常代码/数据权限装配；不依赖运行时改写可执行代码 | 把 RWX、自修改或调试器拒绝机制作为本架构成立前提 |

### 2.2 需求追踪表

| 需求 ID | 必须实现或验证的目标 | 主要交付证据 |
| --- | --- | --- |
| RVM-01 | 新后端分派、独立格式、旧模式兼容 | XML/Core/CLI 配置往返、实际调用路径、传统模式回归 |
| RVM-02 | 多块、多入口/出口、内部调用与循环的区域规划 | 区域清单、未解析边拒绝、完整业务夹具 |
| RVM-03 | 位向量、寄存器部分写入、活标志及定义性语义 | 原生/源 IR 差分和边界用例 |
| RVM-04 | 内存、别名、外部效果、调用及异常的精确模型 | 效果序列、故障位置、原子单次提交、重入证据 |
| RVM-05 | 多值联合表示与编码到编码的转移生成 | 转移证明、布局覆盖、无完整规范帧检查 |
| RVM-06 | 数据与控制续点在区域内共同推进 | 跨分支、回边、内部返回的真实执行证据 |
| RVM-07 | 多候选等价重构、选择性电路化 | 候选清单、拒绝原因、消融组及化简后评估 |
| RVM-08 | 纯窗口多候选求值与私有对象规则访问 | 独立开关、适用性证明、无额外效果测试 |
| RVM-09 | 递归、回调、多线程及宿主 ABI | 每次 activation 独立性、寄存器/栈/异常验证 |
| RVM-10 | 正常产品入口、许可配置和 PE 装配 | 构建身份、产物 hash、公开入口到区域的路径证据 |
| RVM-11 | 随机与固定 seed、跨构建多样性及可复现 | seed 派生版本、规范计划 digest、多 seed 迁移实验 |
| RVM-12 | 严格覆盖、失败事务、可诊断状态 | 请求/实现一一对应报告、失败后输出不被替换 |
| RVM-13 | 自动与人工抗还原验证，区分运行膨胀 | 预登记方案、盲测、独立等价实现、删失结果与原始记录 |
| RVM-14 | 可持续交接的实施状态与证据 | 状态文档、需求—测试—提交映射、复跑命令 |

这些需求全部保留在最终追踪表。里程碑可以先后完成，但不得把早期可运行子集改名为整轮交付。

```mermaid
flowchart TD
    A["区域语义与效果"] --> B["版本化候选生成"]
    B --> C["联合表示与状态转移"]
    C --> D["原生区域产物"]
    A --> E["参考语义与验证义务"]
    C --> E
    D --> E
    E --> F{"功能和结构合同"}
    F -->|通过| G["正常产品入口验证"]
    F -->|反例或未证| H["保存诊断并严格失败"]
    G --> I["独立抗还原验收"]
```

生成器可在版本化候选集合内重试，集合耗尽后执行图中的失败分支；不得无限隐藏失败或降低合同。

### 2.3 目标与边界

**首要保护目标：** 增加恢复关键计算关系、产生可修改的独立等价实现，以及把已有分析方法迁移到新构建/新区域的成本。

**分别记录的业务目标：** 原实现结构恢复、业务行为复制、整块产物复用、策略修改。某一项目要求防移植时，整块复用成功计入该项目失败；不把不同目标混成一个百分比。

假定攻击者拥有生成器源代码和训练样本，可以选择输入，读取、记录和修改本机进程状态，观察物理 PC、内存访问、外部调用和结果。`RegionVMSeed` 不属于安全边界。真实外部效果仍然泄露其必要参数。简单或小输入域的业务可能直接被学习，区域变大或状态数变多不自动带来不可分解性。

本地 VM 无法单凭“代码很难理解”保证产物不能整体搬用。如果未来接受不同部署，远端保留核心计算或硬件隔离可另设后端；它们不代替本文件对本地 RegionVM 的交付要求。

## 3. 基线事实、研究依据与未知项

### 3.1 新基线带来的实施变化

本规格按新仓库重新建立接入方案。固定树共 976 个条目，只有根 `AGENTS.md`；没有 `nextvm_*`、`docs/nextvm/`、`tools/test-nextvm.ps1`、独立 NextVM golden 或 Qt GUI 工程。不得从上一仓库复制一组文件名后将其视为已完成依赖。[固定树][base-tree]

| 事项 | 本仓库实际基线 | 本规格的实施决定 |
| --- | --- | --- |
| 虚拟化路线 | `IntelFunction::Compile` 按 `ctVirtualization/ctMutation/ctUltra` 分派；Ultra 先 mutation 再传统 VM | 新增正交 `VMBackend=legacy/regionvm`，为 RegionVM 独立建立语义 IR、参考执行、保护 IR 和 native 生成器；不依赖上一仓库后端 |
| 传统 VM 形态 | 既有 `vtClassic` opcode 查表，也有 `vtAdvanced` 分布式 handler 跳转；不是所有配置都使用同一种集中调度 | 对照组记录实际形态、VM 数和真实边界；不把“去掉 dispatcher”本身当收益证明 |
| 接入阶段 | `BaseArchitecture::Compile` 先执行 Lua before-compilation，再进入 `Prepare`；后续准备阶段会改对象、原址空间和跳转 | 在修改前完成源快照及区域计划，先定所有权；新区域避开传统修改路径，并在最终 PE 上重验 |
| 项目设置 | `CompileOptions` 无 VMBackend、RegionVMProfile 或 RegionVMSeed | Core、XML、编译上下文及 CLI 诊断均需从零接入；缺省走传统模式，显式新请求严格失败而不回退 |
| 交互入口 | 仓库包含 Core 与 `VMProtectCon`，没有 GUI 源码 | 首发从现有 Core/CLI/`.vmp`/Lua 正常路径贯通；不创建无来源的 Qt 改动任务 |
| 构建 | Windows 入口为 `build.bat`/`build.ps1`，默认 Release x64 与 Ultimate；README 要求 v145 及 libffi；另有 Linux/macOS Make | 使用本仓库真实入口。新增源码纳入实际 vcproj 与 Make；Linux 宿主构建不等于已支持 Linux 目标 RegionVM |
| 随机 | `Core::Compile` 当前把 `rand_seed` 置 0 再 `srand` | 新 RegionVM 使用独立 32 字节 seed 和版本化派生；传统基线如实保留原随机行为 |
| 产物事务 | 首次生成直接写目标；覆盖时删除旧文件后移动临时文件 | 新请求改用全程同卷暂存、最终检查与原子替换；失败保留旧输出，后置 Lua 与最终产物 hash 纳入审计 |
| 测试 | 已有 `tests/core`、`tests/runtime`、`tests/console` 和 `tests/run_tests.py`；部分 opcode 执行差分受 Win32 条件编译约束 | 新建 Win64 原生差分、区域与效果夹具及强度协议。源码中有 test 不等于在所选构建中实际执行 |

依据分别为：[Intel 分派][base-dispatch]、[传统 VM 准备][base-vm-type]、[体系结构生命周期][base-arch-compile]、[CompileOptions][base-options]、[README][base-readme]、[Core 编译][base-core-compile]、[事务][base-transaction]、[测试 runner][base-run-tests]。更细的符号、现有测试限制和修改任务在产品接入与验证章节列出。

**此次已完成的是固定提交的源码、构建脚本和测试入口核对。没有在本次文档工作中运行 Windows 产品构建，也没有执行 RegionVM 或抗还原试验。** “已有”表示固定源码存在该逻辑；“新增”表示实施任务；“通过”只能用于将来的实际证据。

新仓库的 `AGENTS.md` 指定：主代理负责决策、审查、集成和提交，功能、测试及修复使用 `gpt-6.2-sol` 子代理并显式设置 `xhigh`，难题用 `max`；适用 Build Gates 全部有证据才可完成。实施者按当前适用文件执行，不沿用上一仓库的模型或工作流假设。[仓库约定][base-agents]

### 3.2 从攻击者视角得到的设计约束

这里的“可攻击面”是从源结构得到的分析入口，不是已完成的破解结论。传统实现已经包含多种 VM、加密与 mutation；新方案应改变可被分解的语义边界，而不将这些现有能力描述成不存在。

| 分析入口 | 当前结构为什么仍提供工作抓手 | RegionVM 必须改变及如何验收 |
| --- | --- | --- |
| handler 与客体状态关系 | opcode/handler、VM 栈、寄存器映射和链接提供可重复研究的执行协议；Advanced 改变调度形态，语义恢复仍可从输入输出着手 | 按区域直接生成编码状态转移，移除公共小操作解释 ABI；在最终机器码检查重复接口，再做独立恢复实验 |
| 源指令与小语义单元 | 当前虚拟化围绕指令、CommandBlock 与传统 VM 操作生成；局部结果可成为动态切片/合成目标 | 多输出、跨块、真实依赖的候选重构与电路化；比较化简后的整个业务，而不只比较表达式长度 |
| 入口、native 边界与效果 | 真实内存、外部调用、许可/加载策略与 native 片段仍可观察，边界可能使区域被切开 | 明确区域归属和效果合同，只投影必需值，内部活状态继续编码；coverage 对每个源边和效果对账 |
| 多构建复用 | 当前编译根随机固定；但“增加随机”本身只改变实例，不保证已恢复关系不能迁移 | 独立 seed、区域专用表示和控制/数据关联；冻结攻击规则在未见 seed 与业务域上测迁移 |
| 膨胀伪收益 | 大体积、长 trace、更多分支可消耗采集资源，但分析者可能获得相同语义捷径 | 完整组与等体积/运行/trace 成本组、离线同覆盖 trace 组分别比较；四项机制各有消融 |

这些判断的实现依据见[传统编译分派][base-dispatch]和[传统 VM 构建][base-vm-type]；语义切片、合成和化简攻击的研究依据见下一节。任何候选如果仍被局部关系拟合与拼接稳定还原，就应修改生成器，不以“没有公共 dispatcher”宣布成功。

### 3.3 有证据支持的方向与尚未证明的收益

- **研究支持的有限方向：** 将真实数据依赖组成复合语义，可能增加某些程序合成攻击的难度；跨片段状态关系是值得研究的设计方向。Loki 的表达式实验不能替代带一般控制流、内存和人工逆向的产品评估。[P1][P2]
- **必须包含的攻击路径：** 对手可以从可观察行为反向分析，或对执行窗口做语义学习，不必先完全恢复解释器。[P3][P4]
- **不能单独依赖的技术：** MBA 的历史结果具有工具、表达式类别和实验条件限制，后续工作已报告对 Loki 嵌套 MBA 的化简。[P5]
- **本项目的研究假设：** 区域级转移、真实依赖重构、联合表示和受控效果边界组合后，会提高陌生样本的边际恢复成本。该假设的真伪由本规格的独立实验决定。

表示变换在全区域函数中可能相消；两个独立状态机的直积仍可能分解。生成器不得把这些数学事实忽略后按名义状态数量宣称强度。结构检查是排除明显弱候选的工程工具，不是一般抗逆向证明。

## 4. 实施范围、能力矩阵与发布标签

### 整轮交付的精确能力范围

目标是 Windows 用户态 AMD64 PE32+ 的**整数业务区域**。以下是必须分阶段实现并实测的语义范围，不等于支持所有 x64 指令。前端对源 ISA 的每个接纳形式记录具体映射，不允许仅凭助记符判断。

| 能力 | 最终功能版本要求 | 明确不自动包含的内容 |
| --- | --- | --- |
| 数据与算术 | 8/16/32/64 位寄存器及普通内存操作数；MOV、扩展、LEA、ADD/ADC/SUB/SBB、CMP、INC/DEC/NEG、布尔运算、整数移位/旋转、普通乘除与其效果合同 | 浮点算术、SIMD 算术、x87 的完整精度/异常语义；XMM 原样保存和 ABI 传递不代表这些能力 |
| 控制 | Jcc/SETcc/CMOVcc、直接 JMP/CALL、近 RET、循环、多返回、已解析有限目标集、内部递归及区域多入口 | 未知跳转目标、重叠指令流、自修改代码、任意指令中部入口 |
| 栈与对象 | 明确源栈/宿主栈关系的已接纳帧、真实入口对象、正确的 byref/别名、私有对象和外部对象区别 | 未获证明的栈地址自省、动态 alloca、越帧地址数值依赖或返回地址观察 |
| 内存效果 | 普通有序外部访问、故障、描述符声明的外调与回调；至少一组 XCHG/XADD/CMPXCHG 等原子 RMW 及 LOCK/fence 合同 | 将 REP 等可能部分提交的复杂指令当成单个无条件原子效果；MMIO、特殊指令未建模却直接接受 |
| 异常 | 真实原生展开；已明确接纳的同步故障、外调异常传播、至少一种实际编译器语言处理器的捕获/清理与回调展开 | 任意 VEH 第一机会原始上下文、任意 CONTEXT/RIP 修改恢复、任意 setjmp/longjmp；这些需独立能力项 |
| 产品策略 | 声明接纳的许可、绑定、加载器及保护选项真实组合；公开入口和独立策略边均不能被内部调用绕过 | 用关闭保护项、Demo 运行、入口直接探针绕过策略证明正式配置成功 |

对每项能力保存 `capability_id, accepted_forms, preconditions, stage, implementation, positive_tests, negative_tests, product_evidence`。支持记录不能只填一个布尔值。上述最终要求尚未完成的阶段保持 `In Progress` 或 `Blocked`。未知变体一律精准拒绝；“拒绝正确”的测试只证明严格准入，不证明该变体已经支持。

第三方处理器、具体语言 EH 元数据版本或产品注册环境尚不可得时，必须列出实际缺口。不能把“支持 Win64”作为无限扩大合同，也不能在遇到目标区域缺口后临时缩小用户的选择范围。对精确所选区域，所有必需能力同时成立才能生成成功产物。

### 功能与强度的独立结项

交付至少报告四个独立结论：

1. 所选区域是否完整实现。
2. 所要求平台、策略和产品入口是否实际验证。
3. 哪些形式化义务已证明，哪些只有测试或受限检查。
4. 哪个冻结版本、样本分布和攻击预算下，实测保护目标是否达标。

`Functional` 可以在自己的全部 Gate 通过后使用；它不替代 M8。`SecurityValidated` 必须指明协议版本和样本范围，后续生成器变化需重新评估。完整用户目标包含保护强度，因此不能只完成 Functional 就把整个任务写成 Completed。

## 5. 源语义和保护表示

实现放入 `namespace regionvm`。建议按 `core/regionvm_source_ir.*`、`regionvm_regions.*`、`regionvm_protection_ir.*`、`regionvm_encoding.*`、`regionvm_transition.*`、`regionvm_native.*`、`regionvm_abi_win64.*`、`regionvm_verify.*` 分工。本仓库没有现成的 NextVM 源 IR 或 `nextvm::Evaluate`。必须新建源语义参考执行器、SSA/效果模型和转换验证器。已有 Intel 指令解码/发射、函数/链接对象、PE fixup 与展开数据处理可经语义对照后复用；传统 VM 的 handler 栈、寄存器映射、字节码解码和 gate ABI 不作为新状态协议。RegionVM 的逻辑 ID、布局见证和证明电路属于构建数据。传统 Virtualization/Ultra 保持独立产品与评测路径。

### 逻辑类型和对象

以下为接口约束，类型名和文件边界可随仓库调整。各类 ID 使用独立的强类型 `uint32_t`，`UINT32_MAX` 只表示编译器内的无效引用。计数、总字节、偏移合成使用受检的 64 位运算，写入 PE 前逐项验证目标格式范围。RVA 单独建型。ID 无架构数值语义。逻辑位按低位在先编号，内存采用目标 x64 小端序。

```cpp
struct ValueType { ValueKind kind; uint16_t bits; };  // Bits / EffectToken
struct SourceValue { ValueType type; Definition def; Definedness known; };
struct SourceBlock { BlockId id; std::vector<Phi> phi; std::vector<NodeRef> body;
                     Terminator term; };
struct SourcePoint { BlockId block; uint32_t position; };
struct SourceEdge { SourceEdgeId id; SourcePoint from; SourceTarget to;
                    SourceEdgeKind kind; Optional<ValueId> guard; };
struct SourceRegionIR { std::vector<SourceValue> values; std::vector<SourceBlock> blocks;
                        std::vector<SourceEdge> edges; std::vector<EffectNode> effects;
                        std::vector<Entry> entries;
                        std::vector<Exit> exits; std::vector<Origin> origins; };
struct EffectNode { EffectId id; EffectKind kind; Origin origin; ValueId in_token;
                    std::vector<ValueId> args; EffectContract contract;
                    std::vector<EffectOutcome> outcomes; };
struct EffectOutcome { EffectOutcomeId id; OutcomeKind kind; ValueId out_token;
                       std::vector<ValueId> results; Optional<SourceEdgeId> edge; };
struct Continuation { ContId id; ContKind kind; Origin origin; FrameShapeId frame;
                      std::vector<Port> live_in; std::vector<EdgeId> incoming; };
struct EncodingPlan { LayoutId id; ContId cut; PhaseId phase; Packing packing;
                      std::vector<TileCode> tiles; std::vector<MixLayer> coupling; };
struct Transition { TransId id; CutVariant from; std::vector<Arm> arms;
                    WindowDag pure; OptionalEffect effect; NativeFragmentId fragment; };
struct ArmTrigger { TriggerKind kind; Optional<ValueId> predicate;
                    Optional<EffectOutcomeId> effect_outcome; };
struct Arm { EdgeId id; ArmTrigger trigger; CutVariant to; ParallelBinding binding;
             PhaseUpdate roll; ProofId certificate; };
struct ProtectionIR { std::vector<Continuation> continuations; std::vector<EncodingPlan> layouts;
                      std::vector<Transition> transitions; std::vector<FrameShape> frames; };
```

- `Bits(w)` 为精确模 (2^w) 值。首批整数指令使用 1、8、16、32、64 位，ABI 需要时可保存 128 位 XMM 位图。浮点运算另建含舍入、异常与 MXCSR 的合同。将 XMM 当 128 位容器只覆盖原样传递。`EffectToken` 是控制与内存的依赖标记，无运行时位宽，也不参与状态编码。
- `Origin` 至少关联原函数和指令 RVA、指令子步骤、所属 EH 作用域。`Phi` 的键是前驱**边**，同一基本块的两个出边分别编号。验证入口集合、支配关系、定义先于使用、可达后继、所有读写宽度及每个观察出口的活跃性。ABI 边界调入/调出状态由实际合同描述；跨块、回边和跨调用内部的状态来自数据流求解。
- `Definedness` 按位记录常量掩码或动态布尔定义。每个动态未规定位产生一次符号选择，复制和重复读取沿用同一选择。算术逐标志定义 CF、PF、AF、ZF、SF、OF，保留不写位，区分部分写寄存器、EAX 写入清 RAX 高位、AH 写入以及移位计数掩码、零计数的原标志。校验值与定义掩码。若不确定标志可能进入分支、地址或可见结果，须提供已约定目标 CPU 语义，或由 strict 给出原始 RVA 与不支持原因。原 ISA 的未定义行为不能用 C++ 的未定义移位或溢出来模拟。
- `EffectContract` 包含访问宽度/对齐语义、读写集合或 Unknown、可别名范围、顺序/原子属性、可故障性、可重入性，以及正常、异常或不返回结果。`Continuation` 区分区域入口、循环头、合流、效果前/后、受保护调用入口/返回和真正 ABI 出口。`Port` 表示有语义的活位或定义掩码。`ParallelBinding` 记录前驱表达式到目标全部活位的同时赋值，包括丢弃的死值和新增的效果结果。
- `SourceTarget` 明确区分源块内的位置与源出口；无返回的 `EffectOutcome` 没有正常边。源 IR 仅引用 `SourceEdgeId`，不引用保护层 `ContId`。规划器建立独立的 `SourceEdgeId → vector<SourceEdgeWitness>` 多值映射。每个见证记录 `cut_variant, network_id, guard_or_outcome, optional_arm_id, machine_binding`：同一源边在不同布局有不同实例，纯菱形被并入窗口后可由窗口内 guard/select 见证且没有独立 Arm；机器位置在发射后补齐。源 φ 的前驱键始终是源边，保护续点的入边键才是 `EdgeId`。`ArmTrigger` 仅有 `Always / PurePredicate / EffectOutcome` 三类，分别携带无附加值、一个源/候选窗口布尔值、一个效果结果 ID。对每个合法可达输入证明纯转移的可选 guards 完备且互斥；效果正常/异常/不返回按真实结果唯一分派。不允许只凭 `OutcomeKind` 猜测两个普通纯出口，也不允许以不可能成立的入口假设获得空洞的验证通过。
- 每个切点的逻辑输入为 `X = (live bits, needed definedness, κ, p, r, padding)`。`κ` 为本区域有效续点集合中的编码，位数至少一位且能覆盖集合。`p` 为有限布局变体，`r` 为 32 位滚动状态。填充使用已定义的构建常量或已定义状态位，源程序不能读取。编码器在完整等宽域上可逆，程序可达状态可以只占其子集。给定某个已专门化的 native 本体入口，`κ` 和 `p` 通常已经固定，在这个条件下它们对动态依赖的贡献为零。同进程的种子、物理 PC、布局和 `r` 均按分析者可知处理。

### 区域形成和窗口切分

从产品选择的 PE 公共入口、已证明的间接入口、异常落点与调用目标建立 CFG。先给源指令建立语义、各个可观察效应与出处，再按 SCC 计算循环、调用图和跨过程存活。区域允许多个有独立适配器的合法入口。未知内部跳入、代码指针逃逸、跳表、栈别名等必须有证据支持；可在可信的外部 ABI 边界结束区域，strict 无法覆盖选中区域时返回包含地址和原因的错误。

```text
FormRegions(selected):
  graph = lift_reachable_entries(selected); verify_source(graph)
  scc = compute_control_and_call_SCCs(graph)
  effects, live, aliases, eh = solve_to_fixed_point(graph)
  group supported CFG edges and resolved calls with compatible frame/EH contracts
  start cuts at external entries/exits, loop headers, chosen joins and call/return ports
  split before each observable effect and at each of its outcomes
  bound remaining acyclic pure windows at domination/postdomination frontiers
  for each pure diamond with a rejoin and total, bounded computations:
      build both candidates and select the joined outputs with the original predicate
  for each cut/edge: derive exact live ports and parallel phi/return binding
  verify all reachable paths, exceptional edges and entry adapters are assigned
```

对同一 XML 区域所选成员，按原函数 RVA、块 RVA、边序号确定遍历次序。先为所有循环 SCC 建立头和入口，再在去除回边后的图上按逆后序扩张窗口。遇效果、额外合法入口、内部调用端口或已分配节点即停；对纯二分取最近公共后支配点，只有两个臂均在同一成员集合、控制可闭合且总求值有界时才并入。多个前驱的切点共用逻辑端口，同一被调成员多次入区只生成一套有限变体。显式成员外调用通过效果 ABI，跨选择所有权的矛盾交由 strict 报错。

源基本块结束本身无需切分。多出口窗口可以在物理分支处各自产生下一布局；跨多个块的无效果算术、条件和合流可进入同一输出电路。超大无环 DAG 可在确定性的拓扑分隔点再切分，分隔点沿用联合编码。语义含除零、溢出陷阱、未获内存合同的读取、系统调用、原子操作、外调、非终止循环的路径均无资格作为可提前求值的候选。保留原支配关系和选择性执行。区域归属统计用实际覆盖的源块、边、真实调用和效应；不得把传统 CommandBlock 或单个 handler 重命名后算作 RegionVM 区域。

## 6. Max 布局和原生转移生成

### 有限的编码语法

下列参数是可复现的首版工程默认。每个切点生成 4 个布局，`p∈[0,4)`，`r∈BV32`；每组 4 位，跨组耦合默认 3 层，批次默认试 8 个候选。记录配置、候选及选取理由。以 256 位构建种子和经长度封装的域标签派生区域/续点/前驱/变体/窗口候选流，固定种子时应稳定复现。变量数、层数和候选数没有安全位数含义。

1. **布局。** 将活位、`κ,p,r` 和必要的定义位交错分到 4 位组。在适用的区域上让一个业务值跨组，让同组及跨组的依赖来自多个真实业务源，并使控制/滚动位与业务位共同参与。来源统计排除填充、只透传的非易失寄存器和常量。切点可观察的业务维数不足时如实列为低维区域，其功能仍须验证，不能靠凑填充提高强度统计。
2. **组内双射。** 一个组的编码为 `S(u) = B · S0(A · u xor a) xor b`，`A,B∈GL(4,2)`，`a,b∈BV4`。可用固定置换 `S0 = [C,5,6,B,9,0,A,D,3,E,F,8,4,7,1,2]` 作为构造基元。对每组穷举 16 项验证正逆、每个输出对全部四个输入有依赖，且各坐标布尔代数次数至少为 2；逆向同验。失败的候选重选。恒等矩阵也是合法候选，固定置换本身仍是非线性。各组、跨边临时布局与输出布局分别派生。
3. **跨组耦合。** 每层按构建期匹配成对执行 `(A,B) → (B, A xor F(B))`，其中 `F(u)=S_j(u xor c) xor d`。用 `(C,D) → (D xor F(C), C)` 求逆。多层更换匹配，奇数组轮换未配对组。大区域用多个分片及跨片配对。整体为 `E_L = coupling ∘ group_substitutions ∘ packing_permutation`。在这个布局阶段，每个输出组每层的前驱数至多翻倍，三层后的单个输出组至多依赖 8 个输入组，实际数量还会因匹配重合或函数抵消而减少。逐输出导出形式依赖图及可达域内的有效依赖，两者分列。
4. **状态更新。** 边具有构建期奇数 `d_e∈{1,3}`，令 `p'=(p+d_e) mod 4`；原生边静态绑定对应的目标变体。示例默认 `r'=rotl32(r+c_e,7) xor fold32(u_e) xor k_e`，`u_e` 从该边已定义且可用的真实数据选取，`fold32` 将固定顺序的 32 位块零扩展末块后异或。无可用输入时使用 0 并在报告标出。该计算和更新后的 `κ'` 与业务位共同进入目标编码。回边复用有限变体，不按 `r` 枚举代码或展开路径历史。

跨边评测分别记录“哪个真实源业务谓词改变所选续点”和“该选择改变哪些活跃业务结果或效果”。用同一构建、同一入口条件和相容环境响应的成对合法执行，改变一个真实业务输入，记录所走边、输入/输出活值及效果。对支路差异使用源 IR 的守卫、两臂的平行绑定与可达见证核验。选择变化而业务结果相同、只有数据变化、固定边、不可达臂均单列。要计入历史依赖，须在相同切点及变体上给出两条真实可达历史使 `r` 变化，并跟踪这种变化对物理表示的影响。任意翻转 `κ,p,r` 的形式域试验、三个配对层、或随机更换构建种子都不足以宣称整个区域不可分解。

测试专用的 bootstrap 可从线性可逆布局和单窗口起步，验证工程接口。产品只发布 max，它必须使用经验证的非线性联合编码、跨边布局、直接转移和最终二进制检查。

### 直接构造，避免全状态解码

对入口布局 `L`、源窗口 `T` 和出口布局 `M`，`E_M ∘ T ∘ E_L⁻¹` 是验证所需的数学关系。发射器用下面的有限局部替换生成代码。完整解码器及源 SSA 参考执行器仅存在于构建/测试进程。

```text
BuildArmNetwork(L, window, arm, M):
  dag = bit_blast(window, arm.parallel_bindings, update_k_p_r)
  schedule = group_pure_gates_across_source_instructions(dag)
  src = immutable_final_layer_words(L); locals = empty_versioned_local_map()
  for cone in topological_liveness_order(schedule):
      for g in missing_source_groups(cone): locals.import(NeedLevel(L, 0, g, src))
      route_inputs_and_writable_bits_using_versioned_local_pairs(locals, cone)
      R = enumerate_local_to_local_relation(cone, old_local_codes, new_local_codes)
      inline_boolean_network(R); update_wire_placement_and_retire_last_uses()
  route_parallel_outputs_into_target_Local(M); apply_forward_coupling_layers(M)
  return typed_temporary_output_subnetwork_without_state_publication()
BuildTransition(L, window, arms):
  for arm in arms: subnets[arm] = BuildArmNetwork(L, window, arm, arm.target_layout)
  network = merge_subnets_with_verified_shared_nodes_and_guard_or_outcome_ports(subnets)
  assign_conditional_or_eager_pure_execution_according_to_PredicationPlan(network)
  prove_complete_disjoint_arm_selection_and_exactly_one_selected_state_publication()
  freeze_TransitionNetwork_and_SourceEdgeWitnesses(network)
  schedule_full_typed_network(network); size_frame_from_allocated_peak()
  emit_win64_native(network)
  check_local_proofs_and_machine_shape(); return fragment_or_diagnostic()
```

在布尔综合与机器码之间只保留一种 `TransitionNetwork`：它声明入口的物理保护域字、guard/效果结果端口、带域和版本的操作及 def/use、各后继的临时输出组、状态发布点、源逻辑阶段、效果/EH 和边对应。每臂子网络先产生编码临时结果，合装后的网络只发布所选臂一次；不返回效果没有正常发布点。未启用双臂求值时遵守条件执行，只有 `PredicationPlan` 已证明 total 的纯臂才可提前同时求值。共享节点提升同样需要定义域与效果证明。Native 后端只消费已验证网络，返回真实寄存器/arena/spill 分配、机器 PC 区间、重定位和每个发布点的对应关系。分配或指令选择产生的新临时同样纳入验证。最终 PE 完成布局、fixup 和脚本变更后，重读实际字节并独立解码，核对网络到机器的细化关系；发射器自己的伪指令和注释不能单独证明最终产物正确。`TransitionNetwork` 类型由 `core/regionvm_protection_ir.*` 唯一定义，构建属于 transition，消费属于 native，检查属于 verify。

动态覆盖使用构建侧 `SourceEdgeWitness` 与最终机器位置及实际 guard/效果结果共同判断逻辑源边。在无分支合并窗口中，不能要求每条源边拥有独立 native 跳转，也不能把双臂物理计算都计为源程序选中了两条边。完整见证留在构建侧，发布物仍只保留 ABI/EH 所需信息。

- 中间字带域、布局和 SSA 版本。层零用 `Local(layout, group, code, version)` 表示，它是分组编码后的 4 位字。第 `h>0` 层的输出用 `Coupled(layout,h,pair,side,version)` 表示。物理入口只提供最末层的耦合字。对耦合字执行分组逆置换是类型错误。要取得 `NeedLevel(L,h,g)`，若该层字已缓存则直接取。否则找到产生第 `h+1` 层、包含位置 `g` 的配对，递归取得该对在更高一层的不可变输出 `C,D`，用该层自己的 F 将它们逆推到 `h`，缓存有使用者的分量。落单位置用恒等接线。到 `h=0` 才能得到带具体 code 的 `Local`，该字仍是非线性联合编码。局部计算生成新版本，保留逆层旧版本至所有尚待展开的依赖完成。可先构图、计引用、再排程和复用存储，不能因首次取出一个组而覆盖其他组所需的旧物理字。
- 将加减、进位、移位、比较、选值及标志语义下降为定宽位电路。例如全加器可用 `s=x xor y xor c`、`c'=(x and y) or (c and (x xor y))` 表示。保留所有观察到的标志与定义掩码。用 AND、XOR、NOT 和常量即可完备，选择与进位用组合电路表示。按整窗口的依赖与最后使用排程，选取能在两组内联合求值的多个门，允许跨源指令和纯控制合流；超出的锥拆成同一保护域内的小锥。
- 编译器为每个逻辑位跟踪所在组及组内位置。交换两个不同组中的位时，输入两个 `Local`，输出重新编码的两个 `Local`。确定性路由可以依次把目标位换到有序目标位置，已就位位置跳过。计算一个两输入门时，用交换把两个输入放进同一组，把不同的目的位放在该组或另一组，再就地求值。需要扇出时保留原位或复制到空闲位。新增位先以编码常量组初始化，死亡位可被覆盖。跨边 φ 的源位均从写入前的绑定读取，环状搬移可预留两组作路由临时。两组只限制一次局部关系的输入和该局部交换所需暂存；整窗帧大小依据展开后的输入逆层、局部网络、结果暂存、目标正向层及实际机器临时的联合活跃峰值分配和检验。
- 一次替换至多读两个 4 位组。对**编译期** 256 种以内的输入，计算 `(S'₁,S'₂)(local_op((S₁,S₂)⁻¹(c)))` 的输出；重排、复制和未被消费的活位同样写入该关系。只有局部枚举器访问解码明文。运行时直接在输入编码位上求各输出函数，首版可以 Möbius 变换求代数正规形（ANF），或以 Shannon 分解产生无分支布尔选择 DAG。常量折叠、共享子式和可用的机器指令选型都要对有限真值表重验。内部入口没有可供下一次调用的统一解码 ABI、opcode、源/目的槽索引或解释循环。版本化候选集合穷尽后仍无法满足合同，则返回该窗口的失败证据；不得因运行开销高而改走较弱后端。
- 仅在两个输入均为已确认 code 的 `Local` 时枚举至多 256 行。要生成目标布局，先把同时赋值的输出路由到相应的 `Local(M)`，再从第 1 层开始按目标 M 自己的配对和 F 正向生成 `Coupled(M,h,…)`，最后层才可提交为 M 的入口状态。跨组输入逆锥和输出正锥可与局部网络融合，须保留逐层关系及最后使用的见证。多个输出在覆盖输入前暂存为编码值。选择候选时先满足语义和结构硬条件，再用真实业务来源的联合依赖、跨边变化及能抵抗基线恢复器的证据作选择与评测。构建须输出分组、跨源窗口和实际 native 片段的关联以供独立审计。

4 位、至多 256 行规定编译期局部关系的计算成本。若两个小组的输入/输出在发布机器码里总按相同界面完整暴露，分析者可以用至多 256 个覆盖所有输入的样本拟合单个关系，继而拼接区域图，隐含的局部逆变换也可能被恢复。max 发射前将所有局部网络内联到窗口级的同一布尔 DAG，以同构节点共享、相邻输出代入、XOR/AND 分配律的已验证重写和跨组就绪调度消除局部接口；原生寄存器分配以整个窗口为单位。测试发布物中有无逐门 handler、固定宽度小表解释循环和重复的完整小组调用/交接协议，并实测局部拟合与图拼接恢复率。最终保护单位是有实际业务、续点与跨边依赖的区域。容易分割的候选在强度门槛失败后须回到构造器改法。

### 优化约束和两项独立结论

`NoCanonicalFrame` 是可判定的结构门槛。物理中间量至少标为保护域字、布尔电路临时量、按目的/寿命标记的边界投影或 ABI/展开管理数据。正常内部边只能持久化保护域状态；外部操作允许短暂出现所需的原始标量，分支本身可观察。禁止优化器将有限替换提取为共享 decoder/单指令解释例程、把布局变体折叠成同一标准槽协议，或把一组源 SSA/客体寄存器完整写回统一明文帧。分配后记录原生 def/use、实际 spill 偏移、边界投影寿命和调用目标。

这个判据针对已给定、可证明的局部域与有限物理表达式。程序全局可达性若未能证明，允许返回未判定。审计在最终链接的机器码上以每条指令边界的 PC 为单位。由已验证的源到机器细化映射为每个 PC 指定逻辑阶段（未消除的多个源分支逐个核对）、通向此处的合法状态约束 `D`、源数据流求出的真实业务活值集 `B`。阶段包含源入口/前沿，允许乱序求值，但不能用编译器自行添加的伪变量改变 `B`。排除常量、未使用的非易失透传、`κ,p,r` 与填充。保留可影响业务的标志和已定义位。同一 PC 的所有可达阶段均要覆盖。已证明的外部入口、效果和出口只在其实际地址范围和所许可的投影名单内豁免。

令 `Π(q,w)` 为在 PC `q` 读取宽度 `w` 的**有限、固定**投影集合。首版枚举 GPR、已覆盖的 XMM/RFLAGS，以及生成器管理的当前/暂停 activation 的宿主帧、编码缓冲和 spill 固定物理槽位，包括已定义且尚未覆盖的残留值。未由生成器持有的调用者 home 区和源公共内存不加入这一有限状态帧判据；其可观察语义、原值泄露与必要投影仍在效果/ABI 与攻击模型中记录。允许定宽直读、固定连续切片、至多两个固定切片按固定次序拼接、最后一次零扩展或符号扩展。选择寄存器和偏移均在查询前固定。此集合排除随数据选择槽、异或/算术解码和不定长拼接。令 `Machine(q,s)` 是合法输入与已发生效果序列 `s` 在该处的物理状态，`v(s)` 是对应逻辑阶段的源值。

真实纯分支允许在确切机器 PC 范围投影该源选边所需的单个谓词，记录 `ControlProjection{source_edge,guard_value,native_range,consumer,lifetime}`。消费者必须是该逻辑分支的实际后继选择，投影用完即结束。该范围的 `B` 仅剔除这一获准谓词，其余业务活值照常检查；当只剩这个可观察谓词时，该阶段记控制投影及低维 N/A，不计作多值保护证据。禁止把源整数的各个位依次伪装成“控制投影”，禁止为中间布尔门/人工分支放宽此许可。若选择无分支 encoded-select，仍按完整内部状态审计，不凭名称获得豁免。

```text
Full(q, stage) =
  B is nonempty AND
  for every v in B, there exists a fixed pi in Pi(q,width(v))
     such that for every s in D: pi(Machine(q,s)) equals v(s) on its defined bits.
```

内部任一可达阶段满足 `Full` 就拒绝，即使滚动值仍为密文。各业务值可以对应不同的固定投影，所有投影须在同一 PC 同时可用。若要证实某投影匹配，证明其不等反例查询为 UNSAT；若要排除匹配，可给出一条合法可达执行使其不等。使用保守不变式放宽 `D` 时，放宽域上的 UNSAT 可证明匹配，放宽域上的 SAT 须验证可达后才能排除匹配。要证明某处通过，给出至少一个真实业务值，其全部有限候选均有排除证据。记录 PC、阶段、源活值、候选集合版本、覆盖分母与未判定数。未知、未覆盖、不可证可达却被用作反例均不能计通过。无业务值的阶段在该投影指标记 N/A；只有一个变化维度的阶段仍检查明确暴露，但在多值强度指标记 N/A。重复标准帧、批量解码和公共小语义协议亦各自独立触发拒绝。此定理只识别声明的机器投影，任意代数等价恢复交由攻击实验评估。

ABI 保存槽也在实际投影集合中。通常未被源业务读取的入站非易失寄存器属于透传管理状态，已按定义排除出 `B`；但自定义调用合同若把该值当真实业务输入，不能仅因它也用于恢复 ABI 就把它排除。例如某内部阶段唯一业务活值恰与必须保留的明文入站值相同，该阶段可能满足 `Full`。必须保存这个反例并拒绝该候选/区域，或给出仍满足真实展开语义的不同实现；不能扩大“ABI 豁免”覆盖整个运行期，也不能删除系统展开要求来过结构检查。新增独立负例验证这一边界。

数学验收用布局双射、局部真值表穷举、窗口/边的 BV miter、效果顺序和机器指令翻译验证构成。对每个合法前驱和定义值要求“不同输出/边/异常/效果”的反例查询为 UNSAT，或由可复核的局部证书组合证明；SAT 保存可重放反例，UNKNOWN/超时标记未证。带效果的证明使用两侧共享的符号环境响应，同一初始内存和已发生事件下核对请求、地址、宽度、顺序、次数，再将同一返回/异常与已发生内存修改分别代入双方。实际外部调用及 OS 分派另做原生差分。求解器固定版本、分发包散列与选项，可用构建期 Z3 C API 或 SMT-LIB2 CLI。目标程序运行无需求解器。归纳不变式覆盖任意循环次数，栈归纳覆盖任意支持的调用深度。正确性通过后，实际抗还原能力仍由独立基线、留出样本和真实发布二进制的恢复实验决定。

## 7. 跨边、调用与效果边界

### 合流、循环和调用帧

```text
Edge(pred, arm, dest):
  read all phi sources from pred's pre-edge binding
  update live bits, definedness, κ, p and r in one direct transition
  jump to dest's emitted entry for this variant
Loop(header):
  create one header schema and its finite variants before visiting the SCC
  bind preheader, each latch, break and each legal extra entry separately
  compile backedges to existing header variants; prove one inductive step per edge
InternalCall(callsite, target):
  publish caller's encoded resume state and ownership of its activation
  allocate a fresh child activation; bind arguments from protected domain
  execute native CALL to the child entry with its encoded continuation and caller link
InternalReturn(child):
  write encoded results to the result port owned by this caller activation
  retire child resources exactly once; native RET to the static callsite resume fragment
  join protected results into that caller's suspended layout; continue on its verified edge
```

首版内部调用采用实际平台 `CALL/RET` 配对：每个 callsite 有固定恢复片段，父 activation 在调用前预留编码结果端口，子帧返回前把结果写入该端口；子帧释放后父片段才合并暂停状态。编码逻辑续点与真实返回地址的对应由计划验证，异常仍走真正原生展开。不得用跨 activation 的间接 `JMP` 模拟普通返回或破坏启用的影子栈/CET 约束。内部代码的多续点由有限候选目标选择，不改变父子资源的唯一所有权。非局部跳转、尾调用与特殊栈协议只有在另有完整合同后接纳。

合流先统一逻辑端口，再由每条入边直达目的变体。例如 `(x,y)←(y,x)` 必须并行交换；入口之间只需满足同一切点语义，入边和物理偏移无须相同。循环正常退出、提前退出和嵌套循环分别计边。不可约 SCC 有多个外部入口时，给每个合法入口独立端口并证实归纳闭合；该阶段未支持则精确拒绝。递归 SCC 编译一次，通过每次调用独立的 activation 与编码返回续点执行。已解析目标也需证明栈、别名、返回地址观察和 EH 合同，才能作为内部边；外部可调用地址保留真实 ABI 入口。

每个 activation 拥有自己的编码缓冲、滚动值、续点与父指针。编译原生调用时保留平台所需的真实返回地址与展开链；逻辑返回续点绑定调用点和调用者的暂停布局。回调由真实 ABI 入口推入新 activation，退出时恢复对应暂停帧。TLS 如用于异常查找，保存按线程嵌套的帧链；禁止按进程、线程、函数 RVA 任意单一键复用可变状态。构建种子和只读代码可跨线程共享。内部休眠状态在允许外部调用、异常或回调前先发布，正常返回、异常离开各自只回收一次。

### 内存、错误与异常

真实内存、外部调用、原子/volatile、显式陷阱和其他可观察操作使用下述分段合同。每条选中的动态路径保持原顺序、次数、地址、宽度、值、异常和已经发生的部分效果。一个指令含多个可能部分提交的效果时，要分别建模；首版可拒绝未建模的 REP 字符串指令等场景。

1. **Prepare。** 先将仍须保留的状态存入当前 activation 的编码暂停布局，再投影当前操作的地址、值、实参或目标。前态绑定原指令 RVA、已完成的子步骤和异常作用域。真实操作可能故障时，正常后继的值尚未提交。
2. **Perform。** 只在原条件成立时执行真实访问或调用一次，标注可故障的 native PC 范围。volatile、共享/映射内存须保留实际访存；原子 RMW、内存序、成功/失败结果和 fence 使用目标可证明等价的操作。未知别名采用保守顺序，效果令牌在控制合流处取实际前驱。不同线程按源架构允许的同步结果验证；禁止将一次可故障访存跨分支缓存、加宽、重做或吞掉。
3. **Resume / Unwind。** 正常结果与仍编码的暂停状态直接合成下一布局。异常按该效果已发生的动作和前态选择异常续点；外调内部已经写入的内存继续可见。无返回调用没有正常后继；编译器失败使用单独的诊断通道。CPU 故障、C++ 抛出和用户程序自有错误返回值各保留其来源语义。

对象分三类，分类进入同一个 `ObjectPlan`：普通可观察对象保持真实地址和唯一后备字节；经明确 `StackBorrow="relocatable-sync"` 合同且已证明地址用法允许重定位的源局部，可用唯一 `LocalSlab` 同步借给外部函数/回调/funclet；完全不被外部直接解引用、无逃逸/共享/volatile/atomic 的对象才有资格进入编码私有内存。即使同步借用不留下指针，也不能同时保留一个 encoded-scan 副本，使外部看到不同字节。源对象的生命周期、字节重叠、取址/比较及故障语义逐项保持。未获证明对象使用真实效果边界；不会因这一个外部访问就恢复整个区域状态。

Win64 每个分配栈/保存非易失寄存器/发出调用的范围必须生成实际可用的 `.pdata/.xdata`，精确描述 prolog、epilog、栈大小与寄存器恢复。只有当前 PC 确实位于可按叶函数直接虚拟返回的物理帧，才可依 ABI 省略展开项。通过 `JMP` 进入、继承已调整 RSP 和保存槽的纯算术片段，即使自己没有栈指令或 `CALL`，仍须由正确的记录/链式展开覆盖其 PC。工具建立 `native PC range → activation/layout, effect, original RVA, EH state`，并为受支持的语言 handler 生成相应作用域表、funclet 和 landing 适配。正常返回与展开的析构/清理顺序分别验证，加入跨片段跳转时展开的独立正例。仅有地址映射不足以支持 C++ 捕获、SEH filter 或恢复执行。[Microsoft x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64)

异常传播、内部捕获、读写 `CONTEXT` 后继续执行分别验收。捕获/过滤器可见的寄存器、标志、异常码、读写方向、故障地址及逻辑来源按合同投影；允许恢复时把过滤器写回的上下文重新绑定到合法恢复入口。Windows 调试器及 VEH 可以在栈展开前见到实际物理故障 PC。若产品要求第三方第一机会观察者得到原始 RIP/全上下文，必须另有可验证的原址路径或专用实现，并为该场景做实测。逐点 EH 映射不能自动满足这项要求。未实现的 funclet 版本、`setjmp/longjmp`、任意 RIP 恢复、栈地址或返回地址自省等需在收录区域前识别并给出 strict 诊断。[Microsoft vectored exception handling](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)

### Win64 外调边界

`CallDescriptor` 至少含 ABI 种类、直接目标或可证明的间接目标集、实参位置/宽度/顺序、栈实参范围、byref/别名、隐藏结构返回指针、可变参和浮点复制规则、返回/可观察易失状态、非易失状态、内存效果、重入/异常属性及其证据来源。允许可信签名、用户显式描述符或经验证的机器级适配。无 C 原型时，只有在实际寄存器、栈参数区、可观察内存和必要返回状态均可完整传递时才准入；仅凭 `call` 或导入名称猜测参数个数将导致 strict 失败。外调与回调入口分别定义描述符。

桥按参数序号使用 RCX/RDX/R8/R9 或 XMM0–3，预留 32 字节 home space，在真正 `CALL` 前保持 16 字节栈对齐，普通调用帧的被调入口 RSP 模 16 等于 8。第 5 个普通栈参数位于被调入口 `[RSP+40]`；依描述符处理可变参/无原型浮点的 GPR 副本、间接传递和隐藏返回指针。保存/恢复 RBX、RBP、RDI、RSI、RSP、R12–R15 和 XMM6–15 的 ABI 非易失部分，并保留合同要求的 MXCSR 等状态。外调结果按实际约定从 RAX/XMM0、隐藏指针或其他已证明的可见机器位置采集。桥传入的 byref 指针必须仍指向调用者实际对象，客体 RSP 与宿主私有帧的位置要明确区分。回调、递归、两个并发线程及受保护帧之间的异常传播均使用最终 PE 做原生差分。[Microsoft x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention) · [Microsoft x64 stack usage](https://learn.microsoft.com/en-us/cpp/build/stack-usage)

### 最小贯通样例与覆盖界限

固定一个入口到出口的夹具。循环头活跃 `a,b,n`，两个分支的纯计算分别更新 `a` 或 `b`，合流进行 `n−1`；其中一条选定边执行 `load32(p)`，另有已解析内部调用，循环后调用一个有描述符的外部函数。构建物必须指出哪个窗口跨过原 CFG 边，哪个回边直接进入另一布局，哪次内部调用实际创建并返回 activation，以及 load/外调每条路径的投影、正常与异常后继。输入至少使两条分支各自被选择，覆盖 0/1/多轮、被跳过的非法指针、真正的故障、嵌套回调与并发。真实地址故障只在原选中路径出现，恢复后的无关活值仍由受保护状态传递。若首个里程碑只支持无效果叶函数，其状态仅表示位电路和纯窗口实现已验证；循环/调用、效果/异常、产品入口及强度实验各自保留独立交付门槛。

### 源栈与宿主栈的具体策略

首版收录 **固定大小、可证明允许重定位的源局部栈区**。宿主采用真正的 Win64 调用帧。每个 activation 分别计算 `host_frame_bytes` 与 `arena_bytes`。prolog 只分配实际宿主帧：低地址端从当前宿主 RSP 起为真实外调预留 home space 和最大已知栈参数区，再放管理指针、ABI 保存区、有限的机器临时槽及独立连续的源局部后备区 `LocalSlab`。持久编码状态、大块编码 spill 和电路临时网络进入该 activation 独占的可写、不可执行 arena，不能因用户不限制体积与运行开销，就把整张图的临时空间塞入宿主栈。寄存器分配器以实际联合活跃峰计算 arena 空间，禁止沿用无关的旧固定帧上限。

布局器验证宿主各区间两两不交，与入站返回槽也不交，并为 prolog、所需栈探测和实际保存位置发射展开信息。arena 有独立的基址、大小、对齐、所有权及异常释放记录；真实机器审计覆盖其固定槽及残留值。真正的 native CALL 在当前宿主 RSP 以下压入返回地址。子帧在更低地址另行分配自己的宿主区和独立 arena；回调和递归遵守同一规则。`host_frame_bytes` 留在构建/展开记录，运行描述符的 `activation_bytes` 定义为 arena 总字节数，`encoded_state_bytes` 是其持久状态子集。

对 arena 分配及回收使用明确的运行管理接口，不能让分配器意外调用用户业务或重入半初始化区域。成功、正常返回、异常退出各自只有一个资源所有者。功能等价的资源前提必须包含所需宿主栈与 arena 可用；资源耗尽属于单独的保护器运行失败，不得伪造源程序正常返回或改走旧后端。嵌套调用分配失败之前已提交的业务效果不能假称回滚，也不能在重试时重复提交。必须单独测试首层与嵌套失败、回调异常和只释放一次，且不能由这些失败用例声称支持相同的源程序 OOM/栈耗尽时机。

1. **建立地址映射。** 提升源栈指针为 `StackRef(activation, entry_relative_offset)`。对常量幅度的 push/pop/sub/add、已证实的帧指针别名和 CFG 合流求不动点，得到每个访问的偏移/宽度、所有可达的局部区间 `[lo,hi)`、所需对齐及生命期。对经证实私有或允许重定位的局部字节，映射为 `addr(o)=slab_base+(o-lo)`。选择 `slab_base` 的同余类使所有原有对齐成立，重叠的字节、同对象内部差值和已证实的指针相等关系逐字节保持。对返回地址槽和跨分类的访问另行判定。接收自原生调用者的指针始终保留其真实值。真正 ABI 入站参数区从原公共入口处、执行任何改栈指令前捕获的 entry-RSP 确定。若桥自身另有一级 native CALL，须显式转交原始栈锚与入参寄存器。已存在于调用者的栈对象和借用的入站字节直接映射原地址。
2. **调用和别名。** 在源内部 CALL 处，以源调用前的逻辑栈指针 `s` 定义子帧逻辑入口 `s-8`。子帧访问 `[entry+8, entry+40)` 的 home 区及从 `entry+40` 开始的已知栈实参时，借用父帧 `s+0` 或 `s+32` 起的同一后备字节，不复制出第二份。子帧自有负偏移局部归自己的 slab。源返回槽仅用于已证实的普通调用与返回控制。外调桥将已知按值参数排入实际 outgoing 区；传给明确允许重定位、同步借用的外部函数的局部 byref 则直接指向唯一的 slab 字节。两个重叠指针、调用返回前同步重入的回调必须看到相同地址及写入。描述符须保证借用对象的寿命、别名和地址用法；无法证明禁止地址数值外泄或超出约定寿命的持有时，strict 拒绝。若外部 callee 能同时通过自己的 home/栈实参槽与另一个指针触及源 caller 的同一 outgoing 字节，或该 callee 对栈槽的写入在正常/异常/回调路径仍活跃，首版双区布局无法原样满足。这类调用须使用已通过实测的真实栈窗口适配；其缺席时以 `stack-outgoing-alias` 拒绝，禁止按参数复制后继续。
3. **展开和观察边界。** 暂停的父帧和 slab 保持到子调用、同步回调以及相应异常过滤/清理结束。原生展开依真实宿主 RSP 和元数据执行；受支持的源作用域通过 PC/activation 映射访问同一源局部。最后一个需要该帧的 funclet 完成后才释放。首版需对取址做来源分析。把局部地址转成可观察整数、与未知外部地址作差或排序、读取或改写机器返回地址、动态 alloca/栈切换、手工走栈、依赖 TEB/Windows 栈界限、守卫页或精确栈溢出时机，均需独立的真实栈语义适配。未知指针来源和未受支持的地址自省带原始 RVA 严格拒绝。此配置的等价域明确要求被比较运行拥有足够宿主栈空间；若目标要求在相同递归深度产生相同的栈耗尽故障，额外保护帧会改变资源占用，这项能力须单独验证，内存充足条件不能替代该项验收。

必须在实际 PE 运行以下反例或验证预期收录失败，并核对具体原因。

| 夹具 | 必须观察到的结果 |
|---|---|
| 同一 4 字节局部以字节指针同时传 `p`、`p+2` 给有同步借用合同的外调。它先写 `0x11223344`，同步回调递归进入同一保护函数，最后经 `p+2` 写入 `0x6677` | 外层字节为 `44 33 77 66`，子帧有自己的局部；同一外部调用者对象如通过两个入口传入，其指针仍相等。按实参复制临时缓冲会违反断言。 |
| 源 caller 将 `lea rcx,[rsp+20h]` 与第 5 个栈实参传入同一外部汇编函数；被调者写 `[entry_rsp+28h]`，再从 RCX 读取 | 原生双方访问同一字节。首版应在 caller 的 CALL RVA 报 `stack-outgoing-alias`；将来真实窗口适配需运行到 callee 并读回写入值。 |
| 分别制作两段最小汇编：把局部地址与传入的未知地址相减后返回；从 `[rsp]` 取 native 返回地址并向外部记录 | 首版分别于确切 RVA 报 `stack-address-observed` 与 `stack-return-address-observed`。把两段合成一个失败用例会掩盖漏检。 |

## 8. 必须补齐的生成与运行机制

本节与核心构造共同定义最终 `max`。局部 4 位编码是生成与局部验证的手段，保护单位仍是跨源指令、跨块的完整窗口与跨窗口状态关系。不得为每个小组生成可被重复调用的公共函数、handler 或查表解释器。

### 区域等价重构的可执行起点

在位电路化之前增加 `RewriteRegion`，输入是冻结的整个 `SourceRegionIR`、全部入口/出口、效果合同与成员集合，输出多个完整的 `RegionCandidate`。每个候选持有自己的等价语义图、切点集合、多输出窗口、跨窗口绑定与验证义务；窗口重写只是其中的子步骤。不得对每个小窗口独立选一个“最好”结果后拼起来，再把这种局部选择声称为全区域搜索。

`RegionCandidate` 至少含 `candidate_id, source_digest, members, semantic_graph, entry_exit_relation, effect_relation, loop_call_invariants, cuts, windows, cross_window_bindings, rewrite_proofs, encoding_policy, schedule_policy, rejection`。候选 ID 及各子流稳定派生；入口/效果/异常与源语义的关系在全区域范围复核。候选的评分和最终选择也以整个区域为单位，选择后再次验证所有连接边与整个产品入口，而不是只验证窗口各自成立。

区域候选必须联合改变真实计算结构：跨源基本块共享或重算多输出依赖；对合法纯菱形改变条件表达、合流组织与计算分配；改变不切断效果依赖的纯窗口边界及跨窗口编码绑定。至少两类结构变换在同一区域的不同候选中出现。循环和递归仍用有限转移表示，候选必须保持全部回边、返回续点及归纳关系；不能只比较固定展开次数。进一步内联私有纯 helper 或改循环形状时，需额外证明调用/异常/终止和栈观察合同；它们不作为先做局部示范就结束整轮的借口。

首版至少包含以下规则族；每条规则有位宽、定义性、效果和别名的适用前提及验证证书。

| 规则族 | 首版实现内容 | 必须拒绝的情况 |
| --- | --- | --- |
| 模运算等价 | 模 2^w 的加法重关联、交换、加减重组；布尔恒等式与比较的等价位电路 | 依赖 signed C++ 溢出、改变被观察到的标志或忽略位宽 |
| 多输出共用 | 对结果、进位/借位、比较谓词和后继选择共同形成 DAG；在多个真实消费者之间调整共享或重算 | 仅增加不影响任何可见结果/后继状态的计算来提高指标 |
| 算术电路 | 至少实现逐位进位、分组进位两种结构；比较可从借位、位前缀等已验证结构生成 | 把不同电路节点数量直接换算成保护强度 |
| 控制并入 | 有共同后支配点的纯菱形使用受验证的 select/掩码组合；逻辑结果与下一续点一起生成 | 非终止子路径、未证明无故障运算、真实读写或调用被提前执行 |
| 跨块排程 | 在完整纯窗口的依赖图上分片、联合多个输出锥；不以每条源指令的结束作为默认边界 | 把传统单指令/handler 边界原样保留，或对内存效果跨序移动 |

默认按成员、源边和窗口规范化 digest 排序，对每个区域生成 8 个完整候选。候选 0 是固定、可重放的非线性构造；其余由独立域的种子流选择合法的区域重写、切点、布局和排程。这个数值可以在版本化配置中提高，无性能预算回退逻辑；所有候选都不合格时明确失败。源语义退化为无可重构常量等情形时记录语义等价类的实际数量；标准多块正例必须得到至少两个结构不同、全区域验证通过的候选，不能用 seed 改名或寄存器重命名凑数。

```text
SelectRegionCandidate(region, seed):
  source = VerifyAndFreezeSourceIR(region)
  candidates = EnumerateCandidatesInCanonicalOrder(source, seed, generator_version)
  for each candidate:
      form multi-output windows and verify rewrite obligations
      lower to protected transitions and verify layouts / edges / effects
      emit + link into a testable placement, audit final-machine structure
      record proved, disproved, not-proved and structural-rejected separately
  retain only candidates satisfying all mandatory contracts
  rank by versioned deterministic structural policy and fixed development evidence
  select using structural rank, then canonical candidate digest as tie-breaker
  if no acceptable candidate: report all relevant rejection categories
```

候选选择不得依据线程完成先后、墙钟耗时或当次测量噪声。求解器和规则版本、确定性资源限制及所有候选结果进入重放清单。默认不以墙钟超时选择较弱结果；外部取消或资源不足导致本次证明无法完成时，报告 `proof-not-established`，保留检查点。需要证明的候选未判定，不能在报告中写成“已证明错误”。相同配置的完整重放必须采用相同候选集、规则版本和排序规则。

产品编译器不能擅自运行用户业务并触发真实外部效果来选择候选。开发期的攻击反馈来自隔离、可重放的评测夹具及明确的环境 oracle；正式编译可使用该版本固定的选择规则。结构评分是代理指标，不是对本次用户程序的实测安全分数。最终强度评估继续以真实发布产物为对象。

### 私有对象及规则扫描

增加构建侧 `PrivateObjectPlan`，至少含 `ObjectId`、来源/生命周期、字节长度表达式、允许的对象与偏移域、对齐、真实或重定位后备存储、别名证明、地址观察证明、初始定义字节、合法读写宽度和故障合同。静态分析、可信描述符及源元数据的证据来源分别记录，不能从函数名字推断对象私有。

首版为每个可编码对象证明静态最大后备容量 `capacity_bytes`，逻辑长度 `logical_length` 可以随合法输入变化，但须证明 `0 ≤ logical_length ≤ capacity_bytes` 以及每个实际源访问的合法偏移域。所有入口/变体中持久状态、这些容量和实际 scratch 活跃峰共同确定运行描述符的固定 `activation_bytes`。`encoded-scan` 默认扫描该对象的全部后备容量，含非当前逻辑长度内但由保护器安全初始化的物理单元，因此成本也不依赖逻辑索引。对源未定义字节保留定义掩码；可以初始化物理承载位以避免宿主未定义读取，但不得把该初始化当成源值已定义。

源程序自身的边界检查、非法访问行为与故障仍依原语义。不得因分配了更大编码后备区，使源越界访问“合法化”，也不能凭高层对象名为原生机器码添加新的可见陷阱。无法证明容量或全部访问域时，使用真实效果访问；用户明确要求该对象私有化则 strict 失败。首版不接纳无限制容量的 encoded-scan；若以后支持，必须新增版本化的动态对象分配、所有权、OOM/异常与释放合同，不能把动态大小偷偷塞进静态描述符。动态长度正例应包含小于容量的长度、相同容量不同索引，以及原始检查拒绝访问的路径。

只有以下条件同时成立才能启用私有对象后端：对象所有访问都归属该区域，区域外代码、回调或语言 funclet 均不直接解引用它；没有外部别名、共享、volatile 或 atomic；地址身份和指针比较可按已证明的对象关系保持；物理后备存储的整个访问范围有效；额外物理访问不会新增源程序可见的故障或效果。`Escape="never"` 的同步借用对象仍可能被外部直接读写，应使用上一节规定的唯一真实后备，不能据此取得扫描资格。任何条件不成立，就继续使用真实效果访问，并公开这个边界；用户要求该对象必须私有化但无法证明时，整个请求失败。

首版必须提供两个可比较实现：

1. `encoded-direct`：对象内容以保护域字保存，逻辑 offset 通过已验证转换访问；不声称隐藏其访问模式。
2. `encoded-scan`：每次逻辑访问按固定方向遍历该对象全部容量的物理单元；用编码域选择组合读结果，写操作以掩码更新相应字节，其余保持原值。跨单元和 1/2/4/8 字节重叠读写采用目标小端语义。原子对象无资格进入这个后端，禁止借扫描拆开原本单次的原子访问。所有候选物理单元必须在源操作前已证明有效，故障源访问不能被该机制“提前成功”。

首版 `encoded-scan` 的扫描范围由已分配的固定容量决定，不能依被隐藏的逻辑索引跳过单元。必须用两个不同索引、同一对象长度/容量的实际地址序列验证该属性，并分别报告读/写地址和业务结果。进程观察者仍能读取物理数据和选择计算；本机制没有同进程保密保证。

需要新增独立用例 `RegionVMUnitPrivateMemory.*` 与 `RegionVMProductPrivateMemory.*`：逐字节重叠写、零长度边界、动态合法长度、不同索引同序列、错误索引原故障/明确准入失败、地址逃逸后拒绝、回调保存指针后不得继续使用私有副本。不得把私有访问地址测试替换为输出 checksum。实际区域没有合格私有对象时，该机制标记 N/A 并给出对象分析依据；实现和专门夹具仍须完成。

### 纯窗口多候选求值

新增 `PredicationPlan`，记录原条件、共同后支配点、两臂的终止证明、全部节点的 totalness、输出绑定及未选分支应无效果的证据。选择逻辑与输出状态一同进入保护电路。最低正例覆盖两臂多指令运算、合流 φ、条件参与后续循环；最低负例覆盖除零、可能失效的加载、写、外调、原子以及不终止的路径。

`max` 对合法窗口产生至少一份启用和一份不启用的候选，选择记录指出结果。不存在合法窗口时给出 N/A 原因；不能把整个必选区域移出新后端。该机制独立消融，避免把不同窗口覆盖误当作新控制表示的收益。

### 四项机制的实际启用门禁

四项机制都属于整轮实现范围。某个真实区域可以依据语义分析证明某项无适用对象；这只允许该区域标记 N/A，不允许删除模块或相应正例。专门的 must_execute 夹具必须让最终选中产物实际包含并执行对应机制：至少两个不止寄存器重命名的已证区域候选；至少两种算术电路族在实际产品中被选中运行；至少一个合法纯菱形在同一次执行中完成两臂计算后按原谓词选择；至少一个合法私有对象的每次访问按全扫描规则执行。两个区域候选/两类电路分别通过受控测试选择生成独立的实际 PE 并运行，不要求一次产品同时执行两个完整区域候选；测试选择不能绕过正常准入或证明。候选清单里“曾生成但未选中”、只有单元执行器、或所有产品都被标为不适用，均不能通过该机制的产品 Gate。

编译阶段的多候选搜索与运行阶段的纯双臂求值分别计数：前者选择一个等价区域产物，后者在同一次受保护执行中计算两个合法纯路径的候选结果。私有扫描同样以真实动态地址序列验收。强度实验须保留分别关闭每项机制的消融，不能以总体体积变大取代任一机制的证据。

## 9. 产物、内部 ABI 与构建证据的边界

### 原生区域产物

新增 `RegionArtifact` 构建对象，最少包含：`region_id`、规范输入 digest、`NativeFragment[]`、`ReadOnlyBlob[]`、`EntryBinding[]`、`Relocation[]`、`UnwindPlan[]`、`EffectThunk[]`、必须的异常恢复数据及构建侧 `EvidenceIndex`。每个原生片段有明确的目标变体、字节、对齐、符号引用、平台展开与验证结果。

它不复用传统 VM 的 opcode 编号和 handler 解释协议，不序列化可通用解释的“opcode/src slots/dst slots/block target”指令流。原生内部边直接链接到该区域发射的片段；有限的间接目标集如用于内部返回，需要由该区域自己的续点关系计算并验证。

发布 PE 只包含运行所需的数据。完整 SourceRegionIR、源 SSA 到物理位映射、候选树、局部真值表验证材料、逐转移证明、攻击测量和完整覆盖图存于构建侧。EH、恢复或外部 ABI 确实需要的最小映射保留，并在暴露报告中列出；不能删除它们来追求表面上的元数据缺失。

初版运行描述符使用明确字节布局，禁止直接写 C++ `sizeof(struct)`。每个区域一份只读 `RegionRuntimeDescriptorV1`，目标小端序：

| 偏移 | 长度 | 字段 | 合同 |
| --- | --- | --- | --- |
| 0 | 4 | magic | 固定 ASCII `RVN3`；识别版本，不具有防护强度含义 |
| 4 | 2 | abi_version | 1 |
| 6 | 2 | descriptor_bytes | 48 |
| 8 | 8 | runtime_region_id | 构建内唯一，关联所生成的区域机器，不等同原函数 RVA |
| 16 | 8 | encoded_state_bytes | 该区域单 activation 所需保护状态的最大字节数 |
| 24 | 8 | activation_bytes | 该 activation 的 arena 总量，包含其中的管理数据、持久编码状态、临时峰值及对齐；不包含宿主栈帧 |
| 32 | 4 | state_alignment | 初版 16，所有布局满足；变更需提高 ABI 版本或兼容声明 |
| 36 | 4 | flags | bit0 为具备异常恢复映射，其余初版必须为零；不是安全等级标签 |
| 40 | 4 | eh_map_rva | 无映射时为零；否则指向经过验证的运行时恢复范围表 |
| 44 | 4 | eh_map_bytes | 与上字段同时为零或同时有效，长度必须为记录大小的整数倍 |

如启用范围表，每条记录为 `begin_rva,end_rva,normal_resume_thunk_rva,fault_resume_thunk_rva` 四个小端 uint32。范围按地址排序、半开且不重叠；不适用的 thunk 为零，其语义通过 flags/对应效果合同校验。表仅服务需要恢复的真实效果区间，不能退化成每条虚拟指令的语义目录。故障与语言异常需要的具体元数据由原生范围的 `.pdata/.xdata` 和已支持的 personality 实现；这张表本身不代表一般 EH 已支持。

模块布局可使用 `.rvmtext`（RX）与 `.rvmdata`（R）为默认节名；可按原产品布局合并兼容节。运行状态使用可写且不可执行的存储。所有长度累加、地址、PE RVA、重定位、节权限和表边界在最终链接后重读验证。PE 自身的表示上限属于格式正确性约束，不是性能预算；超过时输出 `RVM_PE_FORMAT_OVERFLOW`，不得截断或回退。

### 运行管理与语义状态隔离

公共管理头允许保存实际分配基址、区域描述符、父 activation、资源所有权与异常定位所需数据。它不得保存通用、明文的客体 GPR 数组、逐指令 opcode 或规范化虚拟 PC。内部续点按保护 IR 表示；宿主真实返回地址和系统展开数据保持平台要求。

每个效果 thunk 的输入投影清单、允许暴露的数据、暂停布局、正常后继和故障后继都在构建证据中具体列出。投影寿命结束后，内部边不能依赖其成为公共标准帧。必要的内存写、ABI 参数或处理器上下文可以暴露；不能以“不出现任何原值”作为无法兑现的保证。

最终机器码审计必须标明能检查的投影类别和未知项。对原生寄存器、spill、固定切片的有限检查未发现规范帧，不意味着已经排除了任意代数恢复算法。

### 构建 seed 与稳定派生

`RegionVMSeed` 为新增的 32 字节字段，本基线没有旧 `VMSeed` 字段。新派生与传统 `rand()` 流隔离。初始实现选择 HMAC-SHA-256 作确定性派生：以这 32 字节为 key，以长度前缀编码的 `generator_version,input_digest,region_id,cut_id,phase,candidate_id,purpose,counter` 为消息。整数统一小端固定宽度，字符串使用 UTF-8 与 uint32 长度，counter 为 uint64；禁止依赖 locale、map 指针地址或无序容器遍历。随机抽样需要均匀域时使用拒绝采样，避免不同实现的取模/浮点差异改变重放。

crypto 实现优先复用仓库中经核对的标准实现或固定依赖，不写自创散列。系统随机仅在编译事务开始取一次根 seed；后续派生不依赖全局 `rand()`。运行时 `r` 初值由入口专用域派生，所有可能的后续 `r` 都必须满足转移合同，不因其可预测而改变正确性或安全主张。seed 的重放清单留在构建侧，正式攻击评估允许对方获得它。

## 10. 产品接入与项目合同

源码定位使用 [YumeGod/VMPNext 固定提交 `dd40a8303afbd73a60471ef6d604d68aa37b03eb`][vmpn-base]。下表为该提交中的行为。RegionVM 的配置、模块、诊断和验收入口均为本规格的实施合同。

| 位置 | 固定提交中的行为 | 接入点 |
| --- | --- | --- |
| `core/files.h`、`core/intel.cc` | `CompilationType` 中 Virtualization、Mutation、Ultra 分别为 0、1、2。`IntelFunction::Compile` 分别运行现有虚拟化、原生变异及 `Mutate` 后虚拟化。`CompileOptions` 目前传入 flags、VM 参数、脚本、许可等。 | 在项目编译上下文新增 `VMBackend` 和区域配置快照。通过区域所有者分派独立产物，保留三种原有 `CompilationType` 值及区外行为。[类型][vmpn-ct]、[分派][vmpn-intel]、[编译参数][vmpn-options] |
| `core/core.h`、`core/core.cc` | `Open` 识别输入与项目，先装默认模板，再尝试 XML、INI、默认函数。XML 从 `Document/Protection` 读取项目参数和 `Procedures`，另载入 `DLLBox`、Lua。`Save` 写版本 2，`SaveAs` 重基路径，`Close` 清理项目数据。 | 唯一配置解析器接入这些路径，用三态结果区分项目缺失或其他合法格式、有效项目、已识别但配置有误。配置错误直接终止 `Open`。[项目入口][vmpn-open]、[XML 字段][vmpn-xml]、[保存][vmpn-save]、[关闭][vmpn-close] |
| `ProjectTemplate`、`ProjectTemplateManager` | 设置文件 `Templates/Template` 保存 Options、VM 节名和消息。默认模板的 `Init` 使用 `cpMaximumProtection`，还以全局 `rand()` 产生节名。 | 模板仍提供通用项目设置。项目文件独立保存显式后端、区域、接口和 seed。对应用模板后的有效策略重新验证，模板从不激活 RegionVM。[模板][vmpn-template]、[默认选项][vmpn-project-flags] |
| `core/processors.*`、`core/files.cc` | `AddByAddress` 可改已有对象的类型、选项、启用状态和目录。读入 SDK 标记时保存默认编译类型和内部 LockToKey，后续 getter 返回其有效值。`BaseArchitecture::Prepare` 依据 SDK、项目、启用函数及许可计算 runtime 策略。 | 在功能对象变更前登记选择来源和显式冲突。在正常准备链保留原有有效策略和入口语义，给新增对象带上区域归属。[^vmpn-sources] |
| `VMProtectCon/main.cc`、`VMProtectCon/console.cc` | CLI 支持位置参数和 `-pf -sf -lf -bd -wm -we`，依次打开 Core、应用覆盖并编译。`ConsoleLog` 将 V/M/U 对应到原枚举，`-we` 会抛出中止异常。当前仓库发布核心与 CLI，解决方案中的产品前端为 `VMProtectCon`。 | 使用现有命令行保护入口和诊断通道。首发界面范围为 Core API、CLI、XML 与 Lua；GUI 后续按具备源码的产品单独接入。[用法][vmpn-cli-usage]、[调用路径][vmpn-cli-main]、[日志][vmpn-console]、[解决方案][vmpn-sln] |
| `core/script.*`、`core/files.cc`、`core/pefile.cc` | 脚本先执行顶层代码，再由架构编译执行 `OnBeforeCompilation`、`OnBeforeSaveFile`、按需 `OnBeforePackFile` 及 `OnAfterSaveFile`。`Core::Compile` 发布后调用 `OnAfterCompilation`。Lua 的 `outputFileName()` 当前返回配置的绝对输出路径，`Script::core_` 当前为静态指针。 | 在可变脚本阶段后对账并冻结。RegionVM 保存钩子使用暂存文件，最后钩子移入发布前，验证最终被发布的字节。[架构回调][vmpn-archcompile]、[Lua 对象与路径][vmpn-script-api]、[Lua 状态与错误][vmpn-script]、[打包钩子][vmpn-pack-hook]、[PE 保存与 CRC][vmpn-pe-final]、[最终回调][vmpn-tx] |
| `core/core.cc`、`core/osutils.cc`、`core/streams.cc` | 当前编译将 tick 值覆盖为 0 后执行 `srand`。输出不存在时直写目标，已有输出则先删旧名再移动临时件。临时路径可回到系统临时目录，Windows 通用 `FileMove` 允许跨卷复制。`FileStream::Close` 会刷新缓存。 | 使用独立 RegionVM 随机派生和同目录发布事务。把刷新失败、最终文件校验与并发目标权纳入产品错误。[随机数和有效参数][vmpn-compile]、[输出事务][vmpn-tx]、[临时路径和移动][vmpn-os]、[流关闭][vmpn-streams] |


### 后端、profile 与种子

- 在 `Protection` 增加大小写敏感的 `VMBackend="legacy|regionvm"`。缺省为 `legacy`，已有 XML、INI 和无项目调用维持原分派。RegionVM 配置通过 XML 显式启用，旧 `CompilationType` 仍描述单个 Procedure 的保护方式。未知值、空值、重复属性或 legacy 项目带 RegionVM 专用声明为配置错误。
- `VMBackend="regionvm"` 唯一正式 profile 为 `RegionVMProfile="max"`，省略即 max，保存时写出。其他任何值在打开项目时失败。引导、恒等及结构消融设置由专用测试入口读取。某项必需能力尚未实现时，正式产品返回 `backend-not-ready` 或精确的能力诊断。
- `RegionVMSeed` 省略或值为 `random` 时，由系统加密随机源为一次成功开始的构建生成 32 字节根 seed。固定模式严格解析 64 个十六进制字符为 32 字节，允许大小写并存盘统一为小写。空格、前缀、符号及错长报错。熵源失败即编译失败。RegionVM 的重放使用 HMAC-SHA-256 域派生合同，独立于遗留 `srand`、模板随机节名、线程执行先后及进程 ID。回放时须给出相同的有效项目设置，包括明确的节名和策略。 [旧模板随机初始化][vmpn-template-default]、[旧编译随机初始化][vmpn-compile]
- 开始构建时固定输入和符号摘要、规范化配置、脚本及验证资料摘要、生成器和规则版本、工具链和策略。构建侧重放记录保存根 seed、候选及输出摘要。确定性的验证对象是规范计划及按产物合同规范化后的已链接区域内容。可重放的输入包括已声明的脚本环境输入。时间戳、签名、旧后端随机输出及可能由其改变的链接地址单列并明确比较范围。普通日志和交付 PE 仅携带运行所需的版本与标识；原始 seed、证明资料、完整覆盖地址图、HWID、序列号及用户路径保留在授权构建侧。

解析先于 `Core::LoadFromXML` 中会改写函数集合的步骤。显式 `-pf`、明确指定的 `.vmp` 或自动发现且已识别的 RegionVM 项目遇到格式错误时，报告项目路径、XML 行列或节点路径和原始选择器，终止 `Open`。保护选项定位导航用新字段与新节点的严格 schema；原字段正常按既有读取规则，唯有承诺给 RegionVM 的冲突必须保留并拒绝。`Core` 的 `Close`、失败的 `Open` 及再次 `Open` 清空上次配置和所有者。`Save` 按规范写回区域和接口，保留既有字段及非 RegionVM 子树，legacy 模式清除其专用字段。`SaveAs` 对证据文件的相对路径执行同样的重基和失败还原。`ProjectTemplate::ReadFromCore` 从 RegionVM 项目取模板时只取通用设置。当前基线的 XML 读取器可忽略新增字段且只检查 `Version < 2` 的兼容分支，部署入口与测试必须确认实际保护器支持该项目版本并验证构建侧归属记录。[XML 兼容分支][vmpn-xml]、[SaveAs][vmpn-save]、[模板持久化][vmpn-template]

### 区域声明与 `CompilationType` 合并

套用以下项目结构。示例的 MAP 符号及 DLL 名由对应的测试夹具提供。`RVA` 始终表示输入模块的相对地址。旧 `Procedure/@Address` 继续按原规则读取为输入地址。

```xml
<Document Version="2">
  <Protection InputFileName="order-fixture.exe" VMCodeSectionName=".prot"
              VMBackend="regionvm" RegionVMProfile="max" RegionVMSeed="random">
    <Procedures>
      <Procedure MapAddress="ComputeTotal" CompilationType="0"/>
      <Procedure MapAddress="OutsideAudit" CompilationType="2"/>
    </Procedures>
    <Regions>
      <Region Id="order-total">
        <Member MapAddress="ComputeTotal"/>
        <Member MapAddress="ApplyDiscount"/>
      </Region>
    </Regions>
  </Protection>
</Document>
```

`Protection/Regions/Region` 的 `Id` 非空且区分大小写，在工程内唯一。每个区域至少声明一个 `Member`。成员选择器恰有一个 `MapAddress` 或 `RVA`。前者使用现有精确名的代码符号查询，同名多个可用零基 `Index` 按该查询的记录顺序选定，规范清单保留实际选中地址和符号输入摘要。后者使用 `0x` 开头的 uint32 十六进制，按输入基址换算并校验范围和真实指令入口。相同成员重复声明、不同区域认领同一代码所有权、空区域、数据符号、未解析名称和不可证明的内部入口应有具体原因并失败。前端仍须验证成员的入边、函数范围、共享尾、指令边界和外部地址使用。项目名称本身不授予独占执行所有权。[旧 Procedure 读取及 `Index`][vmpn-procedures]、[MAP 查询][vmpn-map]

在任何输入位宽、可见性、架构或函数资格过滤之前登记原始请求。平台限定为实际映像是用户态 AMD64 PE32+ 的原生目标，按输入文件机器类型和映像属性校验，宿主进程位宽不能推导目标。选择表同时保留 `Procedure` 原始声明、有效函数类型、SDK 标记和 LockToKey 来源，避免旧的同地址覆盖顺序抹去显式冲突。解析后按输入模块和解析地址去重对账。

| 选择及有效类型 | 处理 |
| --- | --- |
| `legacy` 下的 `ctVirtualization`、`ctMutation`、`ctUltra` | 原分派分别执行 `CompileToVM`、`CompileToNative`、`Mutate` 加 `CompileToVM`。 |
| `regionvm` 下的已声明成员，无 `Procedure` 且与 SDK 相容 | 成员声明即创建启用的虚拟化选择。使用原有函数读取流程保留符号、SDK 类型锁及 LockToKey。默认显式附加选项为零，继承的有效策略继续生效。合成对象只用于项目视图和该次编译，Save 保留 `Member` 来源，不自动增写独立 Procedure。 |
| 已声明成员与启用的 `ctVirtualization` Procedure 或 SDK 对应 | 合并为一个区域所有者，保留原函数选项、目录、外部入口、断点偏移及 SDK 锁。将 `ExtOffset` 等来源作为待验证入口；策略能力缺失时报对应失败。 |
| 已声明成员与 `ctMutation` 或 `ctUltra`、显式 `IncludedInCompilation=false`、被 SDK 锁成相冲突类型或 Lua 删除/改为冲突类型 | 报告 `region-selection-conflict`，包含双方来源以及有效值。首发区域虚拟化入口只接纳 `ctVirtualization`。`ctUltra` 的真实 mutation→virtualization 组合属于独立合同。 |
| 区域外 Procedure、标记和原有字符串选择 | 仍由相应旧模式处理，保留旧可见入口。与已选区域相连的边由所有者分析和桥接器处理，严禁重复覆盖区域字节或绕过区域入口／策略门。覆盖报告将区外对象和 RegionVM 请求分别计数。 |

在项目打开阶段取得原始配置并建立初步绑定。Clone 后、`OnBeforeCompilation` 执行前，按需把合成选择加入钩子能观察的函数集合。钩子结束、第一次架构 `Prepare` 开始前依据原始请求和当前函数列表再次对账，明确追踪改名、删除、选择开关、类型和策略修改，冻结源快照、请求与字节／入口所有权，并给出 PE 头预留上界。后续准备只核对应有的 SDK、runtime 和 `ExtOffset` 派生边及空间需求。新入口或有效策略变化只有与冻结证据可证一致才可继续；否则严格失败，或丢弃整份克隆与暂存流后从源重规划。`AddByAddress` 仅用于确认需要新增对象的地址；已有对象直接读取并合并来源。末端每个声明成员必须对应已安装产物与实际边；一个区域失败即整个工程失败。[函数新增和覆盖行为][vmpn-addbyaddr]、[有效类型及选项][vmpn-effective]、[旧标记导入][vmpn-defaultfunc]

### 外部调用、回调与证据清单

`Protection/RegionVMInterfaces` 是同一 XML 中的版本化接口清单。`Version="1"` 必填。它描述经过核对的程序边界，来源及签名校验适用于 XML 声明和可靠编译器类型资料自动导出的描述。下面的测试模式把 DLL 外调及其回调联系到 `order-total`。

```xml
<RegionVMInterfaces Version="1">
  <CallDescriptor Id="walk-lines" ABI="win64" VarArgs="false" Returns="i32"
                  Memory="unknown" Fault="may" Unwind="may" Reenter="may">
    <Import DLL="region-fixture.dll" Name="ForEachLine"/>
    <Arg Type="ptr" Access="unknown" Escape="unknown"/>
    <Arg Type="fnptr" Callback="discount-callback"/>
    <Arg Type="u32"/>
  </CallDescriptor>
  <CallbackDescriptor Id="discount-callback" Region="order-total"
                      MapAddress="ApplyDiscount" ABI="win64" VarArgs="false"
                      Returns="i32" Lifetime="unknown">
    <Arg Type="u32"/>
    <Arg Type="ptr" Access="unknown" Escape="unknown"/>
  </CallbackDescriptor>
</RegionVMInterfaces>
```

- 描述符 `Id` 在整张表唯一，`ABI`、`Returns`、`VarArgs` 必填。v1 类型包括 `i8/u8/i16/u16/i32/u32/i64/u64/f32/f64/ptr/fnptr`，`Returns` 另可为 `void`。按 `Arg` 文档顺序推导已支持的 Win64 参数位置，校验 shadow space、栈对齐、保留寄存器和返回值掩码。变参必须填写 `FixedCount` 且等于固定显式参数数，调用点完整描述实际参数及 C 默认提升。出现 `SRetBytes` 时 `Returns="ptr"`，正规化器插入隐藏首指针并确认 RAX 对应结果缓冲。`Arg/@Bytes`、`Align` 描述指针指向对象的边界，聚合参数需受支持的真实 ABI 表示。暂不具备的参数形状报 `unsupported-call-shape`。[Microsoft x64 调用约定][vmpn-abi]
- 已知导入通过精确 IAT 地址或已证等价 thunk 绑定。DLL 名按 Windows 模块名规则匹配，导入名称按 PE 字节精确匹配，ordinal 导入使用十进制 `Ordinal` 替代 `Name`。同映像域外目标可用 `<ExternalRVA RVA="0x…"/>`。其他调用由对应 `Region` 的 `<CallSite RVA="0x…" Descriptor="walk-lines"/>` 关联真实指令带来的目标，允许按同一调用点列出多个候选描述符，前端须核对完整有限目标集及兼容 ABI。变参 `CallSite` 内按顺序列出全部显式实际参数。对照真实输入指令、IAT/重定位、目标归属、签名出处和实际寄存器/栈足迹。记录原和最终绑定证据；缺失 ABI 或目标集时精确失败。指向已选区域的调用遵守其所有权；显式误作域外目标报 `external-target-owned-by-region`。
- `Memory/Access` 支持 `unknown/none/read/write/readwrite`，`Escape/Fault/Unwind/Reenter` 支持 `unknown/may/never`，`Lifetime` 支持 `unknown/call/module`，缺省均取 `unknown`。按最保守方式规划可达共享内存的读写及别名、指针逃逸、异常和重入。任何缩窄声明须通过可信的 ABI 或实现依据，可用 `<Evidence File="fixture-contract.json" SHA256="…"/>` 关联证据。证据路径相对 `.vmp` 目录解析，校验 64 字符 SHA-256 和真实内容，重放时留存摘要和版本。依据不可复核时给 `unverified-effect-claim`。
- `fnptr/@Callback` 指向一个 `CallbackDescriptor`。回调的 `Region` 及 `MapAddress`／`RVA` 必须唯一匹配已声明成员，通过该成员的公开 ABI 入口和有效策略门。`Lifetime="unknown"` 按可能在调用返回后和其他线程使用处理，保持函数指针身份和有效的公开入口，每次重入获得独立 activation。能力缺失时报 `unsupported-callback-lifetime`。正常返回、真实 fault、异常展开和回调重入分别保留 continuation 及观测记录。夹具覆盖错写参数宽度、伪装为域外的区内帮助函数、逃逸回调及故障。
- 指向真实宿主调用者对象的参数保持进入时的指针。按引用传递可重定位的源局部栈对象，`CallDescriptor/Arg` 的 `Type="ptr"` 还须显式指定 `StackBorrow="relocatable-sync"`。缺省表示无可重定位同步借用许可。单独的 `Escape="never"` 无法证明该合同，`StackBorrow` 禁止用于非指针参数。调用描述符的证据须明确借用期覆盖此调用及其同步回调、异常清理。地址使用限于同一对象内的比较／差值，禁止跨对象数值观察、留存或发布。重叠参数及回调看到同一 `LocalSlab` 真实后备，且该字节范围与实际外调 home space／outgoing 栈参数槽无别名。缺少借用合同报 `unknown-stack-borrow-contract`，已声明但不可证明时沿用 `unverified-effect-claim`。实际 outgoing 栈槽别名报 `stack-outgoing-alias`，只有通过验证的真实栈窗口适配可接纳。证明来源必须与夹具 DLL、调用点和实际机器使用关联。

`Evidence` 文件采用 UTF-8 JSON。v1 的最低字段如下，编译器重新计算相关模块和记录的 SHA-256。相对引用以该 JSON 目录解析；实际工件或证书缺失、散列不符、调用点引用歧义、能力证明不足均拒绝采用断言。

| 字段 | 最低合同 |
| --- | --- |
| `schema_version, subject` | `schema_version=1`。`subject` 含 `input_module_sha256`、`descriptor_id`、固定的 `callsites[{source_rva, instruction_sha256}]`，以及 `callee` 的身份。后者以已解析 DLL 摘要和导入名称/ordinal，或同映像的目标 RVA 与摘要标识。回调描述符记录 `callback_entry_rva` 与其具体绑定，调用者、回调和目标必须对照真实输入归属。 |
| `claims` | 每项以 `field` 和 `value` 指定 `StackBorrow`、`Access`、`Escape`、`Memory`、`Fault`、`Unwind`、`Reenter` 或 `Lifetime`，适用于参数时带零基 `arg_index`。同步借用另列对象区间、可能重叠参数、允许的地址观察、回调与清理生命周期、发布／逃逸判定和 outgoing 槽判定。 |
| `proof_refs, fixture_refs` | 证据项带格式版本及 `kind, path, sha256`。声明关联具体 `proof_refs` 及对应验证器、可复核实现片段或已审定的 ABI 资料版本。`fixture_refs` 绑定编译前已存在的原生夹具、输入及运行方法，产物生成后以同一标识补签运行证据及负例。摘要正确和夹具单次通过是其中两项检查。编译时验证使用可识别的验证器或版本绑定、经审查的实现合同确认相关断言。 |

同步借用正例加入 `tests/regionvm/fixtures/stack-borrow/`。其 Win64 DLL 导入 `WriteAndReenter` 接收两个重叠局部地址及同步回调。在该用例的 XML 中，将下例加入 `RegionVMInterfaces`，并声明 `ReenterStackFixture` 为 `borrow-test` 的成员。真实 `Evidence/@SHA256` 由夹具生成器填入。

```xml
<RegionVMInterfaces Version="1">
  <CallDescriptor Id="borrow-stack" ABI="win64" VarArgs="false" Returns="void"
                  Memory="unknown" Fault="may" Unwind="may" Reenter="may">
    <Import DLL="stack-borrow-fixture.dll" Name="WriteAndReenter"/>
    <Arg Type="ptr" Bytes="4" Access="readwrite" Escape="never" StackBorrow="relocatable-sync"/>
    <Arg Type="ptr" Bytes="2" Access="readwrite" Escape="never" StackBorrow="relocatable-sync"/>
    <Arg Type="fnptr" Callback="stack-reenter"/>
    <Evidence File="borrow-contract.json" SHA256="…"/>
  </CallDescriptor>
  <CallbackDescriptor Id="stack-reenter" Region="borrow-test" MapAddress="ReenterStackFixture"
                      ABI="win64" VarArgs="false" Returns="void" Lifetime="call">
    <Evidence File="borrow-callback-contract.json" SHA256="…"/>
  </CallbackDescriptor>
</RegionVMInterfaces>
```

从普通 CLI `VMProtectCon.exe stack-borrow.exe protected.exe -pf stack-borrow.vmp` 编译，再用系统加载器运行。原生与已保护程序均须展示外调 `p`、`p+2` 的别名。DLL 首次写、回调并递归进入同一区后，外层四字节为 `44 33 77 66`，子激活帧的局部独立。外调可同步借用的局部与跨正常/异常/回调仍活跃的真实 outgoing 栈槽分别验证。正常 CLI 的三项反例分别只留 `Escape="never"`、提供指针在调用外留存的证据、设置 byref 与第五个栈实参槽实际同址。每项须有原始 CALL RVA、确定原因、非零退出及原输出状态。

### CLI、Lua 与构建证据接口

首发以两条现有形式进入同一 `Core::Open`／`Core::Compile`。示例使用 M5 新增并实际构建的夹具。CLI 后端和 seed 由项目配置确定。

```powershell
& $console .\fixtures\order-fixture.vmp .\out\protected.exe
& $console .\fixtures\order-fixture.exe .\out\protected.exe -pf .\fixtures\order-fixture.vmp
```

现有 `-sf` 外置脚本、`-lf` 许可参数、`-bd` 日期、`-wm` 水印、`-we` 警告处理和位置输出覆盖保持原作用，原参数与未知选项的既有解析规则维持兼容。`Core::Compile` 失败返 false 或走现有中止通道，CLI 非零，即使没有 `-we`。证据由新 Core 构建结果接口及可选 CLI `-rvm-report <目录>` 导出；该参数只绑定证据目录。CLI 首发默认使用当前用户专属 LocalAppData 下的 `VMProtect/RegionVM/builds`，每次运行新建不覆盖的私有目录，工具或调用者可显式指定证据根。不能完成必需的证据写入时在发布前失败。凭一次运行 ID 与输入、配置、已验证产物摘要连接，默认日志只报告结构化摘要、运行标识与失败原因。[现有选项与返回状态][vmpn-cli-main]

1. 保留旧 `CoreBinder` 方法名称、参数和 `legacy` 生命周期。RegionVM 顶层脚本先执行，之后冻结项目级 flags、发布路径及输入。架构级 `OnBeforeCompilation` 沿现有时点施加具体函数列表和入口设置，结束后生成并冻结有效归属。此后对已冻结配置或区域代码的冲突修改经 setter 或最终一致性校验报错。现有 `setCompilationType`、`setNeedCompile`、`addByAddress` 等函数编辑保留可调用性，区域成员的约束由同一校验器判定。[Lua 函数列表编辑][vmpn-script-mutate]、[架构快照时点][vmpn-archcompile]
2. RegionVM 构建中的 `OnBeforeSaveFile`、`OnBeforePackFile`、`OnAfterSaveFile` 对产品输出的受管操作以暂存件为对象。发布前在 PE 写入和 CRC 完成、写流显式关闭后调用 `OnAfterCompilation`，为该钩子提供暂存路径并在结束后重读。`outputFileName()` 在这些钩子返回暂存路径；`outputFile()` 仍随实际编译对象生命周期，在该对象关闭后返回 nil。项目中记录的正式路径继续用于目标选择与序列化。允许范围内的外部处理须同步完成且通过最终验证。脚本异常、针对正式输出的受管重定向、签名或改写造成的合约不一致均中止编译。脚本自行写其他文件或调用外部程序所触发的副作用由该脚本管理。[脚本路径现状][vmpn-script-name]、[基线钩子用途][vmpn-hooks-doc]、[PE CRC 时点][vmpn-pe-final]
3. `Script::core_` 和遗留随机流是共享状态，而且现有静态 core 指针在 Script 构造时设置；仅把两个同时存活 Core 的 Compile 串行调用不足以确保 Lua 指向正确对象。新增每个 Script 的 owner 引用，RegionVM 在执行顶层 Lua 与每个回调前使用 `ScopedCoreBinding` 保存旧绑定、设置实际 owner，正常/异常退出均恢复；增加两个同时存活 Core 交替调用及嵌套异常的身份验证。首发同进程 Core 的构造、脚本执行、编译和销毁依宿主约束串行，尚不承诺多个 Core 同时编译；生成器内部可并行评估无 Lua 的候选。未来同进程并行支持须消除或隔离所有相关全局状态。用进程间并发、候选工作线程数和跨进程重放验证稳定计划，另测同一输出目标的发布冲突。[脚本全局状态][vmpn-script]、[全局随机流][vmpn-compile]

### 正常编译链、策略与发布事务

建议由 `Core` 持有一次编译的不可变区域请求，`CompileOptions`、`CompileContext` 仅传递稳定身份和编译专用上下文。分别将 `Analyze`、`Freeze`、`BindTransfers`、`PlaceAndWrite`、`VerifyStagedPe` 绑定现有产品阶段，禁止另做只用于测试的成功入口来代替正式路径。

| 阶段 | 真实入口及义务 |
| --- | --- |
| 预检、输入和快照 | 通过 `Core::Compile` → `IFile::Compile` → 架构编译。输入是从源取得的只读快照，登记全部用户请求，再做平台分派。项目 flags 延续 `cpUserOptionsMask`、输入禁用选项及当前真实 `SerialNumberState` 的基线计算；`BaseArchitecture::Prepare`、`PEArchitecture::Prepare` 继续补充 SDK、runtime、资源、许可及调试／内存策略。为每个实质能力记录实际 flags、哪里生效、策略失败与成功的可观察行为。对验证缺口逐项报错。[^vmpn-policy-ref] |
| `Analyze` 与 `Freeze` | 在 `OnBeforeCompilation` 结束、首次架构 `Prepare` 前冻结只读源快照、请求、入口和字节归属，并计算 PE 头预留上界。`IntelCommand::PrepareLink` 可改操作数和 opcode，CFG 取源输入与只读解码结果。原范围与入口占位在 `FreeByManager`、入口预留及可回收字节重用之前落实。`BaseFunctionList::Prepare`、`PEIntelFunctionList::Prepare` 只核对冻结计划中已预期的 SDK/runtime/外部命令派生边和容量，实际出现的新入边或策略变化须证明等价，否则拒绝或整份克隆重规划。已锁策略绑定公开成功／拒绝边，区内私有调用维持原有的独立策略检查。[^vmpn-prepare-ref] |
| `BindTransfers` 与装配 | 使用正式 Intel 编译和链接通路的最终入口地址。`AddGate` 依赖 `IntelVirtualMachine`，RegionVM 生成独立入口桥。入口候选经试布局，最终核对有符号 rel32 范围、整条指令覆盖和原地址第二用途。只读元数据由独立 PE 写入组件处理，普通非执行 `CommandBlock` 会走传统 VM 路径。两个 PE 保存分支在实际范围就位后合并 `.pdata/.xdata`、load-config、TLS 和重定位。检查节的 R/W/X、原有与新增展开区、ASLR、加载器 CRC 和 runtime／无 runtime 路径。候选安装修改克隆后，重试必须丢弃完整克隆和暂存流，从冻结源开始。脚本变更若无法以冻结快照安全重用则严格失败，避免重跑脚本的外部副作用。[^vmpn-pe-ref] |
| `VerifyStagedPe` 与提交 | 完成末端 CRC、Lua 最终钩子以及显式刷新后，以只读视图解析真实暂存件。对照源合同复核最终机器片段及链接、入口与成功转移、节权限、恢复和加载元数据。若钩子改变片段、引用或相关配置，使冻结证明失效，须重新建立完整语义与平台证据或严格失败。按验证后的实际文件摘要连接记录，确认同一份文件后一次性发布。`Core::Compile` 以发布结果决定成功，控制台随后报告 `Compiled`。[^vmpn-final-ref] |

注册与未注册需要区分记录。实际条件包括 `cpUnregisteredVersion`/`cpEncryptBytecode`、`cpLoaderCRC`、HWID、`coLockToKey`、SDK 标记、`cpMaximumProtection` 默认组合、打包、导入与资源、内存保护、选项改写及反调试／虚拟机等已启用的基线策略。为适用组合明确列出 `supported`、`unsupported` 和证据待测状态。逐项测试正常入口、成功转移和拒绝效果，不用关闭策略、改变许可、绕过策略入口或只运行模块探针证明产品成功。默认选项组合不能满足时给确定错误，并在发布合同中明示该策略支持边界。注册配置凭真实授权环境验证，环境缺失登记 `Blocked`。[^vmpn-policy-ref]

`cpMaximumProtection` 默认包含 `cpPack`。在冻结时建立 `PackExclusionPlan`，把 RegionVM 原生／只读数据节，以及包含原地址 gate 或直接映射所需展开数据的源节，从 loader 压缩计划按整节排除。确需拆节须先证明文件布局、所有引用、解码入口和原策略均保持，继续对其他可打包段使用正常 `cpPack` 与 loader，并保留已有排除选项。发布前报告每节的 `packed` 或 `excluded` 及具体验证依据，核对原地址 gate 在最终磁盘 PE 可解码，加载后实际从该 gate 到 RegionVM，RX／R／NX 权限和展开信息有效。若无法完成上述合同，精准报错，保持 `cpPack` 的有效设置和原目标状态。[默认选项][vmpn-project-flags]、[loader 打包循环][vmpn-packer]、[PE 准备][vmpn-pe-prepare]

RegionVM 事务在确定最终目标后取得该规范路径的独占发布权，并为新、已有输出都在同一目录独占创建暂存件。用可持有的文件标识连接创建、写入、重读和发布，避免取得临时路径后由 `IFile` 普通路径构造重新无条件打开。可扩展 Clone/流接口接管暂存句柄，跨平台适配层只实施经验证的同文件系统单步改名或替换。Windows 可从具相应访问权的暂存句柄调用 `SetFileInformationByHandle(FileRenameInfo)`，分别设置是否替换并检查返回；具体目标文件系统的可见性须实测。文件存在、占用、冲突、路径无法固定或无法提供同卷替换时，按真实原因报失败。运行日志只认最后一次成功提交，不能对正式目标先执行删除或用跨卷复制当成提交。[^vmpn-publish-ref]

使用 RAII 清理写流、只读验证句柄、计划、独占权和临时资源。可失败的缓存或系统刷写在发布前显式处理，清理析构路径不能丢失原错误或抛出第二个异常。候选拒绝、异常、取消、缓存刷新、暂存验证和最终替换失败须保持原目标哈希与权限，原本不存在的正式目标保持不可见。同一目标路径的一次并发只允许一名提交者，冲突方清理自己的暂存件；不同目标可以并行构建。应验证同一目标不同拼写和已存在/新目标、已存在的打开句柄、只读目录、分卷临时目录、异常及重新尝试，覆盖用户显式使用原路径作输出时对输入快照的保护。提交成功后只执行不会使该编译反报失败的清理；水印使用计数之类可观察的成功状态在发布后记录。证据文件按运行 ID 和验证摘要关联，记录其写入／提交结果；不将两个独立文件的改名当作同一个原子提交。[原事务][vmpn-tx]、[原水印计数点][vmpn-watermark]、[原流关闭和刷新][vmpn-streams]


### 诊断与覆盖数据

当前 `Core` 的通知经 `ILog` 及 `ConsoleLog` 传出。新增 RegionVM 诊断在这一通道提供本地化短说明，用稳定的机器码标识原因；兼容原有 V/M/U 显示及 `MessageType`。结构化记录至少包含 `region_id, input_selector, member, source_rva, stage, status, reason, detail`，地址未知时为 null。声明失败和未知目标仍保留请求身份；任何 `Unsupported` 或 `Error` 均导致该次 RegionVM 编译非零。单套工程可在失败前收集独立区域的诊断。[^vmpn-messages]

| 分类 | 典型原因及记录 |
| --- | --- |
| 项目与平台 | 记录缺失或重复标识、属性非法、选择器歧义、成员交叠、目标架构、模块、源地址和来源。 |
| 控制、作用域与调用 | 记录非指令边界的入口、未决目标集、共享尾、区内外归属、外调签名缺失、未支持回调或展开语义及缺失依据。 |
| 语义和策略 | 记录实际操作数形式、位宽、定义性、访存和 fault 失败原因，有效 SDK／许可及函数策略冲突。 |
| 生成、校验和发布 | 记录候选拒绝、证明未建立、元数据布局或格式溢出、PE 重读差异、写入／原子替换错误及取消。真实资源耗尽单列，保持严格失败。 |

以项目原始声明为计数根，分别给出请求／解析／冻结／链接／校验的区域、成员、可达源指令、公开入口、私有边及正常、ABI、异常出口；链接数据由产物哈希与构建 ID 关联。实际运行观察进一步给出命中的入口、转移、效果、返回和异常，以及夹具覆盖范围。未执行、拒绝、未知、缺证据和实测零分别记录；一个缺口使该次产品转换失败。A/B 评测样本中的产物不能仅凭报告字符串或节名被计入 RegionVM 成功组。


### 构建、验收入口与实施任务

#### 固定提交的构建与既有回归

Windows 使用 Visual Studio 的 Desktop development with C++、v145 和 Windows SDK，按仓库说明安装 `libffi:x64-windows-static-md`，测试需要 Python 3。`build.bat` 转发当前根目录的 `build.ps1`，默认 `Console`，接受 `-Target Core|Console|Test`、`-LibffiDirectory`、`-DeployDirectory`、`-PlatformToolset`。Windows 产品默认构建为 **Release x64 Ultimate**。脚本用 `vswhere` 找 MSBuild，检查 `include\ffi.h` 和 `lib\ffi.lib`；默认依赖目录为 `.deps\libffi`。`Console` 把本次产物和部署依赖复制到 `bin\win-x64` 或显式目标；`Test` 构建 `VMProtectCon`、`unit-tests`、`win_runtime.Tests`，从 `bin\64\Release` 调用 `tests/run_tests.py`，随后返回。`Core` 只构建静态库。测试运行器把 `tests/fixtures` 复制到独立目录的 `test-binaries`，执行核心、运行时和 CLI 三套测试，并保留首个非零退出码。[README][vmpn-readme]、[批处理入口][vmpn-build-bat]、[Windows 构建][vmpn-build-ps]、[测试运行器][vmpn-run-tests]

以下为**固定提交可执行命令**。环境就绪后从检出根目录运行。样例目录采用 README 的 libffi 路径；记录实际工具与产物位置。

```powershell
$ffi = 'C:\vcpkg\installed\x64-windows-static-md'
.\build.bat -Target Test -LibffiDirectory $ffi
if ($LASTEXITCODE -ne 0) { throw 'VMPNext Test failed' }
.\build.bat -LibffiDirectory $ffi
if ($LASTEXITCODE -ne 0) { throw 'VMPNext Console build failed' }
.\bin\win-x64\VMProtectCon.exe .\tests\fixtures\win32-app-test1-i386.vmp .\bin\example.exe
if ($LASTEXITCODE -ne 0) { throw 'Legacy CLI smoke failed' }
```

GNU Make 的现有入口为 `make core`、`make console`、`make test`，默认 `BITS=64`。`make test` 同样调用 `tests/run_tests.py`，二进制名为 `vmprotect_con`、`unit.Tests` 和 `runtime.Tests`。按真实可用宿主、依赖和 Wine 情况记录 legacy 回归。RegionVM 正式执行证据需来自 Windows x64 用户态目标；仅通过 Linux／macOS 构建或 Wine 旧回归属于各自环境的证据。新增平台适配缺失时，显式 RegionVM 项目返回宿主能力诊断，旧项目构建须继续通过。[Makefile][vmpn-make]、[宿主依赖][vmpn-readme]、[既有 CLI suite][vmpn-test-cli]

#### 新增源码与工程登记

| 建议新增或修改 | 输入、输出和接入职责 |
| --- | --- |
| `core/regionvm_config.{h,cc}`、`core/regionvm_report.{h,cc}` | 从 XML 与现有项目选择生成不可变请求、版本化接口和证据绑定。Core 提供 Open、Save、Compile 与报告生命周期，CLI 接入证据参数，Lua 读写受当前阶段约束。 |
| `core/regionvm_frontend.*`、`core/regionvm_source_ir.*`、`core/regionvm_regions.*` | 从 PE、原输入及来源得到闭合的 `SourceRegionIR`（值、定义性、效果、异常、源调用返回边和来源）。确定函数与字节所有权、调用闭包、切点及活跃性，为语义参考执行提供输入。 |
| `core/regionvm_rewrite.*`、`core/regionvm_protection_ir.*`、`core/regionvm_encoding.*`、`core/regionvm_transition.*`、`core/regionvm_memory.*` | 从完整区域语义和 seed 生成候选。保护 IR 唯一定义布局、保护续点和转移网络，规范编码的表示和局部证书；内存模块维护真实效果、私有对象与源栈计划。 |
| `core/regionvm_native.*`、`core/regionvm_abi_win64.*`、`core/regionvm_verify.*` | 经等价、结构和平台验证形成专用片段、符号引用、只读数据、栈和展开计划，随后独立重读并核对实际机器行为对应。测试配置提供引导／消融，发布工程选择的正式模式为 `max`。 |
| `core/regionvm_product.{h,cc}`，正常入口中的 `core/{core,files,intel,processors,pefile,osutils,streams}.*` | 管理每架构所有者、编译上下文、PE 写入／最终重读、严格发布事务和覆盖记录。充分复用已核实的现有解析和写入接口，保留旧分派。 |
| `tests/core/regionvm_*_tests.cc`、`tests/regionvm/{run.py,fixtures/}` | GTest 覆盖模块和直接 Core 行为，Python 驱动真实 CLI、EXE/DLL、并发发布、复现和证据。夹具保存源码、构建方式与可复核的输入，不复用前一轮产物当本轮结果。 |
| 新增 `tests/regionvm/fixtures/regionvm-fixtures.proj`，并修改 `build.ps1`、`tests/run_tests.py` | 通过同一 MSBuild、v145、Windows SDK 和 Release x64 属性构建具名原生夹具项目，在当前调用中生成含实际 `TargetPath` 和摘要的 manifest。`-Target Test` 在调度 GTest 前将清单传给现有测试运行器，供其准备 Windows 产品测试。 |
| `vcproj/{core,unit-tests}.vcxproj` 与对应 `.filters`、`core/{lin,mac}_core.mak`、`tests/core/{lin,mac}_unit-tests.mak` | Windows 通过 `.vcxproj` 显式编译，`.filters` 同步 IDE 归类。GNU Make 同步登记可移植实现和测试，按各自现有 PCH／依赖规则构建。新增平台链接依赖需纳入现有项目属性。新增稳定诊断文本经 `langs` 与项目中的语言生成规则。[^vmpn-build-files] |


#### 待实现的验收命令

统一入口为新增 `tests/regionvm/run.py`。`--phase` 默认为 `all`，Windows 构建阶段使用 `--libffi-directory` 或现有默认值，从隔离检出调用真实的 `build.bat -Target Test`。按实际编译位置定位并散列本次保护器、核心测试和 runtime 测试二进制；Console 部署分支的烟测另使用其实际部署目标。`--out-root` 默认 `tmp/regionvm`，`--run-id` 为安全的单段名，省略时生成并打印。新运行拒绝覆盖；`collect`、`score` 仅使用原目录，追加不可变步骤记录。

最终标准 `build.bat -Target Test` 必须可直接运行。在专用 GTest 加入 `unit-tests.exe` 的同一次产品集成变更里，`build.ps1` 先通过新 MSBuild 汇总项目构建本次 Win64 EXE、DLL 和必要原生输入，再将产物／散列 manifest 作为附加参数传给 `tests/run_tests.py`。运行器将该 manifest 和新旧夹具一并复制到一次性测试工作目录，验证实际路径和散列，之后执行全 GTest 和现有 CLI 测试。Windows Release x64 的 `RegionVMProduct*.*` 夹具缺失必须直接失败。非 Windows 或 32 位延续当前可移植回归，在目标范围外的 Windows 专用验证明确标记适用性。新增可选构建参数 `-TestEvidenceDirectory` 由 `run.py` 指定独占目录，供标准 `Test` 交付当次 manifest、完整测试记录和 XML。`run.py` 复用这些结果及本次构建的夹具另做独立 CLI／真实加载验证。标准 `Test` 的准备过程直接调用 MSBuild 和 `tests/run_tests.py`，无需运行 `run.py` 或读取前一次的测试产物。

| `--phase` | 行为与必须产物 |
| --- | --- |
| `unit` | 验证当次真实构建，从标准 `Test` 的 XML 对照 `RegionVMUnit*.*` 登记套件核对实际匹配数、执行数、通过数及测试记录。标准入口从当前测试工作目录装入所需输入。 |
| `product` | 验证当次真实构建的 EXE、DLL、外调库和原生对照。从标准 `Test` 的 XML 核对 `RegionVMProduct*.*`，再执行普通 CLI 的 Windows 产品闭环及种子复现。核对结果、实际入口、ABI／异常、混合路径、同卷提交和策略，产品输入与 CLI 输出由哈希绑定。 |
| `all` | 在为本轮准备的干净检出运行完整 `-Target Test`、本次 Unit 和 Product（可共用同一次构建）、CLI 部署烟测。确认构建环境和实际产物，记录适用的 Build Gates 及覆盖。退出成功表示当次工程验证完成。独立抗还原实验由专门阶段处理。 |
| `security` | `--action prepare` 核对独立实验的协议、样本承诺、数据隔离与真实已有产物，再生成盲测包。`collect` 接收真实提交、时间、身份代号、产物和提交哈希，重复同哈希幂等并保留冲突记录。`score` 由具独立判分资格的环境执行隐藏行为用例，保存原始证据和区间结果。人员、样本、工具、评分记录或保留集缺失时标记相应状态。 |

记录 `evidence.json`、`coverage.json`、`security-report.json` 及私有 `replay.json` 的格式版本和运行 ID。按适用性写入真实结果、`not_run` 或未取得值，保留夹具与产物摘要。以事前登记的套件和检查项判断覆盖，匹配零项报失败。退出码约定为 0 所选阶段达成，1 实测未达要求，2 参数／输入／标识不合规，3 缺必要环境或证据而 `Blocked`／`Inconclusive`。预期拒绝的测试必须同时命中精确诊断和目标状态。成功的 `prepare` 或 `collect` 表示对应阶段完成，强度结论由独立 `score` 产生。

```powershell
# 下列为 M6/M8 实施后的接口。运行出发点为仓库根目录。
python .\tests\regionvm\run.py --phase all --libffi-directory $ffi
python .\tests\regionvm\run.py --phase unit --libffi-directory $ffi
python .\tests\regionvm\run.py --phase product --libffi-directory $ffi
python .\tests\regionvm\run.py --phase security --action prepare --run-id blind01 --protocol .\evaluation\protocol.json
python .\tests\regionvm\run.py --phase security --action collect --run-id blind01 --submissions .\evaluation\submissions
python .\tests\regionvm\run.py --phase security --action score --run-id blind01
```

#### 24 个依赖有序的实施任务

使用 `docs/regionvm/IMPLEMENTATION_STATUS.md` 登记状态、实现路径、测试、提交和证据。执行者先读适用 `AGENTS.md`，保护工作树已有修改。每项经主代理复核适用的完整实现、真实构建、功能验证、产品集成、既有回归、证据六项 Build Gates，再按仓库约定提交。`N/A` 须注明原因，未取得环境、未运行和失败分别登记。以下各任务处于 `Pending`，通过条件是未来记录需要满足的合同。测试名用于指定应运行的已核对 suites 或新增专用 suites。[仓库 Build Gates、分工和提交规则][vmpn-agents]

以下引用的旧 `IntelTest.Virtualization*` 原生差分套件受 `_WIN32` 与 `!_WIN64` 条件约束，适用的旧平台执行该回归。Windows Release x64 对这些既有测试记条件 `N/A`，用新增的原生 Win64 夹具差分覆盖对应新需求。已编译套件匹配零项、被跳过和提前返回均不可计为通过。[源码条件][vmpn-intel-test-guards]

阶段证据按依赖逐步增强。M2 使用最小原生单指令/效果对照确认提升规则，M3 建立完整参考执行器及当次标准原生夹具构建，M4 用受限可执行试布局/发射容器验证网络、双臂和扫描；这些容器仅用于研发，不宣称产品完成。M5.2 必须再从正常 CLI 生成并执行完整 PE，并把本次夹具接入标准 `-Target Test`。四机制的两候选/两电路族实际产品门禁不能因 M4 单独通过而取消；缺失时产品与整体仍未完成。

##### M0　固定基线

| 任务与入口 | 改动范围及验收 | 既有回归与证据 |
| --- | --- | --- |
| M0.1　检出与环境登记 · Git 状态、`build.bat -Target Test`、`make test` | 建立状态页和真实构建清单。登记 HEAD、工作树、MSBuild/v145/SDK/libffi/Python、Windows x64 及适用宿主。本次构建实际输出路径清楚可复查。 | 记录默认三套测试或具体环境阻塞；保存命令、退出码、源与产物哈希、未测矩阵。 |
| M0.2　真实旧基线 · 普通 CLI 和原生夹具，依赖 M0.1 | 建立同份输入的 N（未保护）和 B 的 Virtualization／Ultra 候选配置，另做 Mutation 回归。同时冻结可独立使用的公开工程开发集及完整预期行为，不依赖隐藏集或独立分析者到位。注册和未注册分别登记 SDK 选择、Classic/Advanced、主 VM 数、许可及已观察的 legacy 原生转出。 | `CoreTest.OpenAndCompile`、`PEFileTest.Compile_x64`、既有 CLI suite。递交基线产物、工程开发集版本和真实执行记录，保留各失败的可复现命令。 |
| M0.3　冻结验收输入 · 独立协议制备，依赖 M0.2 | 从真实基线固定开发和封存样本、威胁模型、主要行为测试、指标、失败状态及人员职责。按强度章节预登记规则选择主 B，实测基线不足则将协议相应标 Blocked。 | 用原生与 B 复跑确认共同输入、入口和可比较分母。提交协议版本、样本承诺和隐藏用例摘要。 |

##### M1　配置、选区与产品入口，依赖 M0.1–M0.2

M0.3 的独立实验准备可与 M1–M7 工程工作并行。独立人员、外部判卷环境或保留集受阻只标记对应实验项，不阻断 M8.1 的工程复跑。M8.2 的 prepare 依赖有效冻结协议，collect 接收真实任务结果；M8.3 再要求实际采集记录齐备。

| 任务与入口 | 改动范围及验收 | 既有回归与证据 |
| --- | --- | --- |
| M1.1　项目往返 · `Core::{Open,Save,SaveAs,Close}` | `regionvm_config`、Core 配置与模板路径。验证 legacy 默认、新 max、随机及固定 seed、接口表、路径重基和状态复位。识别错误的 regionvm XML、INI 混入、未知值及重复成员时失败。 | `CoreTest.OpenAndCompile`、现有 `.vmp` 与脚本示例。保存存盘前后规范清单、错误节点、模板保留及重复 Open 结果。 |
| M1.2　请求锁定与分派 · `Core::Compile`、`IFile::Compile`、函数选择，依赖 M1.1 | 在过滤前捕获成员，按项目、SDK、有效 `CompilationType` 和已选来源确定所有者。同时建立始终暂存、最终验证后单步发布的事务骨架，后续阶段接入产物而不先写正式目标。验证无 Procedure 的自动选择、冲突/重复、全空选择及非 PE 的严格拒绝。尚无产品机制时报 `backend-not-ready`，保留旧输出；M6.2 补齐故障/并发矩阵。 | `IntelTest.x86_ParseSDK`、Core 和 x64 PE 既有测试。提供成员／原因对账、分派及暂存/旧输出断言、旧 V/M/U 路径证据。 |
| M1.3　CLI 与 Lua · `VMProtectCon` 的两种项目入口、`-sf`，依赖 M1.1–M1.2 | 固定配置解析与证据通道，覆盖现有参数及 embedded/external Lua。实现 owner 与 `ScopedCoreBinding`，验证两个存活 Core 交替调用和异常恢复。接入暂存路径、最终钩子及冻结边界，脚本删除成员或冲突变更须报错。 | `tests/console/test_console.py` 全部旧用例与原脚本样例。交付 CLI 返回码、参数测试、Lua 身份、钩子顺序与来源冲突记录。 |

##### M2　源码归属与外部约定，依赖 M1

| 任务与入口 | 改动范围及验收 | 既有回归与证据 |
| --- | --- | --- |
| M2.1　只读入口和归属 · RegionVM 前端、PE 预检 | 利用原字节、MAP、导出、重定位、CFG、TLS、异常元数据构造闭包。对跨成员私有调用、共享尾、入边冲突和有限间接集输出来源。反例含未知边和指令中部入口。 | `MapFunctionListTest.*`、`PEFileTest.OpenEXE/OpenDLL`、`IntelTest.x64_Switch`。交付逐 RVA 清单、来源枚举和拒绝理由。 |
| M2.2　指令与效果提升 · `SourceRegionIR`，依赖 M2.1 | 以位宽、部分寄存器、flags 定义性、效果、别名和 fault 规范化。覆盖普通访存、原子 RMW、循环及私有调用，用最小独立原生小夹具/单步 oracle 核对提升结果与顺序，不预先依赖 M3 的完整参考执行器。 | `IntelTest.Virtualization*` 中算术、分支、栈和 LOCK 适用回归，以及当次 Win64 小夹具。交付指令形式分母、效果序列和语义差异重放。 |
| M2.3　外调和回调绑定 · manifest 与前端，依赖 M2.1–M2.2 | 将描述符、IAT、有限目标、ABI 前置条件与回调公开入口核对。正向跨模块调用与回调，核实 `StackBorrow` 与同一后备及栈槽别名，拒绝未知形状、宽度错误、域内伪装和未证明的窄化声明。 | `IntelTest.x86_ParseSDK`、`PEFileTest.Compile_DLL`。交付描述符正规化、调用点映射、借用和导入证据及拒绝日志。 |

##### M3　语义基准与等价门，依赖 M2

| 任务与入口 | 改动范围及验收 | 既有回归与证据 |
| --- | --- | --- |
| M3.1　独立源语义执行 · 参考执行器与原生夹具 | 建立完整参考执行器和 `regionvm-fixtures.proj` 的本次标准原生夹具构建及 manifest，先供 M3/M4 使用。用相同初始状态与环境响应比较寄存器／内存、外调参数、返回、回边、部分提交及异常。输出首个差异的最小复现，分开已知与未建模行为。 | 运行既有 Intel 算术／控制与 PE SEH 适用 suites。提交输入、当次夹具 manifest、原生侧观测与参考轨迹，验证比较器能捕获错误效果。 |
| M3.2　安装证明义务 · `regionvm_verify`，依赖 M3.1 | 分别验证模板和实例化、跨边接线、循环归纳以及调用 continuation。注入位宽、存储顺序、标志、故障位置和返回连线错误，核验反例／未证分类。 | 复跑 M3.1 和相关 PE/Intel 既有回归。保存证明输入、工具版本、确定性判定及最小反例。 |

##### M4　保护表示、区域重构和运行机制，依赖 M3

| 任务与入口 | 改动范围及验收 | 既有回归与证据 |
| --- | --- | --- |
| M4.1　区域状态与转移 · RegionVM 规划、生成与参考执行 | 实现非线性联合状态、编码到编码的专用转移以及条件、回边、私有调用和续点接线。验证域内多入口、内部递归和独立 activation。单转移及跨转移的效果和状态均能重放。 | 既有 `IntelTest.VirtualizationBranches`/`VirtualizationStack`、M3 差分。交付布局和物理映射证明、跨回边及私有调用轨迹。 |
| M4.2　整个区域的多候选重构与电路化 · `RewriteRegion`，依赖 M4.1 | 冻结整个 `SourceRegionIR`，默认产生八个完整 `RegionCandidate`。每项包含语义图、效果关系、循环和调用不变量、cuts、windows、跨窗绑定、布局排程及证明。专用正例的候选有至少两类影响真实消费者的跨块结构变化；验证逐位和分组进位等真实电路候选，控制和值跨回边同验。以全域候选比较和验证通过后的真实电路执行作为验收。 | 既有 `IntelTest.VirtualizationAdd/Cmp/Branches`、M3 验证。交付区域候选图的规范摘要、规则覆盖、机器码实际输出锥与反例。 |
| M4.3　双臂纯求值与私有对象扫描 · `PredicationPlan` 和 `PrivateObjectPlan`，依赖 M4.1–M4.2 | 分别实现验证两臂 totalness 及效果隔离的启用/关闭候选，和 `encoded-direct`／`encoded-scan`。受限原生容器正例必须选中并执行双臂和全扫描，M5.2 再完成真实 CLI PE 门禁。测试两种索引、`logical_length < capacity_bytes` 的全部容量地址序列、重叠访问、边界和逃逸。不合格对象走准确的真实效果路径或按合同拒绝。 | 既有 `IntelTest.VirtualizationCmov/Lock`、PE SEH 适用 suites。分别交付两臂运行且效果一次提交的轨迹，以及扫描完整容量、读写结果、拒绝和启停证据。 |

##### M5　Win64 产物接入，依赖 M4

| 任务与入口 | 改动范围及验收 | 既有回归与证据 |
| --- | --- | --- |
| M5.1　布局、入口和元数据 · 正常 Intel/PE 链与独立重读器 | 纳管所属字节与入口，生成 region 桥、显式 RO 装配及重定位／展开，按试布局和最终结果验证相对跳转。合并有 runtime 与无 runtime 的元数据并验证 final PE 权限和策略门。 | `PEFileTest.Compile_x64/Compile_DLL/CalcCheckSum/SEH_x64`。提交入口解码、最终范围、表项、VM／原生旧边和越界、ABI 异常反例。 |
| M5.2　EXE/DLL 正常执行 · 当次 `VMProtectCon` 与 Windows 加载，依赖 M5.1 | 在标准 `-Target Test` 内完成功能夹具的同次 MSBuild、manifest 和 GTest 调度。经原公开接口执行多函数区域或 DLL，多基址重定位并核对 ABI、系统展开、外部错误、同一后备的同步借用、回调、递归和共存 legacy 入口。专用夹具通过已链接产物实证四项昂贵机制。 | 既有 CLI 全套、`PEFileTest.Compile_DLL/SEH_x64`。提交标准入口实际执行新套件的测试 XML、当次 Windows 工具和 PE 哈希、入口/转移轨迹、异常、导入与负向结果。 |

##### M6　策略、事务和覆盖，依赖 M5

| 任务与入口 | 改动范围及验收 | 既有回归与证据 |
| --- | --- | --- |
| M6.1　许可与有效策略矩阵 · 普通 CLI、许可/SDK 夹具 | 用被授权注册及实际未注册的环境验证有效 flags、默认 `cpMaximumProtection`、锁定入口、SDK、打包/加载器及原有失败语义。`PackExclusionPlan` 实证原地址 gate 在盘与实际执行、其他适用节保持打包。支持的组合逐例执行，不相容组合给精确错误，候选依赖的授权缺失登记。 | `CoreTest.LicenseProductIds`、`LicensingManagerTests.*`、`PEFileTest.Pack`。提交矩阵、每节实际打包／排除原因、许可状态类别、成功／拒绝转移及产物证据，敏感许可只用摘要或类别。 |
| M6.2　原子发布故障验证与补齐 · `Core::Compile`、暂存句柄、钩子 | 对 M1 已建立、M5 已接产物的全部 RegionVM 事务执行故障矩阵；在写入、刷新、落盘复核、Lua、最终改名和取消注入失败。同名两个进程、有/无旧目标及已占用文件均校验目标哈希与可见性，补齐并修复后正常重试。 | 既有 CLI 的输出路径和 Lua 用例、`PEFileTest.Clone`。提交并发时序、系统错误、旧文件运行与哈希、暂存清理和失败重放。 |
| M6.3　覆盖对账与工程验收 · `run.py`、报告接口，依赖 M6.1–M6.2 | 复用 M5 标准 `Test` 的当次产物和 GTest 记录，经普通 CLI 补充真实运行，从原声明对账到已验证产物及效果。两个请求中一路失败、畸形脚本、未解析入口及无匹配测试均失败，记录所有独立请求状态。 | 完整 `-Target Test`、适用 `make test`。提交 `evidence.json` 和 `coverage.json`、运行过程及样本关联，验证同一夹具哈希贯穿标准入口与独立产品验收。 |

##### M7　候选选取与复现，依赖 M5–M6

| 任务与入口 | 改动范围及验收 | 既有回归与证据 |
| --- | --- | --- |
| M7.1　固定生成规则与开发反馈 · 候选比较引擎 | 使用 M0.2 冻结的公开工程开发集；扩充时另记版本，独立评测隐藏集始终不用于调参。在该开发集上验证全区域候选，从等价、平台及结构均达标的候选按版本化固定策略选择。拒绝规则、被选候选与实测反馈可复查。正式编译仅执行分析与证明，可能产生效果的观察由隔离开发夹具完成。 | 回归 M4/M5 和旧 Intel/PE 路径。交付开发集版本、生成/拒绝/排序记录及合法双臂、私有扫描选中证据。 |
| M7.2　种子与并发重放 · 真实 CLI 和 Windows 执行，依赖 M7.1 | 核对固定 seed 跨进程与工作线程数一致，随机转 fixed 回放同计划，多个 seed 改变真实区域结构且行为等价。记录编译时间、内存、大小和运行成本，资源数据独立于正式强度或正确性门。 | 复跑旧 CLI 语法和发布、M6 事务。交付私有清单、规范计划 digest、归一化范围、当前实际运行结果与资源数据。 |

##### M8　工程结项与独立实验，按各子任务依赖

| 任务与入口 | 改动范围及验收 | 既有回归与证据 |
| --- | --- | --- |
| M8.1　全量工程复跑 · `run.py --phase all`，依赖 M0.1–M0.2 与 M1–M7 | 在本次干净检出验证所有功能、真实产品模式、四机制正例、拒绝／复现及六项适用 Build Gates。状态页记录每项提交与真实可核对结果。M0.3 独立实验外部受阻不阻止本项结项，但整轮强度仍待 M8.3。 | 运行 `build.bat -Target Test`、实际构建的 CLI 部署烟测和适用宿主 `make test`。交付门槛矩阵、挂钩构建结果及产物摘要。 |
| M8.2　独立实验采集 · `--phase security --action prepare/collect` | 按冻结协议盲分配带一致 ID 的工件，登记独立分析者的真实提交、时间、原始哈希、审计轨迹与环境。测量资料和保留集分别限权。 | 验证原生和 B 对照真实有效，并复查 M8.1 入口分母。交付盲测包、分配清单、真实原始记录和缺项状态。 |
| M8.3　独立判分与结项 · `--phase security --action score`，依赖 M8.1–M8.2 | 独立判分端对行为及效果重放；对照预登记阈值、资源匹配、消融与删失数据。样本不足、环境阻塞或结论无效按合同记录。 | 回看固定旧基线、所有实现路径和实际数据，由主代理逐项核对。保存原始产物/评分摘要、可重跑命令、版本、提交、状态和限制。 |

## 11. 语义合同与正确性门禁

### 固定提交的测试基线

以下盘点来自 `YumeGod/VMPNext@dd40a8303afbd73a60471ef6d604d68aa37b03eb` 的测试源码、项目文件和夹具清单。当前规格修订只核对了源码及调用路径，Windows 构建和执行结果待 M0 登记。该提交的测试树没有 NextVM、RegionVM、`test-nextvm.ps1`、`NextVm*` 测试或其 golden 产物。旧版规格中的这些入口不计入本仓库的回归。 [固定提交测试树](https://github.com/YumeGod/VMPNext/tree/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests)

| 已有入口或测试 | 源码可确认的覆盖与执行条件 |
| --- | --- |
| Windows 构建 | 从仓库根目录执行 `.\build.bat -Target Test -LibffiDirectory $ffi`，其中 `$ffi` 为实际 x64 `libffi` triplet 目录。`build.bat` 转交 `build.ps1`，后者以 `Release\|x64` 构建 `VMProtectCon`、`unit-tests`、`win_runtime.Tests`，并将当次 `bin\64\Release` 中的三个实际 EXE 传给 `tests/run_tests.py`。要求 VS C++ 工具链、Windows SDK 和 Python 3。 [build.bat](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/build.bat#L1-L4) · [build.ps1](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/build.ps1#L23-L57) |
| 测试调度 | `tests/run_tests.py` 解析三个已建可执行文件的实际路径，将 `tests/fixtures` 复制到一次性工作目录的 `test-binaries`，依次执行 core、runtime 和 Python console 测试，并返回首个非零退出码。测试计数、条件编译及实际分支是否运行须从各套件单独核对。Linux 和 Intel macOS 的 `make test` 经同一调度器调用对应构建产物。 [tests/run_tests.py](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/run_tests.py#L11-L35) · [Makefile](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/Makefile#L39-L49) |
| 公开 CLI 回归 | `ConsoleTests` 检查帮助、缺选项值、无效日期、缺项目或许可输入。正例将 `win32-app-test1-i386` 与 `.vmp` 复制到临时工作目录，传入 Lua、空许可管理文件、有效日期及命名输出，断言日志、退出码和输出前两个字节 `MZ`。该用例止于文件检查。 [tests/console/test_console.py](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/console/test_console.py#L11-L74) · [项目夹具](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/fixtures/win32-app-test1-i386.vmp) |
| Core API 和 PE 文件 | `CoreTest.OpenAndCompile` 核对 x86 项目、选择信息与 `Core::Compile` 成功。`PEFileTest.Compile_x32`、`Compile_DLL`、`Compile_x64` 检查编译及输出格式，其中 x64 夹具选择两处字符串，产物按 header、fixup、resource 和 section 等字段检查。`Runtime_x32/x64` 读取嵌入的 Windows runtime 资源及目录。 [tests/core/core_tests.cc](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/core_tests.cc#L10-L38) · [tests/core/pefile_tests.cc](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/pefile_tests.cc#L176-L378) |
| 传统 VM 和 SEH 执行 | `PEFileTest.SEH_x64` 从 `seh-x64` 输入经 core API 重编，分别为三个函数选 Virtualization、Ultra 和 Mutation，Windows `CreateProcessW` 启动输出，断言退出码为零。`SEH_x32` 的 Linux 路径发现无 Wine 时于运行前返回，须标明这种情况下只完成编译。二者对当前传统模式有回归价值，异常上下文、精确清理和区域执行仍须以 C04、C06、C07 另验。 [执行辅助函数](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/pefile_tests.cc#L420-L455) · [SEH 用例](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/pefile_tests.cc#L509-L558) |
| 指令层回归 | `IntelTest` 有解码、分支、切换及异常元数据解析等用例。`Virtualization*` 的内存发射原生差分使用 x86 `osDWord`，比较实际结果和所记录的标志，受 `_WIN32` 与 `!_WIN64` 限制。`IntelTest.x86` 在读取 opcode corpus 前直接返回，不能作为 corpus 覆盖证据。 [x86 提前返回](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/intel_tests.cc#L172-L191) · [差分辅助函数及位数条件](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/intel_tests.cc#L1174-L1270) · [条件编译结尾](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/intel_tests.cc#L4483-L4493) |
| 其余 core 回归 | `files_tests.cc` 覆盖 MAP 解析和地址区间分配，ELF 与 Mach-O 文件测试覆盖相应文件与嵌入 runtime，实际执行按宿主条件编译。另有 IL 解码冒烟、流和名称反修饰测试。Windows GTest 编译清单列出了这些源文件。 [MAP 与分配](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/files_tests.cc) · [ELF](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/elffile_tests.cc) · [Mach-O](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/macfile_tests.cc) · [unit-tests.vcxproj](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/vcproj/unit-tests.vcxproj#L45-L68) |
| Runtime 组件 | `tests/runtime` 的 GTest 检查许可解析、字符串、硬件标识、注册表或路径，以及缓冲区、加解密和哈希相关工具，部分场景随编译目标裁剪。Windows 工程明确编入两套测试。 [运行时组件测试](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/runtime/core_tests.cc) · [运行时加密测试](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/runtime/crypto_tests.cc) · [win_runtime.Tests.vcxproj](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/vcproj/win_runtime.Tests.vcxproj#L189-L192) |

M0 保存固定提交、工具链、环境、`TargetPath` 与文件散列，按实际适用配置登记已有测试中通过、失败、条件排除、提前返回及未执行的项。Windows `Release|x64` 是产品回归的主证据。Linux/macOS 的编译、解析及兼容运行只按其实际平台和分支记录。`tests/regionvm/`、`python tests/regionvm/run.py --phase all|unit|product|security` 及 `RegionVMUnit*.*`、`RegionVMProduct*.*` 均为待实现接口，命令合同见产品接入章节。新增验收要验证本次构建输出，套件匹配及实际执行数均须大于零，按夹具清单核对用例和断言。

### 语义关系与证明

设 `s` 为原 AMD64 机器状态，`z` 为保护产物状态。每个逻辑切点 `p` 的关系 `R[p](s,z)` 约束活跃位、标志定义掩码、逻辑续点、私有调用栈、外部可达内存及尚未提交的效果。每类转移须列明入口假设、保持的不变量、出口保证及可观察事件。原程序与保护产物以相同外部输入、初始对象关系、回调返回及可重放环境事件开始。准入合同内的可观察行为集合须相等。确定性用例逐项比较。并发比较每线程顺序、原内存序的同步约束和允许的结果集合。

| 可观察项 | 判定规则 |
| --- | --- |
| 正常出口 | 比较结果、后续会读取的 GPR 和标志、ABI 保存量、栈平衡、公共对象最终字节及别名关系。地址比较只允许事前规定的模块重定位和对应对象加偏移映射，保留同一对象内的地址、指针身份及相等关系。调用者原本可达的对象在同一次保护执行中仍使用其真实地址。 |
| 外部效果 | 比较逻辑站点、调用目标与实参、返回及结果、可见写、volatile 和原子访问的地址、宽度、值、次数与顺序约束。每次可失败的读写均保留是否发生、故障顺序及此前已提交的效果。无故障的私有计算允许有不同的物理步数。 |
| 异常和终止 | 区分正常返回、异常转移、进程终止和无限执行。同步故障比较异常码、访问方向与地址、站点对应、处理器可见上下文、展开与清理效果。观察原始 RIP 或修改上下文后继续的场景须有专门合同和产物证据。无限执行的每个有限可观察前缀须对应，额外内部步须有上界或良基秩。墙钟超时仅记为待判。 |
| 回调、重入及线程 | 外调前提交回调可见状态，返回后重取它可能修改的数据。嵌套和并发各用独立 activation，边界传递原程序公开的同一对象。共享原子效果须在原内存序与允许的线性化点范围内只提交一次。缺少必需边界能力时，严格 `max` 对该声明区域失败并报告原因。 |
| 资源及事务 | 记录所用栈空间合同、最大受支持资源边界、展开期间对象存活、每次 activation 的分配和释放及产物提交边界。若业务依赖精确的栈溢出、守卫页、分配失败或资源观察，须以已验证适配履约，否则精确拒绝。资源充足的正常用例只覆盖其预先声明的资源前提。构建、链接或发布失败保留前次成功输出并清理本次临时状态。 |

1. 从原生指令、入口与实际 PE 元数据提取准入证据、标志定义性、别名、异常边及栈逃逸信息。源 ISA 无确定规则且可能影响外部行为时，使用已经验证的目标 CPU 合同，或在该指令原始 RVA 精确拒绝。掩码不能在发现差异后补改。
2. 为每个启用的模板或实例冻结位宽、入口前提、编码关系、转移及效果义务。先确认前提可满足，再求解“前提成立且结论不成立”。仅在相应模型、位宽和前提下的 `unsat` 记为 `proved`。`sat` 保留模型并原生重放，使用放宽可达域时先核验见证可达性。`unknown/timeout/unsupported` 记作未证明，可改选具备相同合同的已证实现。所有合格候选耗尽时，严格 `max` 停止构建并保留旧输出。
3. 对循环验证入口建立、每条回边的归纳保持、条件与出口、内部调用及返回摘要和额外内部步的进展。固定展开只记 `bounded(k)`。效果证明用双方共享的符号环境核对地址、宽度、顺序和次数，并把同一返回、写入或故障反馈到双方。
4. 将独立的原生 MASM 或编译器生成业务程序分别与区域 IR、编码转移参考执行和最终链接 PE 比较。通过独立解码或受限发射器验证从模型到生成指令的精化关系。记录首个分歧的输入、种子、逻辑站点、真实 PC、状态掩码、效果前缀和最小重放命令。参考执行器与发射器共用算术实现的场景须以独立原生对照复核。

指令、ABI 和展开以目标工具链及官方规范为准，记录实测 CPU 和编译器、EH 元数据版本。 [Intel 64 与 IA-32 软件开发手册](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html) · [Microsoft x64 ABI](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170) · [Microsoft x64 异常处理](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)

### 必跑矩阵

| ID | 实例 | 通过证据 |
| --- | --- | --- |
| C01 整数及标志 `must_execute` | 8/16/32/64 位，AL/AH/AX/EAX 覆写，进位、借位、带符号溢出，16 种 Jcc。移位计数覆盖 0、1、w−1、w、w+1 和掩码边界，前驱标志定义掩码不同。 | 比较每个已定义、可读标志及完整活跃位。区别未定义、未写而沿用入口值和已定义的零。每项适用指令形式按能力表保留差分记录。 |
| C02 控制与私有调用 `must_execute` | 菱形、临界边、多入口与出口、φ 并行交换、零次/一次/多次循环、嵌套私有调用与递归、多个返回续点。同种子并发构建，不同种子业务回放。 | 实际目标边、循环次数、返回去向、活跃位与效果对应。覆盖每条规定回边、实际内部调用和返回，记录固定种子计划摘要及规范化产物域内的重放结果。 |
| C03-E 内存与栈 `must_execute` | 指针相同与不别名、交叠 1/2/4/8 字节、非对齐、跨页。固定局部对象传给私有调用，同步借用合同将同一局部的 `p` 与 `p+2` 传入可重入外调。全局对象经两个别名修改。 | 在约定栈资源下逐字节比较。外调先按小端写 `0x11223344`，同步回调重入后从 `p+2` 写 `0x6677`，外层最终字节 `44 33 77 66`。子帧独立，两个指针继续指向同一外层后备对象。验证调用者借入对象的真实地址及回调后的读取。 |
| C03-R 栈观察 `must_reject` | 分别构造局部与未知外址作差、公开机器返回地址、未获真实栈窗口适配的 outgoing 栈参数与 byref 别名。 | 三例单独编译，在原始 RVA 分别报 `stack-address-observed`、`stack-return-address-observed`、`stack-outgoing-alias`。 |
| C04-E 条件效果与同步故障 `must_execute` | 同一条件分别选择可读页和无读权限页。两臂执行不同外调或写，故障前后各放一个可区分的写，外层调用方按已经接纳的合同处理访问异常。 | 未选臂的读、写、故障和调用均未发生。选中故障时逐项比较异常码、访问方向、目标地址、原逻辑站点、处理器与已发生的写。正常后继的写没有提交。 |
| C04-R 未建模的部分提交 `must_reject` | 选择能力表尚未建模、可能部分完成的故障操作，例如跨页 REP 字符串指令，各子步骤均在声明区域内。 | 在原指令 RVA 报缺失的部分提交能力，整次严格构建失败。 |
| C05-E 原子与并发 `must_execute` | 已接纳的原子 RMW、比较交换成功与失败、两个线程争用同一地址、发布/获取的允许和禁止结果。同一保护目标经外部回调递归重入。 | 同一受控调度下逐项核对旧值、顺序、线性化及次数。每次源原子操作对应一个等语义的真实原子事件。另运行真实并发压力测试并登记观测结果。 |
| C05-R 缺少原子合同 `must_reject` | 选能力表外且无已验证原生效果适配的形式，或一种明确要求而尚未建模的设备访问顺序。 | 诊断含原始 RVA、操作宽度或缺失的顺序合同。以普通加载加存储、重试外部效果或旧后端执行，均判失败。 |
| C06-E ABI、展开与语言处理器 `must_execute` | 栈上传参、shadow space、栈对齐、非易失 GPR/XMM、公开回调及两个实际装载基址。至少覆盖一种真实编译器已接纳的语言处理器，包含区内捕获、清理和异常穿过受保护帧的外调或回调。 | 从公开入口执行，经原生展开在桥、转移体和外调现场核对处理器、栈及寄存器恢复、清理顺序和析构次数。记录 PE 元数据、实际装载基址、编译器和 EH 版本。 |
| C06-R 平台入口、资源观察与恢复 `must_reject` | 分别请求未经适配的第三方第一机会原始 RIP、任意写 `CONTEXT.Rip` 后恢复、未知 funclet 版本、未解析的 TLS 或 Guard CF 中部入口，以及尚未支持的精确栈耗尽观察。独立注入最终链接或发布失败。 | 每例给出确切站点或事务阶段及理由。失败后比较既有输出哈希，验证其仍可执行。第一次构建失败时无正式输出。 |
| C07 完整产品区域 `must_execute` | 真实业务形状的流式记录处理。公开入口和两个不可内联的私有函数处于同一选定区域，按输入记录数迭代，更新可能别名的输出缓冲。分支调用外部记账回调，可改写下一条记录并触发一次重入。覆盖空批、早退、中途错误、多个返回，以及实际正向多次迭代。 | 使用普通 CLI 编译并由系统加载实际 PE。外部观测以本次 PE 哈希、模块基址、真实 PC 和逻辑映射，证明该区域的入口、两个私有函数、调用/返回、回边和关键业务计算均实际执行。逐例比较原生的业务摘要、输出字节、条件访存和调用顺序。必选成员、回边或业务主体任何一处由传统后端代跑均判本项失败。 |

`must_execute` 计入正向支持，要求从约定入口真实构建、运行及核对行为。`must_reject` 单独计入严格准入和事务覆盖，逐例验证非零退出码、约定原因和输出状态。源指令、入口或调用级错误须报原始 RVA。事务错误须报阶段、操作和系统错误，无对应源站点时填 `source_rva=null`，未发布的新产物记 `product_pe_sha256=null`，另记既有产物标识。请求分母保留每个用户声明区域、必选成员和必需能力。未来支持某负例形式时新增相应正例，并保留仍缺合同的独立负例。

动态覆盖按本次链接产物中的实际执行记录。双臂纯窗口分别登记物理计算和源逻辑边，依据当次产物的条件绑定或同等直接见证，仅把实际选中的源逻辑边计入覆盖。入口命中、静态覆盖估计、编译日志和参考执行各自保留证据，C06 和 C07 仍要求直接验证真实产品的动态执行。记录测试时的许可及启用的产品政策，使用有效且可重放的实际环境。工具链、合法策略或夹具缺失按具体配置标为未运行或受阻。

### 四项机制的具体通过证据

以下正例须真实选择并执行相应机制。同一构建可以覆盖多个正例，但每项需给出自己的选用记录、源依赖、产物位置、执行见证和差分结果。适用性以合法区域、窗口和对象清单为分母，逐项说明 `na`。仓库具名必测正例不能为 `na`。

| 机制 | 候选与证明 | 实际机器码及必跑场景 |
| --- | --- | --- |
| 全区域多候选重构 | 对每个请求且获准的区域按同一源 IR 枚举候选。分别记录区域边界、默认候选数、重写规则、不同候选的规范摘要、验证结果与选取理由。独立证明各候选的全部必需出口、效果及异常边。只变 seed、符号名、布局编号或无关噪声的副本不计不同重构。 | 专门正例对一个有多真实消费者、跨基本块、内部调用和回边的区域，至少产生两份可区分且通过语义的等价重构。通过不绕过准入/证明的测试选择，分别生成并执行两份实际 PE，匹配各自窗口、逻辑输出和跨边依赖。相同输入、seed、版本在不同排程下验证候选集合及正常生产选择结果的稳定性。 |
| 多输出电路化 | 对接纳的关键纯窗口记录选择性电路化范围及跨源指令的真实输出锥。逐位与分组进位两个候选须分别核对算术、可读标志及控制绑定。对源数据改变续点、续点改变后续值或效果给出可达见证。 | 同一关键多指令窗口的两类算术电路分别被选中、生成实际 PE 并运行，逐项核对各自最终原生 def/use，以成对合法输入触发所列数据和控制依赖。允许与两份区域候选正例共用实际制品，但两套证据各自完整。填充、同一值的副本、固定续点及未被读取的输出不计真实业务来源。 |
| 纯窗口双分支求值 | 严格使用有共同后支配点的闭合纯窗口，证明两臂有限、total、无可观察效果，记录启用与未启用候选及原始条件、φ 和输出绑定。负例分别含除零、可能失效的加载、写、外调、原子以及不终止路径。拒绝它们的双求值计划，保留实际选择性执行，源功能若超出已接纳合同则严格拒绝。 | 专门正例要求获选并执行双臂计算及合流，追踪两臂多指令数据到合流值与后续循环。覆盖两种条件结果，实际观测未选臂的故障、写、调用或原子效果没有发生。另用同一窗口未启用候选作等价对照。 |
| 私有对象规则扫描 | 为 `encoded-direct` 和 `encoded-scan` 保留同一对象合同和合法访问域、静态 `capacity_bytes` 与动态 `logical_length`、生命周期、唯一后备、全部物理单元有效性、对齐、别名及无地址逃逸的证据。只在已证私有对象启用，不能消去源操作应有的故障。 | 专门正例实际执行扫描，比较同长度/容量两个不同合法索引逐次访问的完整物理读、写地址和顺序。另设 `logical_length < capacity_bytes`，逐项断言轨迹仍扫描全部容量及尾部，不能只核对两次轨迹恰好相等。覆盖跨单元重叠、1/2/4/8 字节小端读写、尾部、零长度、动态合法长度、错误索引、指针逃逸及回调保留指针。核对真实结果与逐字节效果，越界/逃逸依真实效果或 strict 拒绝合同判定。 |

另外执行有限的 `NoCanonicalFrame` 机器检查。针对全部内部可达 PC 阶段，按架构章节给出的固定物理投影集合记录业务活值、候选槽、ABI 或效果边界的明确范围、排除证据与未覆盖项。复查 spill、残留槽、边界投影寿命、可能的公共解码协议及小组重复交接。未证可达的反例、未覆盖的 PC、未知结果和剔除活值来缩小检查分母均不能成为通过证据。以有限投影为边界报告结构结论，算法恢复的实测结论来自 §12。

## 12. 保护强度的预注册实验

以下数值是发布门槛和预注册默认值，当前没有 RegionVM 测量数据。开盲前冻结协议、可执行语料及行为判据承诺、语料层、分配、工具版本、硬件、并行度和判定程序散列。编译耗时、产物大小和运行耗时完整测量，用于解释保护收益及构造等成本对照。

### 对手、方法及成功判据

分析方拥有本地 PE、生成器源码、版本历史、公开训练及可选输入，可任意调试和重复运行、观察真实 PC、寄存器及内存、组合工具和研究多个构建。训练结束后抽取迁移测试的新种子，但每个攻击任务计时开始前即向分析方提供对应构建种子；不靠隐藏 seed 增加恢复难度。联合状态、`phase`、滚动量、布局、执行 PC 与进程数据均可观测。隐藏的是留出业务判据与判卷输入。预登记静态提升与全局化简、动态切片及多路径、语义综合、人工配合工具四类通道。允许在开发集适配，在同等预算内按任一通道成功计恢复。

单列 `local-relation-fit-and-stitch`。该通道从发布物辨认小组边界，恢复局部关系并拼接为完整实现。开发集阳性对照 PE 故意保留稳定的两组 4 位输入和输出接口，包含跨块依赖及实际可观察效果，确保全部 256 种局部输入可达。分析方可用公开资料及实际观察值，局部接线与答案由评测方保留。须在冻结配额内提交通过隐藏效果判卷的独立实现，单表拟合只能记中间过程。阳性对照失败或通道失效为 `inconclusive`，整轮强度门禁不可通过。校准通过后用同一规程评估 F 和适用对照臂，保存界面辨识、关系拟合、拼接和判卷结果。

`independent_reconstruction` 要求提交可重编、独立运行的替代实现。提交后由独立判卷人比较至少 1,024 个隐藏输入及预列的路径、故障、别名、回调与外部响应序列上的全部合同效果。有限小域可穷举。记录提交时间和内容哈希，用冻结提交确定首次正确时间。允许使用公共算法和库。转调原 PE、搬运保护区域、以原二进制作为运行时查询源都不满足独立重建。另评 `portable_reuse`，将区域移入独立宿主并通过相同效果判据即记复用成功。预登记的决定条件恢复和业务规则修改目标分别判分。源码相似度、局部化简、熵、指令长度与单一工具超时仅作过程记录。

### 实验臂与当前仓库基线

| 臂 | 同一业务合同下的构建 |
| --- | --- |
| N 原生 | 同一份原始业务 PE。各臂使用同一优化级别、输入、共同业务接口及公开符号策略。 |
| B 当前传统 VM | 使用固定提交的普通 CLI，分别登记 Virtualization 与 Ultra 的可支持配置及产物。两者是 `CompilationType`，实际执行另记 `actual_vm_type`（Classic、Advanced 或实测的组合）、VM 实例数、授权环境、`VMOptions`、保护模式、回退或外部效果边界与覆盖。开盲前在相同授权、兼容及产品策略内选择主 B。先冻结最低覆盖条件，再在共同支持开发集中按同预算较低的独立重建率选择较强主配置，同分按预登记规则处理。另一个受支持配置单列结果。隐藏集上的较弱配置不能替换主 B。 [编译类型](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/intel.cc#L18411-L18428) · [VM 类型选择](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/intel.cc#L30565-L30574) · [种子与 VM 数量](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L1655-L1709) |
| R 区域消融 | 与 F 使用相同的区域选择、效果边界、业务语义、原生链接和构建链。实验专用的恒等状态和直接续点关闭待评估变换。精确列出开关与实际差异，以相同效果判卷确认语义。 |
| F 完整产品 | 正式 `regionvm/max` 配置，经原公开入口与实际链接 PE 验证全部必需机制。将本次 `Functional` 的证据与实验产物哈希关联。 |
| M 等成本 | 基于主 B，在开发集只校准公开、与业务无关的大小与运行工作量并冻结策略。逐目标检查与 F 的可执行代码大小、业务批次耗时、每批采迹字节，三项比值均在 0.8–1.25 才记匹配。另做预采迹的离线对照，保持业务输入及覆盖可比。所有匹配失败仍列入全体任务清单。 |

B 的编译随机初始化在固定提交走固定值。记录真实基线构建配置和产物哈希，同一 B 制品可与各 F 新 seed 配对，重复运行仅是同一业务内的重复测量。实际支持、未覆盖的真实路径和构建失败按配置登记。可运行且带传统未保护路径的产物仍参加全产品对照，并按实际覆盖分层。缺失必要的有效基线制品或配置则注明适用性和实验阻塞。固定主 B 若受授权环境限制只能实测 Classic，结论限于已测配置。共同支持子集另算，覆盖差异不能归因于联合编码。 [当前产品编译入口](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L1655-L1710)

五个主臂之外，另对四项必做机制冻结单独消融：`A_rewrite` 关闭全区域等价重构搜索，保留同一源业务和效果合同；`A_circuit` 关闭跨源门融合与多电路族选择，保留联合编码正确执行所必需的基础布尔网络；`A_predication` 只执行实际选中的纯臂；`A_scan` 对同一合格私有对象使用 `encoded-direct`。这些是研发实验产物，不能以正式 max 交付。`A_circuit` 测的是复合电路策略的边际收益，不能说它移除了所有布尔计算。每个消融冻结 `changed_switches, forced_changes, source_digest, effect_contract_digest, seed_domains, coverage_delta`，无资格对象只在事前公布的适用子集评估。使用相同输入、预算和隐藏行为判卷，报告恢复成功率、用时及资源变化；额外结构差异必须披露，禁止把它们全归因于单一开关。主臂门槛仍按下一节预登记，单项因果结论仅限相应可比消融结果。

### 样本、配额与门槛

- 隐藏集至少 24 个独立工作负载、6 个业务域，每域至少 4 份。至少 2 个域整体留出，所有隐藏程序均未进训练。仅改常量或重编同一源码只算同一业务。每份有至少 3 个新的 F seed，适用的 R、M 按配对登记实际产物，固定制品按实况重复。开发集须含当前生成器、历史生成器及可公开的题目与答案。主张相同覆盖下的收益时，须另冻结至少 12 个、至少 3 个业务域的共同支持核心，在 B 和 F 的实际执行中验证并复算。未达到则只报告子集实测值。
- 自动通道覆盖所有样本和种子。人工加工具通道每份隐藏业务预抽一个种子并覆盖五臂。至少五位分析者或独立小组均衡轮换，每位分析者对同一业务仅接触一臂，在分配前记录经验及开发集成绩。每个目标和臂的默认窗口为 2 小时墙钟，共 2 人时，所有自动方法合计 4 核时。端到端采迹计入窗口，保留并行度、加速资源与实际消耗。
- 各主要通道先在开发集证明能够处理对应 PE、ISA、效果模型及阳性对照。开发集至少四分之一真实主 B 目标在 15 分钟时仍未恢复，确保有足够区分度。盲测 N、主 B 的恢复率分别达到 80%、60%，其结果才可用于强度判定。人员、格式、正例能力、等成本匹配或必需证据不足时记 `blocked` 或 `inconclusive`。
- 在相同的人工抽样配对上，人工与自动通道任一成功计恢复。额外两个 seed 给出自动外推结果。域等权，域内工作负载等权，并用工作负载作为聚类单元。F 独立重建率至多 25%，B、M、R 分别比 F 至少高 30、20、15 个百分点。按域分层、按业务配对 bootstrap，至少 10,000 次重采样，以 Bonferroni 校正三次比较，三个同时单侧 95% 置信下界均须大于零。逐域报告全部 seed、方法、复用率与不确定性，整块移植成功计入 `portable_reuse`。
- 跨构建和跨业务域迁移是 RVM-11 及高强度结项的硬门槛。冻结开发样本上调好的工具及规则，在留出业务和 seed 上执行，禁止逐目标再调。报告新业务首个构建、后两个构建的成功与再用比例。另做允许适配的同预算实验时，单列增加的人时。新域上冻结工具的主 B 与 F 成功率差至少 20 个百分点，按业务聚类给出区间。旧版本若已有同业务的独立实现，须直接试用，通过当前判卷即计成功。迁移门槛失守仍保留独立重建实测，整轮强度验收失败。
- 分别测包含采迹的端到端时间与使用预采迹数据的离线分析时间。离线只提供可自行观察的原始 trace，业务输入和路径覆盖匹配，使用不知晓该业务答案的独立人员或冻结的自动通道，配额相同。F 对 M 的离线恢复率差仍须达到 20 个百分点，低于门槛时可报告端到端工作量差异。按窗口 `T = 2 h` 报首次正确的生存曲线、截至 `T` 的限制平均时间及成功、超时、错误和环境失败数。有效任务到时尚未重建为右删失，时间未知用 `null`。无效环境按冻结的重试规则补齐并单列。隐藏判卷通过的范围是登记的输入与效果测试域，全面证明须由单独的等价证明支持。

## 13. 状态、证据文件与停止条件

使用仓库状态 `Pending / In Progress / Blocked / Completed`，另记成熟度 `Bootstrap | Experimental | Functional | SecurityValidated`。Bootstrap 表示接线或检查器可重放，Experimental 表示候选变换可试验。Functional 要求真实构建、精确语义、严格区域覆盖、四机制验收、正常产品入口及回归门禁全部通过。SecurityValidated 还要求独立预注册实验及迁移门槛通过，注明实际版本、样本、可见信息、基线模式及预算。Bootstrap 和 Experimental 仅用于具名研发构建。产品 `max` 对每个声明区域实施严格检查，运行一次成功只能为该产物所测的功能和有限结构合同提供证据。当前 RegionVM 的实现、实测与强度均待验收。 [仓库 Build Gates](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/AGENTS.md#L17-L28) · [开发状态与结项复核](https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/AGENTS.md#L36-L47)

每次运行形成三个 UTF-8 JSON 文件，用 `schema_version,run_id,git_commit,spec_sha256` 关联，并将每条证据与其实际产物 SHA-256 绑定。缺失必填字段、必测执行数为零、合并不同产物哈希来替代同一产物证据、将未知结果视为通过，均拒绝收件。大日志用独立复核者可读取的相对 URI 与 SHA-256 引用。未运行阶段记录 `not_run`，缺失测量填 `null`。

| 文件 | 最低字段 |
| --- | --- |
| `evidence.json` | `task_id, task_state, maturity, requirements[], implementation_paths[], config, environment, tool_versions, commands[{argv,cwd,exit_code,log_sha256}], build_targets[{project,target_path,sha256}], input_pe_sha256, product_pe_sha256, proof[{obligation,precondition_hash,logic,result,bound,solver,query_ref,witness_ref}], gates[{id,status,reason,evidence_refs}], replay_argv, unverified[], first_counterexample_ref`。Gate 状态为 `pass/fail/not_run/blocked/na`，`na` 说明具体不适用原因。 |
| `coverage.json` | `requested_profile, actual_profile, build_seed, product_pe_sha256, fixture, protected_targets[], regions[{id,source_members,entry_rvas,required_edges,emitted_edges,executed_edges,private_call_edges,loop_edges,boundary_effects,actual_backend,reason,witness_refs}], denominator{requested,eligible,selected,materialized,executed}, effect_counts{expected,observed}, cases[{case_id,capability,expectation,outcome,evidence_refs}], mechanisms[{kind,region,window_or_object,candidate_digests,selected,effect_oracle,observed_addresses_or_pcs,status,evidence_refs}], unmatched[], exclusions[]`。按目标、区域、源边与效果类别分别列分子分母，保留所有声明和必需能力。 |
| `security-report.json` | `protocol_sha256, corpus_commitment, training_manifest_hash, toolchain_hashes, hidden_domain_ids, capabilities, arms, allocation, budgets, tasks[{workload,domain,seed,arm,artifact_hash,analyst_id,channel,goal,attempt_hash,t_first_correct,censor_at,wall_s,analyst_s,cpu_s,trace_acquire_s,trace_bytes,offline_s,oracle_hash,outcome}], matching, exclusion_reasons, baseline_controls, channel_calibrations[{channel,fixture_hash,oracle_hash,attempt_hash,outcome,evidence_refs}], effect_oracle_coverage, point_estimates, confidence_bounds, rmst, raw_refs, decision, limitations`。`baseline_controls` 关联 B 的主模式决策、传统配置的实际 VM 类型及每制品覆盖，固定 B 制品的 seed 字段记 `null`。 |

判定器至少覆盖以下独立结果。仅有 CLI 声称生成转移而缺少命中地址，集成 Gate 失败。求解 `unknown` 且行为测试全绿，证明仍待解决。业务输出匹配而处理器上下文有差异，语义 Gate 失败并保存两侧上下文。缺等成本对照或独立分析资料时，已有的 Functional 可在自身门禁通过的前提下保留，强度 Gate 为受阻或待定。若独立重建到时未完成但可移植复用通过，分别记录 `censored` 与 `success`。

```json
{"id":"security-independent-evaluation","status":"blocked","reason":"independent_analysts_unavailable","evidence_refs":[]}
```

1. 出现可重放的外部效果丢失或重复、异常或原子语义错误、跨 activation 污染，立即禁用有关变换、保留反例、重开受影响任务并撤回对应成熟度。修复后重跑依赖项、真实产品 Gate 和旧模式回归。
2. 如果 C07 的规定回边、私有调用或实质业务由传统后端执行，判 `max` 未履约，暂停强度实验直至复核实际覆盖。四机制具名正例缺少所要求的直接证据时，相关功能保持进行中。
3. 如果两个独立的预注册隐藏批次均无 F 相对 R 或 M 的预设实质差值，停止对当前构造使用高强度结论，回到生成器重设计并保持对应强度任务进行中。四项必做功能及验收仍然保留。保存失效工作负载、指标及下一检验假设，不得重调同一隐藏集的阈值或种子冲销原结论，也不得通过删除该项需求让整轮达标。
4. 对实际通过的复用和任一通道正确重建按规则计成功，依新结果调整相应主张。全 F 臂任务中过半的整区域移植通过时，撤回该范围的防复用主张。环境或人员不足时保留已验证的状态，列出准确阻塞和受影响的声明。

主代理按仓库要求逐项审查实现、当次真实构建、功能、正常产品集成、回归和证据。状态表写入实际通过的 Gate、证据路径、提交标识与重放命令。只有全部适用 Gate 有直接证据，且本任务要求的强度合同已履行，才完成相应工作项及整轮结项。

## 14. 交接文件与文档自身的检查要求

实施产生并维护以下文件；当前目录名为规格约定，文件在实施时创建。

### 统一的代码模块边界

下表固定本规格使用的模块名，避免不同代理各写一套同义 IR。可在实现中合并编译单元，但必须保留唯一的类型定义和清楚的所有权。

| 模块 | 唯一职责与直接消费者 |
| --- | --- |
| `core/regionvm_config.*` | 解析/规范化项目请求、接口与 seed；由 Core、CLI、产品规划共同使用 |
| `core/regionvm_frontend.*` | 原生指令与 PE 元数据提升；产生源 IR，不分配物理布局 |
| `core/regionvm_source_ir.*` | 源类型、效果、入口/出口、定义性与参考执行；所有语义变换以其为基准 |
| `core/regionvm_regions.*` | 所有权、调用闭包、切点、活跃性和区域形成；输出规范的区域计划 |
| `core/regionvm_rewrite.*` | 多输出窗口和版本化等价重构；不执行真实外部效果 |
| `core/regionvm_protection_ir.*` | 布局、续点、保护域、转移、TransitionNetwork 和帧计划的唯一类型定义 |
| `core/regionvm_encoding.*` | 打包、双射、耦合域/局部域、确定性生成与局部证书 |
| `core/regionvm_transition.*` | 跨边绑定、纯电路与编码到编码的转移；消费 source/protection IR |
| `core/regionvm_memory.*` | 对象分类、真实效果/私有对象/扫描、别名与源栈视图计划 |
| `core/regionvm_native.*` | 受限机器码发射、fixup、实际 def/use/spill 与产物包 |
| `core/regionvm_abi_win64.*` | 真实宿主帧、CallDescriptor、边界 thunk、展开和已支持的语言处理器 |
| `core/regionvm_verify.*` | 源、转移、证明义务、最终机器结构与产物重读；不修改被验证计划 |
| `core/regionvm_product.*` | 产品生命周期、Intel 入口归属、PE 安装与严格发布协调 |
| `core/regionvm_report.*` | 版本化诊断、manifest、覆盖与证据输出；不从日志猜测实现状态 |

不可把两个 namespace 中同名或相似的 `Frame/Value/Admission` 直接强转复用。适配器必须写清目标语义、错误类别和所有权。实际发射器可复用原 PE/Intel 汇编能力，经输入输出类型和测试核对后使用。

### 需求到阶段和验收的映射

| 需求 | 首次交付阶段 | 最终必须取得的证据 |
| --- | --- | --- |
| RVM-01、RVM-12 | M1、M6 | XML/Core/CLI 与 Lua 生命周期验证、严格选择对账、无旧路径误分派、事务故障注入 |
| RVM-02、RVM-06 | M2、M4 | C02 与 C07 的多函数/回边/续点实际路径；所有者完整性检查 |
| RVM-03 | M2、M3 | C01 原生差分、定义位与活位证明、错误注入反例 |
| RVM-04、RVM-09 | M2–M6 | C03-E–C06-E 的真正支持正例，以及各自 R 类拒绝负例；不得相互抵数 |
| RVM-05 | M4、M5 | 双射/转移/机器码验证，NoCanonicalFrame 的有限投影证据和未判定项 |
| RVM-07 | M4、M7、M8 | RewriteRegion/电路候选、真实依赖报告、R 与 F 的独立比较 |
| RVM-08 | M4、M7、M8 | PredicationPlan 与 PrivateObjectPlan 的正负例、物理地址序列、独立消融 |
| RVM-10 | M5、M6 | 同一产物的普通入口、有效策略、PE/EH/ASLR 与公开回调证据 |
| RVM-11 | M1、M7、M8 | 固定 seed 重放、并发一致性、不同 seed 及陌生业务迁移结果 |
| RVM-13 | M0、M8 | 预登记、五臂与全部攻击通道、完整隐藏行为判卷和统计不确定性 |
| RVM-14 | 全阶段 | 状态—需求—测试—提交—产物 hash 一致，复跑入口及外部阻塞完整 |

### 必需的交接文件

| 文件/目录 | 必须包含的内容 |
| --- | --- |
| `docs/regionvm/IMPLEMENTATION_SPEC.md` | 本规格及经记录的后续设计变更 |
| `docs/regionvm/IMPLEMENTATION_STATUS.md` | 本仓库新增 RegionVM 状态文档；RVM-01…RVM-14、M0…M8、提交、证据及缺口逐项映射，保留本仓库真实基线与已完成阶段记录 |
| `docs/regionvm/CAPABILITIES.json` | 严格能力矩阵和每项接纳前提 |
| `docs/regionvm/VALIDATION_PROTOCOL.json` | 冻结的实验臂、语料分层、预算、成功判据、阈值、随机分配及统计规则 |
| `tools/regionvm/dependencies.lock.json` | 求解器、指令解码/验证及辅助工具的确切版本、来源、内容散列、构建选项 |
| `tests/regionvm/fixtures/` | 原生汇编、业务夹具、MAP/配置、边界描述符、重放输入、阳性与负例 |
| `tmp/regionvm/<run_id>/` | 当次清单、输入/产物 hash、query/反例、coverage、evidence、安全原始数据与日志；大文件不自动提交 Git |

实施者首次解析依赖时把选定版本锁到明确 tag/commit 和下载内容 hash，随后离线可重建。初始验证接口使用 Z3 的定宽 BV/数组逻辑；求解器部署在编译/验证侧，发布业务进程不加载它。不能以系统中恰好安装的任意版本产生“可复现”结论。求解器返回及自有证明检查器各自标明可信边界，不把求解结果包装成已经独立检查的形式证书。[P6]

最终交接须有实际命令、退出码、对应提交、输入与产物标识、剩余缺口和外部阻塞。状态、能力表、报告与发布说明必须引用相同产物；发现版本混用应拒收。文档示例中的未来接口或脚本只有在真正创建并验证后才能列入“已存在命令”。

## 15. 参考来源

### 仓库来源

本文件的现状判断固定于 `YumeGod/VMPNext@dd40a8303afbd73a60471ef6d604d68aa37b03eb`。仓库事实与新设计明确分开；正文中的每个源码事实表给出固定提交链接。目标路径若在固定树中不存在，会标为新增，不能据此宣称当前产品已有对应能力。

- [仓库约定与 Build Gates][base-agents]
- [构建说明与仓库范围][base-readme]
- [完整固定源码树][base-tree]
- [Intel 传统编译分派][base-dispatch]
- [体系结构编译生命周期][base-arch-compile]
- [函数列表准备阶段][base-list-prepare]
- [Core 的配置、随机和输出事务][base-core-compile]
- [当前测试入口][base-run-tests]

### 研究与平台资料

- [P1] Loki: Hardening Code Obfuscation Against Automated Attacks，USENIX Security 2022。仅采用其真实依赖复合语义等有限实验依据，不外推其历史成功率为本产品的强度。
- [P2] The Next Generation of Virtualization-based Obfuscators，作者 HITB 2023 演讲。作为目标程序专用语义及组件关联的设计来源，不视为 RegionVM 的独立实证。
- [P3] Deobfuscation of Virtualization-Obfuscated Software: A Semantics-Based Approach，CCS 2011。支持从可观察行为出发的攻击模型。
- [P4] Syntia: Synthesizing the Semantics of Obfuscated Code，USENIX Security 2017。支持把执行窗口语义学习纳入评估。
- [P5] asmMBA，ACM SAC 2025，作者机构的论文摘要。作者报告针对 Loki 嵌套 MBA 的化简，不能解释成完整破解所有 VM。
- [P6] Z3 官方定宽位向量指南，作为验证模型与实现接口资料。
- [Microsoft x64 ABI](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170)
- [Microsoft x64 栈使用](https://learn.microsoft.com/en-us/cpp/build/stack-usage?view=msvc-170)
- [Microsoft x64 异常处理](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [Microsoft VEH](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [Intel 64/IA-32 指令规范入口](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html)

[base-agents]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/AGENTS.md
[base-readme]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/README.md
[base-tree]: https://github.com/YumeGod/VMPNext/tree/dd40a8303afbd73a60471ef6d604d68aa37b03eb
[base-dispatch]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/intel.cc#L18411
[base-vm-type]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/intel.cc#L30564
[base-arch-compile]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/files.cc#L3208
[base-list-prepare]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/processors.cc#L2480
[base-options]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/files.h#L1167
[base-core-compile]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L1656
[base-transaction]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L1767
[base-run-tests]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/run_tests.py
[^vmpn-sources]: [函数更新][vmpn-addbyaddr]、[SDK 类型和锁位][vmpn-sdk-lock]、[类型语义与有效锁][vmpn-effective]、[准备策略][vmpn-policy]。
[^vmpn-policy-ref]: [核心参数快照][vmpn-compile]、[SDK 与 runtime 准备][vmpn-policy]、[PE 准备][vmpn-pe-prepare]、[正常文件分派][vmpn-watermark]。
[^vmpn-prepare-ref]: [PE 头预留][vmpn-pe-headers]、[函数准备阶段][vmpn-listprepare]、[源范围回收][vmpn-freerange]、[链接重编码][vmpn-preparelink]。
[^vmpn-pe-ref]: [传统 Gate][vmpn-gate]、[rel32 写入][vmpn-rel32]、[块选择][vmpn-blocks]、[PE 写入和清除][vmpn-pe-clear]、[克隆][vmpn-pe-clone]、[不含 runtime 的表写入][vmpn-pe-no-runtime]、[包含 runtime 的表写入][vmpn-pe-runtime]、[PE 保存后处理][vmpn-pe-final]。
[^vmpn-final-ref]: [现有调用与发布][vmpn-tx]、[CLI 成功位置][vmpn-cli-main]。
[^vmpn-publish-ref]: [克隆流构造][vmpn-clone-stream]、[原临时路径与文件移动][vmpn-os]、[Windows 句柄改名信息][vmpn-win-rename]、[Windows 改名 API][vmpn-win-handle]。
[^vmpn-messages]: [消息类型][vmpn-objects]、[Core 通知][vmpn-notify]、[日志实现][vmpn-console]。
[^vmpn-build-files]: [核心 Windows 源清单][vmpn-vc-core]、[核心测试源清单][vmpn-vc-tests]、[PCH 属性][vmpn-vc-pch]、[Linux 核心][vmpn-lin-core]、[macOS 核心][vmpn-mac-core]、[Linux 测试][vmpn-lin-tests]、[macOS 测试][vmpn-mac-tests]、[语言生成][vmpn-language]。
[vmpn-base]: https://github.com/YumeGod/VMPNext/tree/dd40a8303afbd73a60471ef6d604d68aa37b03eb
[vmpn-agents]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/AGENTS.md#L11-L47
[vmpn-readme]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/README.md#L3-L38
[vmpn-ct]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/files.h#L306-L311
[vmpn-intel]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/intel.cc#L18411-L18429
[vmpn-options]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/files.h#L1167-L1182
[vmpn-open]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L468-L626
[vmpn-xml]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L628-L709
[vmpn-save]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L1104-L1175
[vmpn-close]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L1634-L1654
[vmpn-template]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L3328-L3489
[vmpn-template-default]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L3492-L3514
[vmpn-project-flags]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.h#L6-L30
[vmpn-addbyaddr]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/processors.cc#L2391-L2415
[vmpn-sdk-lock]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/processors.cc#L1707-L1732
[vmpn-effective]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/processors.h#L849-L852
[vmpn-policy]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/files.cc#L3116-L3206
[vmpn-cli-usage]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/docs/manual/en/mode_console.htm#L14-L41
[vmpn-cli-main]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/VMProtectCon/main.cc#L74-L204
[vmpn-console]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/VMProtectCon/console.cc#L18-L82
[vmpn-sln]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/vmprotect.sln#L5-L44
[vmpn-archcompile]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/files.cc#L3208-L3337
[vmpn-script-api]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/script.cc#L7836-L7855
[vmpn-script-name]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/script.cc#L7954-L7982
[vmpn-script]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/script.cc#L8760-L8876
[vmpn-script-mutate]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/script.cc#L6878-L6936
[vmpn-hooks-doc]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/docs/manual/en/script_events.htm#L18-L49
[vmpn-compile]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L1656-L1727
[vmpn-tx]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L1732-L1803
[vmpn-os]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/osutils.cc#L1989-L2048
[vmpn-streams]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/streams.cc#L245-L295
[vmpn-procedures]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L727-L827
[vmpn-map]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/files.cc#L1643-L1657
[vmpn-defaultfunc]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L1067-L1102
[vmpn-pe-prepare]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/pefile.cc#L4357-L4391
[vmpn-pe-headers]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/pefile.cc#L4423-L4437
[vmpn-listprepare]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/processors.cc#L2480-L2537
[vmpn-freerange]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/processors.cc#L1788-L1845
[vmpn-preparelink]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/intel.cc#L11414-L11469
[vmpn-gate]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/intel.cc#L18111-L18179
[vmpn-rel32]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/intel.cc#L7300-L7342
[vmpn-blocks]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/processors.cc#L1116-L1181
[vmpn-pe-clear]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/pefile.cc#L4747-L4786
[vmpn-pe-clone]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/pefile.cc#L3829-L3894
[vmpn-pe-no-runtime]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/pefile.cc#L4807-L4827
[vmpn-pe-runtime]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/pefile.cc#L5122-L5148
[vmpn-pack-hook]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/pefile.cc#L4843-L4844
[vmpn-pe-final]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/pefile.cc#L5328-L5472
[vmpn-packer]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/intel.cc#L22925-L22971
[vmpn-clone-stream]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/files.cc#L3700-L3722
[vmpn-watermark]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/files.cc#L3971-L3995
[vmpn-objects]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/objects.h#L24-L32
[vmpn-notify]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/core.cc#L1885-L1919
[vmpn-build-bat]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/build.bat#L1-L4
[vmpn-build-ps]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/build.ps1#L1-L87
[vmpn-run-tests]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/run_tests.py#L11-L35
[vmpn-test-cli]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/console/test_console.py#L11-L74
[vmpn-intel-test-guards]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/intel_tests.cc#L1167-L1185
[vmpn-make]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/Makefile#L11-L49
[vmpn-vc-core]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/vcproj/core.vcxproj#L30-L85
[vmpn-vc-tests]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/vcproj/unit-tests.vcxproj#L45-L74
[vmpn-vc-pch]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/vcproj/precompiled.props#L8-L18
[vmpn-lin-core]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/lin_core.mak#L1-L21
[vmpn-mac-core]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/core/mac_core.mak#L1-L21
[vmpn-lin-tests]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/lin_unit-tests.mak#L1-L20
[vmpn-mac-tests]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/tests/core/mac_unit-tests.mak#L1-L19
[vmpn-language]: https://github.com/YumeGod/VMPNext/blob/dd40a8303afbd73a60471ef6d604d68aa37b03eb/vcproj/gen_inc.props#L6-L16
[vmpn-abi]: https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170
[vmpn-win-rename]: https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info
[vmpn-win-handle]: https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle
[P1]: https://www.usenix.org/system/files/sec22-schloegel.pdf
[P2]: https://synthesis.to/presentations/hitbams23_next_gen.pdf
[P3]: https://www2.cs.arizona.edu/~genlu/papers/ccs11.html
[P4]: https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/blazytko
[P5]: https://pure.korea.ac.kr/en/publications/asmmba-robust-virtualization-obfuscation-with-assembly-based-mixe/
[P6]: https://microsoft.github.io/z3guide/docs/theories/Bitvectors/

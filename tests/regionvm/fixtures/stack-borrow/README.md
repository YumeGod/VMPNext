# M2.3 Win64 外调、回调与同步栈借用夹具

在 Visual Studio x64 开发者命令行运行统一的夹具入口。

```powershell
python .\tests\regionvm\fixtures\source-ownership\run_fixture.py --suite stack-borrow --output <new-evidence-directory> --console .\bin\64\Debug\VMProtectCon.exe
```

构建 `stack-borrow.dll` 和它实际导入的 `stack-borrow-fixture.dll`。原生检查从原 PE 与装载后的 IAT 独立解析六个导入调用，并验证两个直接调用。调用者有原始 MAP 与 Win64 展开记录。清单保留 CALL 原字节、原调用续点可推导的指令长度、物理 IAT 槽、导出以及栈分配和传参位置。

原生执行验证 `p`、`p+2` 两个重叠指针与同一区域的两级递归。两个独立栈帧的末值均为 `44 33 77 66`，回调总数为二。透明调用者地址的写入宽度为四字节，并覆盖无法用有符号 16 位整数表示的输入。另测返回后的同线程回调、活跃调用者对象的地址留存、域内帮助函数，以及导入函数先写入后产生的真实读故障。

生成的公开工程在 `projects/`。普通 CLI 对账读取实际 `call-binding.json`，核对原字节、IAT、调用续点、参数宽度、栈范围与回调入口，并核验既有输出的字节和修改时间。栈合约缺失、地址逃逸、第五个参数槽重叠、声明宽度错误、域内地址误报外调、回调留存和未认证签名均有明确的拒绝类别。独立的畸形证据工程删除一项必需的借用范围字段，保留正常地址逃逸工程的完整证据。

证据引用绑定到原始工程、DLL 摘要、机器字节与原生观测。原生观察引用保留模块相对地址，实际 Windows 装载基址由当次运行清单另行记录。调用者帧通过只完成可复核的原调用点和栈范围验证。被调用方签名、副作用、生命周期和保护产物执行由各自的证据字段登记。

Visual Studio DIA 可读取与 PE 中 RSDS GUID 和 Age 一致的 PDB。六个函数的精确导出 RVA、返回类型、参数次序和位宽，以及指针引用类型均独立核对。将匹配 PDB 换成调用者 PDB 的对照会在 GUID 和 Age 验证处拒绝。DIA 不可用时，清单记录该观测缺失。类型观测独立于被调用方副作用和生命周期验证。[Microsoft DIA PDB 验证接口](https://learn.microsoft.com/en-us/visualstudio/debugger/debug-interface-access/idiadatasource-loadandvalidatedatafrompdb)

外调类型对照使用同一真实 PDB，给返回 `uint32_t` 的 `WriteThenRead` 分别声明 `u32` 与 `i32`。另在调用者 DLL 文件尾追加公开字节，保留原 PE 全字节前缀、MAP、IAT 和被调用模块。该副本的两项正向工程使用重新计算的调用者摘要和原调用点证据。

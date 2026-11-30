# Game::processNodeDigging 完整反汇编语义（新版 0x1404a6260）

## 冷却/次数判定（秒矿目标）
```
0x1404a643e  mov  edi, [rbx+0x1a0]    ← this+0x1a0 = 剩余可挖次数
0x1404a6444  test edi, edi
0x1404a6446  jle  0x1404a6461         ← ≤0 跳过（秒矿 nop 这里）
0x1404a6448  call 0x1404bed40         ← 挖掘准备
0x1404a6450  mov  edx, edi            ← 次数
0x1404a6452  call 0x140721470         ← 提交挖掘
0x1404a6457  mov  dword [rbx+0x1a0], 0 ← 清零
```

## 对象成员（this = Game*）
```
+0x28  某对象（虚调用 [rax]）
+0x50  链表/map（尾循环）
+0x68  引擎成员（虚调用 +0x50）
+0x88  对象（虚调用 [rax]，edx=1）
+0x90  std::string 持有者（size@+0x38, cap, data@+0x20）
+0x98  对象（0x140632750 释放，size 0x1c）
+0xa0  对象（size 0x310）
+0xc0  对象（size 0x48）
+0xc8  对象（size 0x100）
+0x138 / +0x158  std::string（0x140302b60 析构）
+0x1a0 剩余可挖次数 int          ← 秒矿目标
+0x1a8 指针（传给 0x140d9de50）
```

## 全局调用
```
0x1402fe480×5  TLS/上下文获取
0x1402ff330    单例获取（edx=0xd → ID 13 查询）
0x140488760    查询表
0x140300ac0    单例获取（反复用）
0x14039bdc0 + 0x14047aaa0  设置（edx=0）
0x1403001e0 + 0x140444d50  链式调用
```

## 旧版 hook 点 0x24b 偏移的含义
旧版在 processNodeDigging 内找 `mov ecx,[rcx+0x268]` —— 新版函数里
不存在该偏移（成员布局变了），所以那条特征码 0 命中。
**新版等价 hook 点：0x1404a643e（mov edi,[rbx+0x1a0] 读取次数处）**

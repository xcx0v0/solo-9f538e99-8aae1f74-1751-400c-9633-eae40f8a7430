# 冷卷 Merkle 恢复台（Flask）

日志热卷损坏后的分批恢复服务：封存时只留有原始 Merkle 根，冷库里的正文与
路径证明分批发回。服务按 Merkle 包含证明逐个子树开放下载，无需等整卷到齐。
支持在恢复过程中登记**更正封存单**（同片数、新 Merkle 根），在不中断现行
供数的前提下并行核验，并在一个连续片号区间整段通过新单后原子切换。

## 目录

```
app/
  merkle.py     SHA-256 Merkle 原语：叶子/内部节点域分离哈希、子树证明验证
  store.py      持久化层：SQLite（摘要/封存单/锚点/覆盖汇总/计数器）+ 只写正文
  web.py        Flask 路由（页面、初始化、补片、证明、更正单、切换、下载、重置）
  templates/    恢复页面
samples/
  generate_sample.py   生成确定性样例卷、子树证明与分批清单（可同时出更正卷）
  drive_sample.py      真实 HTTP 驱动：两种到达顺序 + 混合批次 + 篡改修复
  drive_correction.py  更正封存单全流程：双单补证明、准备期重传、区间判定、切换
tests/
  selftest.py   纯函数 / 存储语义 / Flask 端到端 / 重启持久化 / 旧库迁移（136 项）
Dockerfile, docker-compose.yml, requirements.txt
```

## Merkle 约定

- 叶子（0 层）：`SHA256(0x00 || chunk)`；内部节点：`SHA256(0x01 || left || right)`，
  域分隔前缀保证两类摘要不可互混。
- `k` 层节点覆盖连续 `2^k` 片；父节点 `(k+1, j//2)`，兄弟 `(k, j^1)`。
- 子树证明 = 自底向上的兄弟摘要列表，长度恰为 `h - subtree_level`，
  折叠结果与封存根做恒定时间比较。
- 片数范围 2～4096 且必须为 2 的幂（h ∈ [1, 12]）。

## 生命周期与安全规则

1. `/init` 用原根与片数封存任务；之后不可重复封存（重置除外）。
2. `POST /chunks` 按原编号补正文：
   - 已验证片返回 **409，不可覆盖**；
   - 未验证片可重传，旧正文被原子替换，其祖先摘要先失效再重算；
   - 上传路径**从不回读已存正文**，叶子摘要直接由入站字节计算。
3. `POST /proofs` 另传子树摘要 + 路径证明：
   - 路径折叠不等于根 → 标记 `proof_invalid`，对应整片范围在页面标红；
   - 证明有效但摘要与当前正文不符 → `body_mismatch`，同样标红范围，
     重传正确的未验证片后自动翻为 `verified`；
   - 证明有效且正文未齐 → `pending`，到齐即自动验证。
4. 只有某片处于 `verified` 子树内时 `GET /download/<i>` 才开放，
   按子树粒度放行，不等整卷。

## 更正封存单与区间切换

冷库更正封存单时，值班员可在恢复页登记一张**片数相同、Merkle 根不同**的
更正单（`POST /manifests`）。系统同时只允许一张候选单；三张角色：

- `active` 现行单：补片、下载、409 防覆盖始终按它放行；
- `candidate` 更正单：准备期间可独立补路径证明，与现行单各自核验同一批
  正文（正文文件与全局摘要表在两单间共享，不复制正文）；
- `retired` 已停用旧单：切换后保留全部历史锚点，但**拒绝任何迟到证明**
  （HTTP 409），不能改变新单结果。

准备期间规则：

1. 补片与下载按现行单继续；现行单已验证片仍返回 **409 不可覆盖**，
   其余片（含候选单已验证但现行单未验证的片）可任意重传，旧正文原子替换。
2. `POST /proofs` 用 `manifest` 字段选择目标单（`active`/`candidate`/单 id），
   缺省为 `active`；给 retired 单传证明返回 409，未知单 id 返回 400。
3. 可随时 `POST /manifests/cancel` 撤回候选单及其全部锚点。

切换（`POST /switch`，半开区间 `[lo, hi)`）：

- **必须持续供数的连续片号区间整段通过更正单核验才切换**，否则沿用原单，
  任何状态都不改写；
- 判定**不读正文、不逐片扫描、不改写任何状态**，只在成功时翻转两行角色；
- 区间先做规范二元分解（块数 ≤ 2h），每块查一条候选单锚点、缺失时在预算内
  沿祖先上溯（被验证的祖先可认证其下全部叶子），**最多查 4h 条核验记录**；
  预算不足或精确锚点缺失时，改读候选单上一份**覆盖掩码汇总**（1 条记录）。
  响应与页面同时返回实读锚点数、汇总读数、二元块数与失败块；
- 切换后新下载按新单放行；尚未通过新单核验的正文**保留在盘并可重传**，
  重传正确后对应锚点自动翻为 `verified`；
- 全部状态持久化在 SQLite，重启后可继续准备，或按已切换的单继续供数。

## 读取预算与实读计数

- 每补一片，向上折叠时每层只读取**一个**兄弟摘要，因此每片计数读取
  ≤ h 条（h=树高），优于题面“最多 4h 条”的上限；页面与 `/snapshot`
  同时显示预算 4h、最近一片实读、累计实读与**正文回读（恒为 0）**。
- 切换判定的锚点/汇总读取用独立计数器展示（`last_switch_anchor_reads`、
  `last_switch_summary_reads`），同样以 4h 为硬预算。
- 计数只覆盖写路径上的摘要表读取（`_get_digest` 命中才计数）与切换路径上
  的锚点/汇总行读取；页面渲染用批量查询，不占用写预算。覆盖掩码在锚点
  状态翻转时于写路径内重建，属于维护已有汇总，不计入切换读数。
- 计数器持久化在 SQLite，重启后保留。

## 持久化与重启

- `bodies/NNNNNNNN.bin`：正文（多单共享），原子替换；`recovery.db`：摘要、
  封存单、锚点、覆盖汇总、计数器。
- 重启后已验证 / 待验证片、各封存单角色与锚点、pending/异常状态、计数器
  全部保留，可继续补传、继续准备更正单，或按已切换的单供数。
- 打开 v1 旧库（无 `manifests` 表、`anchors` 无 `manifest_id`）时自动迁移：
  原根与全部锚点挂到一张 `active` 封存单下，覆盖掩码重建后即可继续使用。
- 部署固定 **1 个 worker + 多线程**（内存连接与精确计数依赖单进程），
  所有变更在同一把锁内完成。

## 本地运行（无 Docker）

```bash
pip install -r requirements.txt
export RECOVERY_DATA=./data PORT=8080
python -m app.web
# 或 gunicorn --workers 1 --threads 8 'app.web:create_app()'
```

## docker compose

```bash
docker compose up --build
# 打开 http://localhost:8080 ；状态在命名卷 recovery-data 中持久保留
```

## 样例与试跑

```bash
# 1) 生成 16 片样例卷（4 个 4 片子树、4 个批次），同时生成同片数、
#    不同根的更正卷到 sample_data_correction（偶数片与原卷逐字节相同）
python samples/generate_sample.py --leaves 16 --subtree-level 2 \
    --batches 4 --out sample_data \
    --correction-out sample_data_correction

# 2) 服务已在 :8080 后，分别跑两种到达顺序
python samples/drive_sample.py --mode bodies-first
python samples/drive_sample.py --mode proofs-first
python samples/drive_sample.py --mode mixed --tamper   # 含篡改-修复演示

# 3) 更正封存单全流程（双单补证明接成整段、准备期重传、区间拒绝/切换、
#    切换后下载与迟到证明 409）
python samples/drive_correction.py \
    --orig sample_data --correction sample_data_correction

# 4) 自测（不依赖网络服务）
python -m tests.selftest
```

驱动脚本最终会逐片下载并与封存样例逐字节比对，并验证已验证片覆盖被 409 拒绝。
`drive_correction.py` 还会打印切换判定的实读锚点数/汇总读数，可直接核对
“最多 4h 条核验记录或已有汇总、页面显示实读数”的约束。

## 已知边界与余项

- 定位为受信内网运维台：无鉴权/TLS，`RECOVERY_SECRET` 仅用于 flash 签名，
  生产需置于反代与访问控制之后。
- 子树范围限定为 2 的幂且与树网格对齐（Merkle 子树的自然形状）；任意连续
  区间由规范二元分解覆盖，最坏 2h 个块。
- 同时只允许一张候选更正单；需要再次更正时先切换或撤回当前候选单。
  切换是链式的：新单切换后旧单 retired，可再登记下一张候选单。
- 覆盖掩码随锚点状态变化在写路径全量重建（4096 片仅 512 字节），属
  “已有汇总”的维护成本，不计入切换判定读数。
- 上传体上限 64 MiB（`MAX_CONTENT_LENGTH`）。
- 单 worker 设计：水平扩容需把计数/连接外置，当前版本未做。

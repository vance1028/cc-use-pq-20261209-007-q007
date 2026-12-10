# 版本交接与离线转换凭据（衍生取证契约 / 第 1 版）

运行时升级期间，同一份资料可能在发端与接收端以不同版本交接：发端捕获声明原始版本摘要，接收端的 TAKE 引用它**实际消费的衍生版本**摘要。仅比较两个摘要是否相等，无法区分正规迁移与内容替换。本契约在不改动 [CRLY 捕获格式](capture.md) 第 1 版和 `relay-capsule/1` 既有契约的前提下，增加三类离线证据对象、二级判定和分级便携凭证。

所有新对象都是案例目录下的内容寻址 JSON：写入时规范化为固定字段顺序的规范字节，以其 SHA-256 为对象名；读取时重算标识符、校验和与规范编码。工具只把输入当数据处理，不执行凭据中的任何内容。

## 对象命名空间

| 命名空间 | 格式标识 | 内容 |
| --- | --- | --- |
| `versions/` | `relay-version-record/1` | 一方独立提供的“某摘要即某资料某版本、适用某许可”的版本记录 |
| `credentials/` | `relay-conversion-credential/1` | 离线无损转换凭据，限定方向、版本范围与许可范围 |
| `grants/` | `relay-sharing-grant/1` | 发端/接收双方对“共享这项衍生结论”的离线授权 |
| `capsules/` | `relay-derivative-capsule/1` | 封存后的衍生交接便携凭证（与普通凭证同库，按格式区分） |

`pin` 对象升级为 `relay-evidence-pin/2`，同时固定 `captures`、`versions`、`credentials`、`grants` 四组摘要；`relay-evidence-pin/1` 仍可重新打开，但其中不包含任何旁证，复核结果只反映捕获本身。

## 版本记录 `relay-version-record/1`

规范字段顺序：

| 字段 | 说明 |
| --- | --- |
| `format` | 固定 `relay-version-record/1` |
| `recordId` | 除 `recordId` 外全部字段的规范 JSON 的 SHA-256 |
| `material` | 资料名称/标识，1–120 UTF-8 字节，遵守与标签相同的文本卫生规则 |
| `version` | 规范点分十进制版本，如 `1`、`1.0`、`2.0.0`（至多 5 段，无前导零） |
| `digest` | 该版本内容的小写 SHA-256，不能全零 |
| `license` | 短许可标识，如 `MIT`、`Proprietary-Restricted` |

同一摘要出现互相矛盾的版本/许可记录时，该坐标不可解析，相关交接判为 `version-conflict`，任何凭据都不能适用。

## 转换凭据 `relay-conversion-credential/1`

规范字段顺序：

| 字段 | 说明 |
| --- | --- |
| `format` | 固定 `relay-conversion-credential/1` |
| `credentialId` | 全部声明字段（不含本字段）规范 JSON 的 SHA-256 |
| `material` | 凭据所担保的资料名称；**名称 alone 不构成匹配**，必须同时命中精确摘要与作用域 |
| `direction` | `forward`：凭据适用于“发端 OFFER 持有 `origin`、接收 TAKE 持有 `derived`”的升级方向；`reverse` 适用于相反朝向 |
| `lossless` | 必须为布尔 `true` 才是无损转换凭据；`false` 只作普通声明 |
| `origin` | 转换起点坐标 `{version, digest, license}`（发端版本的凭据侧坐标） |
| `derived` | 转换终点坐标 `{version, digest, license}`（实际消费的衍生版本坐标） |
| `versionScope.origin/derived` | 每侧 `{min, max}`，边界为规范版本或 `null`（该侧开放）；凭据自身坐标版本必须落在范围内 |
| `licenseScope` | 非空、去重排序的许可标识数组；两端坐标的许可都必须在范围内 |
| `issuer` | 签发方文本（身份仍经受信渠道确认，工具不内置 PKI） |
| `validity` | `{fromNs, toNs}`，U64 十进制纳秒或 `null`；按交接可用墙钟时刻判定 |

判定按有序、可解释的原因收集（原因去重）：

| 原因码 | 含义 |
| --- | --- |
| `not-lossless` | 凭据未声明无损 |
| `direction-mismatch` | 摘要对正是凭据的两个坐标，但观察到的朝向与凭据 `direction` 相反 |
| `endpoint-mismatch` | 观察到的有序摘要与凭据坐标不匹配（仅同一资料名称无用） |
| `version-conflict` | 独立版本记录的版本与凭据坐标版本不一致（数值相等的不同写法视为一致） |
| `version-out-of-range` | 实际版本落在凭据声明的版本范围之外（过期/越界范围） |
| `license-conflict` | 独立许可记录与凭据坐标许可不一致 |
| `license-out-of-scope` | 端点许可不在 `licenseScope` 内 |
| `material-mismatch` / `material-conflict` | 版本记录的资料名与凭据或彼此不一致 |
| `credential-not-yet-valid` / `credential-expired` | 交接墙钟超出 `validity` 窗口 |
| `time-unverified`（备注） | 交接时刻未知且凭据带时间窗；不据此否定，但耗时仍按原时钟规则留空 |

## 衍生交接判定

`audit` 在原有逐票据判定之后增加第二阶段：对“两端各一个端点、跨流、声明类别相同、摘要不同”的 `artifact-mismatch` 票据，用案例内全部凭据做匹配。

- 恰好一个凭据通过全部检查，且时间不倒序、版本记录无冲突：票据升级为 `linked`、`linkMode: "derived"`，并挂接完整 `derivation` 轨迹。原有的因果环、票据歧义、句柄歧义、工作归属规则全部继续适用；参与因果环的衍生边仍被排除。
- 两个及以上**不同内容**的凭据同时通过：`state: "conflict"`，票据保持未决，列出全部候选凭据。系统不在无 PKI 的情况下替调查员选择签发方。
- 没有凭据或全部凭据存在拒绝原因：`state: "unresolved"`，票据保持 `artifact-mismatch`，报告逐凭据列出原因。

每条 `derivation` 本地可追查三件事：`source`（发端版本：版本、摘要、许可、OFFER 端点定位）、`consumed`（接收方实际消费版本：TAKE 端点定位）、`credential`（适用凭据的完整规范对象、对象摘要、逻辑 `credentialId` 与逐项检查结果），以及关联的版本记录摘要、候选评估和消费该 TAKE 的工作记录。

工作记录只有在票据升级为已确认交接、且归属无歧义时才计入 `verified-context`；因此“接收方确实消费了衍生版本”由既有 START/STOP 归属规则独立证实。

## 固定证据集的不可改写性

`pin` 固定调用时刻案例内的全部捕获与三类旁证摘要。`audit-pin` 只从 pin 列出的对象读取：此后导入的新凭据（包括冲突凭据）进入实时 `audit`，但不会进入旧 pin 的复核，也不能改变旧 pin 的结论。损坏或缺失的引用对象照常产生异常并阻止封存。

## 共享授权与披露分级

`relay-sharing-grant/1` 字段：`format`、`grantId`、`party`（`origin` 发端 / `consumer` 接收方）、`level`（`full` / `minimal`）、`scope`（`{ticket, credentialId, material}`，至少绑定一项，所有非空谓词同时满足）、`issuer`、`issuedAtNs`。同一方多份匹配授权取最严级别。

`seal-derivative` 仅封存满足以下全部条件的结论：

1. 衍生交接 `state: "confirmed"` 且未落入因果环；
2. 至少一条消费该 TAKE 的工作被判定为 `verified-context`（使用已证实）；
3. `origin` 与 `consumer` 双方都存在匹配授权；否则在 `skipped` 中给出 `missing-grant:origin/consumer` 等阻断码。

披露投影：

- **`full`**：双方授权均为 `full`，且两端捕获声明的可见性均为 `shareable`。凭证包含资料名、方向、发端/消费两端的版本/摘要/许可，以及内嵌的完整适用凭据；可脱离旁证文件独立校验链路。
- **`minimal`**：任一授权仅为 `minimal`，或任一端点声明为 `local`（受限祖先/许可细节）。凭证只表达接收方可独立核对且获准披露的结论：稳定 `id`、类别、`level`、`lossless`、`credentialId` 引用、**实际消费版本的摘要**、可用耗时与完成位；`source`、资料名、方向、版本、许可、范围、签发方与内嵌凭据全部省略，并在 `withheld` 中列出被扣留的事实组。

`relay-derivative-capsule/1` 与普通凭证一样是 `{format, capsuleId, receipts}` 的规范 JSON，`capsuleId` 提交回执列表，读取时强制字段集合、排序、校验和与规范编码。`verify-derivative <cert> [credential]` 校验信封；提供凭据文件时再按方向重绑摘要/版本/许可，不提供时对 `full` 回执使用其内嵌凭据、对 `minimal` 回执校验信封自身完整性。

原始 `seal`/`export`/`verify`/`compare` 仍只服务 `relay-capsule/1`，并且不再把 `linkMode: "derived"` 的票据包装成单摘要交接；没有版本差异的交接完全沿用原契约与原凭证字节。

## 命令

```sh
relay-inspect ingest <case> <capture-or-sidecar>...   # 按魔数/format 自动路由
relay-inspect ingest-credential <case> <credential>...
relay-inspect ingest-version <case> <version-record>...
relay-inspect ingest-grant <case> <grant>...
relay-inspect audit <case>                            # 报告新增 derivations / derivativeTotals
relay-inspect derivative <case> <ticket>              # 单票据版本轨迹与授权
relay-inspect pin <case>                              # relay-evidence-pin/2，快照全部旁证
relay-inspect audit-pin <case> <pin-digest>
relay-inspect seal-derivative <case>                 # 按披露门禁生成衍生凭证
relay-inspect export-derivative <case> <capsule-digest>
relay-inspect verify-derivative <cert> [credential]
```

导入侧逐文件回执与退出码规则与捕获导入一致：单文件失败不影响同批有效对象，失败有独立 `error.code`；参数错误返回 2；审计发现持久证据异常返回 1；业务判定（缺件、冲突、未授权等）是正常审计结果，返回 0。

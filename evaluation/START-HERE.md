# COMPOSIGHT | 答辩与实验手册

## 先演示一次，再解释原理

扫描只能读取记录。把压缩包解压到任意文件夹。原项目文件在 real 文件夹中。样本只供读入，不需要运行 composer install、update 或包内程序。

1. Dashboard → New scan → Project lockfile。选择 demo/demo/composer.lock。这个文件是 Symfony Demo 的单条摘录，composer/semver 3.5.1。关闭批量文件下载。检查 Lockfile、Packagist、GitHub 的完整 commit，分别把来源和时间写下来。保存时三方一致，今天的查询可能变化。点击 Distribution，确认 URL 所指 repo 和 commit。即使 Match，此时尚未检查文件字节。
2. 上传 demo/grav/composer.lock 和同目录 composer.json。选择 twig/twig 3.x-dev。如果希望演示直接/间接关系和完整项目，用 real/getgrav--grav 的两个完整文件并仅选择 twig/twig。锁文件的 getgrav/Twig 和项目声明 getgrav/twig 对应，公开记录是 twigphp/Twig。解释为何需要问维护者。当前 branch 可能变化，GitHub 也可能查不到该分支名。当前实现跨仓库做两两比较，须结合仓库身份读。项目列出该仓库只说明配置存在，无法证明审批或实际解析因果。
3. 人为差异例子用 controlled/archive_repository/composer.lock。离线运行 replay.py 看 CSV。展示同一包 original 和 archive_repository 两行。原本源码、公开记录、下载都指向同一仓库。现在只改归档仓库名，commit 文本仍相同。可要求学生手动发现是哪一项变了。合成地址只用于测试，禁止当真实攻击样本。用网页做演示时会发真实请求，模拟仓库可能返回 404。离线测试的超时、标签变化和三方同步变化需要脚本提供模拟响应，仅上传文件不能复现。
4. 文件证据演示见 file-tests.csv 和 phpstan.sigstore.json。使用表内发行文件 URL，按 SHA-256 确认版本，再在 Provenance 上传对应 PHAR 和证据，填表内预期 repo、commit，使用默认 GitHub Actions 条件。已在研究机离线测试。不要执行文件。核验仅覆盖该 PHAR。独立查阅发布方工作流确认预期值，测试表记录来自已知测试样本。对应 ZIP 需要单独检查。SHA-256 自算只能描述文件，缺可信基准时标记 calculated only。

## 数据来源与可复现性

- real/ 中 11 个公开仓库的原始双文件，manifest.csv 记录不可变提交地址、条数和 SHA-256。请保留各上游项目许可，优先在论文引用固定链接。项目为方便抽样，并非全生态随机样本。总计 1451 条，含开发依赖，973 个不同 name + version。Nextcloud 此快照只有 1 个开发依赖，适合检查取消开发包后的空范围。未对这 1451 条全部进行在线三方核查。
- pilot.csv 是之前工作区保存的五项目独立元数据采集记录摘要，来自 Symfony Demo、Grav、Snipe-IT、wallabag、Matomo。897 条里有 719 个不同 name/version。892 条所比字段一致，1 条 Grav 差异，3 条版本不能唯一对应，1 条元数据不可用。仅 20 个确定选取的稳定版本有 GitHub 标签观察。这是先前脚本的描述性调查，不能当成当前系统的 897 条分类准确率。保存的时间按本机原始记录，提交前核对时钟。不要把这些样本当成 897 个相互独立的安全标签。
- observations.json 为该调查中 20 个有一致记录的版本保存字段摘录。GitHub 来自 git ls-remote 的匹配 tag，Packagist 来自已展开 p2。replay.py 重建精简响应，使用真实解析器、比较和报告代码，不测试实时 API、原始压缩元数据、浏览器或真实标签解引用。controlled/ 是每场景20条摘录，无完整项目依赖树，不得安装。all_records_changed_together 是独立边界实验。真实项目和合成编辑必须分别展示。
- 复制整个 evaluation 到 Composight 源码目录下。从工作区根目录用 .composight-env/Scripts/python.exe Composight/evaluation/replay.py 运行，或在已经激活项目环境后执行 python Composight/evaluation/replay.py。会重建 controlled 和 results.csv。执行 python -m unittest discover -s Composight -v 做程序回归。离线结果与在线观察有不同用途。
- file-tests.csv 是独立文件验证实验，复用同一件 PHPStan 文件和 bundle。压缩包未包含可执行文件。bundle 中有签署声明。它和 20 个版本的元数据测试不共用分母。
- manual-review.csv 是供第二位审核员使用的空白表。先独立写期望结果，再看系统给出的结论。开发者自行标注应在论文说明。模糊的案例由另一人复核，无法确定的保留 Unknown。

## 如何评分

研究问题一：已支持的字段是否存在可比较的差异？每一行的单位为 scenario + package + version。真实记录是否有恶意是另一项任务。预期差异由修改清单决定。检测条件为发生 Conflict 或受支持的字段出现 Different。needs_review 也包括查询未完成，不能直接拿来当 positive。

| 事件 | 期望标签 | 当前结果 |
|---|---|---|
| 原样、HTTPS 改 SSH clone 写法、commit 改大写 | 相同，各 20 条 | 60 次 agree |
| 分别改变 source.reference、dist.reference、archive selector、archive repo、source repo、模拟 GitHub 标签改变 | 差异，各 20 条 | 120 次 difference |
| 三方共同改成同一合成 commit | 仍然一致 | 20 次 agree，单独展示盲点 |
| GitHub 超时 | 不完整 | 20 次 incomplete |

主实验只算前两行 TP 120、FN 0、TN 60、FP 0。最后两行分别作为一致变化和查询失败的边界测试。results.csv 的 TN 还包含了 20 个一致变化的副实验，因此全表直接统计是 TN 80。评估前固定采用哪个口径，建议用前两行。FPR = FP / (FP + TN)，FNR = FN / (TP + FN)，precision = TP / (TP + FP)，recall = TP / (TP + FN)，accuracy = (TP + TN) / (TP + FP + FN + TN)。分母为 0 写 N/A。另报 incomplete、skipped、unsupported 及占比。真实锁文件有差异先人工查明背景。不要将 892/897、review 数或缺失声明数当成 FP。重复使用20个基样本的多种变化具有相关性，零误报仅代表本次试验。另收集未参与开发的项目作为留出集，冻结输入与预期，按项目分别报告覆盖率。

研究问题二：工具能否减少人工操作？同样信息、不同但难度相近的两组任务，参与者一半先手动一半先用工具。计时从读题到交答案。要求写源仓库、下载仓库、哪一项不一致、接下来要核实什么、哪个文件被核验。每项答对 1 分，分别报告参与人数、正确率、中位耗时和错报数。可先找 5–10 名有 PHP 或 DevOps 经验的人做探索性试验，记录经验与同意，未实施之前写 planned。分别展示准确率与主观满意度。性能测试同一批次关闭文件下载，清缓存和复用缓存各至少 5 轮，记录请求数、304、传输量、耗时、限流。网络重验证仍有请求。将限流和超时单列。

## 论文里的六个模块与 OSINT

调查问题：一个项目所选依赖的源码和下载记录，有哪些公开证据支持，有哪些差异还待解释？
规划 → 选择范围与版本。收集 → Packagist 版本、GitHub 标签或分支和仓库关系。处理 → 规范化 URL、解析标签对象、区分 branch 与 release。分析 → 比较、寻找项目配置和 fork 关系、说明缺失证据。传播 → 报告包含原值、时间和查询链接。项目输入可能私有。公共记录有共同来源，三者一致不能当作三方独立担保。签名验证是另一项技术。证据收集时间与实际变更时间要分开。
实际架构：InputParser → ScanService → VerificationEngine，调用 PackagistCollector/GitHubCollector 和共享 Collector，EvidenceNormalizer 处理字段，ResultClassifier 汇总，SQLite 保留观察和扫描，dashboard、导出提供结果。图中的 Evidence、Finding 为概念数据对象。实际类名以源码为准。

## Panel quick answers

- Why OSINT? We start with a specific source question, collect public observations, relate them to project records and report what the evidence supports and what remains unknown.
- Why compare related sources? A lockfile preserves a past selection, the registry publishes version metadata and GitHub exposes a current reference. Agreement may reflect shared origins. We record source and observation time.
- What is verified? We check agreement among supported records. For a selected file we can separately check a supplied digest or supported signed claims under stated conditions.
- Why is this useful if most records agree? We test whether a reviewer can locate and explain exceptional records faster and more accurately. The user study is pending.
- Why GitHub only? Recognised URL patterns, tag resolution and signed evidence checks define the evaluated scope. Other hosts require new adapters and independent tests.
- Does absence of an attestation indicate malware? It leaves a gap for the selected file. The report states which locations were searched.
- How do you know a tag moved? A current conflict is a snapshot. A dated previous observation or event log is needed to establish movement.
- What would you improve? Separate same-repository conflicts from alternative sources, retain a time comparison, and evaluate those rules on additional independently reviewed projects.

## Primary references

- https://blog.packagist.com/transparency-log-first-stage-of-organizations/
- https://github.com/intercom/intercom-php/security/advisories/GHSA-gr3r-crp5-qrrm
- https://github.com/Laravel-Lang/common/issues/257
- https://github.com/getgrav/grav/blob/fdebb028fe0c94940de8fbe9ef56a1870a2f816c/composer.json
- https://packagist.org/packages/terminal42/composer-lock-validator
- https://packagist.org/packages/k2gl/composer-attest
- https://getcomposer.org/doc/03-cli.md#audit
- https://cli.github.com/manual/gh_attestation_verify
- https://www.dni.gov/files/ODNI/documents/IC_OSINT_Strategy.pdf

original-pilot.py 仅供检查此前采样脚本。重新运行会读取新的 HEAD 和实时网络数据，放到单独目录运行并保存新时间，不能替代旧的观察。

# ShadowTrace Core 第三方资料与再分发清单

本清单说明源码树中的知识资料、演示数据以及构建时引入的外部组件。项目自身的许可范围见根目录的许可文件。第三方材料沿用各自的来源声明与适用条款。引用某个标准、技术编号或产品名不表示上游机构认可本项目。

## 外部知识与映射

### MITRE ATT&CK® Enterprise

- [本地技术子集](data/knowledge/attack_techniques.json)标记为 `v15.1`，包含 79 项技术，带有用于本项目检索的关键词和中文别名。技术标识可在 [MITRE ATT&CK](https://attack.mitre.org/) 核对。
- [离线 STIX 文件](data/knowledge/stix/attack_enterprise_v15_1.bundle.json)是本项目整理的 STIX 2.1 数据包，包含与上述子集对应的 79 个 `attack-pattern` 和 3 个 `relationship` 对象。[转换代码](backend/app/services/stix_bundle_builder.py)生成对象标识、时间、关系和扩展字段。导入或核对时使用 `external_references` 中的 `mitre-attack` 技术编号，保留其中的来源链接。
- 再分发技术子集、转换结果或带有这些数据的镜像时，附上 [MITRE 许可与声明](LICENSES/MITRE-ATTACK.txt)，并保留版本和本地转换说明。另见 [MITRE 使用条款](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)。

### NIST Cybersecurity Framework

[控制项与映射](data/knowledge/policy_controls.json)引用 `NIST-CSF:PR.AC-1` 和 `NIST-CSF:DE.CM-1`。文件未记录具体标准版次。编号和控制内容可对照 Matthew Barrett 于 2018 年发布的 [NIST Cybersecurity Framework 1.1](https://www.nist.gov/publications/framework-improving-critical-infrastructure-cybersecurity-version-11)。发布方应按实际引用的内容核对 [NIST 的使用与引用说明](https://www.nist.gov/open/license)。

两条 `T1059` 映射、行业与地域适用范围、审批状态均为本地知识库示例。映射分别标有 `curated_baseline_v1` 和 `model_suggestion_shadow_v1`，后者处于候选状态。这些字段不能作为标准原文、官方映射或合规认证依据。

## 项目样例与测试资料

以下内容按仓库内的用途归类。样例身份、审阅字段和测试结果仅用于说明行为，不能据此推定真实主体授权或数据来源已经核实。

| 文件 | 本仓库中的用途 | 交付检查 |
| --- | --- | --- |
| [误报样例](data/knowledge/fp_cases.json)、[历史案例](data/knowledge/history_cases.json)、[处置模板](data/knowledge/playbooks.json) | 14 条误报、25 条案例和 8 份候选模板 | 核对引用、来源和可公开范围。保留示例与现场数据的边界 |
| [检测治理策略](data/governance/detection_governance_policy_v1.json)、[组织变更窗口](data/organization/change_windows.json) | 评测与变更场景的策略输入 | 使用仓库版本。站点配置、真实授权人与生产审批记录单独保管 |
| [模拟数据](data/mock/)、[场景包](data/scenarios/) | 开发演示与回放。[内部数据外传场景](data/mock/insider_data_exfiltration.scenario.json)也是浏览器测试输入 | 同时核对场景和关联模拟记录。以测试清单确认交付范围 |
| [评测集](data/evaluation/) | 演示、知识、协同、检测与预期拒绝样例。另含 `detection_production_v1` 的绑定与比较基线 | 保留各目录的 `manifest.json`、案例、阈值和适用的基线。仅以版本控制中审核过的文件作为输入 |

替换样例或引入外部语料时，在变更记录中说明来源、版本、修改、脱敏方式及分发依据。外部适配器安装包、模型权重、站点日志和用户上传的取证附件不在本清单授权范围内。

## 构建依赖与发行物

| 范围 | 版本核对入口 | 分发时核对 |
| --- | --- | --- |
| Python 服务 | [项目依赖](backend/pyproject.toml)、[uv 锁文件](backend/uv.lock)、[后端构建](backend/Dockerfile) | 核对成品中的 Python 分发包、运行时和系统包，收集各包自带的许可证、版权和 NOTICE 文件 |
| 浏览器与前端镜像 | [依赖声明](frontend/package.json)、[pnpm 锁文件](frontend/pnpm-lock.yaml)、[前端构建](frontend/Dockerfile) | 核对实际打包的前端模块和静态资源，包括浏览器收到的压缩代码。保留适用声明，另列 Nginx 和基础镜像组件 |
| 站点运行服务 | [生产 Compose](infra/docker-compose.production.yml) | PostgreSQL / pgvector、Redis 使用独立镜像。制作离线包时逐个记录实际镜像摘要与上游条款 |

锁文件用于定位版本，包含开发依赖。对外发镜像或离线包前，以实际产物生成逐组件清单，记录版本、来源、镜像或包摘要、适用许可和声明位置。将需要保留的声明与对应产物一起交付。仅有本页或依赖锁文件不足以证明成品组件清单完整。

## 独立媒体

历史提交含 `演示视频.mov`。当前 Core 发行清单不包含该视频，旧提交中的文件仍可存在。录像、截图、报告和桌面交付压缩包如需另行发布，应核对录制内容、素材来源、可见身份和分发范围，并单独记录文件摘要与使用说明。

# 采集摘要

共 20 条 (制品 × 类别) 记录，来自 20 个 metrics.json。

| 制品 | 类别 | 生态 | 清单文件 | Syft CDX | 软件组件 | 哈希 | 依赖边 | Trivy fs | Trivy rootfs | 串联 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| dotnet-newtonsoft | binary | dotnet | 无 | 1.7 | 1 | 1 | 0 | 0 | 0 | 1 |
| dotnet-newtonsoft | source-tree | dotnet | 无 | 1.7 | 0 | 1 | 0 | 0 | 0 | 0 |
| go-cobra | binary | go | 无 | 1.7 | 0 | 0 | 0 | 0 | 1 | 0 |
| go-cobra | source-tree | go | go.mod;go.sum | 1.7 | 7 | 3 | 5 | 7 | 0 | 7 |
| go-gin | binary | go | 无 | 1.7 | 2 | 1 | 1 | 0 | 2 | 2 |
| go-gin | source-tree | go | go.mod;go.sum | 1.7 | 37 | 5 | 44 | 33 | 0 | 37 |
| java-gradle-mockito | binary | java | 无 | 1.7 | 1 | 1 | 0 | 0 | 0 | 1 |
| java-gradle-mockito | source-tree | java | build.gradle.kts | 1.7 | 1 | 2 | 0 | 0 | 0 | 1 |
| java-maven-commons-lang | binary | java | 无 | 1.7 | 5 | 5 | 0 | 0 | 5 | 5 |
| java-maven-commons-lang | source-tree | java | pom.xml | 1.7 | 9 | 5 | 8 | 1 | 0 | 9 |
| node-express | binary | node | 解包:package.json | 1.7 | 0 | 0 | 0 | 0 | 0 | 0 |
| node-express | source-tree | node | package.json | 1.7 | 0 | 5 | 0 | 0 | 1 | 0 |
| node-lodash | binary | node | 解包:package.json | 1.7 | 0 | 8 | 0 | 0 | 0 | 0 |
| node-lodash | source-tree | node | package-lock.json;package.json | 1.7 | 0 | 8 | 0 | 0 | 1 | 0 |
| python-flask | binary | python | 无 | 1.7 | 0 | 0 | 0 | 0 | 0 | 0 |
| python-flask | source-tree | python | pyproject.toml | 1.7 | 100 | 7 | 104 | 31 | 0 | 100 |
| python-requests | binary | python | 无 | 1.7 | 0 | 0 | 0 | 0 | 0 | 0 |
| python-requests | source-tree | python | pyproject.toml;setup.py;requirements.txt | 1.7 | 2 | 9 | 0 | 1 | 0 | 2 |
| rust-ripgrep | binary | rust | 无 | 1.7 | 0 | 0 | 0 | 0 | 0 | 0 |
| rust-ripgrep | source-tree | rust | Cargo.lock;Cargo.toml | 1.7 | 73 | 5 | 173 | 82 | 82 | 73 |

## 组件数差异（同一制品下各采集路径不一致）

| 制品 | 类别 | 最佳路径 | 组件 | 零产出路径 |
| --- | --- | --- | --- | --- |
| dotnet-newtonsoft | binary | syft.cdx | 1 | trivy.fs;trivy.rootfs |
| go-cobra | binary | trivy.rootfs | 1 | syft.cdx;trivy.chain;trivy.fs |
| go-cobra | source-tree | syft.cdx | 7 | trivy.rootfs |
| go-gin | binary | syft.cdx | 2 | trivy.fs |
| go-gin | source-tree | syft.cdx | 37 | trivy.rootfs |
| java-gradle-mockito | binary | syft.cdx | 1 | syft.unpacked;trivy.fs;trivy.rootfs;trivy.unpacked |
| java-gradle-mockito | source-tree | syft.cdx | 1 | trivy.fs;trivy.rootfs |
| java-maven-commons-lang | binary | syft.cdx | 5 | trivy.fs |
| java-maven-commons-lang | source-tree | syft.cdx | 9 | trivy.rootfs |
| node-express | source-tree | trivy.rootfs | 1 | syft.cdx;trivy.chain;trivy.fs |
| node-lodash | source-tree | trivy.rootfs | 1 | syft.cdx;trivy.chain;trivy.fs |
| python-flask | binary | syft.unpacked | 1 | syft.cdx;trivy.chain;trivy.fs;trivy.rootfs;trivy.unpacked |
| python-flask | source-tree | syft.cdx | 100 | trivy.rootfs |
| python-requests | binary | syft.unpacked | 1 | syft.cdx;trivy.chain;trivy.fs;trivy.rootfs;trivy.unpacked |
| python-requests | source-tree | syft.cdx | 2 | trivy.rootfs |

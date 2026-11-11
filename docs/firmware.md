# 固件样本

## firmware-rp0100

- Release：<https://github.com/Steve49047/fiberhome-sr1041d-vuln/releases/tag/firmware-rp0100>
- 资产：`mtdblock9_rootfs.bin`
- 来源分区：`/dev/mtdblock9`
- 大小：`12,697,600` 字节
- 格式：SquashFS 4.0，xz 压缩
- SHA256：`52056da0f90a74f27a3ef8e30725f944099ad21a39456756e2b8f2640edf6ccc`
- SHA256 文件：`mtdblock9_rootfs.bin.sha256`

说明：

- 这是 rootfs 分区镜像，不是完整的可刷机固件包。
- 该样本来自已测试的 SR1041D 固件环境。
- 在测试的官方固件升级后，文档中的预认证信息泄露、root 命令执行和 telnet 接口仍然存在。

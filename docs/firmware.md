# 固件样本

## RP0104 完整固件

- 文件：`RP0104_20221127225651.img`
- 大小：`22,733,320` 字节
- SHA256：`97073f94e8accfeb5a54dedcbf7eb5fc5fe0fc85cc4a29660fec705fc5807f89`
- 文件头：`SR1041D_R1A` / `WKE2.134.285F1A` / `RP0104` / `RP2114V2.2.1` / `rtl8198d`
- 按固件来源说明，可直接通过官方 Web 升级页面升级。
- 按固件来源说明，该固件用于移动定制版转联通定制版。
- 测试的官方升级后，预认证信息泄露、root RCE 和 telnet 接口仍然存在。
- 备份方法见 [firmware-backup.md](firmware-backup.md)。

## firmware-rp0100 rootfs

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
- 设备可直接通过官方 Web 管理页的升级页面进行官方固件升级。
- 本次漏洞复现是在通过官方升级页面完成升级后进行的；升级后预认证信息泄露、root 命令执行和 telnet 接口仍然存在。
- 注意：本 Release 中的 `mtdblock9_rootfs.bin` 是 rootfs 分区镜像，不是官方升级页面接受的完整固件包，不能直接上传到官方升级页面。

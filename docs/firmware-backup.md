# 固件备份方法

仓库 Release 中提供了完整固件镜像和备份脚本。

## 完整固件

- `RP0104_20221127225651.img`
- 大小：`22,733,320` 字节
- SHA256：`97073f94e8accfeb5a54dedcbf7eb5fc5fe0fc85cc4a29660fec705fc5807f89`
- 文件头包含：`SR1041D_R1A`、`WKE2.134.285F1A`、`RP0104`、`RP2114V2.2.1`、`rtl8198d`
- 按固件来源说明，这是完整的官方升级镜像，可直接用于官方 Web 升级页面。
- 按来源说明，该固件用于移动定制版转联通定制版；刷机前请先确认硬件版本和完整备份。
- 本次测试的官方升级后，预认证信息泄露、root RCE 和 telnet 接口仍然存在。

## 备份脚本

Release 中的 `fw_backup.py` 用于通过设备 root RCE 读取 UBI 分区并通过 `nc` 回传到本地，覆盖：

- UBI0 内核、rootfs、app 和 A/B 标志卷
- UBI1 userdata、apps、factory
- factory/userdata 文件清单和 tar

使用前需要修改脚本中的：

- `TARGET`
- `LOCAL_IP`
- `PORT`
- `BASE`

并确保设备端有 `dd`、`nc`，本地有 `ubinize`。

注意：

- `factory`、`userdata`、`apps` 备份可能包含 MAC、序列号、设备配置和账号信息，不要公开上传。
- 本 Release 只上传了固件镜像、备份脚本和说明，没有上传 factory/userdata 敏感备份。
- 刷机前至少保留完整 mtd0–mtd15 和 factory 分区备份。

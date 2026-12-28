# SPDX-License-Identifier: GPL-2.0-only

obj-$(CONFIG_EROFS_FS) += erofs.o
erofs-objs := super.o inode.o data.o namei.o dir.o utils.o pcpubuf.o
erofs-$(CONFIG_EROFS_FS_XATTR) += xattr.o
erofs-$(CONFIG_EROFS_FS_ZIP) += decompressor.o zmap.o zdata.o
erofs-$(CONFIG_EROFS_FS_WHOLE_FRAGMENTS) += fragment.o
erofs-$(CONFIG_EROFS_FS_ZIP_DEFLATE_WORKSPACE) += decompressor_deflate.o
erofs-$(CONFIG_EROFS_FS_ZIP_MICROLZMA_WORKSPACE) += decompressor_microlzma.o
erofs-$(CONFIG_EROFS_FS_ZIP_ZSTD_WORKSPACE) += decompressor_zstd.o
erofs-$(CONFIG_EROFS_FS_MIXED_CODEC_CONFIG_HELPER) += mixed_config.o
erofs-$(CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER) += mixed_identity.o
erofs-$(CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER) += mixed_worker.o

obj-$(CONFIG_FS_ENCRYPTION)	+= fscrypto.o

fscrypto-y := crypto.o fname.o policy.o keyinfo.o
fscrypto-$(CONFIG_BLOCK) += bio.o
fscrypto-$(CONFIG_FS_ENCRYPTION_MASTER_KEY_OWNER) += keyring.o keyring_ioctl.o
fscrypto-$(CONFIG_FS_ENCRYPTION_HKDF_V2) += hkdf.o v2_key.o v2_context.o v2_claim.o
fscrypto-$(CONFIG_FS_ENCRYPTION_LOCAL_OWNER) += local_owner.o

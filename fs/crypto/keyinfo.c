/*
 * key management facility for FS encryption support.
 *
 * Copyright (C) 2015, Google, Inc.
 *
 * This contains encryption key functions.
 *
 * Written by Michael Halcrow, Ildar Muslukhov, and Uday Savagaonkar, 2015.
 */

#include <keys/user-type.h>
#include <linux/scatterlist.h>
#include <linux/ratelimit.h>
#include <crypto/aes.h>
#include <crypto/sha.h>
#include "fscrypt_private.h"
#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
#include <linux/fscrypt.h>
#include "local_owner.h"
#endif

static struct crypto_shash *essiv_hash_tfm;

static void derive_crypt_complete(struct crypto_async_request *req, int rc)
{
	struct fscrypt_completion_result *ecr = req->data;

	if (rc == -EINPROGRESS)
		return;

	ecr->res = rc;
	complete(&ecr->completion);
}

/**
 * derive_key_aes() - Derive a key using AES-128-ECB
 * @deriving_key: Encryption key used for derivation.
 * @source_key:   Source key to which to apply derivation.
 * @derived_raw_key:  Derived raw key.
 *
 * Return: Zero on success; non-zero otherwise.
 */
static int derive_key_aes(u8 deriving_key[FS_AES_128_ECB_KEY_SIZE],
				const struct fscrypt_key *source_key,
				u8 derived_raw_key[FS_MAX_KEY_SIZE])
{
	int res = 0;
	struct ablkcipher_request *req = NULL;
	DECLARE_FS_COMPLETION_RESULT(ecr);
	struct scatterlist src_sg, dst_sg;
	struct crypto_ablkcipher *tfm = crypto_alloc_ablkcipher("ecb(aes)", 0, 0);

	if (IS_ERR(tfm)) {
		res = PTR_ERR(tfm);
		tfm = NULL;
		goto out;
	}
	crypto_ablkcipher_set_flags(tfm, CRYPTO_TFM_REQ_WEAK_KEY);
	req = ablkcipher_request_alloc(tfm, GFP_NOFS);
	if (!req) {
		res = -ENOMEM;
		goto out;
	}
	ablkcipher_request_set_callback(req,
			CRYPTO_TFM_REQ_MAY_BACKLOG | CRYPTO_TFM_REQ_MAY_SLEEP,
			derive_crypt_complete, &ecr);
	res = crypto_ablkcipher_setkey(tfm, deriving_key,
					FS_AES_128_ECB_KEY_SIZE);
	if (res < 0)
		goto out;

	sg_init_one(&src_sg, source_key->raw, source_key->size);
	sg_init_one(&dst_sg, derived_raw_key, source_key->size);
	ablkcipher_request_set_crypt(req, &src_sg, &dst_sg, source_key->size,
				   NULL);
	res = crypto_ablkcipher_encrypt(req);
	if (res == -EINPROGRESS || res == -EBUSY) {
		wait_for_completion(&ecr.completion);
		res = ecr.res;
	}
out:
	ablkcipher_request_free(req);
	crypto_free_ablkcipher(tfm);
	return res;
}

static int validate_user_key(struct fscrypt_info *crypt_info,
			struct fscrypt_context *ctx, u8 *raw_key,
			const char *prefix, int min_keysize)
{
	char *description;
	struct key *keyring_key;
	struct fscrypt_key *master_key;
	const struct user_key_payload *ukp;
	int prefix_size = strlen(prefix);
	int full_key_len = prefix_size + (FS_KEY_DESCRIPTOR_SIZE * 2) + 1;
	int res;

	/* FIXME: 3.18 causes kernel panic.
	 description = kasprintf(GFP_NOFS, "%s%*phN", prefix,
				FS_KEY_DESCRIPTOR_SIZE,
				ctx->master_key_descriptor);
	 */
	description = kmalloc(full_key_len, GFP_NOFS);
	if (!description)
		return -ENOMEM;

	memcpy(description, prefix, prefix_size);
	sprintf(description + prefix_size,
			"%*phN", FS_KEY_DESCRIPTOR_SIZE,
			ctx->master_key_descriptor);
	description[full_key_len - 1] = '\0';

	keyring_key = request_key(&key_type_logon, description, NULL);
	kfree(description);
	if (IS_ERR(keyring_key))
		return PTR_ERR(keyring_key);
	down_read(&keyring_key->sem);

	if (keyring_key->type != &key_type_logon) {
		printk_once(KERN_WARNING
				"%s: key type must be logon\n", __func__);
		res = -ENOKEY;
		goto out;
	}
	ukp = user_key_payload(keyring_key);
	if (ukp->datalen != sizeof(struct fscrypt_key)) {
		res = -EINVAL;
		goto out;
	}
	master_key = (struct fscrypt_key *)ukp->data;
	BUILD_BUG_ON(FS_AES_128_ECB_KEY_SIZE != FS_KEY_DERIVATION_NONCE_SIZE);

	if (master_key->size < min_keysize || master_key->size > FS_MAX_KEY_SIZE
	    || master_key->size % AES_BLOCK_SIZE != 0) {
		printk_once(KERN_WARNING
				"%s: key size incorrect: %d\n",
				__func__, master_key->size);
		res = -ENOKEY;
		goto out;
	}
	res = derive_key_aes(ctx->nonce, master_key, raw_key);
out:
	up_read(&keyring_key->sem);
	key_put(keyring_key);
	return res;
}

static const struct {
	const char *cipher_str;
	int keysize;
} available_modes[] = {
	[FS_ENCRYPTION_MODE_AES_256_XTS] = { "xts(aes)",
					     FS_AES_256_XTS_KEY_SIZE },
	[FS_ENCRYPTION_MODE_AES_256_CTS] = { "cts(cbc(aes))",
					     FS_AES_256_CTS_KEY_SIZE },
	[FS_ENCRYPTION_MODE_AES_128_CBC] = { "cbc(aes)",
					     FS_AES_128_CBC_KEY_SIZE },
	[FS_ENCRYPTION_MODE_AES_128_CTS] = { "cts(cbc(aes))",
					     FS_AES_128_CTS_KEY_SIZE },
};

static int determine_cipher_type(struct fscrypt_info *ci, struct inode *inode,
				 const char **cipher_str_ret, int *keysize_ret)
{
	u32 mode;

	if (!fscrypt_valid_enc_modes(ci->ci_data_mode, ci->ci_filename_mode)) {
		pr_warn_ratelimited("fscrypt: inode %lu uses unsupported encryption modes (contents mode %d, filenames mode %d)\n",
				    inode->i_ino,
				    ci->ci_data_mode, ci->ci_filename_mode);
		return -EINVAL;
	}

	if (S_ISREG(inode->i_mode)) {
		mode = ci->ci_data_mode;
	} else if (S_ISDIR(inode->i_mode) || S_ISLNK(inode->i_mode)) {
		mode = ci->ci_filename_mode;
	} else {
		WARN_ONCE(1, "fscrypt: filesystem tried to load encryption info for inode %lu, which is not encryptable (file type %d)\n",
			  inode->i_ino, (inode->i_mode & S_IFMT));
		return -EINVAL;
	}

	*cipher_str_ret = available_modes[mode].cipher_str;
	*keysize_ret = available_modes[mode].keysize;
	return 0;
}

static void put_crypt_info(struct fscrypt_info *ci)
{
	if (!ci)
		return;

	crypto_free_ablkcipher(ci->ci_ctfm);
	crypto_free_cipher(ci->ci_essiv_tfm);
#ifdef CONFIG_FS_ENCRYPTION_MASTER_KEY_OWNER
	fscrypt_put_master_key(ci);
#endif
#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
	fscrypt_local_unlink_inode(&ci->ci_local_ref);
#endif
	kmem_cache_free(fscrypt_info_cachep, ci);
}

static int derive_essiv_salt(const u8 *key, int keysize, u8 *salt)
{
	struct crypto_shash *tfm = READ_ONCE(essiv_hash_tfm);

	/* init hash transform on demand */
	if (unlikely(!tfm)) {
		struct crypto_shash *prev_tfm;

		tfm = crypto_alloc_shash("sha256", 0, 0);
		if (IS_ERR(tfm)) {
			pr_warn_ratelimited("fscrypt: error allocating SHA-256 transform: %ld\n",
					    PTR_ERR(tfm));
			return PTR_ERR(tfm);
		}
		prev_tfm = cmpxchg(&essiv_hash_tfm, NULL, tfm);
		if (prev_tfm) {
			crypto_free_shash(tfm);
			tfm = prev_tfm;
		}
	}

	{
		SHASH_DESC_ON_STACK(desc, tfm);
		desc->tfm = tfm;
		desc->flags = 0;

		return crypto_shash_digest(desc, key, keysize, salt);
	}
}

static int init_essiv_generator(struct fscrypt_info *ci, const u8 *raw_key,
				int keysize)
{
	int err;
	struct crypto_cipher *essiv_tfm;
	u8 salt[SHA256_DIGEST_SIZE];

	essiv_tfm = crypto_alloc_cipher("aes", 0, 0);
	if (IS_ERR(essiv_tfm))
		return PTR_ERR(essiv_tfm);

	ci->ci_essiv_tfm = essiv_tfm;

	err = derive_essiv_salt(raw_key, keysize, salt);
	if (err)
		goto out;

	/*
	 * Using SHA256 to derive the salt/key will result in AES-256 being
	 * used for IV generation. File contents encryption will still use the
	 * configured keysize (AES-128) nevertheless.
	 */
	err = crypto_cipher_setkey(essiv_tfm, salt, sizeof(salt));
	if (err)
		goto out;

out:
	memzero_explicit(salt, sizeof(salt));
	return err;
}

static int fscrypt_configure_inode_cipher(struct inode *inode,
					  struct fscrypt_info *ci,
					  const char *cipher_str,
					  const u8 *raw_key, int keysize)
{
	struct crypto_ablkcipher *ctfm;
	int res;

	ctfm = crypto_alloc_ablkcipher(cipher_str, 0, 0);
	if (!ctfm || IS_ERR(ctfm)) {
		res = ctfm ? PTR_ERR(ctfm) : -ENOMEM;
		pr_debug("%s: error %d (inode %lu) allocating crypto tfm\n",
			 __func__, res, inode->i_ino);
		return res;
	}
	ci->ci_ctfm = ctfm;
	crypto_ablkcipher_clear_flags(ctfm, ~0);
	crypto_ablkcipher_set_flags(ctfm, CRYPTO_TFM_REQ_WEAK_KEY);
	/*
	 * if the provided key is longer than keysize, we use the first
	 * keysize bytes of the derived key only
	 */
	res = crypto_ablkcipher_setkey(ctfm, raw_key, keysize);
	if (res)
		return res;

	if (S_ISREG(inode->i_mode) &&
	    ci->ci_data_mode == FS_ENCRYPTION_MODE_AES_128_CBC) {
		res = init_essiv_generator(ci, raw_key, keysize);
		if (res) {
			pr_debug("%s: error %d (inode %lu) allocating essiv tfm\n",
				 __func__, res, inode->i_ino);
			return res;
		}
	}
	return 0;
}

void __exit fscrypt_essiv_cleanup(void)
{
	crypto_free_shash(essiv_hash_tfm);
}

#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
static int fscrypt_get_encryption_info_provider(struct inode *inode,
					       bool local_owner)
#else
int fscrypt_get_encryption_info(struct inode *inode)
#endif
{
	struct fscrypt_info *crypt_info;
	struct fscrypt_context ctx;
	const char *cipher_str;
	int keysize;
	u8 *raw_key = NULL;
	int res;
#ifdef CONFIG_FS_ENCRYPTION_MASTER_KEY_OWNER
	struct key *master_key = NULL;
	struct fscrypt_master_key *mk;
#endif
#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
	struct fscrypt_local_keyring *local_keyring;
	struct fscrypt_local_master_key *local_mk = NULL;
#endif

	if (inode->i_crypt_info)
		return 0;

	res = fscrypt_initialize(inode->i_sb->s_cop->flags);
	if (res)
		return res;

	res = inode->i_sb->s_cop->get_context(inode, &ctx, sizeof(ctx));
	if (res < 0) {
		if (!fscrypt_dummy_context_enabled(inode) ||
		    inode->i_sb->s_cop->is_encrypted(inode))
			return res;
		/* Fake up a context for an unencrypted directory */
		memset(&ctx, 0, sizeof(ctx));
		ctx.format = FS_ENCRYPTION_CONTEXT_FORMAT_V1;
		ctx.contents_encryption_mode = FS_ENCRYPTION_MODE_AES_256_XTS;
		ctx.filenames_encryption_mode = FS_ENCRYPTION_MODE_AES_256_CTS;
		memset(ctx.master_key_descriptor, 0x42, FS_KEY_DESCRIPTOR_SIZE);
	} else if (res != sizeof(ctx)) {
		return -EINVAL;
	}

	if (ctx.format != FS_ENCRYPTION_CONTEXT_FORMAT_V1)
		return -EINVAL;

	if (ctx.flags & ~FS_POLICY_FLAGS_VALID)
		return -EINVAL;

	crypt_info = kmem_cache_alloc(fscrypt_info_cachep, GFP_NOFS);
	if (!crypt_info)
		return -ENOMEM;

	crypt_info->ci_flags = ctx.flags;
	crypt_info->ci_data_mode = ctx.contents_encryption_mode;
	crypt_info->ci_filename_mode = ctx.filenames_encryption_mode;
	crypt_info->ci_ctfm = NULL;
	crypt_info->ci_essiv_tfm = NULL;
#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
	crypt_info->ci_context_format = FS_ENCRYPTION_CONTEXT_FORMAT_V1;
	memset(&crypt_info->ci_v2_policy, 0, sizeof(crypt_info->ci_v2_policy));
	memset(crypt_info->ci_v2_nonce, 0, sizeof(crypt_info->ci_v2_nonce));
#endif
#ifdef CONFIG_FS_ENCRYPTION_MASTER_KEY_OWNER
	crypt_info->ci_master_key_owner = NULL;
	INIT_LIST_HEAD(&crypt_info->ci_master_key_link);
	crypt_info->ci_inode = inode;
	crypt_info->ci_eviction_epoch = 0;
#endif
#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
	fscrypt_local_inode_ref_init(&crypt_info->ci_local_ref);
#endif
	memcpy(crypt_info->ci_master_key, ctx.master_key_descriptor,
				sizeof(crypt_info->ci_master_key));

	res = determine_cipher_type(crypt_info, inode, &cipher_str, &keysize);
	if (res)
		goto out;

	/*
	 * This cannot be a stack buffer because it is passed to the scatterlist
	 * crypto API as part of key derivation.
	 */
	res = -ENOMEM;
	raw_key = kmalloc(FS_MAX_KEY_SIZE, GFP_NOFS);
	if (!raw_key)
		goto out;

#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
	if (local_owner) {
		/*
		 * Dormant typed route: caller already pins the mounted SB
		 * and has the future selected filesystem authorization
		 * contract. Never fall through to another provider.
		 */
		local_keyring = smp_load_acquire(&inode->i_sb->s_local_master_keys);
		res = -ENOKEY;
		if (!local_keyring)
			goto out;
		local_mk = fscrypt_local_find_v1(local_keyring,
					       ctx.master_key_descriptor);
		if (!local_mk)
			goto out;
		down_read(&local_mk->secret_sem);
		if (local_mk->secret.size < keysize ||
		    local_mk->secret.size > FS_MAX_KEY_SIZE ||
		    local_mk->secret.size % AES_BLOCK_SIZE)
			goto out;
		res = derive_key_aes(ctx.nonce, &local_mk->secret, raw_key);
		if (res)
			goto out;
		goto derived;
	}
#endif
#ifdef CONFIG_FS_ENCRYPTION_MASTER_KEY_OWNER
	master_key = fscrypt_find_master_key(inode->i_sb,
					    ctx.master_key_descriptor);
	if (!IS_ERR(master_key)) {
		mk = master_key->payload.data;
		down_read(&mk->mk_secret_sem);
		if (mk->mk_secret.size < keysize ||
		    mk->mk_secret.size > FS_MAX_KEY_SIZE ||
		    mk->mk_secret.size % AES_BLOCK_SIZE) {
			res = -ENOKEY;
			goto out;
		}
		res = derive_key_aes(ctx.nonce, &mk->mk_secret, raw_key);
		if (res)
			goto out;
		goto derived;
	}
	res = PTR_ERR(master_key);
	master_key = NULL;
	if (res != -ENOKEY)
		goto out;
#endif
	res = validate_user_key(crypt_info, &ctx, raw_key, FS_KEY_DESC_PREFIX,
				keysize);
	if (res && inode->i_sb->s_cop->key_prefix) {
		int res2 = validate_user_key(crypt_info, &ctx, raw_key,
					     inode->i_sb->s_cop->key_prefix,
					     keysize);
		if (res2) {
			if (res2 == -ENOKEY)
				res = -ENOKEY;
			goto out;
		}
	} else if (res) {
		goto out;
	}
#ifdef CONFIG_FS_ENCRYPTION_MASTER_KEY_OWNER
derived:
#endif
	res = fscrypt_configure_inode_cipher(inode, crypt_info, cipher_str,
					     raw_key, keysize);
	if (res)
		goto out;
#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
	if (local_mk) {
		if (fscrypt_local_publish_inode(inode, crypt_info, local_mk))
			crypt_info = NULL;
	} else
#endif
#ifdef CONFIG_FS_ENCRYPTION_MASTER_KEY_OWNER
	if (master_key) {
		if (fscrypt_publish_master_key(inode, crypt_info, master_key))
			crypt_info = NULL;
	} else
#endif
	if (cmpxchg(&inode->i_crypt_info, NULL, crypt_info) == NULL)
		crypt_info = NULL;
out:
#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
	if (local_mk) {
		up_read(&local_mk->secret_sem);
		fscrypt_local_master_key_put(local_mk);
	}
#endif
#ifdef CONFIG_FS_ENCRYPTION_MASTER_KEY_OWNER
	if (master_key) {
		up_read(&mk->mk_secret_sem);
		key_put(master_key);
	}
#endif
	if (res == -ENOKEY)
		res = 0;
	put_crypt_info(crypt_info);
	kzfree(raw_key);
	return res;
}

#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
int fscrypt_get_encryption_info(struct inode *inode)
{
	/* Existing provider and its key permissions remain selected. */
	return fscrypt_get_encryption_info_provider(inode, false);
}

/*
 * Internal only, no current filesystem caller. The local manager,
 * cache eviction and selected ordinary file/LSM authorization contract
 * must be fully integrated before this route can replace the existing one.
 */
int fscrypt_local_get_encryption_info_v1(struct inode *inode)
{
	return fscrypt_get_encryption_info_provider(inode, true);
}

#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
/*
 * Dormant typed V2 default-context cipher preparation only. A future
 * authorized filesystem caller supplies counted context bytes. Retain the
 * structural and secret read references through private configuration;
 * do not acquire an inode active ref or publish anything here.
 */
int fscrypt_local_prepare_v2_inode(struct inode *inode,
				   const void *raw_context, size_t raw_size,
				   struct fscrypt_local_v2_prepared *prepared)
{
	struct fscrypt_local_keyring *keyring;
	struct fscrypt_local_master_key *mk = NULL;
	struct fscrypt_info *ci;
	struct fscrypt_v2_derived_key derived = { };
	const char *cipher_str;
	u8 *raw_key = NULL;
	u8 mode;
	int keysize, err;

	if (WARN_ON_ONCE(prepared->ci || prepared->mk))
		return -EINVAL;
	if (!inode->i_sb->s_cop)
		return -EINVAL;
	err = fscrypt_initialize(inode->i_sb->s_cop->flags);
	if (err)
		return err;

	ci = kmem_cache_zalloc(fscrypt_info_cachep, GFP_NOFS);
	if (!ci)
		return -ENOMEM;
	ci->ci_inode = inode;
	INIT_LIST_HEAD(&ci->ci_master_key_link);
	fscrypt_local_inode_ref_init(&ci->ci_local_ref);
	err = fscrypt_v2_init_inode_identity(ci, raw_context, raw_size);
	if (err)
		goto out;
	err = determine_cipher_type(ci, inode, &cipher_str, &keysize);
	if (err)
		goto out;
	mode = S_ISREG(inode->i_mode) ? ci->ci_data_mode : ci->ci_filename_mode;

	keyring = smp_load_acquire(&inode->i_sb->s_local_master_keys);
	err = -ENOKEY;
	if (!keyring)
		goto out;
	mk = fscrypt_local_find_v2(keyring,
				 ci->ci_v2_policy.master_key_identifier);
	if (!mk)
		goto out;
	down_read(&mk->secret_sem);
	if (!mk->v2_secret.size || !mk->v2_secret.hkdf.hmac_tfm)
		goto out_unlock;
	err = fscrypt_derive_v2_per_file_key(&mk->v2_secret, mode,
					     ci->ci_v2_nonce, &derived);
	if (err)
		goto out_unlock;
	if (WARN_ON_ONCE(derived.size != keysize)) {
		err = -EINVAL;
		goto out_unlock;
	}
	/* Preserve the native cipher setup's aligned heap-key storage. */
	raw_key = kmalloc(FS_MAX_KEY_SIZE, GFP_NOFS);
	if (!raw_key) {
		err = -ENOMEM;
		goto out_unlock;
	}
	memcpy(raw_key, derived.raw, keysize);
	err = fscrypt_configure_inode_cipher(inode, ci, cipher_str,
					     raw_key, keysize);
	if (err)
		goto out_unlock;

	prepared->ci = ci;
	prepared->mk = mk;
	goto out_wipe;

out_unlock:
	up_read(&mk->secret_sem);
	fscrypt_local_master_key_put(mk);
out:
	put_crypt_info(ci);
out_wipe:
	memzero_explicit(&derived, sizeof(derived));
	kzfree(raw_key);
	return err;
}

void fscrypt_local_discard_v2_inode(struct fscrypt_local_v2_prepared *prepared)
{
	if (!prepared->ci)
		return;
	up_read(&prepared->mk->secret_sem);
	fscrypt_local_master_key_put(prepared->mk);
	put_crypt_info(prepared->ci);
	prepared->ci = NULL;
	prepared->mk = NULL;
}
/*
 * Consume a private preparation. The future caller must already have
 * completed ordinary inode authorization and V2 policy selection.
 * No filesystem or generic provider currently calls this helper.
 */
bool fscrypt_local_publish_prepared_v2_inode(struct inode *inode,
				    struct fscrypt_local_v2_prepared *prepared)
{
	if (!prepared->ci)
		return false;
	if (!fscrypt_local_publish_inode_v2(inode, prepared->ci, prepared->mk)) {
		fscrypt_local_discard_v2_inode(prepared);
		return false;
	}
	/* The inode now owns ci; the embedded token owns its active ref. */
	up_read(&prepared->mk->secret_sem);
	fscrypt_local_master_key_put(prepared->mk);
	prepared->ci = NULL;
	prepared->mk = NULL;
	return true;
}

#endif

#endif
EXPORT_SYMBOL(fscrypt_get_encryption_info);

void fscrypt_put_encryption_info(struct inode *inode, struct fscrypt_info *ci)
{
	struct fscrypt_info *prev;

	if (ci == NULL)
		ci = ACCESS_ONCE(inode->i_crypt_info);
	if (ci == NULL)
		return;

	prev = cmpxchg(&inode->i_crypt_info, ci, NULL);
	if (prev != ci)
		return;

	put_crypt_info(ci);
}
EXPORT_SYMBOL(fscrypt_put_encryption_info);

#ifdef CONFIG_FS_ENCRYPTION_MASTER_KEY_OWNER
/*
 * Last-reference drop_inode query.  The caller holds inode->i_lock and
 * must not be in a filesystem-specific early-detach/writeback path.
 * This is advisory only: removal also explicitly visits the owner's
 * decrypted inode list and reports anything still in use.
 */
int fscrypt_drop_inode(struct inode *inode)
{
	struct fscrypt_info *ci = READ_ONCE(inode->i_crypt_info);
	struct fscrypt_master_key *mk;

	if (!ci)
		return 0;
#ifdef CONFIG_FS_ENCRYPTION_LOCAL_OWNER
	if (ci->ci_local_ref.mk) {
		if (inode->i_state & I_DIRTY)
			return 0;
#ifdef CONFIG_FS_ENCRYPTION_HKDF_V2
		if (ci->ci_local_ref.mk->key_type == FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER)
			return !READ_ONCE(ci->ci_local_ref.mk->v2_secret.size);
#endif
		return !READ_ONCE(ci->ci_local_ref.mk->secret.size);
	}
#endif
	if (!ci->ci_master_key_owner)
		return 0;
	mk = ci->ci_master_key_owner->payload.data;

	/* Leave dirty inodes to ordinary writeback before eviction. */
	if (inode->i_state & I_DIRTY)
		return 0;

	return !READ_ONCE(mk->mk_secret.size);
}
EXPORT_SYMBOL_GPL(fscrypt_drop_inode);
#endif

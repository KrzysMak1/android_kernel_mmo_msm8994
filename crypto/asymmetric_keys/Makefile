#
# Makefile for asymmetric cryptographic keys
#

obj-$(CONFIG_ASYMMETRIC_KEY_TYPE) += asymmetric_keys.o

asymmetric_keys-y := asymmetric_type.o signature.o

obj-$(CONFIG_ASYMMETRIC_PUBLIC_KEY_SUBTYPE) += public_key.o
obj-$(CONFIG_PUBLIC_KEY_ALGO_RSA) += rsa.o

#
# X.509 Certificate handling
#
obj-$(CONFIG_X509_CERTIFICATE_PARSER) += x509_key_parser.o
obj-$(CONFIG_X509_RAW_SIG_VERIFY) += x509_raw_verify.o
obj-$(CONFIG_X509_RAW_KEY_SIG_VERIFY) += x509_raw_key_verify.o
x509_key_parser-y := \
	x509-asn1.o \
	x509_rsakey-asn1.o \
	x509_akid-asn1.o \
	x509_cert_parser.o \
	x509_public_key.o

$(obj)/x509_cert_parser.o: $(obj)/x509-asn1.h $(obj)/x509_rsakey-asn1.h $(obj)/x509_akid-asn1.h
$(obj)/x509-asn1.o: $(obj)/x509-asn1.c $(obj)/x509-asn1.h
$(obj)/x509_rsakey-asn1.o: $(obj)/x509_rsakey-asn1.c $(obj)/x509_rsakey-asn1.h

clean-files	+= x509-asn1.c x509-asn1.h
clean-files	+= x509_rsakey-asn1.c x509_rsakey-asn1.h
$(obj)/x509_akid-asn1.o: $(obj)/x509_akid-asn1.c $(obj)/x509_akid-asn1.h
clean-files	+= x509_akid-asn1.c x509_akid-asn1.h

# Raw CMS parser, independent of legacy X.509/MPI keyring verification.
obj-$(CONFIG_PKCS7_RAW_MESSAGE_PARSER) += pkcs7_raw.o
pkcs7_raw-y := pkcs7_raw-asn1.o pkcs7_raw_parser.o

$(obj)/pkcs7_raw_parser.o: $(obj)/pkcs7_raw-asn1.h
$(obj)/pkcs7_raw-asn1.o: $(obj)/pkcs7_raw-asn1.c $(obj)/pkcs7_raw-asn1.h
clean-files += pkcs7_raw-asn1.c pkcs7_raw-asn1.h

obj-$(CONFIG_PKCS7_RAW_SIG_VERIFY) += pkcs7_raw_verify.o


# Built-in narrow fs-verity owner only; the raw CMS group remains separate.
obj-$(CONFIG_PKCS7_FS_VERITY_OWNER) += pkcs7_fsverity_owner.o
pkcs7_fsverity_owner-y := pkcs7-asn1.o pkcs7_parser.o pkcs7_verify.o pkcs7_trust.o

$(obj)/pkcs7_parser.o: $(obj)/pkcs7-asn1.h
$(obj)/pkcs7-asn1.o: $(obj)/pkcs7-asn1.c $(obj)/pkcs7-asn1.h
clean-files += pkcs7-asn1.c pkcs7-asn1.h

/* Compile-only ordinary old ION UAPI. No device or ioctl call. */
#include <stddef.h>
#include <linux/ion.h>
#include <linux/msm_ion.h>
_Static_assert(sizeof(struct ion_fd_data)==8,"expected old fd+handle layout");
_Static_assert(sizeof(struct ion_handle_data)==4,"expected handle layout");
#if defined(__aarch64__)
_Static_assert(sizeof(struct ion_allocation_data)==32,"native ARM64 allocation layout");
#else
_Static_assert(sizeof(struct ion_allocation_data)==20,"native ARM32 allocation layout");
#endif
const unsigned layout[]={sizeof(struct ion_allocation_data),sizeof(struct ion_fd_data),sizeof(struct ion_handle_data),ION_IOC_ALLOC,ION_IOC_FREE,ION_IOC_MAP,ION_IOC_SHARE,ION_IOC_IMPORT};

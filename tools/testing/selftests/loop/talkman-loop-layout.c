#include <linux/loop.h>
_Static_assert(LOOP_SET_BLOCK_SIZE == 0x4C09, "canonical Linux logical block-size ioctl");
int loop_abi_layout_assertion;

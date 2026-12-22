/*
 * Compile-only UAPI layout regression for the Talkman UHID inline events.
 * Use the kernel's exported UAPI headers, not headers from the host kernel.
 * No runtime/device access.
 */
#include <linux/uhid.h>

#define CHECK(x) _Static_assert((x), #x)
#define OFFSET(t, m) __builtin_offsetof(t, m)

CHECK(UHID_CREATE == 0);
CHECK(UHID_INPUT == 8);
CHECK(UHID_FEATURE == 9);
CHECK(UHID_FEATURE_ANSWER == 10);
CHECK(UHID_CREATE2 == 11);
CHECK(UHID_INPUT2 == 12);
CHECK(OFFSET(struct uhid_event, u) == 4);
CHECK(OFFSET(struct uhid_create2_req, rd_data) == 276);
CHECK(sizeof(struct uhid_create2_req) == 4372);
CHECK(OFFSET(struct uhid_input2_req, data) == 2);
CHECK(sizeof(struct uhid_input2_req) == 4098);
CHECK(OFFSET(struct uhid_feature_answer_req, data) == 8);
CHECK(sizeof(struct uhid_feature_answer_req) == 4104);
CHECK(sizeof(struct uhid_event) == 4376);

int talkman_uhid_layout_assertions;

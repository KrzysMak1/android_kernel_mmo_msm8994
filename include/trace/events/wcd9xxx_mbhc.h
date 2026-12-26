#undef TRACE_SYSTEM
#define TRACE_SYSTEM wcd9xxx_mbhc

#if !defined(_TRACE_WCD9XXX_MBHC_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TRACE_WCD9XXX_MBHC_H

#include <linux/tracepoint.h>

TRACE_EVENT(wcd9xxx_mbhc_button_sample,

	TP_PROTO(s32 micmv, int button),
	TP_ARGS(micmv, button),

	TP_STRUCT__entry(
		__field(s32, micmv)
		__field(int, button)
	),

	TP_fast_assign(
		__entry->micmv = micmv;
		__entry->button = button;
	),

	TP_printk("micmv=%d button=%d", __entry->micmv, __entry->button)
);

#endif /* _TRACE_WCD9XXX_MBHC_H */

#include <trace/define_trace.h>

# SPDX-License-Identifier: GPL-2.0
"""Exact inverse of approved PSI arithmetic additions for older source tests."""
OLD_UPDATE='''static u64 window_update(struct psi_window *win, u64 now, u64 value)
{
	u64 elapsed;
	u64 growth;

	elapsed = now - win->start_time;
	growth = value - win->start_value;
	/*
	 * After each tracking window passes win->start_value and
	 * win->start_time get reset and win->prev_growth stores
	 * the average per-window growth of the previous window.
	 * win->prev_growth is then used to interpolate additional
	 * growth from the previous window assuming it was linear.
	 */
	if (elapsed > win->size)
		window_reset(win, now, value, growth);
	else {
		u32 remaining;

		remaining = win->size - elapsed;
		growth += div64_u64(win->prev_growth * remaining, win->size);
	}

	return growth;
}'''
NEW_UPDATE='''static bool window_update(struct psi_window *win, u64 now, u64 value,
			  u64 threshold)
{
	u64 elapsed;
	u64 growth;
	u64 remaining;

	elapsed = now - win->start_time;
	growth = value - win->start_value;
	/*
	 * After each tracking window passes win->start_value and
	 * win->start_time get reset and win->prev_growth stores
	 * the average per-window growth of the previous window.
	 * win->prev_growth is then used to interpolate additional
	 * growth from the previous window assuming it was linear.
	 */
	if (elapsed > win->size) {
		window_reset(win, now, value, growth);
		return growth >= threshold;
	}

	/* Compare the estimated sum without overflowing the addition. */
	remaining = win->size - elapsed;
	if (growth >= threshold)
		return true;
	return window_interpolate(win->prev_growth, remaining, win->size) >=
		threshold - growth;
}'''
INTERPOLATE='''/* Exact floor(prev_growth * remaining / size) for windows up to 10s. */
static u64 window_interpolate(u64 prev_growth, u64 remaining, u64 size)
{
	u64 whole, rem, high, frac_rem;

	if (!prev_growth || !remaining)
		return 0;
	if (remaining == size)
		return prev_growth;
	if (prev_growth <= U32_MAX && remaining <= U32_MAX)
		return div64_u64(prev_growth * remaining, size);

	/*
	 * Divide first, then split the remainder product into radix-65536
	 * limbs. Both partial products fit u64 for size <= 10s in ns.
	 */
	whole = div64_u64_rem(prev_growth, size, &rem);
	high = div64_u64_rem(rem * (remaining >> 16), size, &frac_rem);
	return whole * remaining + (high << 16) +
		div64_u64((frac_rem << 16) + rem * (remaining & 0xffff), size);
}

'''
COMMENT='/*\n * PSI growth tracking window update and growth calculation routine.'
LOOP_OLD='\tlist_for_each_entry(t, &group->triggers, node) {\n\t\tu64 growth;\n\n'
LOOP_NEW='\tlist_for_each_entry(t, &group->triggers, node) {\n'
DELTA_OLD='\t\tgrowth = window_update(&t->win, now, total[t->state]);\n\t\tif (growth < t->threshold)\n'
DELTA_NEW='\t\tif (!window_update(&t->win, now, total[t->state], t->threshold))\n'

def normalize_arithmetic_source(src):
    if 'window_interpolate(' not in src:
        return src
    # The loop prefix also appears in other functions. Include its unique
    # next comment when reversing it; never remove an arbitrary loop.
    loop_anchor='\t\t/* Check for stall activity */\n'
    for a,b in ((INTERPOLATE+COMMENT,COMMENT),(NEW_UPDATE,OLD_UPDATE),
                (LOOP_NEW+loop_anchor,LOOP_OLD+loop_anchor),
                (DELTA_NEW,DELTA_OLD)):
        assert src.count(a)==1
        src=src.replace(a,b,1)
    return src

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Talkman Glance: opt-in compat DTB variant adding Duke panel LP1/LP2 DCS sets.

Only used when TALKMAN_GLANCE=1 (arch/arm64/boot/Makefile), derived from the
pinned Talkman compat DTB (or its Hill/FM/USB-C derived variant). The pinned
talkman-camera-duke.dtb and SHA256SUMS are never modified, and the default
build never runs this script.

Changes, and nothing else:
 * Adds standard MIPI DCS low-power entry/exit command sequences to both
   qcom,mdss_dsi_duke_wqhd_dsi0_cmd and qcom,mdss_dsi_duke_wqhd_dsi1_cmd:
   - Entry: 0x39 (Enter Idle Mode), 0x12 (Enter Partial Mode),
     0x30 00 00 09 FF (Set Partial Rows 0..2559 full-height safe default),
     0x53 0x24 (Write CTRL Display).
   - Exit: 0x53 0x20 with 5 ms delay (restore normal CTRL Display matching
     the existing panel on-command / hbm-off-command), 0x13 (Normal Mode On),
     0x38 (Exit Idle Mode).
 * No regulator/PMIC voltage changes, no OTP/MTP commands, no vendor unlock
   commands without hardware trace confirmation.

usage: make-talkman-glance-dtb.py <dtc> <in.dtb> <out.dtb>
"""
import re
import subprocess
import sys

# Standard MIPI DCS packets in MDSS DT format:
#   [dtype, last, vc, ack, wait_ms, dlen_hi, dlen_lo, payload...]
# Note: 0x53 0x20 is sent first to guarantee any HBM state (bits [7:6]) is
# left cleanly before entering Idle Mode (0x39). Partial rows 0..2559 are
# full-height to avoid clipping burn-in shifted content (NOT 1:1 with Windows).
LP_ON_CMD = (
    "15 01 00 00 00 00 02 53 20 "
    "05 01 00 00 00 00 02 39 00 "
    "05 01 00 00 00 00 02 12 00 "
    "39 01 00 00 00 00 05 30 00 00 09 ff "
    "15 01 00 00 00 00 02 53 24"
)
LP_OFF_CMD = (
    "15 01 00 00 05 00 02 53 20 "
    "05 01 00 00 00 00 02 13 00 "
    "05 01 00 00 00 00 02 38 00"
)
LP_CMD_STATE = "dsi_hs_mode"

DUKE_NODES = (
    "qcom,mdss_dsi_duke_wqhd_dsi0_cmd",
    "qcom,mdss_dsi_duke_wqhd_dsi1_cmd",
)


def die(msg):
    sys.exit("make-talkman-glance-dtb: DTB does not match: " + msg)


def once(text, pattern):
    matches = list(re.finditer(pattern, text, re.S))
    if len(matches) != 1:
        die("%s (%d matches)" % (pattern[:60], len(matches)))
    return matches[0]


def transform_dts(text):
    if 'model = "Microsoft Lumia 950"' not in text:
        die("model")

    for node_name in DUKE_NODES:
        m = once(text, r"(\n(\t+)%s \{\n)(.*?)(\n\2\};\n)" % re.escape(node_name))
        ind = m.group(2)
        body = m.group(3)

        if "qcom,mdss-dsi-lp-mode-on-command" in body or "qcom,mdss-dsi-lp-mode-off-command" in body:
            die("%s already has LP mode commands" % node_name)

        if "qcom,mdss-dsi-off-command-state =" not in body:
            die("%s missing qcom,mdss-dsi-off-command-state" % node_name)

        # Insert directly after qcom,mdss-dsi-off-command-state for clean diffing.
        m_off = once(body, r'(\t+qcom,mdss-dsi-off-command-state = "[^"]+";\n)')
        pind = ind + "\t"
        addition = (
            "%sqcom,mdss-dsi-lp-mode-on-command = [%s];\n"
            "%sqcom,mdss-dsi-lp-mode-on-command-state = \"%s\";\n"
            "%sqcom,mdss-dsi-lp-mode-off-command = [%s];\n"
            "%sqcom,mdss-dsi-lp-mode-off-command-state = \"%s\";\n"
        ) % (pind, LP_ON_CMD, pind, LP_CMD_STATE, pind, LP_OFF_CMD, pind, LP_CMD_STATE)

        new_body = body[:m_off.end(1)] + addition + body[m_off.end(1):]
        text = text[:m.start(3)] + new_body + text[m.end(3):]

    return text


def main(argv):
    if len(argv) != 4:
        sys.exit("usage: make-talkman-glance-dtb.py <dtc> <in.dtb> <out.dtb>")
    dtc, src, dst = argv[1:4]
    dts = subprocess.run(
        [dtc, "-q", "-I", "dtb", "-O", "dts", src],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout.decode()
    out_dts = transform_dts(dts)
    subprocess.run(
        [dtc, "-q", "-I", "dts", "-O", "dtb", "-o", dst, "-"],
        input=out_dts.encode(),
        check=True,
    )


if __name__ == "__main__":
    main(sys.argv)

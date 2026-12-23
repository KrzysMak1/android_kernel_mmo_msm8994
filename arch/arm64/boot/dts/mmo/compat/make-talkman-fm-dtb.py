#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Talkman FM variant of a pinned Talkman DTB.

usage: make-talkman-fm-dtb.py <dtc> <in.dtb> <out.dtb>

Changes only the FM tuner description, to match the phone's DSDT device
\\_SB.FMSL (I2C 0x11 on 0xf9967000, interrupt TLMM 9, reset TLMM 93):
  * reset pin states: TLMM 62 (MTP board; speaker I2S data here) -> TLMM 93
  * drop the MTP status line on TLMM 11 (property, pin states, interrupt)
Every replacement must match exactly once, otherwise nothing is written.
Works on talkman-camera-duke.dtb and on the Hill flash variant derived from it.
"""
import re
import subprocess
import sys

dtc, src, dst = sys.argv[1:4]
text = subprocess.run([dtc, "-q", "-I", "dtb", "-O", "dts", src],
                      check=True, stdout=subprocess.PIPE).stdout.decode()


def die(msg):
    sys.exit("make-talkman-fm-dtb: pinned DTB does not match: " + msg)


def node(name):
    """Span of the single node called `name`, braces matched."""
    found = [m for m in re.finditer(r"^\t*%s \{\n" % re.escape(name), text, re.M)]
    if len(found) != 1:
        die("node %s (%d matches)" % (name, len(found)))
    depth, i = 1, found[0].end()
    while depth:
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
        i += 1
    return found[0].start(), i


def edit(name, pattern, repl):
    global text
    start, end = node(name)
    body, n = re.subn(pattern, repl, text[start:end])
    if n != 1:
        die("%s in %s (%d matches)" % (pattern, name, n))
    text = text[:start] + body + text[end:]


def phandle(name):
    start, end = node(name)
    m = re.search(r"\n\t*phandle = <(0x[0-9a-f]+)>;", text[start:end])
    if not m:
        die("phandle of " + name)
    return m.group(1)


if 'model = "Microsoft Lumia 950"' not in text:
    die("model")

gpio = r"(0x[0-9a-f]+)"
for name in ("pmx_fm_rst_active", "pmx_fm_rst_suspend"):
    edit(name, r"qcom,pins = <%s 0x0*3e>;" % gpio, r"qcom,pins = <\1 0x5d>;")

active = [phandle(n) for n in ("fm_int_active", "fm_status_int_active", "fm_rst_active")]
suspend = [phandle(n) for n in ("fm_int_suspend", "fm_status_int_suspend", "fm_rst_suspend")]
tuner = "silabs4705@11"
for index, (a, status, rst) in enumerate((active, suspend)):
    edit(tuner, r"pinctrl-%d = <%s %s %s>;" % (index, a, status, rst),
         "pinctrl-%d = <%s %s>;" % (index, a, rst))
edit(tuner, r"\n\t*silabs,status-gpio = <%s 0x0*b 0x0+>;" % gpio, "")
edit(tuner, r"interrupts = <0x0+ 0x0*1>;", "interrupts = <0x00>;")
edit(tuner, r"interrupt-map = <0x0+ %s 0x0*9 0x0*2 0x0*1 \1 0x0*b 0x0*1>;" % gpio,
     r"interrupt-map = <0x00 \1 0x09 0x02>;")
edit(tuner, r'interrupt-names = "silabs_fm_int", "silabs_fm_status_int";',
     'interrupt-names = "silabs_fm_int";')

subprocess.run([dtc, "-q", "-I", "dts", "-O", "dtb", "-o", dst, "-"],
               input=text.encode(), check=True)

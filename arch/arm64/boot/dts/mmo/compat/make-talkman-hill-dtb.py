#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Talkman E6: Hill-flash variant of the pinned Talkman DTB.

See make-talkman-hill-dtb.sh for provenance (hraj9258 / giannoccarol binding,
GPL-2.0) and for what is the port's own choice (lowest operating points).
usage: make-talkman-hill-dtb.py <dtc> <in.dtb> <out.dtb>
Environment: TALKMAN_HILL_LOW_LEVEL (default 1), TALKMAN_HILL_HIGH_LEVEL (default 2), 1..7.
"""
import os, re, subprocess, sys

dtc, src, dst = sys.argv[1:4]
low = int(os.environ.get("TALKMAN_HILL_LOW_LEVEL", "1"))
high = int(os.environ.get("TALKMAN_HILL_HIGH_LEVEL", "2"))
for lv in (low, high):
    if not 1 <= lv <= 7:
        sys.exit("level must be 1..7: %d" % lv)

text = subprocess.run([dtc, "-q", "-I", "dtb", "-O", "dts", src],
                      check=True, stdout=subprocess.PIPE).stdout.decode()

def die(msg):
    sys.exit("make-talkman-hill-dtb: pinned DTB does not match: " + msg)

def once(pattern, flags=re.S):
    m = list(re.finditer(pattern, text, flags))
    if len(m) != 1:
        die("%s (%d matches)" % (pattern[:60], len(m)))
    return m[0]

if 'model = "Microsoft Lumia 950"' not in text:
    die("model")

# --- /leds/flashlight (GPIO12 owner) --------------------------------------
m = once(r'\n(\t\tflashlight \{\n\t\t\tlabel = "led:flash_torch";\n\t\t\tgpios = <(0x[0-9a-f]+) 0x0*c 0x0+>;\n.*?\n\t\t\};\n)', re.S)
gpio_ph = m.group(2)
text = text[:m.start(1)] + text[m.end(1):]
text = re.sub(r'(\t\tcompatible = "gpio-leds";\n)\n(\t\};)', r'\1\2', text, count=1)

# --- /soc/qcom,camera-flash ------------------------------------------------
m = once(r'(\t\tqcom,camera-flash \{\n\t\t\tcell-index = <0x0+>;\n\t\t\tcompatible = "qcom,camera-flash";\n)(.*?)(\t\t\};\n)')
body = m.group(2)
ph = re.search(r"phandle = <(0x[0-9a-f]+)>;", body)
if not ph:
    die("flash phandle")
flash_ph = ph.group(1)
for prop in ("qcom,flash-source", "qcom,torch-source", "qcom,switch-source"):
    body, n = re.subn(r"\t\t\t%s = <[^>]*>;\n" % re.escape(prop), "", body)
    if n != 1:
        die(prop)

def reg(level):
    return level << 5

def setting(vals):
    # /bits/ 16 pairs, as in hraj9258's dtsi; dtc prints them back as 32-bit cells
    return " ".join("0x%02x%04x" % (a, v) for a, v in vals)

L, H = reg(low), reg(high)
seq = lambda cur, en: [(2, cur), (3, cur), (4, cur), (5, 0x19), (6, 0), (7, 0), (8, en)]
props = [
    "qcom,cci-master = <0x00>;",
    "qcom,flash-slave-addr = <0x60>;",
    "qcom,flash-addr-type = <0x01>;",
    "qcom,flash-data-type = <0x01>;",
    "qcom,flash-id = <0x00 0x16>;",
    "gpios = <%s 0x0c 0x00>;" % gpio_ph,
    "qcom,gpio-flash-en = <0x00>;",
    "qcom,gpio-req-tbl-num = <0x00>;",
    "qcom,gpio-req-tbl-flags = <0x00>;",
    'qcom,gpio-req-tbl-label = "CAM_FLASH_EN";',
    "qcom,flash-init-setting = /bits/ 16 <0x05 0x00>;",
    "qcom,flash-off-setting = /bits/ 16 <0x08 0x03 0x05 0x04>;",
    "qcom,flash-low-setting = /bits/ 16 <%s>;" % " ".join("0x%02x 0x%02x" % t for t in seq(L, 6)),
    "qcom,flash-high-setting = /bits/ 16 <%s>;" % " ".join("0x%02x 0x%02x" % t for t in seq(H, 6)),
]
new_body = "".join("\t\t\t%s\n" % p for p in props) + body
text = text[:m.start(2)] + new_body + text[m.end(2):]

# --- hill.c LED class node next to the rear sensor, under the CCI node ------
# qcom,gpio-flash-now = <0> is OUR addition (not in hraj9258's dtsi): msm_led_i2c_trigger.c
# (msm_flash_led_init/low/off) drives gpio_num[SENSOR_GPIO_FL_NOW] without checking
# valid[], so with the property absent it writes GPIO 0 (zeroed table).  Aliasing it
# to table entry 0 (= GPIO12, the same pin as FL_EN) removes that stray write.
m = once(r'(\t\t\tqcom,camera@0 \{\n\t\t\t\tqcom,led-flash-src = <%s>;\n)' % flash_ph)
node = """\t\t\tqcom,led-flash@60 {
\t\t\t\tcell-index = <0x00>;
\t\t\t\treg = <0x60>;
\t\t\t\tcompatible = "qcom,led-flash-hill";
\t\t\t\tlabel = "hill";
\t\t\t\tqcom,slave-id = <0x60 0x00 0x16>;
\t\t\t\tqcom,flash-type = <0x01>;
\t\t\t\tqcom,cci-master = <0x00>;
\t\t\t\tgpios = <%s 0x0c 0x00>;
\t\t\t\tqcom,gpio-flash-en = <0x00>;
\t\t\t\tqcom,gpio-flash-now = <0x00>;
\t\t\t\tqcom,gpio-req-tbl-num = <0x00>;
\t\t\t\tqcom,gpio-req-tbl-flags = <0x00>;
\t\t\t\tqcom,gpio-req-tbl-label = "CAM_FLASH_EN";
\t\t\t\tqcom,max-current = <1000>;
\t\t\t\tqcom,max-duration = <1280>;
\t\t\t\tstatus = "ok";
\t\t\t};

""" % gpio_ph
text = text[:m.start(1)] + node + text[m.start(1):]

# --- battery JEITA zones ----------------------------------------------------
# The pinned DTB has cool -5 C / cold -10 C.  The Windows battery driver of
# this phone (qcbattmngr registry) has its standard zone from 16 C and charges
# down to 0 C.
#
# Safety timer off, as in common/charger.dtsi: at 500 mA the pack does not
# reach termination inside 768 min and the timer latches the charger off until
# VBUS is removed.  The charger's own hot/cold stop is switched on explicitly
# below, instead of being whatever the boot loader left.
# Windows Talkman registry overrides DSDT BPLT DCInputCurrent (900 mA) and
# BTHM IwlcMax (1000 mA) to 700 mA (0x2bc).
for prop, old, new in (("qcom,cool-bat-decidegc", "0xffffffce", 160),
                       ("qcom,cold-bat-decidegc", "0xffffff9c", 0),
                       ("qcom,charging-timeout-mins", "0x300", 0),
                       ("qcom,dc-psy-ma", "0x384", 700)):
    m = once(r"\t%s = <(0x[0-9a-f]+)>;" % prop)
    if m.group(1) != old:
        die(prop + " " + m.group(1))
    text = text[:m.start(1)] + "0x%02x" % new + text[m.end(1):]

if "qcom,jeita-temp-hard-limit" in text:
    die("jeita-temp-hard-limit is there already")
m = once(r"\n(\t+)qcom,charging-timeout-mins = <0x00>;")
text = (text[:m.end()] +
        "\n%sqcom,jeita-temp-hard-limit = <0x01>;" % m.group(1) +
        text[m.end():])

# --- microSD supplies -------------------------------------------------------
# L21 (card VDD) and L13 (pads) are always-on in the pinned DTB, so a slot that
# is switched off keeps the card powered: it stays in 1.8 V signalling and comes
# back without UHS.  Only the SD slot and the unused SD-pin trace port use them;
# the Windows PEP of this phone switches both off with the slot.
for rail in ("l13", "l21"):
    m = once(r'\t+regulator-name = "pm8994_%s";\n(?:\t+[^\n{}]*;\n)*?'
             r'(\t+regulator-always-on;\n)' % rail)
    text = text[:m.start(1)] + text[m.end(1):]

subprocess.run([dtc, "-q", "-I", "dts", "-O", "dtb", "-o", dst, "-"],
               input=text.encode(), check=True)

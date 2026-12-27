#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Talkman USB-C: a variant of the Talkman DTB with the UC120 Type-C PHY.

Only used with TALKMAN_USBC=1 (arch/arm64/boot/Makefile), derived from the
pinned DTB (or its Hill variant). The default build never runs it.

Changes, and nothing else:
 * spi@f9966000: the unused MTP "lattice,spi-usb" child (its driver is not
   built) becomes "microsoft,uc120"; the controller gets qcom,use-pinctrl
   and loses BAM and bus sharing, as in the tested Lumia 950 XL node;
 * its pins TLMM 53-56 use function 2, as the Windows PEP of this phone
   sets SPI10 (the 950 XL uses function 3 on 53/54);
 * the charger gets qcom,otg-without-usbid;
 * usb-otg-switch, the regulator on PMI8994 GPIO 5, gets a phandle so that
   the new node can refer to it.
 * only with TALKMAN_USB_SS=1, add the three USB mux outputs, mark the
   QMP and controller and raise the speed ceiling. Runtime still defaults
   to HS (dwc3_msm.ss_allow=0).
 * only with TALKMAN_DP=1, enable PMI8994 GPIO 6 (PD, default high = off)
   and GPIO 7 (RESET_N, default low = reset) and add the ANX7816 bridge
   node on I2C11 (i2c@f9967000, reg 0x39). Runtime still defaults to idle
   (anx7816_talkman.probe=0).

usage: make-talkman-usbc-dtb.py <dtc> <in.dtb> <out.dtb>
"""
import os, re, subprocess, sys

dtc, src, dst = sys.argv[1:4]
ss = os.environ.get("TALKMAN_USB_SS") == "1"
dp = os.environ.get("TALKMAN_DP") == "1"

text = subprocess.run([dtc, "-q", "-I", "dtb", "-O", "dts", src],
                      check=True, stdout=subprocess.PIPE).stdout.decode()


def die(msg):
    sys.exit("make-talkman-usbc-dtb: DTB does not match: " + msg)


def once(pattern, where=None):
    m = list(re.finditer(pattern, text if where is None else where, re.S))
    if len(m) != 1:
        die("%s (%d matches)" % (pattern[:60], len(m)))
    return m[0]


def node(header):
    """Span of the node whose opening line is 'header {'."""
    m = once(r"\n(\t+)%s \{\n" % re.escape(header))
    end = text.find("\n%s};\n" % m.group(1), m.end() - 1)
    if end < 0:
        die("end of " + header)
    return m.start() + 1, end + len(m.group(1)) + 4, m.group(1)


def prop(body, name):
    return once(r"\n\t+%s = <([^>]*)>;" % re.escape(name), body).group(1).split()


if 'model = "Microsoft Lumia 950"' not in text:
    die("model")

# --- what the new node refers to, looked up in this DTB ---------------------
usb = text[slice(*node("ssusb@f9200000")[:2])]
vadc = prop(usb, "qcom,usbin-vadc")[0]
vbus = prop(usb, "vbus_dwc3-supply")[0]
vconn = once(r'regulator-name = "pmi8994_boost_5v";[^}]*?\n\t+phandle = <(0x[0-9a-f]+)>;').group(1)
pmi_gpio = once(r'label = "pmi8994-gpio";\s*linux,phandle = <(0x[0-9a-f]+)>;').group(1)
rpmcc = once(r'compatible = "qcom,rpmcc-8992";[^}]*?\n\t+phandle = <(0x[0-9a-f]+)>;').group(1)
s, e, ind = node("spi@f9966000")
spi = text[s:e]
gpio = prop(spi, "qcom,gpio-mosi")[0]	# the GPIO controller of TLMM
new_ph = "0x%x" % (max(int(x, 16) for x in
                       re.findall(r"phandle = <(0x[0-9a-f]+)>;", text)) + 1)

# the pinned DTB already has the VBUS switch as a fixed regulator, which
# claims the pin: go through it rather than asking for the GPIO
s, e, ind = node("usb-otg-switch")
sw = text[s:e]
once(r'regulator-name = "usb_otg_vreg";', sw)
once(r'gpio = <%s 0x05 0x00>;|gpio = <%s 0x5 0x0>;' % (pmi_gpio, pmi_gpio), sw)
once(r'status = "ok(ay)?";', sw)
if "phandle" in sw:
    die("usb-otg-switch already has a phandle")
new_ph2 = "0x%x" % (int(new_ph, 16) + 1)
last = sw.rindex("\n" + ind + "};")
sw = sw[:last] + "\n%s\tlinux,phandle = <%s>;\n%s\tphandle = <%s>;" % (
    ind, new_ph2, ind, new_ph2) + sw[last:]
text = text[:s] + sw + text[e:]

s, e, ind = node("spi@f9966000")	# moved by the above
spi = text[s:e]

# --- the PHY in place of the MTP child ---------------------------------------
child = once(r"\n\t+lattice,spi-usb@0 \{\n.*?\n\t+\};\n", spi)
uc = [
    'compatible = "microsoft,uc120";',
    "reg = <0x00>;",
    "spi-max-frequency = <1000000>;",
    'clock-names = "xtal";',
    "clocks = <%s 0xa9a55a68>;" % rpmcc,	# clk_div_clk3
    "microsoft,irq-gpio = <%s 95 0x00>;" % gpio,
    "qcom,usbin-vadc = <%s>;" % vadc,
    "vbus-supply = <%s>;" % vbus,
    "vconn-supply = <%s>;" % vconn,
    "vbus-switch-supply = <%s>;" % new_ph2,
]
if ss:
    for pin, name in enumerate(("pol", "amsel", "en"), 8):
        uc.append("microsoft,mux-%s-gpio = <%s %d 0>;" % (name, pmi_gpio, pin))
uc_node = "\n%s\tuc120@0 {\n%s%s\t};\n" % (
    ind, "".join("%s\t\t%s\n" % (ind, p) for p in uc), ind)
spi = spi[:child.start()] + uc_node + spi[child.end():]

# --- the SPI controller ------------------------------------------------------
own = spi[:spi.index(uc_node)]	# the child is after these
pinctrl0 = prop(own, "pinctrl-0")
if len(pinctrl0) != 2:
    die("spi pinctrl-0")
pins = " ".join([pinctrl0[0], new_ph, pinctrl0[1]])
for name in ("qcom,use-bam", "qcom,shared"):
    spi = spi.replace(once(r"\n\t+%s;" % name, spi).group(0), "")
for name in ("qcom,gpio-mosi", "qcom,gpio-miso", "qcom,bam-consumer-pipe-index",
             "qcom,bam-producer-pipe-index"):
    spi = spi.replace(once(r"\n\t+%s = <[^>]*>;" % name, spi).group(0), "")
# Both states keep the SPI function, as the cityman tree does: the driver
# selects "spi_sleep" after one idle second (runtime suspend), and the vendor
# sleep groups would turn CS into a floating input towards the FPGA.
for name in ("pinctrl-0", "pinctrl-1"):
    old = once(r"%s = <[^>]*>;" % name, spi).group(0)
    spi = spi.replace(old, "%s = <%s>;\n%s\tqcom,use-pinctrl;" % (name, pins, ind)
                      if name == "pinctrl-1" else "%s = <%s>;" % (name, pins))
text = text[:s] + spi + text[e:]


# --- the pins ----------------------------------------------------------------
def group(name, pinlist, label, pull):
    """Rewrite one TLMM group: pins, function 2, 2 mA."""
    global text
    s, e, ind = node(name)
    g = text[s:e]
    tlmm = prop(g, "qcom,pins")[0]
    g = g.replace(once(r"qcom,pins = <[^>]*>;", g).group(0), "qcom,pins = <%s>;" %
                  " ".join("%s 0x%x" % (tlmm, p) for p in pinlist))
    for key, val in (("qcom,num-grp-pins", len(pinlist)), ("qcom,pin-func", 2),
                     ("drive-strength", 2)):
        g = g.replace(once(r"%s = <[^>]*>;" % key, g).group(0),
                      "%s = <0x%x>;" % (key, val))
    if label:
        g = g.replace(once(r'label = "[^"]*";', g).group(0),
                      'label = "%s";' % label)
    if pull:
        g = g.replace(once(r"bias-disable = <[^>]*>;", g).group(0), pull)
    text = text[:s] + g + text[e:]
    return tlmm, ind


s, e, _ = node("spi4_active")
template = text[s:e]
group("spi4_active", [53, 56], None, None)		# MOSI, CLK
tlmm, ind = group("spi4_cs2_active", [55], None, None)	# CS0
miso = [
    "spi4_miso_active {",
    "\tqcom,pins = <%s 0x36>;" % tlmm,
    "\tqcom,num-grp-pins = <0x01>;",
    "\tqcom,pin-func = <0x02>;",
    'label = "spi4-miso-active";',
    "",
    "\tdefault {",
    "\t\tdrive-strength = <0x02>;",
    "\t\tbias-pull-down;",	# an absent PHY must read as zeros
    "\t\tlinux,phandle = <%s>;" % new_ph,
    "\t\tphandle = <%s>;" % new_ph,
    "\t};",
    "};",
]
miso[4] = "\t" + miso[4]
s, e, ind = node("spi4_active")
text = text[:e] + "\n" + "".join(ind + line + "\n" if line else "\n"
                                 for line in miso) + text[e:]

# --- the charger -------------------------------------------------------------
m = once(r'\n(\t+)qcom,usb-cc-controller;\n')
text = text[:m.end()] + "%sqcom,otg-without-usbid;\n" % m.group(1) + text[m.end():]

if ss:
    # NOT 1:1 with Windows. QPNP pin configuration, all outputs initially
    # low. GPIO 5 remains exclusively with usb-otg-switch.
    start = once(r'label = "pmi8994-gpio";').start()
    end = text.index("\n\t\t\t\t};", start)
    bank = text[start:end]
    for pin in (8, 9, 10):
        m = once(r"gpio@c%d00 \{[^}]*qcom,pin-num = <0x0?%x>;\n"
                 r'(\t+)status = "disabled";' % (pin - 1, pin), bank)
        settings = ['status = "okay";', "qcom,mode = <1>;",
                    "qcom,output-type = <0>;", "qcom,invert = <0>;",
                    "qcom,pull = <5>;", "qcom,vin-sel = <2>;",
                    "qcom,src-sel = <0>;", "qcom,out-strength = <1>;",
                    "qcom,master-en = <1>;"]
        bank = bank[:m.start(1)] + "".join(m[1] + p + "\n" for p in settings).rstrip() + bank[m.end():]
    text = text[:start] + bank + text[end:]
    for name in ("dwc3@f9200000", "ssphy@f9b38000"):
        s, e, ind = node(name)
        body = text[s:e]
        if name.startswith("dwc3"):
            old = once('maximum-speed = "high-speed";', body)
            body = body.replace(old[0], 'maximum-speed = "super-speed";')
        else:
            once('compatible = "qcom,usb-ssphy-qmp";', body)
            once("qcom,no-pipe-clk-switch;", body)
        body = body.replace("{\n", "{\n%s\tmicrosoft,talkman-ss;\n" % ind, 1)
        text = text[:s] + body + text[e:]

if dp:
    # ANX7816 (MSHW1007) bridge groundwork: PMI8994 GPIO 6 = PD (active-high,
    # boot high = off), GPIO 7 = RESET_N (active-low, boot low = reset),
    # drive strength 3 (high) matching \_SB.CPSW PEP.
    start = once(r'label = "pmi8994-gpio";').start()
    end = text.index("\n\t\t\t\t};", start)
    bank = text[start:end]
    for pin, inv in ((6, 1), (7, 0)):
        m = once(r"gpio@c%d00 \{[^}]*qcom,pin-num = <0x0?%x>;\n"
                 r'(\t+)status = "disabled";' % (pin - 1, pin), bank)
        settings = ['status = "okay";', "qcom,mode = <1>;",
                    "qcom,output-type = <0>;", "qcom,invert = <%d>;" % inv,
                    "qcom,pull = <5>;", "qcom,vin-sel = <2>;",
                    "qcom,src-sel = <0>;", "qcom,out-strength = <3>;",
                    "qcom,master-en = <1>;"]
        bank = bank[:m.start(1)] + "".join(m[1] + p + "\n" for p in settings).rstrip() + bank[m.end():]
    text = text[:start] + bank + text[end:]

    s, e, ind = node("i2c@f9967000")
    i2c = text[s:e]
    if "anx7816@" in i2c:
        die("i2c@f9967000 already has anx7816")
    anx = [
        'compatible = "analogix,anx7816-talkman";',
        "reg = <0x39>;",
        'clock-names = "xtal";',
        "clocks = <%s 0xa9a55a68>;" % rpmcc,	# clk_div_clk3
        "analogix,pd-gpio = <%s 6 0>;" % pmi_gpio,
        "analogix,reset-gpio = <%s 7 0>;" % pmi_gpio,
        "analogix,irq-gpio = <%s 41 0>;" % gpio,
        'status = "okay";',
    ]
    anx_node = "\n%s\tanx7816@39 {\n%s%s\t};\n" % (
        ind, "".join("%s\t\t%s\n" % (ind, p) for p in anx), ind)
    last = i2c.rindex("\n" + ind + "};")
    i2c = i2c[:last] + "\n" + anx_node.rstrip("\n") + i2c[last:]
    text = text[:s] + i2c + text[e:]

subprocess.run([dtc, "-q", "-I", "dts", "-O", "dtb", "-o", dst, "-"],
               input=text.encode(), check=True)

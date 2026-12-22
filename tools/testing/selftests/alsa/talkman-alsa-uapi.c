/* SPDX-License-Identifier: GPL-2.0-only */
/* This program only opens PCM on a synthetic ALSA card named Dummy. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <sound/asound.h>

#define CHECK(expr) do { if (!(expr)) { \
	fprintf(stderr, "AUDIO UAPI FAIL %d (%d): %s\n", __LINE__, errno, #expr); \
	return 1; } } while (0)
#define RATE 48000
#define CHANNELS 2
#define FRAMES 240
#define PERIODS 4

static void set_mask(struct snd_pcm_hw_params *p, unsigned int id, unsigned int v)
{
	struct snd_mask *m = &p->masks[id - SNDRV_PCM_HW_PARAM_FIRST_MASK];
	memset(m, 0, sizeof(*m));
	m->bits[v / 32] = 1U << (v % 32);
}

static struct snd_interval *interval(struct snd_pcm_hw_params *p, unsigned int id)
{
	return &p->intervals[id - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL];
}

static void set_interval(struct snd_pcm_hw_params *p, unsigned int id, unsigned int v)
{
	struct snd_interval *i = interval(p, id);
	i->min = i->max = v;
	i->integer = 1;
}

static int normal_pcm(const char *node, int dir)
{
	struct snd_pcm_info info = { .stream = dir };
	struct snd_pcm_hw_params hw;
	struct snd_pcm_sw_params sw;
	struct snd_xferi x;
	int16_t samples[FRAMES * CHANNELS] = {0};
	int fd, ver = 0;
	unsigned int i;

	fd = open(node, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	CHECK(ioctl(fd, SNDRV_PCM_IOCTL_PVERSION, &ver) == 0);
	CHECK(SNDRV_PROTOCOL_MAJOR(ver) == 2 && SNDRV_PROTOCOL_MINOR(ver) == 0);
	CHECK(ioctl(fd, SNDRV_PCM_IOCTL_INFO, &info) == 0 && info.stream == dir);

	memset(&hw, 0, sizeof(hw));
	for (i = 0; i < sizeof(hw.masks) / sizeof(hw.masks[0]); ++i)
		memset(&hw.masks[i], 255, sizeof(hw.masks[i]));
	for (i = 0; i < sizeof(hw.intervals) / sizeof(hw.intervals[0]); ++i)
		hw.intervals[i].max = UINT_MAX;
	hw.rmask = ~0U;
	set_mask(&hw, SNDRV_PCM_HW_PARAM_ACCESS, SNDRV_PCM_ACCESS_RW_INTERLEAVED);
	set_mask(&hw, SNDRV_PCM_HW_PARAM_FORMAT, SNDRV_PCM_FORMAT_S16_LE);
	set_mask(&hw, SNDRV_PCM_HW_PARAM_SUBFORMAT, SNDRV_PCM_SUBFORMAT_STD);
	set_interval(&hw, SNDRV_PCM_HW_PARAM_CHANNELS, CHANNELS);
	set_interval(&hw, SNDRV_PCM_HW_PARAM_RATE, RATE);
	set_interval(&hw, SNDRV_PCM_HW_PARAM_PERIOD_SIZE, FRAMES);
	set_interval(&hw, SNDRV_PCM_HW_PARAM_PERIODS, PERIODS);
	CHECK(ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &hw) == 0);
	CHECK(interval(&hw, SNDRV_PCM_HW_PARAM_RATE)->min == RATE);
	CHECK(interval(&hw, SNDRV_PCM_HW_PARAM_CHANNELS)->min == CHANNELS);
	CHECK(interval(&hw, SNDRV_PCM_HW_PARAM_PERIOD_SIZE)->min == FRAMES);

	memset(&sw, 0, sizeof(sw));
	sw.tstamp_mode = SNDRV_PCM_TSTAMP_NONE;
	sw.period_step = 1;
	sw.avail_min = FRAMES;
	sw.start_threshold = 1;
	sw.stop_threshold = FRAMES * PERIODS;
	CHECK(ioctl(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &sw) == 0);
	CHECK(ioctl(fd, SNDRV_PCM_IOCTL_PREPARE, 0) == 0);
	if (dir == SNDRV_PCM_STREAM_CAPTURE)
		CHECK(ioctl(fd, SNDRV_PCM_IOCTL_START, 0) == 0);
	memset(&x, 0, sizeof(x));
	x.buf = samples;
	x.frames = FRAMES;
	CHECK(ioctl(fd, dir == SNDRV_PCM_STREAM_PLAYBACK ?
		    SNDRV_PCM_IOCTL_WRITEI_FRAMES : SNDRV_PCM_IOCTL_READI_FRAMES, &x) == 0);
	CHECK(x.result == FRAMES);
	CHECK(ioctl(fd, SNDRV_PCM_IOCTL_DROP, 0) == 0);
	CHECK(close(fd) == 0);
	printf("PASS PCM %s version=%u.%u.%u %u Hz %u channels %u transfer frames\n",
	       dir == SNDRV_PCM_STREAM_PLAYBACK ? "playback" : "capture",
	       SNDRV_PROTOCOL_MAJOR(ver), SNDRV_PROTOCOL_MINOR(ver), SNDRV_PROTOCOL_MICRO(ver),
	       RATE, CHANNELS, FRAMES);
	return 0;
}

int main(void)
{
	struct snd_ctl_card_info card;
	struct snd_ctl_elem_list elements;
	int fd, ver = 0;

	memset(&card, 0, sizeof(card));
	memset(&elements, 0, sizeof(elements));
	fd = open("/dev/snd/controlC0", O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	CHECK(ioctl(fd, SNDRV_CTL_IOCTL_PVERSION, &ver) == 0);
	CHECK(SNDRV_PROTOCOL_MAJOR(ver) == 2 && SNDRV_PROTOCOL_MINOR(ver) == 0);
	CHECK(ioctl(fd, SNDRV_CTL_IOCTL_CARD_INFO, &card) == 0);
	CHECK(!strcmp((const char *)card.name, "Dummy"));
	CHECK(ioctl(fd, SNDRV_CTL_IOCTL_ELEM_LIST, &elements) == 0 && elements.count > 0);
	CHECK(close(fd) == 0);
	printf("PASS control Dummy version=%u.%u.%u %u controls\n",
	       SNDRV_PROTOCOL_MAJOR(ver), SNDRV_PROTOCOL_MINOR(ver), SNDRV_PROTOCOL_MICRO(ver),
	       elements.count);
	CHECK(normal_pcm("/dev/snd/pcmC0D0p", SNDRV_PCM_STREAM_PLAYBACK) == 0);
	CHECK(normal_pcm("/dev/snd/pcmC0D0c", SNDRV_PCM_STREAM_CAPTURE) == 0);
	return 0;
}

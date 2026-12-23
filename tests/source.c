// A screen for tests/screen.py, built on libpipewire: 30 pictures a second
// with the time along the top, as draw_scene in src/scene.goose has it.
//
//   source NAME moving|still|resize|large
//
// `large` changes every pixel of a big picture, which takes long to encode.
// `still` stops after one picture, as desktops do when nothing changes.
#include <pipewire/pipewire.h>
#include <spa/param/video/format-utils.h>
#include <signal.h>
#include <string.h>
#include <time.h>

struct data {
	struct pw_main_loop *loop;
	struct pw_stream *stream;
	struct spa_source *timer;
	int w, h, still, resize, large;
	uint32_t made;
};

static void box(struct data *d, uint32_t *p, int x, int y, int w, int h, uint32_t color)
{
	for (int j = y; j < y + h; j++) for (int i = x; i < x + w; i++) p[j * d->w + i] = color;
}

static void on_process(void *u)
{
	struct data *d = u;
	struct pw_buffer *b = pw_stream_dequeue_buffer(d->stream);
	if (!b) return;
	struct spa_data *out = &b->buffer->datas[0];
	struct timespec t;
	clock_gettime(CLOCK_REALTIME, &t);
	uint32_t ms = t.tv_sec * 1000ull + t.tv_nsec / 1000000;
	int cell = d->w / 24;
	if (d->large) {
		uint32_t *p = out->data, x = d->made + 1;
		for (int i = 0; i < d->w * d->h; i += 4) {
			x = x * 1664525 + 1013904223;
			p[i] = p[i + 1] = p[i + 2] = p[i + 3] = x >> 8 & 0x3f3f3f;
		}
	} else box(d, out->data, 0, 0, d->w, d->h, 0x305878);
	for (int i = 0; i < 24; i++) box(d, out->data, i * cell, 0, cell, cell, ms >> (23 - i) & 1 ? 0xffffff : 0);
	box(d, out->data, ms / 4 % (d->w - 100), d->h / 2, 100, 100, 0xf0c040);
	*out->chunk = (struct spa_chunk){ .offset = 0, .size = d->w * d->h * 4, .stride = d->w * 4 };
	d->made++;
	pw_stream_queue_buffer(d->stream, b);
}

static const struct spa_pod *format(struct spa_pod_builder *b, int w, int h)
{
	return spa_pod_builder_add_object(b, SPA_TYPE_OBJECT_Format, SPA_PARAM_EnumFormat,
		SPA_FORMAT_mediaType, SPA_POD_Id(SPA_MEDIA_TYPE_video),
		SPA_FORMAT_mediaSubtype, SPA_POD_Id(SPA_MEDIA_SUBTYPE_raw),
		SPA_FORMAT_VIDEO_format, SPA_POD_Id(SPA_VIDEO_FORMAT_BGRx),
		SPA_FORMAT_VIDEO_size, SPA_POD_Rectangle(&SPA_RECTANGLE(w, h)),
		SPA_FORMAT_VIDEO_framerate, SPA_POD_Fraction(&SPA_FRACTION(0, 1)),
		SPA_FORMAT_VIDEO_maxFramerate, SPA_POD_CHOICE_RANGE_Fraction(
			&SPA_FRACTION(30, 1), &SPA_FRACTION(1, 1), &SPA_FRACTION(30, 1)));
}

static void on_timeout(void *u, uint64_t n)
{
	struct data *d = u;
	if (d->still && d->made) return;
	if (d->resize && d->made >= 120) {
		uint8_t m[1024];
		struct spa_pod_builder b = SPA_POD_BUILDER_INIT(m, sizeof m);
		const struct spa_pod *p[1] = { format(&b, 640, 360) };
		d->resize = 0;
		pw_stream_update_params(d->stream, p, 1);
		return;
	}
	pw_stream_trigger_process(d->stream);
}

static void on_state(void *u, enum pw_stream_state o, enum pw_stream_state s, const char *e)
{
	struct data *d = u;
	struct timespec t = {0, s == PW_STREAM_STATE_STREAMING ? 1 : 0}, i = {0, 33333333};
	pw_loop_update_timer(pw_main_loop_get_loop(d->loop), d->timer, &t, &i, false);
}

static void on_param(void *u, uint32_t id, const struct spa_pod *param)
{
	struct data *d = u;
	struct spa_video_info_raw i;
	if (!param || id != SPA_PARAM_Format) return;
	spa_format_video_raw_parse(param, &i);
	d->w = i.size.width;
	d->h = i.size.height;
	uint8_t m[1024];
	struct spa_pod_builder b = SPA_POD_BUILDER_INIT(m, sizeof m);
	const struct spa_pod *p[1] = { spa_pod_builder_add_object(&b, SPA_TYPE_OBJECT_ParamBuffers, SPA_PARAM_Buffers,
		SPA_PARAM_BUFFERS_buffers, SPA_POD_CHOICE_RANGE_Int(4, 2, 16),
		SPA_PARAM_BUFFERS_blocks, SPA_POD_Int(1),
		SPA_PARAM_BUFFERS_size, SPA_POD_Int(d->w * d->h * 4),
		SPA_PARAM_BUFFERS_stride, SPA_POD_Int(d->w * 4)) };
	pw_stream_update_params(d->stream, p, 1);
}

static const struct pw_stream_events events = {
	PW_VERSION_STREAM_EVENTS, .process = on_process, .state_changed = on_state, .param_changed = on_param };
static void quit(void *u, int s) { pw_main_loop_quit(((struct data *)u)->loop); }

int main(int argc, char **argv)
{
	struct data d = { .w = 960, .h = 540 };
	if (argc != 3) return 2;
	pw_init(&argc, &argv);
	d.still = !strcmp(argv[2], "still");
	d.resize = !strcmp(argv[2], "resize");
	d.large = !strcmp(argv[2], "large");
	if (d.large) { d.w = 1920; d.h = 1080; }
	d.loop = pw_main_loop_new(NULL);
	struct pw_loop *l = pw_main_loop_get_loop(d.loop);
	pw_loop_add_signal(l, SIGTERM, quit, &d);
	d.timer = pw_loop_add_timer(l, on_timeout, &d);
	d.stream = pw_stream_new_simple(l, argv[1], pw_properties_new(PW_KEY_NODE_NAME, argv[1],
		PW_KEY_MEDIA_CLASS, "Video/Source", NULL), &events, &d);
	uint8_t m[1024];
	struct spa_pod_builder b = SPA_POD_BUILDER_INIT(m, sizeof m);
	const struct spa_pod *p[1] = { format(&b, d.w, d.h) };
	pw_stream_connect(d.stream, PW_DIRECTION_OUTPUT, PW_ID_ANY,
		PW_STREAM_FLAG_DRIVER | PW_STREAM_FLAG_MAP_BUFFERS, p, 1);
	pw_main_loop_run(d.loop);
	return 0;
}

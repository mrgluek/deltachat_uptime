"""/graph: a monitor's last 24 hours and last 30 days as one picture and its caption.

Intervals, numbers and drawing only: no database, core or network access. All times are UTC seconds.
A moment is in exactly one state, and when they overlap: no data, then down, then partial, then up."""
import bisect
import datetime
import io
from dataclasses import dataclass

from PIL import Image, ImageDraw, ImageFont

UTC = datetime.timezone.utc
UP, PARTIAL, DOWN, NO_DATA = range(4)
DAY = 86400
DAYS = 30

# Why there is no data, in the order the caption lists them
REASONS = {
    "added": "monitor added",
    "bot_stop": "bot stopped",
    "net": "host offline",
    "pause": "paused",
    "chat": "bot not in chat",
    "unchecked": "not checked",
}
CAPTION_RANGES = 3  # date ranges listed per reason
UNEXPLAINED_MIN = 300  # "not checked" is listed only for a stretch this long that no other reason covers


def window_start(now: int) -> int:
    """Midnight 29 days before today: the first of the 30 day rows."""
    return now - now % DAY - (DAYS - 1) * DAY


def duration(seconds: int) -> str:
    seconds = int(seconds)
    d, h, m = seconds // DAY, seconds % DAY // 3600, seconds % 3600 // 60
    if d:
        return f"{d}d {h}h" if h else f"{d}d"
    if h:
        return f"{h}h {m:02d}m" if m else f"{h}h"
    return f"{m}m" if seconds >= 60 or not seconds else "<1m"


def _clip(rows, t0: int, t1: int) -> list:
    """(start, end) pairs inside [t0, t1); an end of None is still open."""
    out = []
    for a, b in rows:
        a, b = max(a, t0), t1 if b is None else min(b, t1)
        if b > a:
            out.append((a, b))
    return out


def _merge(intervals) -> list:
    out = []
    for a, b in sorted(intervals):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def _subtract(a: int, b: int, cover, ends) -> list:
    """The parts of [a, b) outside the merged intervals `cover`, whose end times are `ends`."""
    out = []
    for i in range(bisect.bisect_right(ends, a), len(cover)):
        first, last = cover[i]
        if first >= b:
            break
        if first > a:
            out.append((a, first))
        a = last
    if b > a:
        out.append((a, b))
    return out


def _count_outside(events, cover) -> int:
    """How many events are not wholly inside the merged intervals `cover`."""
    starts = [a for a, _ in cover]
    count = 0
    for a, b in events:
        i = bisect.bisect_right(starts, a) - 1
        count += i < 0 or cover[i][1] < b
    return count


def segments(t0: int, t1: int, downs, partials, gaps) -> list:
    """[start, end, state] covering [t0, t1) without overlap. One sweep over all boundaries."""
    edges = []
    for state, rows in ((PARTIAL, partials), (DOWN, downs), (NO_DATA, gaps)):
        for a, b in _clip(rows, t0, t1):
            edges.append((a, 1, state))
            edges.append((b, -1, state))
    edges.sort()
    active = [0] * 4
    out = []
    previous, state = t0, UP

    def add(end):
        if out and out[-1][2] == state:
            out[-1][1] = end
        else:
            out.append([previous, end, state])

    for t, step, kind in edges:
        if t > previous:
            add(t)
            previous = t
        active[kind] += step
        state = NO_DATA if active[NO_DATA] else DOWN if active[DOWN] else PARTIAL if active[PARTIAL] else UP
    if previous < t1:
        add(t1)
    return out


def _slice(segs, ends, t0: int, t1: int) -> list:
    """The segments of [t0, t1), cut at its edges. `ends` are the segments' end times."""
    out = []
    for i in range(bisect.bisect_right(ends, t0), len(segs)):
        a, b, state = segs[i]
        if a >= t1:
            break
        out.append([max(a, t0), min(b, t1), state])
    return out


@dataclass
class Window:
    start: int
    end: int
    segments: list
    down: int
    partial: int
    no_data: int
    outages: int
    partial_periods: int

    @property
    def up_percent(self) -> str | None:
        """Share of the time with data that was not down, cut (not rounded) to two places, so that
        a short outage never reads 100.00."""
        seen = self.end - self.start - self.no_data
        if seen <= 0:
            return None
        hundredths = (seen - self.down) * 10000 // seen
        return f"{hundredths // 100}.{hundredths % 100:02d}"


@dataclass
class Report:
    now: int
    day: Window
    month: Window
    gaps: list  # (start, end, reason) inside the month window


def build(now: int, downs, partials, gaps) -> Report:
    """downs and partials are (start, end or None) rows, gaps (start, end or None, reason)."""
    start = window_start(now)
    gap_spans = [(a, b) for a, b, _ in gaps]
    segs = segments(start, now, downs, partials, gap_spans)
    ends = [b for _, b, _ in segs]

    def window(t0):
        part = _slice(segs, ends, t0, now)
        totals = [0] * 4
        for a, b, state in part:
            totals[state] += b - a
        no_data = _merge(_clip(gap_spans, t0, now))
        down_events = _clip(downs, t0, now)
        return Window(t0, now, part, totals[DOWN], totals[PARTIAL], totals[NO_DATA],
                      _count_outside(down_events, no_data),
                      _count_outside(_clip(partials, t0, now), _merge(list(map(tuple, no_data)) + down_events)))

    clipped = [(a, b, reason) for first, last, reason in gaps for a, b in _clip([(first, last)], start, now)]
    # A monitor is not checked while the bot is stopped, too: that is said once, by its cause.
    # (The picture and the numbers use every gap; this is only what the caption names.)
    explained = _merge([(a, b) for a, b, reason in clipped if reason != "unchecked"])
    ends_explained = [b for _, b in explained]
    clipped = [g for g in clipped if g[2] != "unchecked"] + [
        (first, last, "unchecked") for a, b, reason in clipped if reason == "unchecked"
        for first, last in _subtract(a, b, explained, ends_explained) if last - first >= UNEXPLAINED_MIN]
    return Report(now, window(now - DAY), window(start), clipped)


# ---- caption -------------------------------------------------------------

def _date(ts: int) -> str:
    moment = datetime.datetime.fromtimestamp(ts, UTC)
    return f"{moment.day} {moment:%b}"


def _join(parts: list) -> str:
    return parts[0] if len(parts) == 1 else f"{', '.join(parts[:-1])} and {parts[-1]}"


def _days(spans) -> str:
    """'10-11 Dec and 28 Dec' for the calendar days the (start, end) spans touch."""
    ranges = []
    for a, b in sorted(spans):
        first, last = a // DAY, (b - 1) // DAY
        if ranges and first <= ranges[-1][1] + 1:
            ranges[-1][1] = max(ranges[-1][1], last)
        else:
            ranges.append([first, last])
    texts = []
    for first, last in ranges:
        a, b = (datetime.datetime.fromtimestamp(d * DAY, UTC) for d in (first, last))
        if first == last:
            texts.append(_date(first * DAY))
        elif (a.year, a.month) == (b.year, b.month):
            texts.append(f"{a.day}-{_date(last * DAY)}")
        else:
            texts.append(f"{_date(first * DAY)}-{_date(last * DAY)}")
    if len(texts) > CAPTION_RANGES:
        texts = texts[:CAPTION_RANGES] + [f"{len(texts) - CAPTION_RANGES} more"]
    return _join(texts)


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _summary(label: str, window: Window) -> str:
    percent = window.up_percent
    if percent is None:
        return f"{label}: no data"
    if not window.outages:
        return f"{label}: {percent}% up, no outages"
    return f"{label}: {percent}% up, {_plural(window.outages, 'outage')}, {duration(window.down)} down"


def caption(name: str, monitor_id: int, report: Report, *, node_only: bool = False,
            unrecorded_before: int | None = None) -> str:
    lines = [f"📈 {' '.join((name or 'Monitor').split())} (ID: {monitor_id})",
             _summary("24 h", report.day), _summary("30 d", report.month)]
    if report.month.partial_periods:
        lines.append(f"30 d partial: {_plural(report.month.partial_periods, 'period')}, "
                     f"{duration(report.month.partial)}")
    elif node_only:
        lines.append("Checked from this node only")
    missing = []
    for reason, label in REASONS.items():
        spans = [(a, b) for a, b, why in report.gaps if why == reason]
        if not spans:
            continue
        when = f"before {_date(max(b for _, b in spans))}" if reason == "added" else _days(spans)
        missing.append(f"{when} ({label})")
    if missing:
        lines.append("No data: " + ", ".join(missing))
    if unrecorded_before:
        lines.append(f"Bot stops and pauses before {_date(unrecorded_before)} were not recorded")
    lines.append(f"Details: /history {monitor_id}")
    return "\n".join(lines)


# ---- picture -------------------------------------------------------------

WIDTH, HEIGHT, MARGIN = 1080, 1370, 36
MIN_MARK = 4  # the shortest outage is still visible; the exact time is always given as a number
ROW_HEIGHT, ROW_GAP = 20, 4
BACKGROUND, INK, INK_2, GRID, BASE = "#ffffff", "#191919", "#5c5c5c", "#e4e4e4", "#b5b5b5"
UP_FILL, DOWN_FILL, PARTIAL_FILL = "#d5e6dd", "#d03030", "#e89200"
NO_DATA_FILL, NO_DATA_LINE = "#f4f4f4", "#b4b4b4"

_fonts = {}
_hatching = None


def _font(size: int):
    if size not in _fonts:
        _fonts[size] = ImageFont.load_default(size)  # built into Pillow; Latin only
    return _fonts[size]


def _hatch(image, x0: int, y0: int, x1: int, y1: int) -> None:
    global _hatching
    if x1 <= x0 or y1 <= y0:
        return
    if _hatching is None:
        _hatching = Image.new("RGB", (WIDTH + 12, 100), NO_DATA_FILL)
        draw = ImageDraw.Draw(_hatching)
        for x in range(-100, WIDTH + 12, 12):
            draw.line([(x, 100), (x + 100, 0)], fill=NO_DATA_LINE, width=2)
    image.paste(_hatching.crop((x0 % 12, 0, x0 % 12 + x1 - x0, y1 - y0)), (x0, y0))


def _strip(image, draw, segs, t0: int, t1: int, x0: int, x1: int, y: int, height: int) -> None:
    """One exact timeline. Down is full height and partial the lower 60%, so shape repeats colour."""
    scale = (x1 - x0) / (t1 - t0)
    draw.rectangle([x0, y, x1 - 1, y + height - 1], fill=UP_FILL)
    for wanted in (NO_DATA, PARTIAL, DOWN):  # down last: a short outage is never covered
        for a, b, state in segs:
            if state != wanted:
                continue
            xa, xb = x0 + (a - t0) * scale, x0 + (b - t0) * scale
            if xb - xa < MIN_MARK:
                xa = max(x0, min(xa, x1 - MIN_MARK))
                xb = xa + MIN_MARK
            xa, xb = round(xa), round(xb)
            if state == NO_DATA:
                _hatch(image, xa, y, xb, y + height)
            elif state == PARTIAL:
                draw.rectangle([xa, y + int(height * 0.4), xb - 1, y + height - 1], fill=PARTIAL_FILL)
            else:
                draw.rectangle([xa, y, xb - 1, y + height - 1], fill=DOWN_FILL)


def _heading(draw, y: int, title: str, window: Window) -> None:
    percent = window.up_percent
    draw.text((MARGIN, y), title, font=_font(40), fill=INK, anchor="ls")
    draw.text((WIDTH - MARGIN, y), "no data" if percent is None else f"{percent}% up",
              font=_font(40), fill=INK, anchor="rs")
    text = f"down {duration(window.down)} · partial {duration(window.partial)}"
    if window.no_data:
        text += f" · no data {duration(window.no_data)}"
    draw.text((MARGIN, y + 44), text, font=_font(32), fill=INK_2, anchor="ls")


def _legend(image, draw, y: int) -> None:
    x = MARGIN
    for label, state in (("up", UP), ("partial", PARTIAL), ("down", DOWN), ("no data", NO_DATA)):
        if state == NO_DATA:
            _hatch(image, x, y, x + 30, y + 30)
        elif state == PARTIAL:
            draw.rectangle([x, y + 12, x + 29, y + 29], fill=PARTIAL_FILL)
        else:
            draw.rectangle([x, y, x + 29, y + 29], fill=UP_FILL if state == UP else DOWN_FILL)
        draw.text((x + 42, y + 15), label, font=_font(32), fill=INK_2, anchor="lm")
        x += 42 + int(_font(32).getlength(label)) + 40


def _day_rows(image, draw, window: Window, x0: int, x1: int, top: int) -> None:
    ends = [b for _, b, _ in window.segments]
    for i in range(DAYS):
        start = window.start + i * DAY
        y = top + i * (ROW_HEIGHT + ROW_GAP)
        end = min(start + DAY, window.end)
        if end > start:  # the rest of today has not happened: it stays empty
            right = x0 + max(MIN_MARK, round((x1 - x0) * (end - start) / DAY))
            _strip(image, draw, _slice(window.segments, ends, start, end), start, end, x0, right, y, ROW_HEIGHT)
        if (DAYS - 1 - i) % 7 == 0:
            draw.text((x0 - 12, y + ROW_HEIGHT / 2), _date(start), font=_font(28), fill=INK_2, anchor="rm")
    below = top + DAYS * (ROW_HEIGHT + ROW_GAP) + 8
    for hour in (0, 6, 12, 18, 24):
        anchor = "la" if hour == 0 else "ra" if hour == 24 else "ma"
        draw.text((x0 + (x1 - x0) * hour / 24, below), f"{hour:02d}:00", font=_font(30), fill=INK_2, anchor=anchor)


def render(monitor_id: int, report: Report) -> bytes:
    """The PNG. It names the monitor by number only, so a forwarded picture discloses nothing."""
    image = Image.new("RGB", (WIDTH, HEIGHT), BACKGROUND)
    draw = ImageDraw.Draw(image)
    now = datetime.datetime.fromtimestamp(report.now, UTC)
    draw.text((MARGIN, 34), f"Monitor #{monitor_id}", font=_font(32), fill=INK_2, anchor="lt")
    draw.text((WIDTH - MARGIN, 34), f"{now.day} {now:%b %Y %H:%M} UTC", font=_font(32), fill=INK_2, anchor="rt")

    y, left, right = 124, MARGIN, WIDTH - MARGIN
    day = report.day
    _heading(draw, y, "Last 24 hours", day)
    _strip(image, draw, day.segments, day.start, day.end, left, right, y + 74, 90)
    axis = y + 164
    tick = day.start - day.start % 21600 + 21600
    while tick < day.end:
        x = left + (tick - day.start) * (right - left) / DAY
        draw.line([(x, axis), (x, axis + 10)], fill=BASE, width=2)
        if left + 35 < x < right - 35:
            label = datetime.datetime.fromtimestamp(tick, UTC).strftime("%H:%M")
            draw.text((x, axis + 18), label, font=_font(30), fill=INK_2, anchor="ma")
        tick += 21600

    y += 310
    _heading(draw, y, "30 days, one row per day", report.month)
    _day_rows(image, draw, report.month, 118, right, y + 74)
    _legend(image, draw, HEIGHT - 66)

    # A small palette keeps the file far below the size at which the core re-encodes pictures
    image = image.quantize(64, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)
    out = io.BytesIO()
    image.save(out, "PNG", compress_level=6)
    return out.getvalue()
